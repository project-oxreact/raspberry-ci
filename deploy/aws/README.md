# Elastic AWS EC2 Overflow Runners (`eu-north-1`)

This directory contains the AWS infrastructure template and example server configuration for Raspberry CI's optional elastic overflow runners.

## AWS Plan Constraints (Paid Plan vs Unrestricted Account)

Projects on the **Paid plan** of the new AWS experience have a managed Service Control Policy (SCP) that denies `ec2:CreateFleet`, `ec2:RequestSpotInstances`, Spot `ec2:RunInstances` (`ec2:InstanceMarketType = spot`), and `rolesanywhere:*`, while allowing On-Demand `ec2:RunInstances`, `iam:*`, `ssm:*`, `secretsmanager:*`, `budgets:*`, and `cloudformation:*`.

- **Default (`aws.market = "on-demand"` + dedicated IAM user key):** Works out of the box on the Paid plan. `rci-server` launches On-Demand instances via `ec2:RunInstances` (trying each target's `instance_types` in price order and falling back on `InsufficientInstanceCapacity` / `Unsupported`), authenticated with an out-of-band access key for `ControlPlaneUser` (scoped exclusively to `ControlPlanePolicy`, no console access).
- **Optional (`aws.market = "spot"` / IAM Roles Anywhere):** Supported for unrestricted AWS accounts without the Paid-plan managed SCP. Setting `aws.market = "spot"` switches launches to EC2 `CreateFleet` (`type=instant`, `price-capacity-optimized`), and passing a self-managed root CA PEM in `CertificateBundle` enables IAM Roles Anywhere.

## Why CloudFormation YAML?

This deployment uses a single self-contained CloudFormation template (`elastic-runners.yaml`) rather than AWS CDK:

- **Zero bootstrap footprint:** CDK requires a persistent `CDKToolkit` stack (S3 bucket, ECR repository, and multiple IAM roles) in your AWS project. For ~8 tightly scoped resources, plain CloudFormation keeps the project minimal.
- **Single-Region AWS project compatibility:** Everything stays strictly inside `eu-north-1` with no StackSets, no cross-Region resources, and no Lambda@Edge.
- **Direct auditability:** Operators can review the exact IAM policies, launch templates, and bootstrap user data in one YAML file before deploying.

## Architecture & Cost Guards

1. **On-prem primary, AWS overflow only:** `rci-server` always prefers online on-prem runners over runners labeled `elastic=true`. Elastic instances only receive overflow when on-prem runners are busy or unavailable, and drain back to idle as soon as on-prem capacity opens up.
2. **Targets:** `linux/x86_64` and `linux/aarch64` (Graviton) only. macOS, Windows, and GPU steps never trigger AWS launches.
3. **On-Demand default with price-ordered fallback (and optional Spot):** By default (`aws.market = "on-demand"`), launches use `ec2:RunInstances` across 16-vCPU compute-optimized instance types ordered by `eu-north-1` On-Demand price (`c7g.4xlarge` at `~$0.619/h` -> `c8g.4xlarge` at `~$0.681/h` for `linux/aarch64`; `c7i.4xlarge` at `~$0.764/h` -> `c7a.4xlarge` at `~$0.879/h` for `linux/x86_64`), moving to the next type on `InsufficientInstanceCapacity` or `Unsupported`. On unrestricted accounts, `aws.market = "spot"` enables `CreateFleet` (`type=instant`, `price-capacity-optimized`). Burstable T-family instances are rejected at config validation time.
4. **Hard instance cap, vCPU budget & On-Demand cost profile:** Defaults to `max_instances = 2` and `max_vcpus = 32` across all targets combined (fitting two 16-vCPU `4xlarge` instances comfortably under the `eu-north-1` Standard On-Demand vCPU quota `L-1216C47A` = 64, and matching the Spot quota `L-34B43A08` = 32). Quota / capacity errors (`VcpuLimitExceeded`, `InstanceLimitExceeded`, `InsufficientInstanceCapacity`, `MaxSpotInstanceCountExceeded`, `UnfulfillableCapacity`) are treated cleanly as transient no-capacity rather than crashing the scaler. At `~$0.62–$0.88/h` per instance with a 10-minute idle timeout, an occasional 20-minute overflow build costs `~$0.31–$0.44` (including idle drain), and the `$30`/month budget alert plus 2-instance / 6-hour caps bound worst-case spend.
5. **Run-level runner affinity:** By default, all steps in a run targeting the same `os/arch` pin to the runner that executes the first step of that target (so multi-step tracks sharing a checkout/build directory never split across machines). A step can override the group via `affinity = "<key>"` or opt out via `affinity = "none"`. Pinned steps wait for their online runner and are not counted as scale-up demand. If a pinned runner is lost (offline or Spot-preempted), the scheduler unpins the group and restarts it from its root steps on another runner (re-running already-finished steps in that group because their workspace is gone, bounded by retry/`infra_requeues` limits).
6. **Grace period & idle drain:** Scales up only after unmet ready CPU steps wait for `scale_up_grace_secs` (default 2 min). Scales down after `idle_timeout_secs` (default 10 min) by cordoning the runner first, re-checking that no step snuck in, terminating via EC2, and removing the ephemeral runner from the fleet table.
7. **Multi-layer anti-leak backstops:**
   - **Startup reconciliation:** On boot, `rci-server` lists instances tagged `rci:managed=true` and `rci:server=<server_id>` and adopts live ones or terminates expired/excess ones.
   - **Launch timeout (15 min):** Terminates instances that fail to enroll.
   - **Max lifetime (6 hours):** Enforced both by `rci-server` and independently on the instance.
   - **On-instance systemd watchdog + `InstanceInitiatedShutdownBehavior=terminate`:** If the Raspberry Pi control plane crashes or loses power, the instance's own 60-second watchdog powers off (terminating the EC2 instance) once idle, unreachable for 15 min, or at 6 hours uptime.
   - **AWS Budgets alert:** Companion monthly USD cost budget ([budget.json](budget.json) + [budget-notifications.json](budget-notifications.json), default `$30`, notifications at 50% actual, 80% actual, and 100% forecasted). Note: CloudFormation in `eu-north-1` does not expose the `AWS::Budgets::Budget` resource type (`TypeNotFoundException`), so the budget is applied separately via the AWS Budgets CLI or Billing console rather than inside the `eu-north-1` stack.
8. **Spot interruption & rebalance handling:** Elastic runners run with `--watch-ec2-spot`, polling IMDSv2 every 5 seconds. On a rebalance recommendation, the server cordons the runner immediately while letting the current step try to finish. On a 2-minute Spot interruption notice, the server cordons the runner and immediately restarts the affected affinity group (or re-queues opt-out steps) elsewhere without burning user retry budget.

## Enrollment Token Handoff Trade-off

Each launched instance receives a fresh one-time, 15-minute TTL enrollment token minted by `rci-server`. Three delivery mechanisms were considered:

| Mechanism | Pros | Cons | Decision |
| :--- | :--- | :--- | :--- |
| **EC2 User Data** | Zero extra AWS API calls | Incompatible with `CreateFleet` (`FleetLaunchTemplateOverrides` cannot override `UserData` per launch); token persists in plaintext on IMDS `latest/user-data` and `DescribeInstanceAttribute` for the life of the instance | Rejected |
| **Secrets Manager (per-instance secret)** | KMS-encrypted | Costs `$0.40`/secret/month plus 7-day deletion recovery window unless force-deleted | Rejected |
| **SSM Parameter Store (`SecureString`, Standard)** | Free; KMS-encrypted at rest; works cleanly with `CreateFleet` (`instant`, `price-capacity-optimized`); immediately deleted by the runner after `join` | Adds `ssm:PutParameter`/`GetParameter`/`DeleteParameter` scoped to `/rci/enroll/<server_id>/*` | **Chosen** |

The launch template enables `InstanceMetadataTags=enabled` (with `HttpTokens=required`, hop limit 2) so bootstrap reads its own `rci:runner-id` tag via IMDSv2, fetches `/rci/enroll/<server_id>/<runner_id>` from SSM, deletes it immediately, and enrolls.

## Control-Plane AWS Credentials (Outside AWS)

`rci-server` runs on your Raspberry Pi outside AWS, so it needs credentials with **only** the `ControlPlanePolicy` managed policy created by this stack (launch only from the two launch templates with `rci:managed=true` and `rci:server=<ServerId>`, terminate only matching managed instances, write/delete SSM tokens only under `/rci/enroll/<ServerId>/*`).

### Option A: Dedicated IAM User Access Key (Default — Works on Paid Plan)
By default (`CreateControlPlaneUser=true`), the stack creates `ControlPlaneUser` (`<stack>-control-plane`) with **only** `ControlPlanePolicy` attached, **no console password (`LoginProfile`)**, and **no access key in CloudFormation** (so secrets never appear in stack templates or outputs).

1. **Create the access key out of band** from your admin CLI using the `ControlPlaneUserName` stack output:
   ```bash
   aws iam create-access-key \
     --user-name <ControlPlaneUserName>
   ```
2. **Install the key on the Raspberry Pi** for the user running `rci-server` (strict `0600` permissions, placeholders shown):
   ```bash
   mkdir -p ~/.aws
   chmod 700 ~/.aws

   cat > ~/.aws/credentials <<'EOF'
   [default]
   aws_access_key_id = <your-access-key-id>
   aws_secret_access_key = <your-secret-access-key>
   EOF
   chmod 600 ~/.aws/credentials

   cat > ~/.aws/config <<'EOF'
   [default]
   region = eu-north-1
   EOF
   chmod 600 ~/.aws/config
   ```
3. **Verify on the Pi** as the `rci-server` user (and set `AWS_SHARED_CREDENTIALS_FILE` / `AWS_CONFIG_FILE` in your `systemd` unit if `rci-server` runs under a dedicated service user):
   ```bash
   aws sts get-caller-identity --region eu-north-1
   ```
4. **Rotate periodically** by creating a second key, updating `~/.aws/credentials`, restarting `rci-server`, and deleting the old key via `aws iam delete-access-key`.

### Option B: IAM Roles Anywhere (Optional — Requires Unrestricted Account)
- Uses short-lived 1-hour STS credentials exchanged via an X.509 EC P-256 client certificate stored on the Raspberry Pi (`aws_signing_helper` configured via `credential_process` in `~/.aws/config`), with zero static AWS keys on the Pi.
- **Note:** `rolesanywhere:*` is denied on the Paid plan of the new AWS experience; use Option A on Paid-plan projects.
- **CloudFormation resources (off by default):** Passing a PEM-encoded self-managed root CA certificate in `CertificateBundle` (and optionally `CreateControlPlaneUser=false`) creates `ControlPlaneTrustAnchor`, `ControlPlaneRole` (with `ControlPlanePolicy` attached), and `ControlPlaneProfile` (`DurationSeconds: 3600`), and exports `ControlPlaneTrustAnchorArn`, `ControlPlaneProfileArn`, and `ControlPlaneRoleArn`.

#### Pi-Side Setup for IAM Roles Anywhere

1. **Generate a self-managed EC P-256 root CA and leaf certificate (`openssl`):**

   IAM Roles Anywhere requires **X.509 v3** certificates with `basicConstraints=critical,CA:TRUE` on the CA and `basicConstraints=critical,CA:FALSE` + `keyUsage=critical,digitalSignature` on the leaf certificate. Generate the CA offline (e.g. on an admin workstation) so `ca.key` never lives on the Pi:

   ```bash
   # 1. Self-managed EC P-256 root CA (keep ca.key offline; only ca.pem goes to AWS)
   openssl ecparam -name prime256v1 -genkey -noout -out ca.key
   chmod 600 ca.key
   openssl req -new -x509 -sha256 -days 3650 -key ca.key -out ca.pem \
     -subj "/CN=rci-elastic-ca" \
     -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
     -addext "keyUsage=critical,keyCertSign,cRLSign" \
     -addext "subjectKeyIdentifier=hash"

   # 2. EC P-256 leaf key + CSR for the Pi (CN must match ControlPlaneCertCN)
   openssl ecparam -name prime256v1 -genkey -noout -out rci-control-plane.key
   chmod 600 rci-control-plane.key
   openssl req -new -sha256 -key rci-control-plane.key -out rci-control-plane.csr \
     -subj "/CN=rci-control-plane"

   cat > leaf-v3.ext <<'EOF'
   basicConstraints=critical,CA:FALSE
   keyUsage=critical,digitalSignature
   extendedKeyUsage=clientAuth
   subjectKeyIdentifier=hash
   authorityKeyIdentifier=keyid,issuer
   EOF

   openssl x509 -req -sha256 -days 365 -in rci-control-plane.csr \
     -CA ca.pem -CAkey ca.key -CAcreateserial \
     -out rci-control-plane.crt -extfile leaf-v3.ext

   # Verify X.509 v3 extensions and Subject CN
   openssl x509 -in rci-control-plane.crt -text -noout | grep -E "Version:|Subject:|CA:|Digital Signature"
   ```

   Copy **only** `rci-control-plane.crt` (`0644`) and `rci-control-plane.key` (`0600`, owned by the user running `rci-server`) to `/etc/rci/aws-rolesanywhere/` on the Pi, and store `ca.key` offline.

2. **Install `aws_signing_helper` for `linux/aarch64` on the Raspberry Pi:**

   Download the official AArch64 Linux release from AWS (verify its SHA-256 against the [AWS IAM Roles Anywhere credential helper documentation](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/credential-helper.html) before installing, or build from `github.com/aws/rolesanywhere-credential-helper` if your Pi's glibc is older than the prebuilt binary):

   ```bash
   HELPER_VERSION="1.8.6"
   curl -fsSL -o /tmp/aws_signing_helper \
     "https://rolesanywhere.amazonaws.com/releases/${HELPER_VERSION}/Aarch64/Linux/Amzn2023/aws_signing_helper"
   # Verify SHA-256 against the official AWS documentation before proceeding:
   sha256sum /tmp/aws_signing_helper
   sudo install -m 0755 /tmp/aws_signing_helper /usr/local/bin/aws_signing_helper
   rm -f /tmp/aws_signing_helper
   /usr/local/bin/aws_signing_helper version
   ```

3. **Configure `credential_process` in `~/.aws/config`** (for the user running `rci-server`; replace the placeholder ARNs with your stack's `ControlPlaneTrustAnchorArn`, `ControlPlaneProfileArn`, and `ControlPlaneRoleArn` outputs):

   ```ini
   [default]
   region = eu-north-1
   credential_process = /usr/local/bin/aws_signing_helper credential-process --certificate /etc/rci/aws-rolesanywhere/rci-control-plane.crt --private-key /etc/rci/aws-rolesanywhere/rci-control-plane.key --trust-anchor-arn arn:aws:rolesanywhere:eu-north-1:000000000000:trust-anchor/00000000-0000-0000-0000-000000000001 --profile-arn arn:aws:rolesanywhere:eu-north-1:000000000000:profile/00000000-0000-0000-0000-000000000002 --role-arn arn:aws:iam::000000000000:role/rci-elastic-control-plane-role --region eu-north-1 --session-duration 3600
   ```

   `aws-config` in `rci-server` supports `credential_process` out of the box. Verify on the Pi as the `rci-server` user with `aws sts get-caller-identity --region eu-north-1` (and set `AWS_CONFIG_FILE` in the `systemd` unit if `rci-server` runs under a service user whose `$HOME` differs).

## Release Binaries Required for Bootstrap

The Phase 1 bootstrap script downloads the prebuilt `rci-runner` binary from `RunnerReleaseBaseUrl` (GitHub Release assets of `project-strange-quark/raspberry-ci`) and verifies its SHA-256 digest:

- `<RunnerReleaseBaseUrl>/rci-runner-linux-x86_64`
- `<RunnerReleaseBaseUrl>/rci-runner-linux-aarch64`

Publish both binaries as GitHub Release assets on `project-strange-quark/raspberry-ci` and pin their SHA-256 digests via the `RunnerSha256X8664` and `RunnerSha256Aarch64` stack parameters so instances verify integrity before executing.

## Operator Setup Checklist (in `eu-north-1`)

1. **Tailscale ACL & auth key:**
   - Define tag `tag:rci-elastic` in your Tailscale ACL policy allowing outbound TCP to your `rci-server` port only (and disallowing inbound connections or access to unrelated tailnet devices).
   - Generate a **reusable, ephemeral, pre-authorized** auth key tagged with `tag:rci-elastic`.
2. **Verify 16-vCPU instance offerings in `eu-north-1` (read-only):**
   ```bash
   aws ec2 describe-instance-type-offerings \
     --region eu-north-1 --location-type region \
     --filters Name=instance-type,Values=c7g.4xlarge,c8g.4xlarge,c7i.4xlarge,c7a.4xlarge \
     --query 'InstanceTypeOfferings[].InstanceType' --output table
   ```
3. **Deploy the CloudFormation stack in `eu-north-1`** (default: creates `ControlPlaneUser`, skips IAM Roles Anywhere; SHA-256 pinned runner binaries):
   ```bash
   aws cloudformation deploy \
     --region eu-north-1 \
     --stack-name rci-elastic \
     --template-file deploy/aws/elastic-runners.yaml \
     --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM \
     --parameter-overrides \
       ServerId=rci-main \
       ServerUrl=http://rci-server.tailnet-example.ts.net:8443 \
       TailscaleTag=tag:rci-elastic \
       VpcId=vpc-00000000000000000 \
       RunnerReleaseBaseUrl=https://github.com/project-strange-quark/raspberry-ci/releases/download/v0.1.0 \
       RunnerSha256X8664=<sha256-of-rci-runner-linux-x86_64> \
       RunnerSha256Aarch64=<sha256-of-rci-runner-linux-aarch64>
   ```
   *(On an unrestricted AWS account using IAM Roles Anywhere instead, add `CreateControlPlaneUser=false`, `ControlPlaneCertCN=rci-control-plane`, and `"CertificateBundle=$(cat ca.pem)"`.)*
4. **Create the monthly `$30` USD AWS Budgets alert** (after replacing `alerts@example.com` in `deploy/aws/budget-notifications.json` and substituting your project ID):
   ```bash
   aws budgets create-budget \
     --account-id <your-project-id> \
     --budget file://deploy/aws/budget.json \
     --notifications-with-subscribers file://deploy/aws/budget-notifications.json
   ```
5. **Store the Tailscale auth key in the created Secrets Manager secret:**
   ```bash
   aws secretsmanager put-secret-value \
     --region eu-north-1 \
     --secret-id <TailscaleAuthKeySecretArn> \
     --secret-string '<your-ephemeral-tagged-tailscale-key>'
   ```
6. **Mint the IAM user access key & configure `~/.aws/credentials` (`0600`) on the Raspberry Pi** using the stack's `ControlPlaneUserName` output (Option A above; or configure `aws_signing_helper` if using Option B on an unrestricted account).
7. **Build & run `rci-server` with elastic support:**
   ```bash
   cargo build -p rci-server --release --features aws-ec2
   cp deploy/aws/elastic.example.toml /etc/rci/elastic.toml
   # Edit /etc/rci/elastic.toml: set enabled = true, server_url, and launch_template_id outputs
   rci-server --data-dir /var/lib/rci serve --bind 0.0.0.0:8443 --elastic-config /etc/rci/elastic.toml
   ```

## Phase 2 (Design Only): Baked AMIs via EC2 Image Builder

Phase 1 bootstraps from the official Debian 13 (`trixie`) AMI on every launch (~3–4 minutes to install `apt` packages, Tailscale, Node 26.14.0, Rust 1.98.1, and `rci-runner`). To cut launch-to-ready time to ~30–45 seconds in Phase 2 without running custom Packer hosts:

1. **Two EC2 Image Builder pipelines in `eu-north-1`** (one `x86_64`, one `arm64`), both starting from `/aws/service/debian/release/13/latest/{amd64,arm64}`.
2. **Pre-baked Image Builder component:** installs the exact Phase 1 system packages, Tailscale package (without joining), Node `26.14.0`, `rustup` + Rust `1.98.1` for user `rci`, `/mnt/rci-cache/repos` and `/home/rci/.rci-runner/repos`, the `rci-elastic-watchdog` systemd timer, and the pinned `rci-runner` binary.
3. **Distribution & encryption:** encrypts the resulting AMI snapshots in `eu-north-1` only (no cross-Region copy), tags them `rci:managed=true`, and writes the latest AMI IDs to SSM parameters (`/rci/ami/linux-x86_64/latest` and `/rci/ami/linux-aarch64/latest`).
4. **Schedule & retention:** weekly or monthly rebuild schedule + lifecycle policy deleting AMIs/snapshots older than 2 generations to keep EBS snapshot storage pennies per month.
5. **Thin boot-time `UserData`:** with packages pre-baked, launch-time user data shrinks to ~20 lines: read `rci:runner-id` from IMDSv2, `tailscale up` with the Secrets Manager key, fetch/delete the SSM enrollment token, `rci-runner join`, and start `rci-runner.service`.
