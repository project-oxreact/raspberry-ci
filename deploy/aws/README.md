# Elastic AWS EC2 Spot Overflow Runners (`eu-north-1`)

This directory contains the AWS infrastructure template and example server configuration for Raspberry CI's optional elastic overflow runners.

## Why CloudFormation YAML?

This deployment uses a single self-contained CloudFormation template (`elastic-runners.yaml`) rather than AWS CDK:

- **Zero bootstrap footprint:** CDK requires a persistent `CDKToolkit` stack (S3 bucket, ECR repository, and multiple IAM roles) in your AWS project. For ~8 tightly scoped resources, plain CloudFormation keeps the project minimal.
- **Single-Region AWS project compatibility:** Everything stays strictly inside `eu-north-1` with no StackSets, no cross-Region resources, and no Lambda@Edge.
- **Direct auditability:** Operators can review the exact IAM policies, launch templates, and bootstrap user data in one YAML file before deploying.

## Architecture & Cost Guards

1. **On-prem primary, AWS overflow only:** `rci-server` always prefers online on-prem runners over runners labeled `elastic=true`. Elastic instances only receive overflow when on-prem runners are busy or unavailable, and drain back to idle as soon as on-prem capacity opens up.
2. **Targets:** `linux/x86_64` and `linux/aarch64` (Graviton) only. macOS, Windows, and GPU steps never trigger AWS launches.
3. **Spot only with `price-capacity-optimized`:** Launches use EC2 `CreateFleet` (`type=instant`) across 16-vCPU compute-optimized instance types per architecture by default (`c7i.4xlarge`, `c7a.4xlarge` for `x86_64`; `c7g.4xlarge`, `c8g.4xlarge` for `aarch64` — all verified offered in `eu-north-1`; two instances use the full 32-vCPU Spot quota). Smaller 8-vCPU `2xlarge` fallbacks may optionally be appended, while burstable T-family instances are rejected at config validation time.
4. **Hard instance cap & Spot vCPU budget:** Defaults to `max_instances = 2` and `max_vcpus = 32` across all targets combined (matching the `eu-north-1` Standard Spot vCPU quota `L-34B43A08`), enforced in code and counting already-launching instances. Spot quota / vCPU-limit / insufficient-capacity errors (`MaxSpotInstanceCountExceeded`, `VcpuLimitExceeded`, `InsufficientInstanceCapacity`, `UnfulfillableCapacity`) are treated cleanly as transient no-capacity rather than crashing the scaler.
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

`rci-server` runs on your Raspberry Pi outside AWS, so it needs credentials with the `ControlPlanePolicy` managed policy created by this stack. **IAM Roles Anywhere** is the recommended and supported default (zero static AWS keys on the Pi).

### Option A: IAM Roles Anywhere (Recommended — Built into `elastic-runners.yaml`)
- Uses short-lived 1-hour STS credentials exchanged via an X.509 EC P-256 client certificate stored on the Raspberry Pi (`aws_signing_helper` configured via `credential_process` in `~/.aws/config`).
- **Pros:** No long-lived static AWS access keys; automatic 1-hour session rotation; self-managed root CA (no AWS Private CA fees); trust policy pins both the `TrustAnchor` ARN and the leaf certificate's Subject CN (`ControlPlaneCertCN`, default `rci-control-plane`).
- **CloudFormation resources (optional):** Passing the PEM-encoded root CA certificate in the `CertificateBundle` stack parameter automatically creates `ControlPlaneTrustAnchor`, `ControlPlaneRole` (with `ControlPlanePolicy` attached), and `ControlPlaneProfile` (`DurationSeconds: 3600`), and exports `ControlPlaneTrustAnchorArn`, `ControlPlaneProfileArn`, and `ControlPlaneRoleArn`. Leaving `CertificateBundle` empty omits those resources.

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

### Option B: Narrowly Scoped IAM User Access Key (Fallback)
- Leave `CertificateBundle` empty when deploying the stack, create a dedicated IAM user (e.g. `rci-elastic-controller`) with **only** the `ControlPlanePolicy` managed policy attached, and store one access key in `~/.aws/credentials` (`0600`) on the Pi.
- **Cons:** Long-lived static key that must be rotated periodically (though blast radius is bounded by `ControlPlanePolicy`).

## Release Binaries Required for Bootstrap

The Phase 1 bootstrap script downloads the prebuilt `rci-runner` binary from `RunnerReleaseBaseUrl` (GitHub Release assets of `project-strange-quark/raspberry-ci`) and verifies its SHA-256 digest:

- `<RunnerReleaseBaseUrl>/rci-runner-linux-x86_64`
- `<RunnerReleaseBaseUrl>/rci-runner-linux-aarch64`

Publish both binaries as GitHub Release assets on `project-strange-quark/raspberry-ci` and pin their SHA-256 digests via the `RunnerSha256X8664` and `RunnerSha256Aarch64` stack parameters so instances verify integrity before executing.

## Operator Setup Checklist (in `eu-north-1`)

1. **Tailscale ACL & auth key:**
   - Define tag `tag:rci-elastic` in your Tailscale ACL policy allowing outbound TCP to your `rci-server` port only (and disallowing inbound connections or access to unrelated tailnet devices).
   - Generate a **reusable, ephemeral, pre-authorized** auth key tagged with `tag:rci-elastic`.
2. **Generate the EC P-256 CA & Pi leaf certificate** following the IAM Roles Anywhere steps above (`ca.pem` for CloudFormation; `rci-control-plane.crt` + `rci-control-plane.key` on the Pi).
3. **Verify 16-vCPU Spot offerings in `eu-north-1` (read-only):**
   ```bash
   aws ec2 describe-instance-type-offerings \
     --region eu-north-1 --location-type region \
     --filters Name=instance-type,Values=c7i.4xlarge,c7a.4xlarge,c7g.4xlarge,c8g.4xlarge \
     --query 'InstanceTypeOfferings[].InstanceType' --output table
   ```
4. **Deploy the CloudFormation stack in `eu-north-1`** (with IAM Roles Anywhere and SHA-256 pinned runner binaries):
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
       RunnerSha256Aarch64=<sha256-of-rci-runner-linux-aarch64> \
       ControlPlaneCertCN=rci-control-plane \
       "CertificateBundle=$(cat ca.pem)"
   ```
5. **Create the monthly `$30` USD AWS Budgets alert** (after replacing `alerts@example.com` in `deploy/aws/budget-notifications.json` and substituting your project ID):
   ```bash
   aws budgets create-budget \
     --account-id <your-project-id> \
     --budget file://deploy/aws/budget.json \
     --notifications-with-subscribers file://deploy/aws/budget-notifications.json
   ```
6. **Store the Tailscale auth key in the created Secrets Manager secret:**
   ```bash
   aws secretsmanager put-secret-value \
     --region eu-north-1 \
     --secret-id <TailscaleAuthKeySecretArn> \
     --secret-string '<your-ephemeral-tagged-tailscale-key>'
   ```
7. **Configure `aws_signing_helper` and `~/.aws/config`** on the Raspberry Pi using the stack's `ControlPlaneTrustAnchorArn`, `ControlPlaneProfileArn`, and `ControlPlaneRoleArn` outputs (see Pi-Side Setup above).
8. **Build & run `rci-server` with elastic support:**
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
