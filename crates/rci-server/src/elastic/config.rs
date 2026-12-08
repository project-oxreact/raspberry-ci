use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use rci_core::pipeline::TargetTuple;
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_INSTANCES: usize = 2;
pub const DEFAULT_MAX_VCPUS: u32 = 32;
pub const DEFAULT_ONDEMAND_VCPU_QUOTA_CODE: &str = "L-1216C47A";
pub const DEFAULT_SPOT_VCPU_QUOTA_CODE: &str = "L-34B43A08";
pub const DEFAULT_SCALE_UP_GRACE_SECS: u64 = 120;
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 600;
pub const DEFAULT_MAX_LIFETIME_SECS: u64 = 6 * 3600;
pub const DEFAULT_LAUNCH_TIMEOUT_SECS: u64 = 900;
pub const DEFAULT_RECONCILE_INTERVAL_SECS: u64 = 15;
pub const DEFAULT_TOKEN_TTL_SECS: u64 = 900;
pub const DEFAULT_AWS_REGION: &str = "eu-north-1";

/// EC2 purchasing option for elastic runners.
/// Defaults to `OnDemand` (`ec2:RunInstances`), which works on the Paid plan of the new AWS
/// experience where `ec2:CreateFleet` and Spot launches are denied by the plan's managed SCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AwsMarket {
    #[default]
    OnDemand,
    Spot,
}

impl AwsMarket {
    /// AWS Service Quotas code for Running Standard (A, C, D, H, I, M, R, T, Z) vCPUs.
    #[allow(dead_code)]
    pub const fn vcpu_quota_code(self) -> &'static str {
        match self {
            Self::OnDemand => DEFAULT_ONDEMAND_VCPU_QUOTA_CODE,
            Self::Spot => DEFAULT_SPOT_VCPU_QUOTA_CODE,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElasticConfig {
    /// Elastic overflow is strictly opt-in (off by default).
    #[serde(default)]
    pub enabled: bool,

    /// Unique identifier for this control plane instance, written to `rci:server` EC2 tags
    /// and `/rci/enroll/<server_id>/...` SSM parameters so servers never collide.
    #[serde(default = "default_server_id")]
    pub server_id: String,

    /// Control-plane base URL reachable over Tailscale (e.g. `http://rci-server.tailnet-example.ts.net:8443`).
    #[serde(default)]
    pub server_url: String,

    /// Hard cap on simultaneously running/launching elastic instances across all targets.
    #[serde(default = "default_max_instances")]
    pub max_instances: usize,

    /// Hard cap on simultaneously running/launching elastic vCPUs across all targets
    /// (default 32; fits two 16-vCPU 4xlarge instances under both the On-Demand quota L-1216C47A
    /// and Spot quota L-34B43A08 in eu-north-1).
    #[serde(default = "default_max_vcpus")]
    pub max_vcpus: u32,

    /// How long ready steps must wait without an eligible runner before scaling up.
    #[serde(default = "default_scale_up_grace_secs")]
    pub scale_up_grace_secs: u64,

    /// Terminate an elastic runner after it has been idle for this many seconds.
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,

    /// Hard upper bound on instance lifetime even if busy or control plane restarted.
    #[serde(default = "default_max_lifetime_secs")]
    pub max_lifetime_secs: u64,

    /// Terminate a launched instance if it fails to enroll and heartbeat within this window.
    #[serde(default = "default_launch_timeout_secs")]
    pub launch_timeout_secs: u64,

    /// How often the scaler evaluates demand and idle/backstop timers.
    #[serde(default = "default_reconcile_interval_secs")]
    pub reconcile_interval_secs: u64,

    /// TTL for one-time enrollment tokens minted per launched instance.
    #[serde(default = "default_token_ttl_secs")]
    pub token_ttl_secs: u64,

    /// AWS EC2 capacity provider configuration.
    #[serde(default)]
    pub aws: AwsElasticConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwsElasticConfig {
    #[serde(default = "default_aws_region")]
    pub region: String,

    /// EC2 market (`"on-demand"` via `RunInstances` or `"spot"` via `CreateFleet`).
    /// Defaults to `"on-demand"`.
    #[serde(default)]
    pub market: AwsMarket,

    /// SSM Parameter Store prefix for one-time enrollment token handoff (default `/rci/enroll`).
    #[serde(default = "default_ssm_token_prefix")]
    pub ssm_token_prefix: String,

    /// Per-target launch template and ordered compute instance type pool.
    /// Only `linux/x86_64` and `linux/aarch64` are permitted.
    #[serde(default)]
    pub targets: BTreeMap<String, AwsTargetConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwsTargetConfig {
    pub launch_template_id: String,
    #[serde(default = "default_lt_version")]
    pub launch_template_version: String,
    pub instance_types: Vec<String>,
}

impl Default for ElasticConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_id: default_server_id(),
            server_url: String::new(),
            max_instances: default_max_instances(),
            max_vcpus: default_max_vcpus(),
            scale_up_grace_secs: default_scale_up_grace_secs(),
            idle_timeout_secs: default_idle_timeout_secs(),
            max_lifetime_secs: default_max_lifetime_secs(),
            launch_timeout_secs: default_launch_timeout_secs(),
            reconcile_interval_secs: default_reconcile_interval_secs(),
            token_ttl_secs: default_token_ttl_secs(),
            aws: AwsElasticConfig::default(),
        }
    }
}

impl Default for AwsElasticConfig {
    fn default() -> Self {
        Self {
            region: default_aws_region(),
            market: AwsMarket::default(),
            ssm_token_prefix: default_ssm_token_prefix(),
            targets: BTreeMap::new(),
        }
    }
}

fn default_server_id() -> String {
    "rci-main".to_string()
}

fn default_max_instances() -> usize {
    DEFAULT_MAX_INSTANCES
}

fn default_max_vcpus() -> u32 {
    DEFAULT_MAX_VCPUS
}

fn default_scale_up_grace_secs() -> u64 {
    DEFAULT_SCALE_UP_GRACE_SECS
}

fn default_idle_timeout_secs() -> u64 {
    DEFAULT_IDLE_TIMEOUT_SECS
}

fn default_max_lifetime_secs() -> u64 {
    DEFAULT_MAX_LIFETIME_SECS
}

fn default_launch_timeout_secs() -> u64 {
    DEFAULT_LAUNCH_TIMEOUT_SECS
}

fn default_reconcile_interval_secs() -> u64 {
    DEFAULT_RECONCILE_INTERVAL_SECS
}

fn default_token_ttl_secs() -> u64 {
    DEFAULT_TOKEN_TTL_SECS
}

fn default_aws_region() -> String {
    DEFAULT_AWS_REGION.to_string()
}

fn default_ssm_token_prefix() -> String {
    "/rci/enroll".to_string()
}

fn default_lt_version() -> String {
    "$Default".to_string()
}

pub fn is_supported_elastic_target(target: &TargetTuple) -> bool {
    target.os == "linux" && matches!(target.arch.as_str(), "x86_64" | "aarch64")
}

pub fn is_burstable_t_family(instance_type: &str) -> bool {
    let lower = instance_type.trim().to_ascii_lowercase();
    lower.starts_with("t2.")
        || lower.starts_with("t3.")
        || lower.starts_with("t3a.")
        || lower.starts_with("t4g.")
}

/// Returns the vCPU count for standard EC2 instance size suffixes (e.g. `c7i.4xlarge` -> 16).
pub fn instance_type_vcpus(instance_type: &str) -> Option<u32> {
    let (_, size) = instance_type.trim().split_once('.')?;
    let size = size.to_ascii_lowercase();
    match size.as_str() {
        "nano" | "micro" | "small" => Some(2),
        "medium" => Some(1),
        "large" => Some(2),
        "xlarge" => Some(4),
        s if s.ends_with("xlarge") => {
            let mult: u32 = s.strip_suffix("xlarge")?.parse().ok()?;
            mult.checked_mul(4)
        }
        _ => None,
    }
}

impl ElasticConfig {
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read elastic config at {}", path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse elastic config at {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.server_id.trim().is_empty() {
            bail!("elastic.server_id must not be empty");
        }
        if self.max_instances == 0 {
            bail!("elastic.max_instances must be at least 1 when enabled");
        }
        if self.max_vcpus == 0 {
            bail!("elastic.max_vcpus must be at least 1 when enabled");
        }
        if self.aws.region.trim().is_empty() {
            bail!("elastic.aws.region must not be empty");
        }
        if self.aws.targets.is_empty() {
            bail!("elastic.aws.targets must configure at least one target (linux/x86_64 or linux/aarch64)");
        }
        for (key, target_cfg) in &self.aws.targets {
            let (os, arch) = key.split_once('/').ok_or_else(|| {
                anyhow::anyhow!("invalid target key `{key}`; expected `linux/x86_64` or `linux/aarch64`")
            })?;
            let tuple = TargetTuple {
                os: os.to_string(),
                arch: arch.to_string(),
            };
            if !is_supported_elastic_target(&tuple) {
                bail!(
                    "unsupported elastic target `{key}`; only `linux/x86_64` and `linux/aarch64` are allowed"
                );
            }
            if target_cfg.launch_template_id.trim().is_empty() {
                bail!("elastic.aws.targets.{key}.launch_template_id must not be empty");
            }
            if target_cfg.instance_types.is_empty() {
                bail!("elastic.aws.targets.{key}.instance_types must list at least one compute instance type");
            }
            for itype in &target_cfg.instance_types {
                if is_burstable_t_family(itype) {
                    bail!(
                        "burstable instance type `{itype}` is forbidden for elastic runners; use compute-optimized families (c7i/c7a/c5/c5a/c8g/c7g/c6g)"
                    );
                }
                if let Some(vcpus) = instance_type_vcpus(itype)
                    && vcpus > self.max_vcpus
                {
                    bail!(
                        "instance type `{itype}` ({vcpus} vCPU) exceeds configured elastic.max_vcpus ({})",
                        self.max_vcpus
                    );
                }
            }
        }
        Ok(())
    }

    pub fn configured_target_keys(&self) -> Vec<TargetTuple> {
        self.aws
            .targets
            .keys()
            .filter_map(|k| {
                let (os, arch) = k.split_once('/')?;
                Some(TargetTuple {
                    os: os.to_string(),
                    arch: arch.to_string(),
                })
            })
            .collect()
    }

    /// Conservative vCPU reservation for launching an instance of `target`
    /// (maximum vCPU size across its configured instance type pool).
    pub fn max_vcpus_for_target(&self, target: &TargetTuple) -> u32 {
        self.aws
            .targets
            .get(&target.display_key())
            .and_then(|t| {
                t.instance_types
                    .iter()
                    .filter_map(|it| instance_type_vcpus(it))
                    .max()
            })
            .unwrap_or(16)
    }
}
