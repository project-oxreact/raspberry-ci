use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{RciError, Result};
use crate::gpu::GpuApi;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineSpec {
    pub pipeline: PipelineMeta,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub supervision: BTreeMap<String, SupervisionGroupSpec>,
    #[serde(default, rename = "step")]
    pub steps: BTreeMap<String, StepSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineMeta {
    pub name: String,
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub description: Option<String>,
}

fn default_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StepKind {
    Task,
    Service,
    System,
}

impl Default for StepKind {
    fn default() -> Self {
        Self::Task
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TargetTuple {
    pub os: String,
    pub arch: String,
}

impl TargetTuple {
    pub fn host() -> Self {
        let os = match std::env::consts::OS {
            "macos" => "darwin".to_string(),
            other => other.to_string(),
        };
        let arch = std::env::consts::ARCH.to_string();
        Self { os, arch }
    }

    pub fn display_key(&self) -> String {
        format!("{}/{}", self.os, self.arch)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepSpec {
    #[serde(default)]
    pub kind: StepKind,
    #[serde(default)]
    pub target: Option<TargetTuple>,
    /// Optional run-level runner affinity key. Defaults to the step's target (`os/arch`) so all steps
    /// for a target in one run execute on the same runner. Set `"none"` to opt out and spread freely.
    #[serde(default)]
    pub affinity: Option<String>,
    #[serde(default)]
    pub exec: Vec<String>,
    #[serde(default)]
    pub shell: Option<Vec<String>>,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub workdir: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub retries: u32,
    #[serde(default)]
    pub estimated_duration_ms: Option<u64>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub readiness: Option<ReadinessSpec>,
    #[serde(default)]
    pub resources: ResourceSpec,
    #[serde(default)]
    pub secrets: SecretPolicySpec,
    #[serde(default)]
    pub dependencies: DependencySpec,
    #[serde(default)]
    pub cache: Option<CacheSpec>,
}

impl StepSpec {
    /// Resolves the effective run-level affinity key for this step.
    /// - `affinity = "none"` opts out (`None`), letting the step spread across any matching runner.
    /// - `affinity = "<key>"` pins steps sharing `<key>` within a run to the same runner.
    /// - Otherwise defaults to `target.display_key()` (e.g. `"linux/x86_64"`).
    pub fn effective_affinity_key(&self) -> Option<String> {
        match self.affinity.as_deref().map(str::trim) {
            Some(v) if v.eq_ignore_ascii_case("none") => None,
            Some(v) if !v.is_empty() => Some(v.to_string()),
            _ => self.target.as_ref().map(TargetTuple::display_key),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum ReadinessSpec {
    TcpPort {
        port: u16,
        #[serde(default = "default_host")]
        host: String,
        #[serde(default = "default_interval_ms")]
        interval_ms: u64,
        #[serde(default = "default_readiness_timeout_ms")]
        timeout_ms: u64,
    },
    Http {
        url: String,
        #[serde(default = "default_expected_status")]
        expected_status: u16,
        #[serde(default = "default_interval_ms")]
        interval_ms: u64,
        #[serde(default = "default_readiness_timeout_ms")]
        timeout_ms: u64,
    },
    Exec {
        argv: Vec<String>,
        #[serde(default = "default_interval_ms")]
        interval_ms: u64,
        #[serde(default = "default_readiness_timeout_ms")]
        timeout_ms: u64,
    },
    RciNotify {
        #[serde(default)]
        milestone: Option<String>,
        #[serde(default = "default_readiness_timeout_ms")]
        timeout_ms: u64,
    },
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

fn default_interval_ms() -> u64 {
    250
}

fn default_readiness_timeout_ms() -> u64 {
    15_000
}

fn default_expected_status() -> u16 {
    200
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResourceSpec {
    #[serde(default)]
    pub cpu_cores: Option<f32>,
    #[serde(default)]
    pub memory_max: Option<String>,
    #[serde(default)]
    pub pids_max: Option<u32>,
    #[serde(default)]
    pub gpu: u32,
    #[serde(default)]
    pub gpu_api: Option<GpuApi>,
    #[serde(default)]
    pub gpu_vram_min: Option<String>,
    #[serde(default = "default_true")]
    pub gpu_exclusive: bool,
}

fn default_true() -> bool {
    true
}

impl ResourceSpec {
    pub fn gpu_vram_min_bytes(&self) -> Result<Option<u64>> {
        match &self.gpu_vram_min {
            Some(s) => Ok(Some(parse_byte_size(s)?)),
            None => Ok(None),
        }
    }

    pub fn memory_max_bytes(&self) -> Result<Option<u64>> {
        match &self.memory_max {
            Some(s) => Ok(Some(parse_byte_size(s)?)),
            None => Ok(None),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecretPolicySpec {
    #[serde(default)]
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DependencySpec {
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default)]
    pub wants: Vec<String>,
    #[serde(default)]
    pub after: Vec<String>,
    #[serde(default)]
    pub before: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheSpec {
    pub key: String,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SupervisionStrategy {
    OneForOne,
    OneForAll,
    RestForOne,
}

impl Default for SupervisionStrategy {
    fn default() -> Self {
        Self::OneForOne
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupervisionGroupSpec {
    #[serde(default)]
    pub strategy: SupervisionStrategy,
    #[serde(default = "default_max_restarts")]
    pub max_restarts: u32,
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
}

fn default_max_restarts() -> u32 {
    3
}

fn default_window_secs() -> u64 {
    60
}

/// Pure TOML schema emitted by steps with `capabilities = ["emit-subgraph"]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubgraphSpec {
    #[serde(default, rename = "step")]
    pub steps: BTreeMap<String, StepSpec>,
}

impl PipelineSpec {
    pub fn parse_toml(raw: &str) -> Result<(Self, String)> {
        let mut spec: PipelineSpec =
            toml::from_str(raw).map_err(|e| RciError::PipelineParse(e.to_string()))?;

        if spec.pipeline.schema_version != 1 {
            return Err(RciError::PipelineValidation(format!(
                "unsupported schema_version {}; expected 1",
                spec.pipeline.schema_version
            )));
        }
        if spec.pipeline.name.trim().is_empty() {
            return Err(RciError::PipelineValidation(
                "pipeline.name must not be empty".to_string(),
            ));
        }

        // Auto-inject explicit `sys.checkout` step if referenced by any step and not declared.
        let references_sys_checkout = spec.steps.values().any(|s| {
            s.dependencies
                .requires
                .iter()
                .chain(s.dependencies.wants.iter())
                .chain(s.dependencies.after.iter())
                .chain(s.dependencies.before.iter())
                .any(|d| d == "sys.checkout" || d.starts_with("sys.checkout:"))
        });

        if references_sys_checkout && !spec.steps.contains_key("sys.checkout") {
            spec.steps.insert(
                "sys.checkout".to_string(),
                StepSpec {
                    kind: StepKind::System,
                    target: None,
                    affinity: None,
                    exec: vec!["sys.checkout".to_string()],
                    shell: None,
                    script: None,
                    workdir: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(120_000),
                    retries: 0,
                    estimated_duration_ms: Some(2_000),
                    group: None,
                    capabilities: vec![],
                    readiness: None,
                    resources: ResourceSpec::default(),
                    secrets: SecretPolicySpec::default(),
                    dependencies: DependencySpec::default(),
                    cache: None,
                },
            );
        }

        for (name, step) in &spec.steps {
            validate_step(name, step)?;
        }
        validate_affinity_groups(&spec.steps)?;

        let digest = sha256_hex(raw.as_bytes());
        Ok((spec, format!("sha256:{digest}")))
    }
}

impl SubgraphSpec {
    pub fn parse_toml(raw: &str) -> Result<(Self, String)> {
        let spec: SubgraphSpec =
            toml::from_str(raw).map_err(|e| RciError::PipelineParse(e.to_string()))?;
        for (name, step) in &spec.steps {
            validate_step(name, step)?;
        }
        validate_affinity_groups(&spec.steps)?;
        let digest = sha256_hex(raw.as_bytes());
        Ok((spec, format!("sha256:{digest}")))
    }
}

pub fn validate_affinity_groups(steps: &BTreeMap<String, StepSpec>) -> Result<()> {
    let mut group_targets: BTreeMap<String, (String, TargetTuple)> = BTreeMap::new();
    for (name, step) in steps {
        let Some(key) = step.effective_affinity_key() else {
            continue;
        };
        let Some(target) = &step.target else {
            continue;
        };
        if let Some((first_step, first_target)) = group_targets.get(&key) {
            if first_target != target {
                return Err(RciError::PipelineValidation(format!(
                    "affinity group `{key}` spans multiple targets: step `{first_step}` targets `{}` while step `{name}` targets `{}`",
                    first_target.display_key(),
                    target.display_key()
                )));
            }
        } else {
            group_targets.insert(key, (name.clone(), target.clone()));
        }
    }
    Ok(())
}

pub fn validate_step(name: &str, step: &StepSpec) -> Result<()> {
    if name.trim().is_empty() {
        return Err(RciError::PipelineValidation(
            "step name must not be empty".to_string(),
        ));
    }
    if step.kind != StepKind::System && step.exec.is_empty() && step.script.is_none() {
        return Err(RciError::PipelineValidation(format!(
            "step `{name}` must define either `exec` (argv array) or `script` + `shell`"
        )));
    }
    if step.script.is_some() && step.shell.as_ref().is_none_or(|s| s.is_empty()) {
        return Err(RciError::PipelineValidation(format!(
            "step `{name}` uses `script` and must explicitly declare `shell` (no hidden shell wrappers)"
        )));
    }
    step.resources.gpu_vram_min_bytes()?;
    step.resources.memory_max_bytes()?;
    Ok(())
}

pub fn parse_byte_size(input: &str) -> Result<u64> {
    let s = input.trim();
    if s.is_empty() {
        return Err(RciError::PipelineValidation(
            "byte size cannot be empty".to_string(),
        ));
    }
    let split_idx = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num_part, unit_part) = s.split_at(split_idx);
    let val: f64 = num_part
        .parse()
        .map_err(|_| RciError::PipelineValidation(format!("invalid byte size `{input}`")))?;
    if val < 0.0 {
        return Err(RciError::PipelineValidation(format!(
            "negative byte size `{input}`"
        )));
    }
    let mult: f64 = match unit_part.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1.0,
        "kb" => 1_000.0,
        "mb" => 1_000_000.0,
        "gb" => 1_000_000_000.0,
        "tb" => 1_000_000_000_000.0,
        "kib" | "k" => 1024.0,
        "mib" | "m" => 1024.0 * 1024.0,
        "gib" | "g" => 1024.0 * 1024.0 * 1024.0,
        "tib" | "t" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        other => {
            return Err(RciError::PipelineValidation(format!(
                "unknown byte size unit `{other}` in `{input}`"
            )));
        }
    };
    Ok((val * mult).round() as u64)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}
