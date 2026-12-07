pub mod ca;
pub mod logs;
pub mod webhooks;

use std::collections::BTreeMap;

use rci_core::frontier::NodeEvent;
use rci_core::gpu::{GpuBinding, RunnerRecord};
use rci_core::ledger::StepManifest;
use rci_core::pipeline::StepSpec;
use rci_core::vault::EphemeralSecret;
use serde::{Deserialize, Serialize};

use crate::ca::IssuedCertBundle;
use crate::logs::LogFrame;

// --- Public REST API DTOs ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRunRequest {
    pub pipeline_toml: String,
    #[serde(default)]
    pub trigger_source: Option<String>,
    #[serde(default)]
    pub git_ref: Option<String>,
    #[serde(default)]
    pub git_sha: Option<String>,
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRunResponse {
    pub run_id: String,
    pub pipeline_name: String,
    pub pipeline_digest: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetSecretRequest {
    pub value: String,
    #[serde(default = "default_scope")]
    pub scope: String,
    #[serde(default)]
    pub allowed_steps: Vec<String>,
    #[serde(default)]
    pub actor: Option<String>,
}

fn default_scope() -> String {
    "default".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateMasterKeyRequest {
    pub new_passphrase: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmitSubgraphRequest {
    pub subgraph_toml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetActionRequest {
    pub reason: Option<String>,
    pub actor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfoResponse {
    pub version: String,
    pub ledger_pubkey_hex: String,
    pub ca_fingerprint: String,
    pub runs_total: usize,
    pub runners_online: usize,
    pub gpus_total: usize,
    pub secrets_count: usize,
}

// --- Runner Broker Protocol DTOs ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerEnrollRequest {
    pub token: String,
    pub runner_id: String,
    pub hostname: String,
    pub pubkey_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerEnrollResponse {
    pub runner_id: String,
    pub cert_bundle: IssuedCertBundle,
    pub server_ledger_pubkey: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerHeartbeatRequest {
    pub runner: RunnerRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerPollResponse {
    pub dispatches: Vec<DispatchedStepAssignment>,
    pub stop_steps: Vec<StopStepCommand>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DispatchedStepAssignment {
    pub run_id: String,
    pub step_id: String,
    pub attempt: u32,
    pub pipeline_env: BTreeMap<String, String>,
    pub spec: StepSpec,
    pub gpu_device_ids: Vec<String>,
    pub secrets: Vec<EphemeralSecret>,
    pub server_signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StopStepCommand {
    pub run_id: String,
    pub step_id: String,
    /// Optional attempt number so cancelling a superseded attempt never kills a newer attempt.
    #[serde(default)]
    pub attempt: Option<u32>,
    pub reason: String,
    pub graceful: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerStepEventReport {
    pub runner_id: String,
    pub cert_fingerprint: String,
    pub run_id: String,
    pub step_id: String,
    pub attempt: u32,
    pub event: NodeEvent,
    pub manifest: Option<StepManifest>,
    pub gpu_binding: Option<GpuBinding>,
    pub emitted_subgraph_toml: Option<String>,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerLogBatch {
    pub runner_id: String,
    pub run_id: String,
    pub step_id: String,
    pub frames: Vec<LogFrame>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterruptKind {
    SpotInterruption,
    RebalanceRecommendation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerInterruptNotice {
    pub runner_id: String,
    pub cert_fingerprint: String,
    pub kind: InterruptKind,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub notice_time: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerInterruptResponse {
    pub cordoned: bool,
    pub requeued_steps: Vec<(String, String)>,
}
