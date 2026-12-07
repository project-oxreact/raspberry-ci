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

#[cfg(test)]
mod tests {
    use super::*;

    /// Wire format of `StopStepCommand` in pre-elastic (`ffaa00f`) runners (no `attempt` field).
    #[derive(Debug, Deserialize)]
    struct LegacyStopStepCommand {
        run_id: String,
        step_id: String,
        reason: String,
        graceful: bool,
    }

    #[test]
    fn stop_step_command_is_wire_compatible_with_legacy_runners() {
        // New server -> old runner (ignores optional `attempt` field)
        let cmd = StopStepCommand {
            run_id: "run_1".to_string(),
            step_id: "build".to_string(),
            attempt: Some(1),
            reason: "runner lost".to_string(),
            graceful: false,
        };
        let wire = serde_json::to_string(&cmd).unwrap();
        let legacy: LegacyStopStepCommand = serde_json::from_str(&wire).unwrap();
        assert_eq!(legacy.run_id, "run_1");
        assert_eq!(legacy.step_id, "build");
        assert_eq!(legacy.reason, "runner lost");
        assert!(!legacy.graceful);

        // Old server -> new runner (`attempt` defaults to None)
        let old_wire = r#"{"run_id":"run_1","step_id":"build","reason":"cancelled","graceful":true}"#;
        let decoded: StopStepCommand = serde_json::from_str(old_wire).unwrap();
        assert_eq!(decoded.run_id, "run_1");
        assert_eq!(decoded.step_id, "build");
        assert_eq!(decoded.attempt, None);
        assert!(decoded.graceful);
    }

    #[test]
    fn heartbeat_request_accepts_legacy_runner_without_admin_status() {
        let legacy_hb = serde_json::json!({
            "runner": {
                "runner_id": "rn_linux_x86_64_old",
                "hostname": "old-box",
                "target": { "os": "linux", "arch": "x86_64", "variant": null },
                "cert_fingerprint": "fp",
                "pubkey_hex": "pk",
                "supervision_driver": "process",
                "workspace_fs": "ext4",
                "cpu_cores": 8,
                "memory_total_bytes": 16_000_000_000u64,
                "memory_used_bytes": 1_000_000_000u64,
                "load_avg_1m": 0.25,
                "max_concurrent_steps": 4,
                "active_steps": 0,
                "gpus": [],
                "status": "online",
                "last_heartbeat_ns": 12345u64,
                "labels": {}
            }
        });
        let req: RunnerHeartbeatRequest = serde_json::from_value(legacy_hb).unwrap();
        assert_eq!(req.runner.runner_id, "rn_linux_x86_64_old");
        assert_eq!(req.runner.admin_status, None);
    }

    #[test]
    fn poll_response_dispatch_with_affinity_deserializes_without_affinity_field() {
        #[derive(Debug, Deserialize)]
        struct LegacyStepSpec {
            exec: Vec<String>,
            #[serde(default)]
            retries: u32,
        }
        #[derive(Debug, Deserialize)]
        struct LegacyDispatch {
            run_id: String,
            step_id: String,
            attempt: u32,
            spec: LegacyStepSpec,
        }

        let toml = r#"
            [pipeline]
            name = "compat"
            schema_version = 1
            [step.build]
            target = { os = "linux", arch = "x86_64" }
            affinity = "none"
            retries = 1
            exec = ["cargo", "test"]
        "#;
        let (pipeline, _) = rci_core::pipeline::PipelineSpec::parse_toml(toml).unwrap();
        let dispatch = DispatchedStepAssignment {
            run_id: "run_compat".to_string(),
            step_id: "build".to_string(),
            attempt: 2,
            pipeline_env: BTreeMap::new(),
            spec: pipeline.steps["build"].clone(),
            gpu_device_ids: Vec::new(),
            secrets: Vec::new(),
            server_signature: "sig".to_string(),
        };
        let wire = serde_json::to_string(&dispatch).unwrap();
        let legacy: LegacyDispatch = serde_json::from_str(&wire).unwrap();
        assert_eq!(legacy.run_id, "run_compat");
        assert_eq!(legacy.step_id, "build");
        assert_eq!(legacy.attempt, 2);
        assert_eq!(legacy.spec.retries, 1);
        assert_eq!(legacy.spec.exec, vec!["cargo", "test"]);
    }
}
