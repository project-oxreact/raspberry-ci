export interface ServerInfo {
  version: string;
  ledger_pubkey_hex: string;
  ca_fingerprint: string;
  runs_total: number;
  runners_online: number;
  gpus_total: number;
  secrets_count: number;
}

export interface RunSummary {
  run_id: string;
  pipeline_name: string;
  pipeline_digest: string;
  status: string;
  trigger_source: string;
  git_ref?: string;
  git_sha?: string;
  created_at_ns: number;
  finished_at_ns?: number;
  step_count: number;
  audit_head_hash: string;
}

export interface Edge {
  id: number;
  from: string;
  to: string;
  kind: { kind: "require" | "want" | "order_only" | "milestone"; value?: string };
  already_relaxed: boolean;
}

export interface TraceEntry {
  timestamp_ns: number;
  state: string;
  summary: string;
  detail?: string;
}

export interface DegradedReason {
  upstream: string;
  detail: string;
}

export interface RunNode {
  id: string;
  spec: {
    kind: string;
    target?: { os: string; arch: string };
    exec: string[];
    shell?: string[];
    resources: {
      gpu: number;
      gpu_api?: string;
      gpu_vram_min?: string;
      gpu_exclusive: boolean;
    };
    secrets: { allow: string[] };
  };
  state: string;
  unresolved_count: number;
  critical_path_weight: number;
  est_duration_ms: number;
  fifo_seq: number;
  attempt: number;
  waiting_reason?: string;
  assigned_runner?: string;
  assigned_gpus: string[];
  degraded_deps: DegradedReason[];
  milestones_reached: string[];
  entered_frontier_ns?: number;
  started_ns?: number;
  ready_ns?: number;
  finished_ns?: number;
  exit_code?: number;
  failure_reason?: string;
  trace: TraceEntry[];
}

export interface GpuSlotLease {
  runner_id: string;
  device_id: string;
  run_id: string;
  step_id: string;
  exclusive: boolean;
  leased_at_ns: number;
}

export interface FrontierSnapshot {
  run_id: string;
  pipeline_name: string;
  is_finished: boolean;
  status: string;
  critical_path: string[];
  active_frontier: string[];
  nodes: Record<string, RunNode>;
  edges: Edge[];
  active_gpu_leases: GpuSlotLease[];
}

export interface EnvVarProvenance {
  key: string;
  origin: string;
  is_secret: boolean;
  value?: string;
  hmac_commitment?: string;
}

export interface GpuBinding {
  device_id: string;
  device_index: number;
  vendor: string;
  model: string;
  driver: string;
  exclusive: boolean;
  env_vars: Record<string, string>;
  vram_before_bytes?: number;
  vram_after_bytes?: number;
  peak_vram_bytes?: number;
}

export interface StepManifest {
  run_id: string;
  step_id: string;
  attempt: number;
  kind: string;
  argv: string[];
  shell?: string[];
  script_sha256?: string;
  workdir: string;
  workspace_method?: string;
  workspace_snapshot_hash?: string;
  env_provenance: EnvVarProvenance[];
  env_manifest_digest: string;
  secret_leases: Array<{
    secret_name: string;
    scope: string;
    version: number;
    ttl_secs: number;
    hmac_commitment: string;
  }>;
  gpu_binding?: GpuBinding;
  runner_id?: string;
  runner_cert_fingerprint?: string;
  exit_code?: number;
  duration_ms?: number;
  log_merkle_root?: string;
  resource_usage?: { peak_rss_bytes: number; cpu_ms: number };
  attestation_signature?: string;
}

export interface StepTrace {
  run_id: string;
  step_id: string;
  state: string;
  display_status: string;
  unresolved_count: number;
  blocking_edges: Edge[];
  waiting_reason?: string;
  degraded_deps: DegradedReason[];
  critical_path_weight: number;
  assigned_runner?: string;
  assigned_gpus: string[];
  trace: TraceEntry[];
}

export interface LogFrame {
  seq: number;
  timestamp_ns: number;
  stream: "stdout" | "stderr" | "system";
  text: string;
  chunk_hash: string;
  running_merkle_root: string;
}

export interface AuditEvent {
  seq: number;
  run_id: string;
  step_id?: string;
  event_type: string;
  timestamp_ns: number;
  actor: {
    kind: string;
    id: string;
    cert_fingerprint?: string;
  };
  payload: unknown;
  prev_hash: string;
  event_hash: string;
  signature: string;
  signer_pubkey: string;
}

export interface GpuDevice {
  device_id: string;
  index: number;
  vendor: string;
  model: string;
  driver: string;
  vram_total_bytes: number;
  vram_free_bytes: number;
  supported_apis: string[];
}

export interface RunnerRecord {
  runner_id: string;
  hostname: string;
  target: { os: string; arch: string };
  cert_fingerprint: string;
  pubkey_hex: string;
  supervision_driver: string;
  workspace_fs: string;
  cpu_cores: number;
  memory_total_bytes: number;
  memory_used_bytes: number;
  load_avg_1m: number;
  max_concurrent_steps: number;
  active_steps: number;
  gpus: GpuDevice[];
  status: string;
  last_heartbeat_ns: number;
  labels?: Record<string, string>;
}

export interface SecretMetadata {
  name: string;
  scope: string;
  version: number;
  hmac_commitment: string;
  allowed_steps: string[];
  created_at_ns: number;
  created_by: string;
}

export interface RunDiff {
  run_a: string;
  run_b: string;
  pipeline_a: string;
  pipeline_b: string;
  status_a: string;
  status_b: string;
  added_steps: string[];
  removed_steps: string[];
  step_diffs: Array<{
    step_id: string;
    status_a?: string;
    status_b?: string;
    argv_changed: boolean;
    argv_a?: string[];
    argv_b?: string[];
    exit_code_a?: number;
    exit_code_b?: number;
    duration_ms_a?: number;
    duration_ms_b?: number;
    duration_delta_ms?: number;
    env_drifts: Array<{
      key: string;
      secret_changed: boolean;
      before?: EnvVarProvenance;
      after?: EnvVarProvenance;
    }>;
    gpu_drift?: {
      model_before?: string;
      model_after?: string;
      driver_before?: string;
      driver_after?: string;
      peak_vram_before?: number;
      peak_vram_after?: number;
    };
    log_merkle_root_changed: boolean;
  }>;
}
