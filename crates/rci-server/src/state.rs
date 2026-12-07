use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use rand::RngCore;
use rand::rngs::OsRng;
use rci_core::cas::LocalCas;
use rci_core::frontier::{
    FrontierSnapshot, NodeEvent, NodeState, RunGraph, SchedulerAction, SchedulerDecision,
};
use rci_core::gpu::{GpuSlotLease, RunnerRecord, RunnerStatus};
use rci_core::ledger::{Actor, ActorKind, LedgerSigner};
use rci_core::pipeline::{PipelineSpec, SubgraphSpec, sha256_hex};
use rci_core::storage::SqliteStore;
use rci_core::vault::{MasterKey, VaultCrypto};
use rci_core::{new_run_id, now_ns};
use rci_proto::ca::InternalCa;
use rci_proto::{
    DispatchedStepAssignment, InterruptKind, RunnerInterruptNotice, RunnerInterruptResponse,
    RunnerStepEventReport, StopStepCommand,
};
use tokio::sync::broadcast;

pub struct ActiveRun {
    pub graph: RunGraph,
    pub pipeline_env: BTreeMap<String, String>,
    pub pipeline_name: String,
    pub _pipeline_digest: String,
}

/// Default upper bound (10 minutes) on how long a redispatch is held on a busy runner
/// waiting for a cancelled attempt's terminal report before releasing anyway.
pub const DEFAULT_CANCEL_HOLD_MAX_SECS: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CancelHold {
    /// Timestamp (ns) when the stop command was delivered to the runner (`None` while still
    /// queued in `pending_stops`).
    pub delivered_at_ns: Option<u64>,
    /// Optional per-step timeout (ns) from `StepSpec::timeout_ms`. When set (> 0),
    /// the effective hold cap is `min(step_timeout_ns, cancel_hold_max_ns)`.
    pub step_timeout_ns: Option<u64>,
}

impl CancelHold {
    pub fn effective_cap_ns(&self, max_hold_ns: u64) -> u64 {
        match self.step_timeout_ns {
            Some(t) if t > 0 => t.min(max_hold_ns),
            _ => max_hold_ns,
        }
    }
}

pub struct BrokerQueues {
    pub pending_dispatches: HashMap<String, VecDeque<DispatchedStepAssignment>>,
    pub pending_stops: HashMap<String, VecDeque<StopStepCommand>>,
    /// Tracks `(runner_id, run_id, step_id) -> CancelHold` while a stop/cancel is pending
    /// or executing on that runner. While present, new dispatches of the same `(run_id, step_id)`
    /// to that runner are held so old runners (which key their stop map by `(run_id, step_id)`
    /// without attempt) cannot cancel the newly dispatched attempt when the old attempt exits.
    pub cancelling_steps: HashMap<(String, String, String), CancelHold>,
    /// Upper bound (ns) on how long a delivered cancel hold can block redispatch on a busy runner.
    pub cancel_hold_max_ns: u64,
}

impl BrokerQueues {
    fn new() -> Self {
        Self {
            pending_dispatches: HashMap::new(),
            pending_stops: HashMap::new(),
            cancelling_steps: HashMap::new(),
            cancel_hold_max_ns: DEFAULT_CANCEL_HOLD_MAX_SECS.saturating_mul(1_000_000_000),
        }
    }

    pub fn enqueue_stop(
        &mut self,
        runner_id: String,
        cmd: StopStepCommand,
        step_timeout_ns: Option<u64>,
    ) {
        self.cancelling_steps.insert(
            (runner_id.clone(), cmd.run_id.clone(), cmd.step_id.clone()),
            CancelHold {
                delivered_at_ns: None,
                step_timeout_ns,
            },
        );
        self.pending_stops
            .entry(runner_id)
            .or_default()
            .push_back(cmd);
    }

    pub fn mark_step_terminal(
        &mut self,
        runner_id: &str,
        run_id: &str,
        step_id: &str,
        attempt: u32,
    ) {
        self.cancelling_steps.remove(&(
            runner_id.to_string(),
            run_id.to_string(),
            step_id.to_string(),
        ));
        if let Some(q) = self.pending_stops.get_mut(runner_id) {
            q.retain(|s| {
                !(s.run_id == run_id
                    && s.step_id == step_id
                    && s.attempt.is_none_or(|a| a <= attempt))
            });
            if q.is_empty() {
                self.pending_stops.remove(runner_id);
            }
        }
    }

    pub fn clear_runner(&mut self, runner_id: &str) {
        self.pending_dispatches.remove(runner_id);
        self.pending_stops.remove(runner_id);
        self.cancelling_steps
            .retain(|(rid, _, _), _| rid != runner_id);
    }

    /// Drains stops and eligible dispatches for a runner's heartbeat poll.
    ///
    /// Never returns a `StopStepCommand` and a `DispatchedStepAssignment` for the same
    /// `(run_id, step_id)` to the same runner in one poll reply, and holds any redispatch of
    /// `(run_id, step_id)` on `runner_id` until one of:
    /// - the old attempt reports terminal (`mark_step_terminal`),
    /// - the stop was delivered in a prior poll and the runner now reports `active_steps == 0`, or
    /// - the stop was delivered in a prior poll and `min(step_timeout, cancel_hold_max)` has elapsed.
    pub fn drain_for_heartbeat(
        &mut self,
        runner_id: &str,
        reported_active_steps: u32,
        now_ns: u64,
    ) -> (Vec<DispatchedStepAssignment>, Vec<StopStepCommand>) {
        let max_hold_ns = self.cancel_hold_max_ns;
        self.cancelling_steps.retain(|(rid, run_id, step_id), hold| {
            if rid != runner_id {
                return true;
            }
            let Some(delivered_ns) = hold.delivered_at_ns else {
                return true;
            };
            if reported_active_steps == 0 {
                return false;
            }
            let cap_ns = hold.effective_cap_ns(max_hold_ns);
            let elapsed_ns = now_ns.saturating_sub(delivered_ns);
            if elapsed_ns >= cap_ns {
                tracing::warn!(
                    runner_id = %rid,
                    run_id = %run_id,
                    step_id = %step_id,
                    elapsed_secs = elapsed_ns / 1_000_000_000,
                    cap_secs = cap_ns / 1_000_000_000,
                    reported_active_steps,
                    "releasing expired cancel hold on busy runner"
                );
                return false;
            }
            true
        });

        let stop_steps: Vec<StopStepCommand> = self
            .pending_stops
            .remove(runner_id)
            .map(|q| q.into_iter().collect())
            .unwrap_or_default();

        for stop in &stop_steps {
            let key = (
                runner_id.to_string(),
                stop.run_id.clone(),
                stop.step_id.clone(),
            );
            let step_timeout_ns = self
                .cancelling_steps
                .get(&key)
                .and_then(|h| h.step_timeout_ns);
            self.cancelling_steps.insert(
                key,
                CancelHold {
                    delivered_at_ns: Some(now_ns),
                    step_timeout_ns,
                },
            );
        }

        let mut dispatches = Vec::new();
        if let Some(q) = self.pending_dispatches.get_mut(runner_id) {
            let mut held = VecDeque::new();
            while let Some(d) = q.pop_front() {
                let key = (runner_id.to_string(), d.run_id.clone(), d.step_id.clone());
                if self.cancelling_steps.contains_key(&key) {
                    held.push_back(d);
                } else {
                    dispatches.push(d);
                }
            }
            if held.is_empty() {
                self.pending_dispatches.remove(runner_id);
            } else {
                *q = held;
            }
        }

        (dispatches, stop_steps)
    }
}

pub struct ServerState {
    pub data_dir: PathBuf,
    pub store: SqliteStore,
    pub cas: LocalCas,
    pub ca: InternalCa,
    pub signer: LedgerSigner,
    pub vault: Mutex<VaultCrypto>,
    pub active_runs: Mutex<HashMap<String, ActiveRun>>,
    pub broker: Mutex<BrokerQueues>,
    pub frontier_tx: broadcast::Sender<FrontierSnapshot>,
    pub started_at_ns: u64,
}

impl ServerState {
    pub fn set_cancel_hold_max_secs(&self, secs: u64) {
        self.broker.lock().unwrap().cancel_hold_max_ns = secs.saturating_mul(1_000_000_000);
    }

    pub fn initialize_data_dir(data_dir: &Path, passphrase: Option<&str>) -> Result<String> {
        std::fs::create_dir_all(data_dir)?;
        std::fs::create_dir_all(data_dir.join("backups"))?;

        let store = SqliteStore::open(data_dir.join("rci.db"))?;
        let _cas = LocalCas::open(data_dir.join("cas"))?;

        // 1. Internal Ed25519 Root CA
        let ca_dir = data_dir.join("ca");
        if !ca_dir.join("ca.crt.pem").exists() {
            let ca = InternalCa::generate()?;
            ca.save_to_dir(&ca_dir)?;
        }

        // 2. Ledger Ed25519 signing key
        let ledger_key_path = data_dir.join("ledger.key");
        if !ledger_key_path.exists() {
            let signer = LedgerSigner::generate();
            std::fs::write(&ledger_key_path, hex::encode(signer.to_bytes()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&ledger_key_path, std::fs::Permissions::from_mode(0o600))?;
            }
        }

        // 3. Vault master key (keyfile or Argon2id salt)
        let vault_key_path = data_dir.join("vault.key");
        if let Some(pass) = passphrase {
            let mut salt = [0u8; 16];
            OsRng.fill_bytes(&mut salt);
            let _ = MasterKey::derive_argon2id(pass, &salt)?;
            store.set_meta("vault_kdf", "argon2id")?;
            store.set_meta("vault_salt_hex", &hex::encode(salt))?;
        } else if !vault_key_path.exists() {
            let kek = MasterKey::generate();
            kek.write_keyfile(&vault_key_path)?;
            store.set_meta("vault_kdf", "keyfile")?;
        }

        // 4. Generate initial one-time runner enrollment token (valid 24h)
        let token = mint_enrollment_token(&store, 24 * 3600)?;
        Ok(token)
    }

    pub fn load(data_dir: &Path, passphrase: Option<&str>) -> Result<Arc<Self>> {
        if !data_dir.join("rci.db").exists() {
            Self::initialize_data_dir(data_dir, passphrase)?;
        }
        let store = SqliteStore::open(data_dir.join("rci.db"))?;
        let cas = LocalCas::open(data_dir.join("cas"))?;
        let ca = InternalCa::load_from_dir(&data_dir.join("ca"))?;

        let ledger_hex = std::fs::read_to_string(data_dir.join("ledger.key"))?;
        let ledger_bytes: [u8; 32] = hex::decode(ledger_hex.trim())?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid ledger.key"))?;
        let signer = LedgerSigner::from_bytes(&ledger_bytes);

        let kek = if let Some(pass) = passphrase {
            let salt_hex = store
                .get_meta("vault_salt_hex")?
                .ok_or_else(|| anyhow::anyhow!("missing vault_salt_hex for passphrase unlock"))?;
            let salt: [u8; 16] = hex::decode(salt_hex.trim())?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid vault salt"))?;
            MasterKey::derive_argon2id(pass, &salt)?
        } else {
            MasterKey::load_keyfile(&data_dir.join("vault.key"))?
        };

        let (frontier_tx, _) = broadcast::channel(256);

        Ok(Arc::new(Self {
            data_dir: data_dir.to_path_buf(),
            store,
            cas,
            ca,
            signer,
            vault: Mutex::new(VaultCrypto::new(kek)),
            active_runs: Mutex::new(HashMap::new()),
            broker: Mutex::new(BrokerQueues::new()),
            frontier_tx,
            started_at_ns: now_ns(),
        }))
    }

    pub fn create_run(
        &self,
        raw_toml: &str,
        trigger_source: &str,
        git_ref: Option<&str>,
        git_sha: Option<&str>,
        extra_vars: BTreeMap<String, String>,
    ) -> Result<(String, String, String, FrontierSnapshot)> {
        let (mut spec, pipeline_digest) = PipelineSpec::parse_toml(raw_toml)?;
        for (k, v) in extra_vars {
            spec.env.insert(k, v);
        }
        let run_id = new_run_id();
        let p75 = self.store.p75_step_durations(&spec.pipeline.name)?;
        let now = now_ns();
        let (mut graph, init_decisions) = RunGraph::compile(&run_id, &spec, &p75, now)?;

        let mut runners = self.store.list_runners()?;
        let before_slots = snapshot_active_steps(&runners);
        let dispatch_out = graph.try_dispatch_frontier(&mut runners, now);
        self.persist_active_step_deltas(&before_slots, &runners);

        let snap = graph.snapshot();
        self.store.insert_run(
            &run_id,
            &spec.pipeline.name,
            raw_toml,
            &pipeline_digest,
            trigger_source,
            git_ref,
            git_sha,
            now,
            &snap,
        )?;

        self.store.append_audit_event(
            &self.signer,
            &run_id,
            None,
            "RunCreated",
            now,
            Actor {
                kind: ActorKind::Server,
                id: "rci-server".to_string(),
                cert_fingerprint: None,
            },
            serde_json::json!({
                "pipeline_name": spec.pipeline.name,
                "pipeline_digest": pipeline_digest,
                "trigger_source": trigger_source,
                "git_ref": git_ref,
                "git_sha": git_sha,
            }),
        )?;

        self.record_decisions(&run_id, init_decisions)?;
        self.record_decisions(&run_id, dispatch_out.decisions)?;
        self.enqueue_actions(&graph, &spec.env, dispatch_out.actions)?;

        let pipeline_name = spec.pipeline.name.clone();
        self.active_runs.lock().unwrap().insert(
            run_id.clone(),
            ActiveRun {
                graph,
                pipeline_env: spec.env,
                pipeline_name: pipeline_name.clone(),
                _pipeline_digest: pipeline_digest.clone(),
            },
        );
        let _ = self.frontier_tx.send(snap.clone());

        Ok((run_id, pipeline_name, pipeline_digest, snap))
    }

    pub fn handle_runner_event(&self, report: RunnerStepEventReport) -> Result<FrontierSnapshot> {
        let now = now_ns();
        let actor = Actor {
            kind: ActorKind::Runner,
            id: report.runner_id.clone(),
            cert_fingerprint: Some(report.cert_fingerprint.clone()),
        };

        let mut runners = self.store.list_runners()?;
        // Any terminal report from a runner proves that attempt has exited on that runner,
        // even if the DAG already superseded it — release any same-step cancel hold immediately.
        if matches!(
            report.event,
            NodeEvent::Succeeded { .. } | NodeEvent::Failed { .. } | NodeEvent::Cancelled { .. }
        ) {
            self.broker.lock().unwrap().mark_step_terminal(
                &report.runner_id,
                &report.run_id,
                &report.step_id,
                report.attempt,
            );
        }

        let before_slots = snapshot_active_steps(&runners);
        let mut active_runs = self.active_runs.lock().unwrap();
        let active = active_runs
            .get_mut(&report.run_id)
            .ok_or_else(|| anyhow::anyhow!("run `{}` is not active", report.run_id))?;

        // Reject/ignore stale reports from a runner or attempt that has already been superseded,
        // requeued, reset, or finished.
        if let Some(node) = active.graph.nodes.get(&report.step_id) {
            let active_state = matches!(
                node.state,
                NodeState::Dispatched | NodeState::Running | NodeState::Ready | NodeState::Stopping
            );
            let runner_matches = node.assigned_runner.as_deref() == Some(report.runner_id.as_str());
            let attempt_matches = node.attempt == report.attempt;
            if !active_state || !runner_matches || !attempt_matches {
                tracing::debug!(
                    run_id = %report.run_id,
                    step_id = %report.step_id,
                    report_runner = %report.runner_id,
                    report_attempt = report.attempt,
                    current_state = ?node.state,
                    current_attempt = node.attempt,
                    current_runner = ?node.assigned_runner,
                    "ignoring stale runner step event"
                );
                return Ok(active.graph.snapshot());
            }
        }

        if let Some(manifest) = &report.manifest {
            self.store.upsert_step_manifest(manifest)?;
        }

        // Record the raw runner event in the immutable audit ledger
        let event_type = match &report.event {
            NodeEvent::Started => "StepStarted",
            NodeEvent::Ready => "ServiceReady",
            NodeEvent::MilestoneReached { .. } => "MilestoneReached",
            NodeEvent::Succeeded { .. } | NodeEvent::Failed { .. } => "StepFinished",
            NodeEvent::Cancelled { .. } => "StepCancelled",
            NodeEvent::RunnerLost { .. } => "RunnerLost",
            NodeEvent::Preempted { .. } => "StepPreempted",
            NodeEvent::Dispatched { .. } => "StepDispatched",
        };

        let payload = if let Some(m) = &report.manifest {
            serde_json::json!({
                "argv": m.argv,
                "shell": m.shell,
                "workdir": m.workdir,
                "exit_code": m.exit_code,
                "duration_ms": m.duration_ms,
                "env_manifest_digest": m.env_manifest_digest,
                "log_merkle_root": m.log_merkle_root,
                "gpu_binding": report.gpu_binding.as_ref().or(m.gpu_binding.as_ref()),
                "resource_usage": m.resource_usage,
            })
        } else {
            serde_json::to_value(&report.event).unwrap_or(serde_json::Value::Null)
        };

        self.store.append_audit_event(
            &self.signer,
            &report.run_id,
            Some(report.step_id.clone()),
            event_type,
            now,
            actor.clone(),
            payload,
        )?;

        // Splice emitted subgraph before processing terminal event if present
        if let Some(sub_toml) = &report.emitted_subgraph_toml
            && let Ok((sub, digest)) = SubgraphSpec::parse_toml(sub_toml)
            && let Ok(sub_out) =
                active
                    .graph
                    .splice_subgraph(&report.step_id, &sub, &digest, &mut runners, now)
        {
            self.store.append_audit_event(
                &self.signer,
                &report.run_id,
                Some(report.step_id.clone()),
                "GraphMutated",
                now,
                actor,
                serde_json::json!({
                    "toml_digest": digest,
                    "added_steps": sub.steps.keys().collect::<Vec<_>>(),
                }),
            )?;
            self.record_decisions(&report.run_id, sub_out.decisions)?;
            self.enqueue_actions(&active.graph, &active.pipeline_env, sub_out.actions)?;
        }

        if let NodeEvent::Succeeded { duration_ms, .. } | NodeEvent::Failed { duration_ms, .. } =
            &report.event
        {
            let _ = self.store.record_step_duration(
                &active.pipeline_name,
                &report.step_id,
                *duration_ms,
                now,
            );
        }

        let outcome = active
            .graph
            .on_node_event(&report.step_id, report.event, &mut runners, now)?;
        self.persist_active_step_deltas(&before_slots, &runners);

        self.record_decisions(&report.run_id, outcome.decisions)?;
        self.enqueue_actions(&active.graph, &active.pipeline_env, outcome.actions)?;

        let snap = active.graph.snapshot();
        let finished_at = if snap.is_finished { Some(now) } else { None };
        self.store
            .update_run_snapshot(&report.run_id, &snap, finished_at)?;

        if snap.is_finished {
            self.store.append_audit_event(
                &self.signer,
                &report.run_id,
                None,
                "RunFinished",
                now,
                Actor {
                    kind: ActorKind::Server,
                    id: "rci-server".to_string(),
                    cert_fingerprint: None,
                },
                serde_json::json!({ "status": snap.status }),
            )?;
        }

        let _ = self.frontier_tx.send(snap.clone());
        Ok(snap)
    }

    pub fn splice_subgraph_via_api(
        &self,
        run_id: &str,
        step_id: &str,
        subgraph_toml: &str,
    ) -> Result<FrontierSnapshot> {
        let now = now_ns();
        let (sub, digest) = SubgraphSpec::parse_toml(subgraph_toml)?;
        let mut runners = self.store.list_runners()?;
        let before_slots = snapshot_active_steps(&runners);
        let mut active_runs = self.active_runs.lock().unwrap();
        let active = active_runs
            .get_mut(run_id)
            .ok_or_else(|| anyhow::anyhow!("run `{run_id}` is not active"))?;
        let out = active
            .graph
            .splice_subgraph(step_id, &sub, &digest, &mut runners, now)?;
        self.persist_active_step_deltas(&before_slots, &runners);
        self.store.append_audit_event(
            &self.signer,
            run_id,
            Some(step_id.to_string()),
            "GraphMutated",
            now,
            Actor {
                kind: ActorKind::Operator,
                id: "api".to_string(),
                cert_fingerprint: None,
            },
            serde_json::json!({
                "toml_digest": digest,
                "added_steps": sub.steps.keys().collect::<Vec<_>>(),
            }),
        )?;
        self.record_decisions(run_id, out.decisions)?;
        self.enqueue_actions(&active.graph, &active.pipeline_env, out.actions)?;
        let snap = active.graph.snapshot();
        self.store.update_run_snapshot(run_id, &snap, None)?;
        let _ = self.frontier_tx.send(snap.clone());
        Ok(snap)
    }

    /// Re-evaluates all active runs' frontiers whenever a runner checks in or changes status.
    pub fn tick_frontiers(&self) -> Result<()> {
        let now = now_ns();
        let mut runners = self.store.list_runners()?;
        let before_slots = snapshot_active_steps(&runners);
        let mut active_runs = self.active_runs.lock().unwrap();
        for (run_id, active) in active_runs.iter_mut() {
            if active.graph.is_finished() {
                continue;
            }
            let out = active.graph.try_dispatch_frontier(&mut runners, now);
            if !out.actions.is_empty() || !out.decisions.is_empty() {
                self.record_decisions(run_id, out.decisions)?;
                self.enqueue_actions(&active.graph, &active.pipeline_env, out.actions)?;
                let snap = active.graph.snapshot();
                self.store.update_run_snapshot(run_id, &snap, None)?;
                let _ = self.frontier_tx.send(snap);
            }
        }
        self.persist_active_step_deltas(&before_slots, &runners);
        Ok(())
    }

    fn persist_active_step_deltas(&self, before: &HashMap<String, u32>, after: &[RunnerRecord]) {
        for r in after {
            if before.get(&r.runner_id).copied() != Some(r.active_steps) {
                let _ = self
                    .store
                    .update_runner_active_steps(&r.runner_id, r.active_steps);
            }
        }
    }

    pub fn active_gpu_leases(&self) -> Vec<GpuSlotLease> {
        let runs = self.active_runs.lock().unwrap();
        runs.values()
            .flat_map(|r| r.graph.active_leases.clone())
            .collect()
    }

    fn record_decisions(&self, run_id: &str, decisions: Vec<SchedulerDecision>) -> Result<()> {
        for d in decisions {
            self.store.append_audit_event(
                &self.signer,
                run_id,
                d.step_id,
                &d.decision_type,
                d.timestamp_ns,
                Actor {
                    kind: ActorKind::Scheduler,
                    id: "frontier".to_string(),
                    cert_fingerprint: None,
                },
                serde_json::json!({ "reason": d.reason }),
            )?;
        }
        Ok(())
    }

    fn enqueue_actions(
        &self,
        graph: &RunGraph,
        pipeline_env: &BTreeMap<String, String>,
        actions: Vec<SchedulerAction>,
    ) -> Result<()> {
        let mut broker = self.broker.lock().unwrap();
        let vault = self.vault.lock().unwrap();
        let now = now_ns();

        for action in actions {
            match action {
                SchedulerAction::DispatchStep {
                    step_id,
                    runner_id,
                    gpu_device_ids,
                    attempt,
                } => {
                    let Some(node) = graph.nodes.get(&step_id) else {
                        continue;
                    };
                    let mut secrets = Vec::new();
                    for secret_name in &node.spec.secrets.allow {
                        if let Ok(rec) = self.store.get_latest_secret("default", secret_name) {
                            let lease = vault.mint_step_lease(&step_id, &rec, 300)?;
                            self.store.append_audit_event(
                                &self.signer,
                                &graph.run_id,
                                Some(step_id.clone()),
                                "sys.vault.lease",
                                now,
                                Actor {
                                    kind: ActorKind::Vault,
                                    id: "rci-vault".to_string(),
                                    cert_fingerprint: None,
                                },
                                serde_json::json!({
                                    "secret_name": lease.name,
                                    "scope": lease.scope,
                                    "version": lease.version,
                                    "ttl_secs": lease.ttl_secs,
                                    "hmac_commitment": lease.hmac_commitment,
                                }),
                            )?;
                            secrets.push(lease);
                        }
                    }

                    let sig = self
                        .signer
                        .sign_bytes(format!("{}:{}:{}", graph.run_id, step_id, attempt).as_bytes());
                    broker
                        .pending_dispatches
                        .entry(runner_id)
                        .or_default()
                        .push_back(DispatchedStepAssignment {
                            run_id: graph.run_id.clone(),
                            step_id,
                            attempt,
                            pipeline_env: pipeline_env.clone(),
                            spec: node.spec.clone(),
                            gpu_device_ids,
                            secrets,
                            server_signature: sig,
                        });
                }
                SchedulerAction::StopService {
                    step_id,
                    runner_id,
                    reason,
                } => {
                    if let Some(rid) = runner_id {
                        let node = graph.nodes.get(&step_id);
                        let attempt = node.map(|n| n.attempt);
                        let step_timeout_ns = node
                            .and_then(|n| n.spec.timeout_ms)
                            .map(|ms| ms.saturating_mul(1_000_000));
                        broker.enqueue_stop(
                            rid,
                            StopStepCommand {
                                run_id: graph.run_id.clone(),
                                step_id,
                                attempt,
                                reason,
                                graceful: true,
                            },
                            step_timeout_ns,
                        );
                    }
                }
                SchedulerAction::CancelStep {
                    step_id,
                    runner_id,
                    attempt,
                    reason,
                } => {
                    if let Some(rid) = runner_id {
                        let node = graph.nodes.get(&step_id);
                        let target_attempt = attempt.or_else(|| node.map(|n| n.attempt));
                        let step_timeout_ns = node
                            .and_then(|n| n.spec.timeout_ms)
                            .map(|ms| ms.saturating_mul(1_000_000));
                        let mut removed_undelivered = false;
                        if let Some(q) = broker.pending_dispatches.get_mut(&rid) {
                            let before = q.len();
                            q.retain(|d| {
                                !(d.run_id == graph.run_id
                                    && d.step_id == step_id
                                    && target_attempt.is_none_or(|a| d.attempt == a))
                            });
                            removed_undelivered = q.len() < before;
                            if q.is_empty() {
                                broker.pending_dispatches.remove(&rid);
                            }
                        }
                        if !removed_undelivered {
                            broker.enqueue_stop(
                                rid,
                                StopStepCommand {
                                    run_id: graph.run_id.clone(),
                                    step_id,
                                    attempt: target_attempt,
                                    reason,
                                    graceful: false,
                                },
                                step_timeout_ns,
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn update_runner_status_audited(
        &self,
        runner_id: &str,
        status: RunnerStatus,
        actor_id: &str,
        reason: Option<String>,
    ) -> Result<RunnerRecord> {
        let now = now_ns();
        let updated = self.store.update_runner_status(runner_id, status)?;
        self.store.append_audit_event(
            &self.signer,
            "_system",
            None,
            "FleetRunnerStatusChanged",
            now,
            Actor {
                kind: ActorKind::Operator,
                id: actor_id.to_string(),
                cert_fingerprint: None,
            },
            serde_json::json!({
                "runner_id": runner_id,
                "status": status,
                "reason": reason,
            }),
        )?;
        if matches!(status, RunnerStatus::Cordoned | RunnerStatus::Draining) {
            let reason_str =
                reason.unwrap_or_else(|| format!("runner `{runner_id}` cordoned/draining"));
            self.restart_idle_pinned_groups_for_runner(runner_id, &reason_str, now)?;
        }
        Ok(updated)
    }

    fn restart_idle_pinned_groups_for_runner(
        &self,
        runner_id: &str,
        reason: &str,
        now: u64,
    ) -> Result<()> {
        let mut runners = self.store.list_runners()?;
        let before_slots = snapshot_active_steps(&runners);
        let mut active_runs = self.active_runs.lock().unwrap();
        let mut any_changed = false;
        for (run_id, active) in active_runs.iter_mut() {
            if active.graph.is_finished() {
                continue;
            }
            let out = active
                .graph
                .restart_idle_pinned_groups_for_runner(runner_id, reason, &mut runners, now);
            if !out.actions.is_empty() || !out.decisions.is_empty() {
                self.record_decisions(run_id, out.decisions)?;
                self.enqueue_actions(&active.graph, &active.pipeline_env, out.actions)?;
                let snap = active.graph.snapshot();
                let finished_at = if snap.is_finished { Some(now) } else { None };
                self.store.update_run_snapshot(run_id, &snap, finished_at)?;
                let _ = self.frontier_tx.send(snap);
                any_changed = true;
            }
        }
        if any_changed {
            self.persist_active_step_deltas(&before_slots, &runners);
        }
        Ok(())
    }

    fn recover_runs_for_lost_runner(
        &self,
        runner_id: &str,
        preempted: bool,
        reason: &str,
        now: u64,
    ) -> Result<()> {
        let mut runners = self.store.list_runners()?;
        let before_slots = snapshot_active_steps(&runners);
        let mut active_runs = self.active_runs.lock().unwrap();
        let mut any_changed = false;
        for (run_id, active) in active_runs.iter_mut() {
            if active.graph.is_finished() {
                continue;
            }
            let has_pin = active.graph.affinity_pins.values().any(|r| r == runner_id);
            let has_active = active.graph.nodes.values().any(|n| {
                n.assigned_runner.as_deref() == Some(runner_id)
                    && matches!(
                        n.state,
                        NodeState::Dispatched
                            | NodeState::Running
                            | NodeState::Ready
                            | NodeState::Stopping
                    )
            });
            if !has_pin && !has_active {
                continue;
            }
            let out =
                active
                    .graph
                    .handle_runner_loss(runner_id, preempted, reason, &mut runners, now);
            self.record_decisions(run_id, out.decisions)?;
            self.enqueue_actions(&active.graph, &active.pipeline_env, out.actions)?;
            let snap = active.graph.snapshot();
            let finished_at = if snap.is_finished { Some(now) } else { None };
            self.store.update_run_snapshot(run_id, &snap, finished_at)?;
            let _ = self.frontier_tx.send(snap);
            any_changed = true;
        }
        if any_changed {
            self.persist_active_step_deltas(&before_slots, &runners);
        }
        Ok(())
    }

    /// Same as `reap_stale_runners`, except enforces a one-timeout grace window after server boot
    /// so a rebooted/upgraded control plane does not immediately reap runners before they reconnect.
    pub fn reap_stale_runners_respecting_boot_grace(
        &self,
        now_ns: u64,
        timeout_ns: u64,
    ) -> Result<Vec<String>> {
        if now_ns.saturating_sub(self.started_at_ns) < timeout_ns {
            return Ok(Vec::new());
        }
        self.reap_stale_runners(now_ns, timeout_ns)
    }

    /// Marks runners whose heartbeats have stopped for longer than `timeout_ns` as `Offline`,
    /// drops any unpolled dispatches for them, re-queues steps dispatched to them that never
    /// started, and retries or fails steps that were actively running on them.
    pub fn reap_stale_runners(&self, now_ns: u64, timeout_ns: u64) -> Result<Vec<String>> {
        let mut runners = self.store.list_runners()?;
        let mut marked_offline = Vec::new();

        for runner in &mut runners {
            if runner.status == RunnerStatus::Offline {
                continue;
            }
            if now_ns.saturating_sub(runner.last_heartbeat_ns) > timeout_ns {
                if let Some(admin) = runner.effective_admin_status() {
                    runner.admin_status = Some(admin);
                }
                runner.status = RunnerStatus::Offline;
                runner.active_steps = 0;
                self.store.upsert_runner(runner)?;
                self.store.append_audit_event(
                    &self.signer,
                    "_system",
                    None,
                    "FleetRunnerStatusChanged",
                    now_ns,
                    Actor {
                        kind: ActorKind::Server,
                        id: "heartbeat-monitor".to_string(),
                        cert_fingerprint: None,
                    },
                    serde_json::json!({
                        "runner_id": runner.runner_id,
                        "status": RunnerStatus::Offline,
                        "reason": "heartbeat timeout",
                        "last_heartbeat_ns": runner.last_heartbeat_ns,
                        "timeout_ns": timeout_ns,
                    }),
                )?;
                marked_offline.push(runner.runner_id.clone());
            }
        }

        if marked_offline.is_empty() {
            return Ok(marked_offline);
        }

        let before_slots = snapshot_active_steps(&runners);

        // Drop unpolled dispatches targeted at now-offline runners (keep pending_stops so
        // if a partitioned runner reconnects it still receives cancellation for old attempts).
        let mut undelivered: std::collections::HashSet<(String, String, String, u32)> =
            std::collections::HashSet::new();
        {
            let mut broker = self.broker.lock().unwrap();
            for rid in &marked_offline {
                if let Some(q) = broker.pending_dispatches.remove(rid) {
                    for d in q {
                        undelivered.insert((rid.clone(), d.run_id, d.step_id, d.attempt));
                    }
                }
            }
        }

        let mut active_runs = self.active_runs.lock().unwrap();
        for (run_id, active) in active_runs.iter_mut() {
            if active.graph.is_finished() {
                continue;
            }
            let mut run_changed = false;
            for lost_runner_id in &marked_offline {
                let has_pin = active
                    .graph
                    .affinity_pins
                    .values()
                    .any(|rid| rid == lost_runner_id);
                let active_on_lost: Vec<(String, u32, NodeState)> = active
                    .graph
                    .nodes
                    .values()
                    .filter(|n| {
                        n.assigned_runner.as_deref() == Some(lost_runner_id.as_str())
                            && matches!(
                                n.state,
                                NodeState::Dispatched
                                    | NodeState::Running
                                    | NodeState::Ready
                                    | NodeState::Stopping
                            )
                    })
                    .map(|n| (n.id.clone(), n.attempt, n.state))
                    .collect();
                if !has_pin && active_on_lost.is_empty() {
                    continue;
                }

                let reason = format!("runner `{lost_runner_id}` missed heartbeats");
                // Queue targeted attempt cancellations so if this runner was only partitioned
                // and reconnects, it stops the superseded attempt instead of double-executing.
                if !active_on_lost.is_empty() {
                    let mut broker = self.broker.lock().unwrap();
                    for (step_id, attempt, node_state) in &active_on_lost {
                        let skip_unpolled = *node_state == NodeState::Dispatched
                            && undelivered.contains(&(
                                lost_runner_id.clone(),
                                run_id.clone(),
                                step_id.clone(),
                                *attempt,
                            ));
                        if !skip_unpolled {
                            let step_timeout_ns = active
                                .graph
                                .nodes
                                .get(step_id)
                                .and_then(|n| n.spec.timeout_ms)
                                .map(|ms| ms.saturating_mul(1_000_000));
                            broker.enqueue_stop(
                                lost_runner_id.clone(),
                                StopStepCommand {
                                    run_id: run_id.clone(),
                                    step_id: step_id.clone(),
                                    attempt: Some(*attempt),
                                    reason: format!(
                                        "{reason}; cancelling superseded attempt {attempt}"
                                    ),
                                    graceful: false,
                                },
                                step_timeout_ns,
                            );
                        }
                    }
                }
                self.store.append_audit_event(
                    &self.signer,
                    run_id,
                    None,
                    "RunnerLost",
                    now_ns,
                    Actor {
                        kind: ActorKind::Server,
                        id: "heartbeat-monitor".to_string(),
                        cert_fingerprint: None,
                    },
                    serde_json::json!({
                        "runner_id": lost_runner_id,
                        "reason": reason,
                    }),
                )?;

                let out = active.graph.handle_runner_loss(
                    lost_runner_id,
                    false,
                    &reason,
                    &mut runners,
                    now_ns,
                );
                self.record_decisions(run_id, out.decisions)?;
                self.enqueue_actions(&active.graph, &active.pipeline_env, out.actions)?;
                run_changed = true;
            }

            if run_changed {
                let snap = active.graph.snapshot();
                let finished_at = if snap.is_finished { Some(now_ns) } else { None };
                self.store.update_run_snapshot(run_id, &snap, finished_at)?;
                if snap.is_finished {
                    self.store.append_audit_event(
                        &self.signer,
                        run_id,
                        None,
                        "RunFinished",
                        now_ns,
                        Actor {
                            kind: ActorKind::Server,
                            id: "rci-server".to_string(),
                            cert_fingerprint: None,
                        },
                        serde_json::json!({ "status": snap.status }),
                    )?;
                }
                let _ = self.frontier_tx.send(snap);
            }
        }

        self.persist_active_step_deltas(&before_slots, &runners);

        Ok(marked_offline)
    }

    /// Handles an EC2 Spot interruption notice or rebalance recommendation reported by a runner.
    ///
    /// - Rebalance recommendation: cordons the runner immediately so no new steps land on it while
    ///   allowing its in-flight step to finish if possible.
    /// - Spot interruption notice (~2 min warning): cordons the runner, cancels local execution,
    ///   and immediately re-queues all in-flight/dispatched steps elsewhere without burning retries.
    pub fn handle_runner_interrupt(
        &self,
        notice: RunnerInterruptNotice,
    ) -> Result<RunnerInterruptResponse> {
        let now = now_ns();
        let mut runners = self.store.list_runners()?;
        let before_slots = snapshot_active_steps(&runners);
        let mut cordoned = false;

        if let Some(runner) = runners
            .iter_mut()
            .find(|r| r.runner_id == notice.runner_id)
        {
            runner.status = RunnerStatus::Cordoned;
            runner.admin_status = Some(RunnerStatus::Cordoned);
            self.store.upsert_runner(runner)?;
            cordoned = true;
            self.store.append_audit_event(
                &self.signer,
                "_system",
                None,
                "FleetRunnerStatusChanged",
                now,
                Actor {
                    kind: ActorKind::Runner,
                    id: notice.runner_id.clone(),
                    cert_fingerprint: Some(notice.cert_fingerprint.clone()),
                },
                serde_json::json!({
                    "runner_id": notice.runner_id,
                    "status": RunnerStatus::Cordoned,
                    "reason": notice.reason,
                    "interrupt_kind": notice.kind,
                }),
            )?;
        }

        let event_type = match notice.kind {
            InterruptKind::SpotInterruption => "RunnerSpotInterrupted",
            InterruptKind::RebalanceRecommendation => "RunnerRebalanceRecommended",
        };
        self.store.append_audit_event(
            &self.signer,
            "_system",
            None,
            event_type,
            now,
            Actor {
                kind: ActorKind::Runner,
                id: notice.runner_id.clone(),
                cert_fingerprint: Some(notice.cert_fingerprint.clone()),
            },
            serde_json::json!({
                "runner_id": notice.runner_id,
                "action": notice.action,
                "notice_time": notice.notice_time,
                "reason": notice.reason,
            }),
        )?;

        let mut requeued_steps = Vec::new();
        if notice.kind == InterruptKind::RebalanceRecommendation {
            self.restart_idle_pinned_groups_for_runner(&notice.runner_id, &notice.reason, now)?;
        }
        if notice.kind == InterruptKind::SpotInterruption {
            {
                let mut broker = self.broker.lock().unwrap();
                broker.pending_dispatches.remove(&notice.runner_id);
            }

            let mut active_runs = self.active_runs.lock().unwrap();
            for (run_id, active) in active_runs.iter_mut() {
                if active.graph.is_finished() {
                    continue;
                }
                let has_pin = active
                    .graph
                    .affinity_pins
                    .values()
                    .any(|rid| rid == &notice.runner_id);
                let affected: Vec<(String, u32)> = active
                    .graph
                    .nodes
                    .values()
                    .filter(|n| {
                        n.assigned_runner.as_deref() == Some(notice.runner_id.as_str())
                            && matches!(
                                n.state,
                                NodeState::Dispatched
                                    | NodeState::Running
                                    | NodeState::Ready
                                    | NodeState::Stopping
                            )
                    })
                    .map(|n| (n.id.clone(), n.attempt))
                    .collect();

                if !has_pin && affected.is_empty() {
                    continue;
                }

                for (step_id, attempt) in &affected {
                    self.store.append_audit_event(
                        &self.signer,
                        run_id,
                        Some(step_id.clone()),
                        "StepPreempted",
                        now,
                        Actor {
                            kind: ActorKind::Runner,
                            id: notice.runner_id.clone(),
                            cert_fingerprint: Some(notice.cert_fingerprint.clone()),
                        },
                        serde_json::json!({
                            "runner_id": notice.runner_id,
                            "reason": notice.reason,
                            "action": notice.action,
                            "notice_time": notice.notice_time,
                        }),
                    )?;
                    {
                        let step_timeout_ns = active
                            .graph
                            .nodes
                            .get(step_id)
                            .and_then(|n| n.spec.timeout_ms)
                            .map(|ms| ms.saturating_mul(1_000_000));
                        let mut broker = self.broker.lock().unwrap();
                        broker.enqueue_stop(
                            notice.runner_id.clone(),
                            StopStepCommand {
                                run_id: run_id.clone(),
                                step_id: step_id.clone(),
                                attempt: Some(*attempt),
                                reason: notice.reason.clone(),
                                graceful: true,
                            },
                            step_timeout_ns,
                        );
                    }
                    requeued_steps.push((run_id.clone(), step_id.clone()));
                }

                let out = active.graph.handle_runner_loss(
                    &notice.runner_id,
                    true,
                    &notice.reason,
                    &mut runners,
                    now,
                );
                self.record_decisions(run_id, out.decisions)?;
                self.enqueue_actions(&active.graph, &active.pipeline_env, out.actions)?;

                let snap = active.graph.snapshot();
                let finished_at = if snap.is_finished { Some(now) } else { None };
                self.store.update_run_snapshot(run_id, &snap, finished_at)?;
                let _ = self.frontier_tx.send(snap);
            }

            self.persist_active_step_deltas(&before_slots, &runners);
        }

        Ok(RunnerInterruptResponse {
            cordoned,
            requeued_steps,
        })
    }

    /// Removes a terminated/offline ephemeral runner from the fleet table while preserving audit history.
    pub fn remove_runner_audited(
        &self,
        runner_id: &str,
        actor_kind: ActorKind,
        actor_id: &str,
        reason: Option<String>,
    ) -> Result<bool> {
        let removed = self.store.delete_runner(runner_id)?;
        {
            let mut broker = self.broker.lock().unwrap();
            broker.clear_runner(runner_id);
        }
        if removed {
            let now = now_ns();
            let reason_str = reason
                .clone()
                .unwrap_or_else(|| format!("runner `{runner_id}` removed from fleet"));
            self.store.append_audit_event(
                &self.signer,
                "_system",
                None,
                "FleetRunnerRemoved",
                now,
                Actor {
                    kind: actor_kind,
                    id: actor_id.to_string(),
                    cert_fingerprint: None,
                },
                serde_json::json!({
                    "runner_id": runner_id,
                    "reason": reason,
                }),
            )?;
            self.recover_runs_for_lost_runner(runner_id, true, &reason_str, now)?;
        }
        Ok(removed)
    }
}

fn snapshot_active_steps(runners: &[RunnerRecord]) -> HashMap<String, u32> {
    runners
        .iter()
        .map(|r| (r.runner_id.clone(), r.active_steps))
        .collect()
}

pub fn mint_enrollment_token(store: &SqliteStore, ttl_secs: u64) -> Result<String> {
    let mut raw = [0u8; 24];
    OsRng.fill_bytes(&mut raw);
    let token = format!("rci_tok_{}", hex::encode(raw));
    let token_hash = format!("sha256:{}", sha256_hex(token.as_bytes()));
    let now = now_ns();
    let exp = now.saturating_add(ttl_secs.saturating_mul(1_000_000_000));
    store.insert_enrollment_token(&token_hash, now, exp)?;
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rci_core::pipeline::TargetTuple;
    use rci_core::storage::AuditQuery;

    fn test_runner(id: &str, os: &str, arch: &str, last_hb_ns: u64) -> RunnerRecord {
        RunnerRecord {
            runner_id: id.to_string(),
            hostname: id.to_string(),
            target: TargetTuple {
                os: os.to_string(),
                arch: arch.to_string(),
            },
            cert_fingerprint: "sha256:test".to_string(),
            pubkey_hex: "00".repeat(32),
            supervision_driver: "cgroups-v2".to_string(),
            workspace_fs: "ext4".to_string(),
            cpu_cores: 8,
            memory_total_bytes: 16 * 1024 * 1024 * 1024,
            memory_used_bytes: 2 * 1024 * 1024 * 1024,
            load_avg_1m: 0.1,
            max_concurrent_steps: 1,
            active_steps: 0,
            gpus: vec![],
            status: RunnerStatus::Online,
            admin_status: None,
            last_heartbeat_ns: last_hb_ns,
            labels: BTreeMap::new(),
        }
    }

    #[test]
    fn reap_stale_runner_requeues_dispatched_step_without_burning_retries() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();

        let t0: u64 = 1_000_000_000_000;
        let timeout_ns: u64 = 60 * 1_000_000_000;

        // Register runner A (will die) and runner B (healthy, arrives after A dies)
        let runner_a = test_runner("rn_linux_x86_64_dead", "linux", "x86_64", t0);
        state.store.upsert_runner(&runner_a).unwrap();

        // Pipeline with retries = 0
        let toml = r#"
            [pipeline]
            name = "requeue-dispatched"
            schema_version = 1

            [step.build]
            target = { os = "linux", arch = "x86_64" }
            exec = ["cargo", "build"]
            retries = 0
        "#;
        let (run_id, _, _, snap) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();
        assert_eq!(snap.nodes["build"].state, NodeState::Dispatched);
        assert_eq!(
            snap.nodes["build"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_dead")
        );
        assert_eq!(snap.nodes["build"].attempt, 1);

        // Bring healthy runner B online right before reap
        let t1 = t0 + timeout_ns + 5_000_000_000;
        let runner_b = test_runner("rn_linux_x86_64_alive", "linux", "x86_64", t1);
        state.store.upsert_runner(&runner_b).unwrap();

        // Reap stale runners: A is marked Offline, its unpolled dispatch is cleared,
        // and `build` (never started) is re-queued and immediately dispatched to B.
        let reaped = state.reap_stale_runners(t1, timeout_ns).unwrap();
        assert_eq!(reaped, vec!["rn_linux_x86_64_dead".to_string()]);

        let runners = state.store.list_runners().unwrap();
        let dead = runners
            .iter()
            .find(|r| r.runner_id == "rn_linux_x86_64_dead")
            .unwrap();
        assert_eq!(dead.status, RunnerStatus::Offline);
        assert_eq!(dead.active_steps, 0);

        // Dead runner's broker queue must be empty; healthy runner B has the dispatch
        {
            let broker = state.broker.lock().unwrap();
            assert!(!broker.pending_dispatches.contains_key("rn_linux_x86_64_dead"));
            assert_eq!(
                broker
                    .pending_dispatches
                    .get("rn_linux_x86_64_alive")
                    .map(|q| q.len()),
                Some(1)
            );
        }

        let updated = state.store.get_run_snapshot(&run_id).unwrap();
        assert_eq!(updated.nodes["build"].state, NodeState::Dispatched);
        assert_eq!(
            updated.nodes["build"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_alive")
        );
        assert_eq!(updated.nodes["build"].infra_requeues, 1);
        assert_eq!(updated.nodes["build"].attempt, 2);
    }

    #[test]
    fn reap_stale_runner_fails_or_retries_running_steps_per_policy() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();

        let t0: u64 = 1_000_000_000_000;
        let timeout_ns: u64 = 60 * 1_000_000_000;

        let mut runner_a = test_runner("rn_linux_x86_64_a", "linux", "x86_64", t0);
        runner_a.max_concurrent_steps = 2;
        state.store.upsert_runner(&runner_a).unwrap();

        let toml = r#"
            [pipeline]
            name = "running-recovery"
            schema_version = 1

            [step.no-retry]
            target = { os = "linux", arch = "x86_64" }
            exec = ["false"]
            retries = 0

            [step.downstream-hard]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
            [step.downstream-hard.dependencies]
            requires = ["no-retry"]

            [step.with-retry]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
            retries = 1
        "#;
        let (run_id, _, _, _) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();

        // Mark both steps as Started on runner A
        for step_id in ["no-retry", "with-retry"] {
            state
                .handle_runner_event(RunnerStepEventReport {
                    runner_id: "rn_linux_x86_64_a".to_string(),
                    cert_fingerprint: "sha256:test".to_string(),
                    run_id: run_id.clone(),
                    step_id: step_id.to_string(),
                    attempt: 1,
                    event: NodeEvent::Started,
                    manifest: None,
                    gpu_binding: None,
                    emitted_subgraph_toml: None,
                    signature: String::new(),
                })
                .unwrap();
        }

        // Bring healthy runner B online, then expire runner A
        let t1 = t0 + timeout_ns + 1_000_000_000;
        let runner_b = test_runner("rn_linux_x86_64_b", "linux", "x86_64", t1);
        state.store.upsert_runner(&runner_b).unwrap();

        let reaped = state.reap_stale_runners(t1, timeout_ns).unwrap();
        assert_eq!(reaped, vec!["rn_linux_x86_64_a".to_string()]);

        let snap = state.store.get_run_snapshot(&run_id).unwrap();
        // `no-retry` failed and pruned `downstream-hard`
        assert_eq!(snap.nodes["no-retry"].state, NodeState::Failed);
        assert_eq!(snap.nodes["downstream-hard"].state, NodeState::Skipped);
        // `with-retry` retried on runner B as attempt 2
        assert_eq!(snap.nodes["with-retry"].state, NodeState::Dispatched);
        assert_eq!(
            snap.nodes["with-retry"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_b")
        );
        assert_eq!(snap.nodes["with-retry"].attempt, 2);

        // A late/stale failure from dead runner A (attempt 1) must be ignored
        let snap_after_stale = state
            .handle_runner_event(RunnerStepEventReport {
                runner_id: "rn_linux_x86_64_a".to_string(),
                cert_fingerprint: "sha256:test".to_string(),
                run_id: run_id.clone(),
                step_id: "with-retry".to_string(),
                attempt: 1,
                event: NodeEvent::Failed {
                    exit_code: Some(137),
                    reason: "stale report".to_string(),
                    duration_ms: 100,
                },
                manifest: None,
                gpu_binding: None,
                emitted_subgraph_toml: None,
                signature: String::new(),
            })
            .unwrap();
        assert_eq!(
            snap_after_stale.nodes["with-retry"].state,
            NodeState::Dispatched
        );
        assert_eq!(
            snap_after_stale.nodes["with-retry"]
                .assigned_runner
                .as_deref(),
            Some("rn_linux_x86_64_b")
        );
    }

    #[test]
    fn ephemeral_runner_can_be_removed_from_fleet_while_preserving_audit() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();

        let mut ephemeral = test_runner("rn_linux_x86_64_ec2_1", "linux", "x86_64", now_ns());
        ephemeral
            .labels
            .insert("elastic".to_string(), "true".to_string());
        ephemeral.status = RunnerStatus::Offline;
        state.store.upsert_runner(&ephemeral).unwrap();

        assert_eq!(state.store.list_runners().unwrap().len(), 1);
        let removed = state
            .remove_runner_audited(
                "rn_linux_x86_64_ec2_1",
                ActorKind::Server,
                "elastic-scaler",
                Some("instance terminated".to_string()),
            )
            .unwrap();
        assert!(removed);
        assert!(state.store.list_runners().unwrap().is_empty());

        let events = state
            .store
            .query_audit_events(&AuditQuery {
                run_id: Some("_system".to_string()),
                actor_id: Some("elastic-scaler".to_string()),
                event_type: Some("FleetRunnerRemoved".to_string()),
                step_id: None,
            })
            .unwrap();
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn spot_interrupt_requeues_inflight_step_and_rebalance_only_cordons() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let now = now_ns();

        let mut spot_a = test_runner("rn_linux_x86_64_ec2_spot1", "linux", "x86_64", now);
        spot_a.labels.insert("elastic".to_string(), "true".to_string());
        state.store.upsert_runner(&spot_a).unwrap();

        let toml = r#"
            [pipeline]
            name = "spot-preempt"
            schema_version = 1

            [step.compile]
            target = { os = "linux", arch = "x86_64" }
            exec = ["cargo", "build"]
            retries = 0
        "#;
        let (run_id, _, _, _) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();

        // Step starts on spot1
        state
            .handle_runner_event(RunnerStepEventReport {
                runner_id: "rn_linux_x86_64_ec2_spot1".to_string(),
                cert_fingerprint: "sha256:test".to_string(),
                run_id: run_id.clone(),
                step_id: "compile".to_string(),
                attempt: 1,
                event: NodeEvent::Started,
                manifest: None,
                gpu_binding: None,
                emitted_subgraph_toml: None,
                signature: String::new(),
            })
            .unwrap();

        // 1. Rebalance recommendation cordons spot1 but leaves in-flight step running
        let reb = state
            .handle_runner_interrupt(RunnerInterruptNotice {
                runner_id: "rn_linux_x86_64_ec2_spot1".to_string(),
                cert_fingerprint: "sha256:test".to_string(),
                kind: InterruptKind::RebalanceRecommendation,
                action: None,
                notice_time: Some("2026-12-07T20:00:00Z".to_string()),
                reason: "EC2 Spot rebalance recommendation".to_string(),
            })
            .unwrap();
        assert!(reb.cordoned);
        assert!(reb.requeued_steps.is_empty());
        assert_eq!(
            state.store.get_run_snapshot(&run_id).unwrap().nodes["compile"].state,
            NodeState::Running
        );

        // Bring another online runner up before actual Spot termination notice
        let on_prem = test_runner("rn_linux_x86_64_onprem", "linux", "x86_64", now);
        state.store.upsert_runner(&on_prem).unwrap();

        // 2. Actual Spot interruption notice re-queues `compile` onto on-prem even with retries = 0
        let intr = state
            .handle_runner_interrupt(RunnerInterruptNotice {
                runner_id: "rn_linux_x86_64_ec2_spot1".to_string(),
                cert_fingerprint: "sha256:test".to_string(),
                kind: InterruptKind::SpotInterruption,
                action: Some("terminate".to_string()),
                notice_time: Some("2026-12-07T20:02:00Z".to_string()),
                reason: "EC2 Spot interruption notice (terminate)".to_string(),
            })
            .unwrap();
        assert!(intr.cordoned);
        assert_eq!(
            intr.requeued_steps,
            vec![(run_id.clone(), "compile".to_string())]
        );

        let snap = state.store.get_run_snapshot(&run_id).unwrap();
        assert_eq!(snap.nodes["compile"].state, NodeState::Dispatched);
        assert_eq!(
            snap.nodes["compile"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_onprem")
        );
        assert_eq!(snap.nodes["compile"].infra_requeues, 1);
        assert_eq!(snap.nodes["compile"].attempt, 2);
    }

    #[test]
    fn spot_preemption_restarts_pinned_affinity_group_from_root_on_another_runner() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let now = now_ns();

        let mut spot = test_runner("rn_linux_x86_64_ec2_spot", "linux", "x86_64", now);
        spot.labels.insert("elastic".to_string(), "true".to_string());
        state.store.upsert_runner(&spot).unwrap();

        let toml = r#"
            [pipeline]
            name = "spot-affinity-restart"
            schema_version = 1

            [step.checkout]
            target = { os = "linux", arch = "x86_64" }
            exec = ["git", "fetch"]
            retries = 0

            [step.build]
            target = { os = "linux", arch = "x86_64" }
            exec = ["cargo", "build"]
            retries = 0
            [step.build.dependencies]
            requires = ["checkout"]
        "#;
        let (run_id, _, _, _) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();

        // checkout succeeds on spot; build starts on spot
        state
            .handle_runner_event(RunnerStepEventReport {
                runner_id: "rn_linux_x86_64_ec2_spot".to_string(),
                cert_fingerprint: "sha256:test".to_string(),
                run_id: run_id.clone(),
                step_id: "checkout".to_string(),
                attempt: 1,
                event: NodeEvent::Started,
                manifest: None,
                gpu_binding: None,
                emitted_subgraph_toml: None,
                signature: String::new(),
            })
            .unwrap();
        state
            .handle_runner_event(RunnerStepEventReport {
                runner_id: "rn_linux_x86_64_ec2_spot".to_string(),
                cert_fingerprint: "sha256:test".to_string(),
                run_id: run_id.clone(),
                step_id: "checkout".to_string(),
                attempt: 1,
                event: NodeEvent::Succeeded {
                    exit_code: 0,
                    duration_ms: 50,
                },
                manifest: None,
                gpu_binding: None,
                emitted_subgraph_toml: None,
                signature: String::new(),
            })
            .unwrap();
        state
            .handle_runner_event(RunnerStepEventReport {
                runner_id: "rn_linux_x86_64_ec2_spot".to_string(),
                cert_fingerprint: "sha256:test".to_string(),
                run_id: run_id.clone(),
                step_id: "build".to_string(),
                attempt: 1,
                event: NodeEvent::Started,
                manifest: None,
                gpu_binding: None,
                emitted_subgraph_toml: None,
                signature: String::new(),
            })
            .unwrap();

        // Another runner is online when Spot interruption fires
        let backup = test_runner("rn_linux_x86_64_backup", "linux", "x86_64", now);
        state.store.upsert_runner(&backup).unwrap();

        let resp = state
            .handle_runner_interrupt(RunnerInterruptNotice {
                runner_id: "rn_linux_x86_64_ec2_spot".to_string(),
                cert_fingerprint: "sha256:test".to_string(),
                kind: InterruptKind::SpotInterruption,
                action: Some("terminate".to_string()),
                notice_time: Some("2026-12-07T20:02:00Z".to_string()),
                reason: "EC2 Spot interruption notice".to_string(),
            })
            .unwrap();
        assert!(resp.cordoned);

        let snap = state.store.get_run_snapshot(&run_id).unwrap();
        assert_eq!(
            snap.affinity_pins.get("linux/x86_64").map(String::as_str),
            Some("rn_linux_x86_64_backup")
        );
        // `checkout` re-runs on backup, and `build` waits on `checkout` again
        assert_eq!(snap.nodes["checkout"].state, NodeState::Dispatched);
        assert_eq!(
            snap.nodes["checkout"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_backup")
        );
        assert_eq!(snap.nodes["build"].state, NodeState::Pending);
        assert_eq!(snap.nodes["build"].unresolved_count, 1);
    }

    fn review_ev(
        state: &ServerState,
        runner: &str,
        run_id: &str,
        step: &str,
        attempt: u32,
        event: NodeEvent,
    ) -> FrontierSnapshot {
        state
            .handle_runner_event(RunnerStepEventReport {
                runner_id: runner.to_string(),
                cert_fingerprint: "sha256:test".to_string(),
                run_id: run_id.to_string(),
                step_id: step.to_string(),
                attempt,
                event,
                manifest: None,
                gpu_binding: None,
                emitted_subgraph_toml: None,
                signature: String::new(),
            })
            .unwrap()
    }

    #[test]
    fn review_stale_event_after_group_restart_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let t0: u64 = 1_000_000_000_000;
        let timeout_ns: u64 = 60 * 1_000_000_000;
        state
            .store
            .upsert_runner(&test_runner("rn_linux_x86_64_a", "linux", "x86_64", t0))
            .unwrap();
        let toml = r#"
            [pipeline]
            name = "stale"
            schema_version = 1
            [step.checkout]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
            [step.build]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
            retries = 1
            [step.build.dependencies]
            requires = ["checkout"]
            [step.test]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
            [step.test.dependencies]
            requires = ["build"]
        "#;
        let (run_id, _, _, _) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();
        let a = "rn_linux_x86_64_a";
        review_ev(&state, a, &run_id, "checkout", 1, NodeEvent::Started);
        review_ev(
            &state,
            a,
            &run_id,
            "checkout",
            1,
            NodeEvent::Succeeded {
                exit_code: 0,
                duration_ms: 1,
            },
        );
        let s = review_ev(&state, a, &run_id, "build", 1, NodeEvent::Started);
        assert_eq!(s.nodes["build"].state, NodeState::Running);

        let t1 = t0 + timeout_ns + 1_000_000_000;
        state
            .store
            .upsert_runner(&test_runner("rn_linux_x86_64_b", "linux", "x86_64", t1))
            .unwrap();
        state.reap_stale_runners(t1, timeout_ns).unwrap();

        // Runner A was only partitioned; its late Succeeded for build attempt 1 MUST be ignored.
        let s = review_ev(
            &state,
            a,
            &run_id,
            "build",
            1,
            NodeEvent::Succeeded {
                exit_code: 0,
                duration_ms: 1,
            },
        );
        assert_eq!(s.nodes["build"].state, NodeState::Pending);
        assert_eq!(s.nodes["test"].state, NodeState::Pending);
        assert_eq!(s.nodes["test"].unresolved_count, 1);

        // Once checkout finishes on B, build must dispatch to B as attempt 2 (and test stays Pending).
        let b = "rn_linux_x86_64_b";
        review_ev(&state, b, &run_id, "checkout", 2, NodeEvent::Started);
        let s = review_ev(
            &state,
            b,
            &run_id,
            "checkout",
            2,
            NodeEvent::Succeeded {
                exit_code: 0,
                duration_ms: 1,
            },
        );
        assert_eq!(s.nodes["build"].state, NodeState::Dispatched);
        assert_eq!(s.nodes["build"].assigned_runner.as_deref(), Some(b));
        assert_eq!(s.nodes["build"].attempt, 2);
        assert_eq!(s.nodes["test"].state, NodeState::Pending);
    }

    #[test]
    fn review_stale_started_on_requeued_step_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let t0: u64 = 1_000_000_000_000;
        let timeout_ns: u64 = 60 * 1_000_000_000;
        let a = "rn_windows_x86_64_a";
        state
            .store
            .upsert_runner(&test_runner(a, "windows", "x86_64", t0))
            .unwrap();
        let toml = r#"
            [pipeline]
            name = "stale2"
            schema_version = 1
            [step.build]
            target = { os = "windows", arch = "x86_64" }
            exec = ["true"]
        "#;
        let (run_id, _, _, _) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();
        state.broker.lock().unwrap().pending_dispatches.clear();
        let t1 = t0 + timeout_ns + 1_000_000_000;
        state.reap_stale_runners(t1, timeout_ns).unwrap();

        // Delayed Started from dead runner A for attempt 1 MUST be ignored (node stays Frontier, unassigned).
        let s = review_ev(&state, a, &run_id, "build", 1, NodeEvent::Started);
        assert_eq!(s.nodes["build"].state, NodeState::Frontier);
        assert_eq!(s.nodes["build"].assigned_runner, None);
    }

    #[test]
    fn review_spot_interrupt_then_runner_failed_report_does_not_skip_deps() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let now = now_ns();
        let e = "rn_linux_x86_64_ec2_a";
        let mut spot = test_runner(e, "linux", "x86_64", now);
        spot.labels.insert("elastic".to_string(), "true".to_string());
        state.store.upsert_runner(&spot).unwrap();
        let toml = r#"
            [pipeline]
            name = "spot2"
            schema_version = 1
            [step.checkout]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
            [step.build]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
            [step.build.dependencies]
            requires = ["checkout"]
        "#;
        let (run_id, _, _, _) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();
        review_ev(&state, e, &run_id, "checkout", 1, NodeEvent::Started);
        review_ev(
            &state,
            e,
            &run_id,
            "checkout",
            1,
            NodeEvent::Succeeded {
                exit_code: 0,
                duration_ms: 1,
            },
        );
        review_ev(&state, e, &run_id, "build", 1, NodeEvent::Started);
        state
            .handle_runner_interrupt(RunnerInterruptNotice {
                runner_id: e.to_string(),
                cert_fingerprint: "sha256:test".to_string(),
                kind: InterruptKind::SpotInterruption,
                action: Some("terminate".into()),
                notice_time: None,
                reason: "spot".to_string(),
            })
            .unwrap();

        // The interrupted runner reports the killed step as Failed (attempt 1) -> MUST be ignored!
        let s = review_ev(
            &state,
            e,
            &run_id,
            "build",
            1,
            NodeEvent::Failed {
                exit_code: Some(143),
                reason: "spot".into(),
                duration_ms: 1,
            },
        );
        assert_eq!(s.nodes["checkout"].state, NodeState::Frontier);
        assert_eq!(s.nodes["build"].state, NodeState::Pending);
        assert_eq!(s.nodes["build"].unresolved_count, 1);

        // When a new on-prem runner appears, ONLY `checkout` dispatches (`build` waits on `checkout`).
        let mut op = test_runner("rn_linux_x86_64_onprem", "linux", "x86_64", now);
        op.max_concurrent_steps = 4;
        state.store.upsert_runner(&op).unwrap();
        state.tick_frontiers().unwrap();
        let s = state.store.get_run_snapshot(&run_id).unwrap();
        assert_eq!(s.nodes["checkout"].state, NodeState::Dispatched);
        assert_eq!(
            s.nodes["checkout"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_onprem")
        );
        assert_eq!(s.nodes["build"].state, NodeState::Pending);
        assert_eq!(s.nodes["build"].assigned_runner, None);
    }

    #[test]
    fn cordon_survives_offline_reap_and_heartbeat_return_and_boot_grace_protects_restart() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let timeout_ns: u64 = 300 * 1_000_000_000;

        // Runner with old heartbeat from before server reboot
        let stale_before_boot = state.started_at_ns.saturating_sub(timeout_ns * 2);
        let r = test_runner("rn_linux_x86_64_cordoned", "linux", "x86_64", stale_before_boot);
        state.store.upsert_runner(&r).unwrap();

        // Operator cordons the runner
        let cordoned = state
            .update_runner_status_audited(
                "rn_linux_x86_64_cordoned",
                RunnerStatus::Cordoned,
                "operator",
                Some("maintenance".to_string()),
            )
            .unwrap();
        assert_eq!(cordoned.status, RunnerStatus::Cordoned);
        assert_eq!(cordoned.admin_status, Some(RunnerStatus::Cordoned));

        // Boot grace prevents reaping right after server start
        let reaped_at_boot = state
            .reap_stale_runners_respecting_boot_grace(state.started_at_ns + 10_000_000_000, timeout_ns)
            .unwrap();
        assert!(reaped_at_boot.is_empty());

        // After the boot grace window passes, the stale runner is marked Offline while keeping admin_status
        let after_grace = state.started_at_ns + timeout_ns + 5_000_000_000;
        let reaped = state
            .reap_stale_runners_respecting_boot_grace(after_grace, timeout_ns)
            .unwrap();
        assert_eq!(reaped, vec!["rn_linux_x86_64_cordoned".to_string()]);

        let stored = state
            .store
            .list_runners()
            .unwrap()
            .into_iter()
            .find(|r| r.runner_id == "rn_linux_x86_64_cordoned")
            .unwrap();
        assert_eq!(stored.status, RunnerStatus::Offline);
        assert_eq!(stored.admin_status, Some(RunnerStatus::Cordoned));
        assert_eq!(stored.effective_admin_status(), Some(RunnerStatus::Cordoned));

        // Explicit uncordon clears admin_status
        let uncordoned = state
            .update_runner_status_audited(
                "rn_linux_x86_64_cordoned",
                RunnerStatus::Online,
                "operator",
                None,
            )
            .unwrap();
        assert_eq!(uncordoned.status, RunnerStatus::Online);
        assert_eq!(uncordoned.admin_status, None);
    }

    #[test]
    fn active_step_delta_writeback_preserves_concurrent_cordon() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let now = now_ns();

        let r = test_runner("rn_linux_x86_64_live", "linux", "x86_64", now);
        state.store.upsert_runner(&r).unwrap();

        let before = snapshot_active_steps(std::slice::from_ref(&r));
        // Concurrent operator cordon happens in SQLite while a handler holds a stale RunnerRecord snapshot
        state
            .store
            .update_runner_status("rn_linux_x86_64_live", RunnerStatus::Cordoned)
            .unwrap();

        // Handler finishes and persists only active_steps delta on its stale copy (which still said Online)
        let mut stale = r;
        stale.active_steps = 1;
        state.persist_active_step_deltas(&before, &[stale]);

        let current = state
            .store
            .list_runners()
            .unwrap()
            .into_iter()
            .find(|x| x.runner_id == "rn_linux_x86_64_live")
            .unwrap();
        assert_eq!(current.active_steps, 1);
        assert_eq!(current.status, RunnerStatus::Cordoned);
        assert_eq!(current.admin_status, Some(RunnerStatus::Cordoned));
    }

    #[test]
    fn r2_cordon_preserves_unpolled_dispatch_of_unpinned_and_targetless_steps() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let now = now_ns();
        let a = "rn_linux_x86_64_a";
        let mut ra = test_runner(a, "linux", "x86_64", now);
        ra.max_concurrent_steps = 4;
        state.store.upsert_runner(&ra).unwrap();

        let toml = r#"
            [pipeline]
            name = "optout"
            schema_version = 1
            [step.shard]
            target = { os = "linux", arch = "x86_64" }
            affinity = "none"
            exec = ["true"]
            [step.targetless]
            exec = ["true"]
        "#;
        let (run_id, _, _, _) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();

        // Operator cordons A before A's next poll
        state
            .update_runner_status_audited(a, RunnerStatus::Cordoned, "operator", None)
            .unwrap();

        // Both unpinned dispatched steps MUST stay queued for A so A picks them up on its next poll
        let pending_steps: Vec<String> = state
            .broker
            .lock()
            .unwrap()
            .pending_dispatches
            .get(a)
            .map(|q| q.iter().map(|d| d.step_id.clone()).collect())
            .unwrap_or_default();
        assert_eq!(pending_steps.len(), 2);
        assert!(pending_steps.contains(&"shard".to_string()));
        assert!(pending_steps.contains(&"targetless".to_string()));

        let s = state.store.get_run_snapshot(&run_id).unwrap();
        assert_eq!(s.nodes["shard"].state, NodeState::Dispatched);
        assert_eq!(s.nodes["shard"].assigned_runner.as_deref(), Some(a));
        assert_eq!(s.nodes["targetless"].state, NodeState::Dispatched);
        assert_eq!(s.nodes["targetless"].assigned_runner.as_deref(), Some(a));
    }

    #[test]
    fn r2_cordon_pinned_group_with_running_plus_unpolled_sibling() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let now = now_ns();
        let a = "rn_linux_x86_64_a";
        let b = "rn_linux_x86_64_b";
        let mut ra = test_runner(a, "linux", "x86_64", now);
        ra.max_concurrent_steps = 4;
        state.store.upsert_runner(&ra).unwrap();

        let toml = r#"
            [pipeline]
            name = "par"
            schema_version = 1
            [step.checkout]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
            [step.rust]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
            [step.rust.dependencies]
            requires = ["checkout"]
            [step.npm]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
            [step.npm.dependencies]
            requires = ["checkout"]
        "#;
        let send_ev = |run_id: &str, step_id: &str, attempt: u32, event: NodeEvent| {
            review_ev(&state, a, run_id, step_id, attempt, event)
        };

        // Case 1: rust is Running, npm is Dispatched (already fetched, Started in flight);
        // cordoning A leaves the group alone, npm's Started succeeds, and rust finishing does not restart while npm runs.
        let (run_id, _, _, _) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();
        send_ev(&run_id, "checkout", 1, NodeEvent::Started);
        send_ev(
            &run_id,
            "checkout",
            1,
            NodeEvent::Succeeded {
                exit_code: 0,
                duration_ms: 1,
            },
        );
        // Simulate runner A having polled both rust and npm
        state.broker.lock().unwrap().pending_dispatches.clear();
        send_ev(&run_id, "rust", 1, NodeEvent::Started);
        state
            .store
            .upsert_runner(&test_runner(b, "linux", "x86_64", now))
            .unwrap();
        state
            .update_runner_status_audited(a, RunnerStatus::Cordoned, "operator", None)
            .unwrap();

        let s = send_ev(&run_id, "npm", 1, NodeEvent::Started);
        assert_eq!(s.nodes["npm"].state, NodeState::Running);
        assert_eq!(s.nodes["npm"].assigned_runner.as_deref(), Some(a));
        assert_eq!(s.nodes["rust"].state, NodeState::Running);

        let s = send_ev(
            &run_id,
            "rust",
            1,
            NodeEvent::Succeeded {
                exit_code: 0,
                duration_ms: 1,
            },
        );
        assert_eq!(s.nodes["checkout"].state, NodeState::Succeeded);
        assert_eq!(s.nodes["rust"].state, NodeState::Succeeded);
        assert_eq!(s.nodes["npm"].state, NodeState::Running);
        assert!(state
            .broker
            .lock()
            .unwrap()
            .pending_stops
            .get(a)
            .is_none_or(|q| q.is_empty()));

        // Case 2: if rust finishes BEFORE npm's Started arrives while A is cordoned, the group restarts on B
        // and queues a StopStepCommand for npm attempt 1 on A so A cannot double-run npm.
        state
            .update_runner_status_audited(a, RunnerStatus::Online, "operator", None)
            .unwrap();
        state
            .update_runner_status_audited(b, RunnerStatus::Offline, "operator", None)
            .unwrap();
        let (run2, _, _, _) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();
        send_ev(&run2, "checkout", 1, NodeEvent::Started);
        send_ev(
            &run2,
            "checkout",
            1,
            NodeEvent::Succeeded {
                exit_code: 0,
                duration_ms: 1,
            },
        );
        state.broker.lock().unwrap().pending_dispatches.clear();
        send_ev(&run2, "rust", 1, NodeEvent::Started);
        state
            .update_runner_status_audited(b, RunnerStatus::Online, "operator", None)
            .unwrap();
        state
            .update_runner_status_audited(a, RunnerStatus::Cordoned, "operator", None)
            .unwrap();

        // rust finishes while npm is still Dispatched (not yet Started) -> group becomes idle on cordoned A
        let s = send_ev(
            &run2,
            "rust",
            1,
            NodeEvent::Succeeded {
                exit_code: 0,
                duration_ms: 1,
            },
        );
        assert_eq!(s.nodes["checkout"].state, NodeState::Dispatched);
        assert_eq!(s.nodes["checkout"].assigned_runner.as_deref(), Some(b));
        assert_eq!(s.nodes["npm"].state, NodeState::Pending);
        let stops_a = state
            .broker
            .lock()
            .unwrap()
            .pending_stops
            .get(a)
            .cloned()
            .unwrap_or_default();
        assert!(stops_a
            .iter()
            .any(|st| st.run_id == run2 && st.step_id == "npm" && st.attempt == Some(1)));

        // Late Started for npm attempt 1 from A is rejected as stale
        let s = send_ev(&run2, "npm", 1, NodeEvent::Started);
        assert_eq!(s.nodes["npm"].state, NodeState::Pending);
    }

    #[test]
    fn cancel_hold_expires_after_min_of_step_timeout_and_configured_cap() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let t0 = now_ns();
        let timeout_ns = 60_000_000_000u64;
        let rid = "rn_linux_x86_64_busy";
        let mut runner = test_runner(rid, "linux", "x86_64", t0);
        runner.max_concurrent_steps = 4;
        state.store.upsert_runner(&runner).unwrap();

        // Case 1: step timeout (5s) is shorter than default 10m cap -> releases after 5s even while runner stays busy
        let toml_short = r#"
            [pipeline]
            name = "hold-short"
            schema_version = 1
            [step.build]
            target = { os = "linux", arch = "x86_64" }
            timeout_ms = 5000
            retries = 1
            exec = ["true"]
        "#;
        let (run1, _, _, _) = state
            .create_run(toml_short, "test", None, None, BTreeMap::new())
            .unwrap();
        state.broker.lock().unwrap().pending_dispatches.clear();
        review_ev(&state, rid, &run1, "build", 1, NodeEvent::Started);
        state
            .reap_stale_runners(t0 + timeout_ns + 1_000_000_000, timeout_ns)
            .unwrap();

        // Runner reconnects still busy with another step (`active_steps = 1`); tick dispatches attempt 2
        let mut online_again = runner.clone();
        online_again.last_heartbeat_ns = t0 + timeout_ns + 2_000_000_000;
        online_again.active_steps = 1;
        state
            .store
            .record_runner_heartbeat(&mut online_again)
            .unwrap();
        state.tick_frontiers().unwrap();

        let t_deliver = t0 + timeout_ns + 2_000_000_000;
        let (d1, s1) = state
            .broker
            .lock()
            .unwrap()
            .drain_for_heartbeat(rid, 1, t_deliver);
        assert_eq!(s1.len(), 1);
        assert_eq!(s1[0].attempt, Some(1));
        assert!(d1.is_empty(), "attempt 2 must be held while stop is delivered");

        // Just before 5s step timeout (still busy, no terminal event): still held
        let (d2, s2) = state
            .broker
            .lock()
            .unwrap()
            .drain_for_heartbeat(rid, 1, t_deliver + 4_999_000_000);
        assert!(s2.is_empty());
        assert!(d2.is_empty());

        // At 5s step timeout (still busy): hold expires and attempt 2 releases
        let (d3, s3) = state
            .broker
            .lock()
            .unwrap()
            .drain_for_heartbeat(rid, 1, t_deliver + 5_000_000_000);
        assert!(s3.is_empty());
        assert_eq!(d3.len(), 1);
        assert_eq!(d3[0].run_id, run1);
        assert_eq!(d3[0].step_id, "build");
        assert_eq!(d3[0].attempt, 2);
        review_ev(&state, rid, &run1, "build", 2, NodeEvent::Started);
        review_ev(
            &state,
            rid,
            &run1,
            "build",
            2,
            NodeEvent::Succeeded {
                exit_code: 0,
                duration_ms: 10,
            },
        );

        // Case 2: configured cap (30s) is shorter than step timeout (120s) -> releases at 30s
        state.set_cancel_hold_max_secs(30);
        let toml_long = r#"
            [pipeline]
            name = "hold-cap"
            schema_version = 1
            [step.build]
            target = { os = "linux", arch = "x86_64" }
            timeout_ms = 120000
            retries = 1
            exec = ["true"]
        "#;
        let t2 = t_deliver + 10_000_000_000;
        online_again.last_heartbeat_ns = t2;
        state
            .store
            .record_runner_heartbeat(&mut online_again)
            .unwrap();
        let (run2, _, _, _) = state
            .create_run(toml_long, "test", None, None, BTreeMap::new())
            .unwrap();
        state.broker.lock().unwrap().pending_dispatches.clear();
        review_ev(&state, rid, &run2, "build", 1, NodeEvent::Started);
        state
            .reap_stale_runners(t2 + timeout_ns + 1_000_000_000, timeout_ns)
            .unwrap();
        let t_deliver2 = t2 + timeout_ns + 2_000_000_000;
        online_again.last_heartbeat_ns = t_deliver2;
        state
            .store
            .record_runner_heartbeat(&mut online_again)
            .unwrap();
        state.tick_frontiers().unwrap();

        let (d1, s1) = state
            .broker
            .lock()
            .unwrap()
            .drain_for_heartbeat(rid, 1, t_deliver2);
        assert_eq!(s1.len(), 1);
        assert!(d1.is_empty());

        let (d2, _) = state
            .broker
            .lock()
            .unwrap()
            .drain_for_heartbeat(rid, 1, t_deliver2 + 29_000_000_000);
        assert!(d2.is_empty());

        let (d3, _) = state
            .broker
            .lock()
            .unwrap()
            .drain_for_heartbeat(rid, 1, t_deliver2 + 30_000_000_000);
        assert_eq!(d3.len(), 1);
        assert_eq!(d3[0].run_id, run2);
        assert_eq!(d3[0].step_id, "build");
        assert_eq!(d3[0].attempt, 2);
        review_ev(&state, rid, &run2, "build", 2, NodeEvent::Started);
        review_ev(
            &state,
            rid,
            &run2,
            "build",
            2,
            NodeEvent::Succeeded {
                exit_code: 0,
                duration_ms: 10,
            },
        );

        // Case 3: cap = 0 still never returns stop + dispatch in the same poll reply; releases on next poll
        state.set_cancel_hold_max_secs(0);
        let toml_notimeout = r#"
            [pipeline]
            name = "hold-zero"
            schema_version = 1
            [step.build]
            target = { os = "linux", arch = "x86_64" }
            retries = 1
            exec = ["true"]
        "#;
        let t3 = t_deliver2 + 40_000_000_000;
        online_again.last_heartbeat_ns = t3;
        state
            .store
            .record_runner_heartbeat(&mut online_again)
            .unwrap();
        let (run3, _, _, _) = state
            .create_run(toml_notimeout, "test", None, None, BTreeMap::new())
            .unwrap();
        state.broker.lock().unwrap().pending_dispatches.clear();
        review_ev(&state, rid, &run3, "build", 1, NodeEvent::Started);
        state
            .reap_stale_runners(t3 + timeout_ns + 1_000_000_000, timeout_ns)
            .unwrap();
        let t_deliver3 = t3 + timeout_ns + 2_000_000_000;
        online_again.last_heartbeat_ns = t_deliver3;
        state
            .store
            .record_runner_heartbeat(&mut online_again)
            .unwrap();
        state.tick_frontiers().unwrap();

        let (d1, s1) = state
            .broker
            .lock()
            .unwrap()
            .drain_for_heartbeat(rid, 1, t_deliver3);
        assert_eq!(s1.len(), 1);
        assert!(d1.is_empty());

        let (d2, s2) = state
            .broker
            .lock()
            .unwrap()
            .drain_for_heartbeat(rid, 1, t_deliver3 + 1);
        assert!(s2.is_empty());
        assert_eq!(d2.len(), 1);
        assert_eq!(d2[0].run_id, run3);
        assert_eq!(d2[0].attempt, 2);
    }
}
