use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use rand::RngCore;
use rand::rngs::OsRng;
use rci_core::cas::LocalCas;
use rci_core::frontier::{FrontierSnapshot, NodeEvent, RunGraph, SchedulerAction, SchedulerDecision};
use rci_core::gpu::{GpuSlotLease, RunnerRecord, RunnerStatus};
use rci_core::ledger::{Actor, ActorKind, LedgerSigner};
use rci_core::pipeline::{PipelineSpec, SubgraphSpec, sha256_hex};
use rci_core::storage::SqliteStore;
use rci_core::vault::{MasterKey, VaultCrypto};
use rci_core::{new_run_id, now_ns};
use rci_proto::ca::InternalCa;
use rci_proto::{DispatchedStepAssignment, RunnerStepEventReport, StopStepCommand};
use tokio::sync::broadcast;

pub struct ActiveRun {
    pub graph: RunGraph,
    pub pipeline_env: BTreeMap<String, String>,
    pub pipeline_name: String,
    pub _pipeline_digest: String,
}

pub struct BrokerQueues {
    pub pending_dispatches: HashMap<String, VecDeque<DispatchedStepAssignment>>,
    pub pending_stops: HashMap<String, VecDeque<StopStepCommand>>,
}

impl BrokerQueues {
    fn new() -> Self {
        Self {
            pending_dispatches: HashMap::new(),
            pending_stops: HashMap::new(),
        }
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
}

impl ServerState {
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
        let dispatch_out = graph.try_dispatch_frontier(&mut runners, now);
        for r in &runners {
            let _ = self.store.upsert_runner(r);
        }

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

        let mut runners = self.store.list_runners()?;
        let mut active_runs = self.active_runs.lock().unwrap();
        let active = active_runs
            .get_mut(&report.run_id)
            .ok_or_else(|| anyhow::anyhow!("run `{}` is not active", report.run_id))?;

        // Splice emitted subgraph before processing terminal event if present
        if let Some(sub_toml) = &report.emitted_subgraph_toml {
            if let Ok((sub, digest)) = SubgraphSpec::parse_toml(sub_toml) {
                if let Ok(sub_out) =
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
            }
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
        for r in &runners {
            let _ = self.store.upsert_runner(r);
        }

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
        let mut active_runs = self.active_runs.lock().unwrap();
        let active = active_runs
            .get_mut(run_id)
            .ok_or_else(|| anyhow::anyhow!("run `{run_id}` is not active"))?;
        let out = active
            .graph
            .splice_subgraph(step_id, &sub, &digest, &mut runners, now)?;
        for r in &runners {
            let _ = self.store.upsert_runner(r);
        }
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
        for r in &runners {
            let _ = self.store.upsert_runner(r);
        }
        Ok(())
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
                        broker
                            .pending_stops
                            .entry(rid)
                            .or_default()
                            .push_back(StopStepCommand {
                                run_id: graph.run_id.clone(),
                                step_id,
                                reason,
                                graceful: true,
                            });
                    }
                }
                SchedulerAction::CancelStep {
                    step_id,
                    runner_id,
                    reason,
                } => {
                    if let Some(rid) = runner_id {
                        broker
                            .pending_stops
                            .entry(rid)
                            .or_default()
                            .push_back(StopStepCommand {
                                run_id: graph.run_id.clone(),
                                step_id,
                                reason,
                                graceful: false,
                            });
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
        let updated = self.store.update_runner_status(runner_id, status)?;
        self.store.append_audit_event(
            &self.signer,
            "_system",
            None,
            "FleetRunnerStatusChanged",
            now_ns(),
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
        Ok(updated)
    }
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
