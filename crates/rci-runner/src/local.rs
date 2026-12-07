use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Result;
use rci_core::cas::LocalCas;
use rci_core::frontier::{NodeEvent, RunGraph, SchedulerAction};
use rci_core::gpu::{RunnerRecord, RunnerStatus};
use rci_core::ledger::{Actor, ActorKind, LedgerSigner};
use rci_core::pipeline::{PipelineSpec, SubgraphSpec, TargetTuple};
use rci_core::storage::SqliteStore;
use rci_core::vault::{MasterKey, VaultCrypto};
use rci_core::{new_run_id, new_runner_id, now_ns};
use rci_proto::DispatchedStepAssignment;
use tokio::sync::{mpsc, oneshot};

use crate::executor::{StepExecContext, StepExecutionEvent, execute_step};
use crate::gpu_probe::{discover_gpus, probe_host_metrics};
use crate::supervision::detect_host_supervision_caps;

pub struct LocalRunResult {
    pub run_id: String,
    pub status: String,
    pub data_dir: PathBuf,
    pub ledger_pubkey_hex: String,
}

/// Runs a `pipeline.toml` locally using the embedded Dynamic Frontier engine, SQLite WAL audit ledger,
/// local CAS, built-in vault, and native host runner (`rci run --local`).
pub async fn run_pipeline_locally(
    pipeline_path: &Path,
    data_dir: &Path,
    extra_vars: BTreeMap<String, String>,
    print_logs: bool,
) -> Result<LocalRunResult> {
    std::fs::create_dir_all(data_dir)?;
    let raw_toml = std::fs::read_to_string(pipeline_path)?;
    let (mut spec, pipeline_digest) = PipelineSpec::parse_toml(&raw_toml)?;
    for (k, v) in extra_vars {
        spec.env.insert(k, v);
    }

    let store = SqliteStore::open(data_dir.join("rci.db"))?;
    let cas = LocalCas::open(data_dir.join("cas"))?;

    // Load or generate local signing key & vault master key
    let signer = load_or_create_local_signer(data_dir)?;
    let vault = load_or_create_local_vault(data_dir)?;

    let run_id = new_run_id();
    let p75 = store.p75_step_durations(&spec.pipeline.name)?;
    let (mut graph, init_decisions) = RunGraph::compile(&run_id, &spec, &p75, now_ns())?;

    // Build local host runner record
    let host_target = TargetTuple::host();
    let host_gpus = discover_gpus();
    let caps = detect_host_supervision_caps();
    let (cores, mem_total, mem_used, load) = probe_host_metrics();
    let runner_id = new_runner_id(&host_target.os, &host_target.arch, "local");

    let mut runners = vec![RunnerRecord {
        runner_id: runner_id.clone(),
        hostname: "localhost".to_string(),
        target: host_target.clone(),
        cert_fingerprint: "local:ed25519".to_string(),
        pubkey_hex: signer.pubkey_hex(),
        supervision_driver: caps.driver_name,
        workspace_fs: caps.workspace_fs,
        cpu_cores: cores,
        memory_total_bytes: mem_total,
        memory_used_bytes: mem_used,
        load_avg_1m: load,
        max_concurrent_steps: cores.max(4),
        active_steps: 0,
        gpus: host_gpus.clone(),
        status: RunnerStatus::Online,
        admin_status: None,
        last_heartbeat_ns: now_ns(),
        labels: BTreeMap::new(),
    }];
    store.upsert_runner(&runners[0])?;

    // For local execution, remap steps without matching host target only if target is None;
    // steps targeting another OS/arch remain visible in the frontier unless overridden.
    let server_actor = Actor {
        kind: ActorKind::Server,
        id: "rci-local".to_string(),
        cert_fingerprint: None,
    };
    let runner_actor = Actor {
        kind: ActorKind::Runner,
        id: runner_id.clone(),
        cert_fingerprint: Some("local:ed25519".to_string()),
    };

    store.insert_run(
        &run_id,
        &spec.pipeline.name,
        &raw_toml,
        &pipeline_digest,
        "cli:local",
        None,
        None,
        now_ns(),
        &graph.snapshot(),
    )?;

    store.append_audit_event(
        &signer,
        &run_id,
        None,
        "RunCreated",
        now_ns(),
        server_actor.clone(),
        serde_json::json!({
            "pipeline_name": spec.pipeline.name,
            "pipeline_digest": pipeline_digest,
            "mode": "local",
        }),
    )?;

    for d in init_decisions {
        store.append_audit_event(
            &signer,
            &run_id,
            d.step_id,
            &d.decision_type,
            d.timestamp_ns,
            Actor {
                kind: ActorKind::Scheduler,
                id: "frontier-local".to_string(),
                cert_fingerprint: None,
            },
            serde_json::json!({ "reason": d.reason }),
        )?;
    }

    let exec_ctx = Arc::new(StepExecContext {
        runner_id: runner_id.clone(),
        cert_fingerprint: "local:ed25519".to_string(),
        signer: signer.clone(),
        base_workspace: pipeline_path.parent().map(|p| p.to_path_buf()),
        work_root: data_dir.join("work"),
        cas: Some(cas),
        host_gpus,
    });

    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<(String, StepExecutionEvent)>();
    let mut stop_senders: HashMap<String, oneshot::Sender<String>> = HashMap::new();
    let mut in_flight = 0usize;

    // Initial frontier dispatch
    let initial = graph.try_dispatch_frontier(&mut runners, now_ns());
    record_decisions(&store, &signer, &run_id, initial.decisions)?;
    spawn_actions(
        initial.actions,
        &graph,
        &spec.env,
        &store,
        &vault,
        &signer,
        &exec_ctx,
        &ev_tx,
        &mut stop_senders,
        &mut in_flight,
    )?;
    store.update_run_snapshot(&run_id, &graph.snapshot(), None)?;

    while in_flight > 0 {
        let Some((step_id, ev)) = ev_rx.recv().await else {
            break;
        };

        match ev {
            StepExecutionEvent::LogFrame(frame) => {
                if print_logs {
                    println!("[{step_id}] {}", frame.text);
                }
                let json = serde_json::to_string(&frame)?;
                store.append_log_frame(&run_id, &step_id, frame.seq, &json)?;
            }
            StepExecutionEvent::Started { manifest } => {
                store.upsert_step_manifest(&manifest)?;
                let out = graph.on_node_event(&step_id, NodeEvent::Started, &mut runners, now_ns())?;
                store.append_audit_event(
                    &signer,
                    &run_id,
                    Some(step_id.clone()),
                    "StepStarted",
                    now_ns(),
                    runner_actor.clone(),
                    serde_json::json!({
                        "argv": manifest.argv,
                        "workdir": manifest.workdir,
                        "env_manifest_digest": manifest.env_manifest_digest,
                        "gpu_binding": manifest.gpu_binding,
                    }),
                )?;
                record_decisions(&store, &signer, &run_id, out.decisions)?;
                spawn_actions(
                    out.actions,
                    &graph,
                    &spec.env,
                    &store,
                    &vault,
                    &signer,
                    &exec_ctx,
                    &ev_tx,
                    &mut stop_senders,
                    &mut in_flight,
                )?;
            }
            StepExecutionEvent::Ready => {
                let out = graph.on_node_event(&step_id, NodeEvent::Ready, &mut runners, now_ns())?;
                store.append_audit_event(
                    &signer,
                    &run_id,
                    Some(step_id.clone()),
                    "ServiceReady",
                    now_ns(),
                    runner_actor.clone(),
                    serde_json::json!({}),
                )?;
                record_decisions(&store, &signer, &run_id, out.decisions)?;
                spawn_actions(
                    out.actions,
                    &graph,
                    &spec.env,
                    &store,
                    &vault,
                    &signer,
                    &exec_ctx,
                    &ev_tx,
                    &mut stop_senders,
                    &mut in_flight,
                )?;
            }
            StepExecutionEvent::Milestone(name) => {
                let out = graph.on_node_event(
                    &step_id,
                    NodeEvent::MilestoneReached { name: name.clone() },
                    &mut runners,
                    now_ns(),
                )?;
                store.append_audit_event(
                    &signer,
                    &run_id,
                    Some(step_id.clone()),
                    "MilestoneReached",
                    now_ns(),
                    runner_actor.clone(),
                    serde_json::json!({ "milestone": name }),
                )?;
                record_decisions(&store, &signer, &run_id, out.decisions)?;
                spawn_actions(
                    out.actions,
                    &graph,
                    &spec.env,
                    &store,
                    &vault,
                    &signer,
                    &exec_ctx,
                    &ev_tx,
                    &mut stop_senders,
                    &mut in_flight,
                )?;
            }
            StepExecutionEvent::SubgraphEmitted { toml } => {
                if let Ok((sub, digest)) = SubgraphSpec::parse_toml(&toml) {
                    if let Ok(out) = graph.splice_subgraph(&step_id, &sub, &digest, &mut runners, now_ns()) {
                        store.append_audit_event(
                            &signer,
                            &run_id,
                            Some(step_id.clone()),
                            "GraphMutated",
                            now_ns(),
                            runner_actor.clone(),
                            serde_json::json!({
                                "toml_digest": digest,
                                "added_steps": sub.steps.keys().collect::<Vec<_>>(),
                            }),
                        )?;
                        record_decisions(&store, &signer, &run_id, out.decisions)?;
                        spawn_actions(
                            out.actions,
                            &graph,
                            &spec.env,
                            &store,
                            &vault,
                            &signer,
                            &exec_ctx,
                            &ev_tx,
                            &mut stop_senders,
                            &mut in_flight,
                        )?;
                    }
                }
            }
            StepExecutionEvent::Finished {
                exit_code,
                succeeded,
                reason,
                duration_ms,
                manifest,
                gpu_binding,
            } => {
                in_flight = in_flight.saturating_sub(1);
                stop_senders.remove(&step_id);
                store.upsert_step_manifest(&manifest)?;
                let _ = store.record_step_duration(&spec.pipeline.name, &step_id, duration_ms, now_ns());

                let node_ev = if succeeded {
                    NodeEvent::Succeeded {
                        exit_code: exit_code.unwrap_or(0),
                        duration_ms,
                    }
                } else {
                    NodeEvent::Failed {
                        exit_code,
                        reason: reason.unwrap_or_else(|| "non-zero exit".to_string()),
                        duration_ms,
                    }
                };
                let out = graph.on_node_event(&step_id, node_ev, &mut runners, now_ns())?;
                store.append_audit_event(
                    &signer,
                    &run_id,
                    Some(step_id.clone()),
                    "StepFinished",
                    now_ns(),
                    runner_actor.clone(),
                    serde_json::json!({
                        "argv": manifest.argv,
                        "shell": manifest.shell,
                        "workdir": manifest.workdir,
                        "exit_code": exit_code,
                        "duration_ms": duration_ms,
                        "env_manifest_digest": manifest.env_manifest_digest,
                        "log_merkle_root": manifest.log_merkle_root,
                        "gpu_binding": gpu_binding,
                        "resource_usage": manifest.resource_usage,
                    }),
                )?;
                record_decisions(&store, &signer, &run_id, out.decisions)?;
                spawn_actions(
                    out.actions,
                    &graph,
                    &spec.env,
                    &store,
                    &vault,
                    &signer,
                    &exec_ctx,
                    &ev_tx,
                    &mut stop_senders,
                    &mut in_flight,
                )?;
            }
        }
        store.update_run_snapshot(&run_id, &graph.snapshot(), None)?;
    }

    let final_snap = graph.snapshot();
    store.update_run_snapshot(&run_id, &final_snap, Some(now_ns()))?;
    store.append_audit_event(
        &signer,
        &run_id,
        None,
        "RunFinished",
        now_ns(),
        server_actor,
        serde_json::json!({ "status": final_snap.status }),
    )?;

    Ok(LocalRunResult {
        run_id,
        status: final_snap.status,
        data_dir: data_dir.to_path_buf(),
        ledger_pubkey_hex: signer.pubkey_hex(),
    })
}

fn record_decisions(
    store: &SqliteStore,
    signer: &LedgerSigner,
    run_id: &str,
    decisions: Vec<rci_core::frontier::SchedulerDecision>,
) -> Result<()> {
    for d in decisions {
        store.append_audit_event(
            signer,
            run_id,
            d.step_id,
            &d.decision_type,
            d.timestamp_ns,
            Actor {
                kind: ActorKind::Scheduler,
                id: "frontier-local".to_string(),
                cert_fingerprint: None,
            },
            serde_json::json!({ "reason": d.reason }),
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn spawn_actions(
    actions: Vec<SchedulerAction>,
    graph: &RunGraph,
    pipeline_env: &BTreeMap<String, String>,
    store: &SqliteStore,
    vault: &VaultCrypto,
    signer: &LedgerSigner,
    exec_ctx: &Arc<StepExecContext>,
    ev_tx: &mpsc::UnboundedSender<(String, StepExecutionEvent)>,
    stop_senders: &mut HashMap<String, oneshot::Sender<String>>,
    in_flight: &mut usize,
) -> Result<()> {
    for action in actions {
        match action {
            SchedulerAction::DispatchStep {
                step_id,
                gpu_device_ids,
                attempt,
                ..
            } => {
                let Some(node) = graph.nodes.get(&step_id) else {
                    continue;
                };
                // Mint allowed secrets from built-in vault (audit commitment only)
                let mut leased_secrets = Vec::new();
                for secret_name in &node.spec.secrets.allow {
                    if let Ok(rec) = store.get_latest_secret("default", secret_name) {
                        if let Ok(lease) = vault.mint_step_lease(&step_id, &rec, 300) {
                            store.append_audit_event(
                                signer,
                                &graph.run_id,
                                Some(step_id.clone()),
                                "sys.vault.lease",
                                now_ns(),
                                Actor {
                                    kind: ActorKind::Vault,
                                    id: "rci-vault".to_string(),
                                    cert_fingerprint: None,
                                },
                                serde_json::json!({
                                    "secret_name": lease.name,
                                    "version": lease.version,
                                    "ttl_secs": lease.ttl_secs,
                                    "hmac_commitment": lease.hmac_commitment,
                                }),
                            )?;
                            leased_secrets.push(lease);
                        }
                    }
                }

                let assignment = DispatchedStepAssignment {
                    run_id: graph.run_id.clone(),
                    step_id: step_id.clone(),
                    attempt,
                    pipeline_env: pipeline_env.clone(),
                    spec: node.spec.clone(),
                    gpu_device_ids,
                    secrets: leased_secrets,
                    server_signature: signer.sign_bytes(format!("{}:{}:{}", graph.run_id, step_id, attempt).as_bytes()),
                };

                let (stop_tx, stop_rx) = oneshot::channel();
                stop_senders.insert(step_id.clone(), stop_tx);
                *in_flight += 1;

                let (step_tx, mut step_rx) = mpsc::unbounded_channel();
                let fwd_tx = ev_tx.clone();
                let sid_fwd = step_id.clone();
                tokio::spawn(async move {
                    while let Some(e) = step_rx.recv().await {
                        if fwd_tx.send((sid_fwd.clone(), e)).is_err() {
                            break;
                        }
                    }
                });

                let ctx = exec_ctx.clone();
                tokio::spawn(async move {
                    let _ = execute_step(ctx, assignment, stop_rx, step_tx).await;
                });
            }
            SchedulerAction::StopService { step_id, reason, .. }
            | SchedulerAction::CancelStep { step_id, reason, .. } => {
                if let Some(tx) = stop_senders.remove(&step_id) {
                    let _ = tx.send(reason);
                }
            }
        }
    }
    Ok(())
}

fn load_or_create_local_signer(data_dir: &Path) -> Result<LedgerSigner> {
    let key_path = data_dir.join("ledger.key");
    if key_path.exists() {
        let hex_str = std::fs::read_to_string(&key_path)?;
        let bytes: [u8; 32] = hex::decode(hex_str.trim())?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid ledger.key"))?;
        Ok(LedgerSigner::from_bytes(&bytes))
    } else {
        let signer = LedgerSigner::generate();
        std::fs::write(&key_path, hex::encode(signer.to_bytes()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(signer)
    }
}

fn load_or_create_local_vault(data_dir: &Path) -> Result<VaultCrypto> {
    let key_path = data_dir.join("vault.key");
    let kek = if key_path.exists() {
        MasterKey::load_keyfile(&key_path)?
    } else {
        let k = MasterKey::generate();
        k.write_keyfile(&key_path)?;
        k
    };
    Ok(VaultCrypto::new(kek))
}
