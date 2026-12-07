mod elastic;
mod routes;
mod state;

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};
use rci_core::frontier::NodeEvent;
use rci_core::gpu::{RunnerRecord, RunnerStatus};
use rci_core::pipeline::TargetTuple;
use rci_core::{new_runner_id, now_ns};
use rci_proto::RunnerStepEventReport;
use rci_runner::executor::{StepExecContext, StepExecutionEvent, execute_step};
use rci_runner::gpu_probe::{discover_gpus, probe_host_metrics};
use rci_runner::supervision::detect_host_supervision_caps;
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::routes::build_router;
use crate::state::{ServerState, mint_enrollment_token};

#[derive(Parser)]
#[command(name = "rci-server", about = "Raspberry CI Self-Hosted Control Plane")]
struct Cli {
    #[arg(long, env = "RCI_DATA_DIR", default_value = "./.rci-data")]
    data_dir: PathBuf,

    #[arg(long, env = "RCI_VAULT_PASSPHRASE")]
    passphrase: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Zero-ops bootstrap: creates Ed25519 Root CA, SQLite WAL DB, vault key, CAS, and prints a one-time runner token.
    Init,
    /// Start the single-binary HTTP/REST/SSE server + embedded UI + runner broker.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8443")]
        bind: String,
        /// Also run an embedded native host runner inside rci-server for single-box self-hosted setups.
        #[arg(long)]
        embedded_runner: bool,
        #[arg(long)]
        base_workspace: Option<PathBuf>,
        /// Mark a runner offline if no heartbeat is received within this many seconds.
        #[arg(long, env = "RCI_HEARTBEAT_TIMEOUT_SECS", default_value_t = 300)]
        heartbeat_timeout_secs: u64,
        /// Optional TOML configuration enabling elastic AWS EC2 Spot overflow runners (off by default).
        #[arg(long, env = "RCI_ELASTIC_CONFIG")]
        elastic_config: Option<PathBuf>,
    },
    /// Generate a fresh one-time runner enrollment token.
    Token {
        #[arg(long, default_value_t = 86400)]
        ttl_secs: u64,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "rci_server=info,tower_http=info".into()),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Init => {
            let token = ServerState::initialize_data_dir(&cli.data_dir, cli.passphrase.as_deref())?;
            let state = ServerState::load(&cli.data_dir, cli.passphrase.as_deref())?;
            println!("Initialized Raspberry CI data directory: {}", cli.data_dir.display());
            println!("  SQLite WAL DB : {}/rci.db", cli.data_dir.display());
            println!("  Local CAS     : {}/cas/blobs/sha256", cli.data_dir.display());
            println!("  Ed25519 CA FP : {}", state.ca.fingerprint());
            println!("  Ledger PubKey : {}", state.signer.pubkey_hex());
            println!();
            println!("One-time runner enrollment command:");
            println!("  rci-runner join http://127.0.0.1:8443 --token {token}");
        }
        Commands::Token { ttl_secs } => {
            let state = ServerState::load(&cli.data_dir, cli.passphrase.as_deref())?;
            let token = mint_enrollment_token(&state.store, ttl_secs)?;
            println!("{token}");
        }
        Commands::Serve {
            bind,
            embedded_runner,
            base_workspace,
            heartbeat_timeout_secs,
            elastic_config,
        } => {
            let state = ServerState::load(&cli.data_dir, cli.passphrase.as_deref())?;
            if embedded_runner {
                spawn_embedded_runner(state.clone(), base_workspace);
            }
            spawn_heartbeat_monitor(state.clone(), heartbeat_timeout_secs);

            let elastic_enabled = if let Some(cfg_path) = elastic_config {
                let cfg = elastic::config::ElasticConfig::load_from_file(&cfg_path)?;
                if cfg.enabled {
                    start_elastic_provider(state.clone(), cfg).await?;
                    true
                } else {
                    tracing::info!(
                        path = %cfg_path.display(),
                        "elastic config loaded with enabled=false; overflow capacity disabled"
                    );
                    false
                }
            } else {
                false
            };

            let app = build_router(state.clone());
            let addr: SocketAddr = bind.parse()?;
            tracing::info!(
                %addr,
                data_dir = %cli.data_dir.display(),
                ledger_pubkey = %state.signer.pubkey_hex(),
                embedded_runner,
                heartbeat_timeout_secs,
                elastic_enabled,
                "Raspberry CI control plane listening"
            );
            let listener = tokio::net::TcpListener::bind(addr).await?;
            axum::serve(listener, app).await?;
        }
    }

    Ok(())
}

#[cfg(feature = "aws-ec2")]
async fn start_elastic_provider(
    state: Arc<ServerState>,
    cfg: elastic::config::ElasticConfig,
) -> Result<()> {
    let provider = elastic::aws_ec2::AwsEc2Provider::new(cfg.aws.clone()).await?;
    let clock = Arc::new(elastic::provider::SystemClock);
    elastic::spawn_elastic_scaler(state, cfg, provider, clock)
}

#[cfg(not(feature = "aws-ec2"))]
async fn start_elastic_provider(
    _state: Arc<ServerState>,
    _cfg: elastic::config::ElasticConfig,
) -> Result<()> {
    anyhow::bail!(
        "elastic AWS capacity is enabled in config, but rci-server was built without the `aws-ec2` feature; rebuild with `cargo build -p rci-server --features aws-ec2`"
    )
}

/// Periodically marks runners offline when heartbeats stop and recovers their steps.
/// Waits one full `timeout_secs` boot grace period before the first reap so runners
/// have time to reconnect after a control-plane restart or upgrade.
fn spawn_heartbeat_monitor(state: Arc<ServerState>, timeout_secs: u64) {
    let timeout_ns = timeout_secs.saturating_mul(1_000_000_000);
    let interval = Duration::from_secs((timeout_secs / 4).clamp(1, 5));
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(timeout_secs)).await;
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            match state.reap_stale_runners_respecting_boot_grace(now_ns(), timeout_ns) {
                Ok(reaped) if !reaped.is_empty() => {
                    tracing::warn!(runners = ?reaped, timeout_secs, "marked stale runners offline");
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::error!(error = %e, "heartbeat monitor tick failed");
                }
            }
        }
    });
}

/// Optional embedded host runner loop so single-machine self-hosted installations work out of the box.
fn spawn_embedded_runner(state: Arc<ServerState>, base_workspace: Option<PathBuf>) {
    tokio::spawn(async move {
        let target = TargetTuple::host();
        let runner_id = new_runner_id(&target.os, &target.arch, "embedded");
        let caps = detect_host_supervision_caps();
        let active_steps = Arc::new(AtomicU32::new(0));
        let stop_map: Arc<Mutex<HashMap<(String, String, u32), oneshot::Sender<String>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let work_dir = state.data_dir.join("work");
        let _ = std::fs::create_dir_all(&work_dir);

        loop {
            let gpus = discover_gpus();
            let (cores, mem_total, mem_used, load) = probe_host_metrics();
            let mut status = RunnerStatus::Online;
            let mut admin_status = None;
            if let Ok(existing) = state.store.list_runners()
                && let Some(prev) = existing.iter().find(|r| r.runner_id == runner_id)
                && let Some(admin) = prev.effective_admin_status()
            {
                status = admin;
                admin_status = Some(admin);
            }
            let record = RunnerRecord {
                runner_id: runner_id.clone(),
                hostname: "localhost".to_string(),
                target: target.clone(),
                cert_fingerprint: state.ca.fingerprint(),
                pubkey_hex: state.signer.pubkey_hex(),
                supervision_driver: caps.driver_name.clone(),
                workspace_fs: caps.workspace_fs.clone(),
                cpu_cores: cores,
                memory_total_bytes: mem_total,
                memory_used_bytes: mem_used,
                load_avg_1m: load,
                max_concurrent_steps: cores.max(4),
                active_steps: active_steps.load(Ordering::Relaxed),
                gpus: gpus.clone(),
                status,
                admin_status,
                last_heartbeat_ns: now_ns(),
                labels: BTreeMap::from([("mode".to_string(), "embedded".to_string())]),
            };
            let _ = state.store.upsert_runner(&record);
            let _ = state.tick_frontiers();

            let (dispatches, stops) = {
                let mut broker = state.broker.lock().unwrap();
                let d: Vec<_> = broker
                    .pending_dispatches
                    .remove(&runner_id)
                    .map(|q| q.into_iter().collect())
                    .unwrap_or_default();
                let s: Vec<_> = broker
                    .pending_stops
                    .remove(&runner_id)
                    .map(|q| q.into_iter().collect())
                    .unwrap_or_default();
                (d, s)
            };

            for stop in stops {
                let mut map = stop_map.lock().await;
                if let Some(att) = stop.attempt {
                    if let Some(tx) = map.remove(&(stop.run_id, stop.step_id, att)) {
                        let _ = tx.send(stop.reason);
                    }
                } else {
                    let keys: Vec<(String, String, u32)> = map
                        .keys()
                        .filter(|(r, s, _)| *r == stop.run_id && *s == stop.step_id)
                        .cloned()
                        .collect();
                    for k in keys {
                        if let Some(tx) = map.remove(&k) {
                            let _ = tx.send(stop.reason.clone());
                        }
                    }
                }
            }

            for assignment in dispatches {
                let run_id = assignment.run_id.clone();
                let step_id = assignment.step_id.clone();
                let attempt = assignment.attempt;
                let (stop_tx, stop_rx) = oneshot::channel();
                stop_map
                    .lock()
                    .await
                    .insert((run_id.clone(), step_id.clone(), attempt), stop_tx);
                active_steps.fetch_add(1, Ordering::Relaxed);

                let ctx = Arc::new(StepExecContext {
                    runner_id: runner_id.clone(),
                    cert_fingerprint: state.ca.fingerprint(),
                    signer: state.signer.clone(),
                    base_workspace: base_workspace.clone(),
                    work_root: work_dir.clone(),
                    cas: Some(state.cas.clone()),
                    host_gpus: gpus.clone(),
                });

                let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
                let state_ev = state.clone();
                let rid = runner_id.clone();
                let active_counter = active_steps.clone();
                let stop_cleanup = stop_map.clone();

                tokio::spawn(async move {
                    let mut emitted_subgraph: Option<String> = None;
                    while let Some(ev) = ev_rx.recv().await {
                        match ev {
                            StepExecutionEvent::LogFrame(frame) => {
                                if let Ok(json) = serde_json::to_string(&frame) {
                                    let _ = state_ev.store.append_log_frame(
                                        &run_id,
                                        &step_id,
                                        frame.seq,
                                        &json,
                                    );
                                }
                            }
                            StepExecutionEvent::Started { manifest } => {
                                let _ = state_ev.handle_runner_event(RunnerStepEventReport {
                                    runner_id: rid.clone(),
                                    cert_fingerprint: state_ev.ca.fingerprint(),
                                    run_id: run_id.clone(),
                                    step_id: step_id.clone(),
                                    attempt,
                                    event: NodeEvent::Started,
                                    manifest: Some(manifest),
                                    gpu_binding: None,
                                    emitted_subgraph_toml: None,
                                    signature: String::new(),
                                });
                            }
                            StepExecutionEvent::Ready => {
                                let _ = state_ev.handle_runner_event(RunnerStepEventReport {
                                    runner_id: rid.clone(),
                                    cert_fingerprint: state_ev.ca.fingerprint(),
                                    run_id: run_id.clone(),
                                    step_id: step_id.clone(),
                                    attempt,
                                    event: NodeEvent::Ready,
                                    manifest: None,
                                    gpu_binding: None,
                                    emitted_subgraph_toml: None,
                                    signature: String::new(),
                                });
                            }
                            StepExecutionEvent::Milestone(name) => {
                                let _ = state_ev.handle_runner_event(RunnerStepEventReport {
                                    runner_id: rid.clone(),
                                    cert_fingerprint: state_ev.ca.fingerprint(),
                                    run_id: run_id.clone(),
                                    step_id: step_id.clone(),
                                    attempt,
                                    event: NodeEvent::MilestoneReached { name },
                                    manifest: None,
                                    gpu_binding: None,
                                    emitted_subgraph_toml: None,
                                    signature: String::new(),
                                });
                            }
                            StepExecutionEvent::SubgraphEmitted { toml } => {
                                emitted_subgraph = Some(toml);
                            }
                            StepExecutionEvent::Finished {
                                exit_code,
                                succeeded,
                                reason,
                                duration_ms,
                                manifest,
                                gpu_binding,
                            } => {
                                let node_ev = if succeeded {
                                    NodeEvent::Succeeded {
                                        exit_code: exit_code.unwrap_or(0),
                                        duration_ms,
                                    }
                                } else {
                                    NodeEvent::Failed {
                                        exit_code,
                                        reason: reason.unwrap_or_else(|| "failed".to_string()),
                                        duration_ms,
                                    }
                                };
                                let _ = state_ev.handle_runner_event(RunnerStepEventReport {
                                    runner_id: rid.clone(),
                                    cert_fingerprint: state_ev.ca.fingerprint(),
                                    run_id: run_id.clone(),
                                    step_id: step_id.clone(),
                                    attempt,
                                    event: node_ev,
                                    manifest: Some(manifest),
                                    gpu_binding,
                                    emitted_subgraph_toml: emitted_subgraph.take(),
                                    signature: String::new(),
                                });
                                break;
                            }
                        }
                    }
                    active_counter.fetch_sub(1, Ordering::Relaxed);
                    stop_cleanup
                        .lock()
                        .await
                        .remove(&(run_id, step_id, attempt));
                });

                tokio::spawn(async move {
                    let _ = execute_step(ctx, assignment, stop_rx, ev_tx).await;
                });
            }

            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    });
}
