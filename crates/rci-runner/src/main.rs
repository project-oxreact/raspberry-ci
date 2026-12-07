use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use clap::{Parser, Subcommand};
use rci_core::frontier::NodeEvent;
use rci_core::gpu::{RunnerRecord, RunnerStatus};
use rci_core::ledger::LedgerSigner;
use rci_core::pipeline::TargetTuple;
use rci_core::{new_runner_id, now_ns};
use rci_proto::{
    InterruptKind, RunnerEnrollRequest, RunnerEnrollResponse, RunnerHeartbeatRequest,
    RunnerInterruptNotice, RunnerLogBatch, RunnerPollResponse, RunnerStepEventReport,
};
use rci_runner::executor::{StepExecContext, StepExecutionEvent, execute_step};
use rci_runner::gpu_probe::{discover_gpus, probe_host_metrics};
use rci_runner::imds::{DEFAULT_IMDS_BASE_URL, ImdsSpotWatcher};
use rci_runner::supervision::detect_host_supervision_caps;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, mpsc, oneshot};

#[derive(Parser)]
#[command(name = "rci-runner", about = "Raspberry CI 6-Target Native GPU Runner")]
struct Cli {
    #[arg(long, default_value = ".rci-runner")]
    state_dir: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Enroll this runner with a Raspberry CI control plane using a one-time token.
    Join {
        server_url: String,
        #[arg(long)]
        token: String,
        #[arg(long)]
        name: Option<String>,
        /// Optional KEY=VALUE labels persisted in runner config (repeatable, e.g. --label elastic=true).
        #[arg(long = "label", value_parser = parse_label)]
        labels: Vec<(String, String)>,
    },
    /// Run the runner daemon loop (heartbeat, poll dispatches, execute supervised steps).
    Run {
        #[arg(long)]
        server: Option<String>,
        #[arg(long, default_value_t = 4)]
        max_concurrent: u32,
        #[arg(long)]
        work_root: Option<PathBuf>,
        #[arg(long)]
        base_workspace: Option<PathBuf>,
        /// Additional KEY=VALUE labels merged into heartbeats (repeatable).
        #[arg(long = "label", value_parser = parse_label)]
        labels: Vec<(String, String)>,
        /// Poll EC2 IMDSv2 for Spot interruption notices and rebalance recommendations.
        #[arg(long, env = "RCI_WATCH_EC2_SPOT", default_value_t = false)]
        watch_ec2_spot: bool,
    },
    /// Probe and print local hardware, OS/arch target, supervision driver, and discovered GPUs.
    Probe,
}

#[derive(Debug, Serialize, Deserialize)]
struct RunnerConfig {
    server_url: String,
    runner_id: String,
    cert_fingerprint: String,
    signing_key_hex: String,
    server_ledger_pubkey: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
}

fn parse_label(s: &str) -> std::result::Result<(String, String), String> {
    s.split_once('=')
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .filter(|(k, _)| !k.is_empty())
        .ok_or_else(|| format!("expected KEY=VALUE label, got `{s}`"))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "rci_runner=info".into()),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Probe => {
            let target = TargetTuple::host();
            let caps = detect_host_supervision_caps();
            let gpus = discover_gpus();
            let (cores, mem_total, mem_used, load) = probe_host_metrics();
            let out = serde_json::json!({
                "target": target,
                "supervision_driver": caps.driver_name,
                "workspace_fs": caps.workspace_fs,
                "cpu_cores": cores,
                "memory_total_bytes": mem_total,
                "memory_used_bytes": mem_used,
                "load_avg_1m": load,
                "gpus": gpus,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::Join {
            server_url,
            token,
            name,
            labels,
        } => {
            std::fs::create_dir_all(&cli.state_dir)?;
            let target = TargetTuple::host();
            let hostname = name.unwrap_or_else(get_hostname);
            let runner_id = new_runner_id(&target.os, &target.arch, &hostname);
            let signer = LedgerSigner::generate();

            let client = reqwest::Client::new();
            let url = format!("{}/v1/broker/enroll", server_url.trim_end_matches('/'));
            let resp = client
                .post(&url)
                .json(&RunnerEnrollRequest {
                    token,
                    runner_id: runner_id.clone(),
                    hostname,
                    pubkey_hex: signer.pubkey_hex(),
                })
                .send()
                .await?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                anyhow::bail!("enrollment failed ({status}): {body}");
            }
            let enrolled: RunnerEnrollResponse = resp.json().await?;

            // Save mTLS cert bundle and runner config
            std::fs::write(cli.state_dir.join("runner.crt.pem"), &enrolled.cert_bundle.cert_pem)?;
            std::fs::write(cli.state_dir.join("runner.key.pem"), &enrolled.cert_bundle.key_pem)?;
            std::fs::write(cli.state_dir.join("ca.crt.pem"), &enrolled.cert_bundle.ca_cert_pem)?;

            let cfg = RunnerConfig {
                server_url: server_url.trim_end_matches('/').to_string(),
                runner_id: enrolled.runner_id.clone(),
                cert_fingerprint: enrolled.cert_bundle.fingerprint.clone(),
                signing_key_hex: hex::encode(signer.to_bytes()),
                server_ledger_pubkey: enrolled.server_ledger_pubkey,
                labels: labels.into_iter().collect(),
            };
            save_config(&cli.state_dir, &cfg)?;
            println!(
                "Enrolled runner `{}` (cert {}) with {}",
                cfg.runner_id, cfg.cert_fingerprint, cfg.server_url
            );
        }
        Commands::Run {
            server,
            max_concurrent,
            work_root,
            base_workspace,
            labels,
            watch_ec2_spot,
        } => {
            let mut cfg = load_or_bootstrap_config(&cli.state_dir, server.as_deref())?;
            for (k, v) in labels {
                cfg.labels.insert(k, v);
            }
            run_daemon(
                cfg,
                &cli.state_dir,
                max_concurrent,
                work_root,
                base_workspace,
                watch_ec2_spot,
            )
            .await?;
        }
    }
    Ok(())
}

async fn run_daemon(
    cfg: RunnerConfig,
    state_dir: &Path,
    max_concurrent: u32,
    work_root: Option<PathBuf>,
    base_workspace: Option<PathBuf>,
    watch_ec2_spot: bool,
) -> Result<()> {
    let key_bytes: [u8; 32] = hex::decode(&cfg.signing_key_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid runner signing key"))?;
    let signer = LedgerSigner::from_bytes(&key_bytes);
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()?;
    let target = TargetTuple::host();
    let caps = detect_host_supervision_caps();
    let active_steps = Arc::new(AtomicU32::new(0));
    let spot_interrupted = Arc::new(AtomicBool::new(false));
    let stop_map: Arc<Mutex<HashMap<(String, String, u32), oneshot::Sender<String>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let work_dir = work_root.unwrap_or_else(|| state_dir.join("work"));
    std::fs::create_dir_all(&work_dir)?;

    let started_epoch = epoch_secs();
    let last_contact_epoch = Arc::new(AtomicU64::new(started_epoch));
    let last_busy_epoch = Arc::new(AtomicU64::new(started_epoch));
    write_watchdog_state(state_dir, started_epoch, started_epoch, started_epoch, 0);

    if watch_ec2_spot {
        let imds_client = client.clone();
        let imds_server_url = cfg.server_url.clone();
        let imds_runner_id = cfg.runner_id.clone();
        let imds_cert_fp = cfg.cert_fingerprint.clone();
        let imds_stop_map = stop_map.clone();
        let imds_interrupted = spot_interrupted.clone();
        tokio::spawn(async move {
            let mut watcher = ImdsSpotWatcher::new(DEFAULT_IMDS_BASE_URL);
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            loop {
                ticker.tick().await;
                match watcher.poll_once().await {
                    Ok(notices) => {
                        for notice in notices {
                            tracing::warn!(
                                kind = ?notice.kind,
                                reason = %notice.reason,
                                "received EC2 Spot IMDSv2 notice"
                            );
                            let payload = RunnerInterruptNotice {
                                runner_id: imds_runner_id.clone(),
                                cert_fingerprint: imds_cert_fp.clone(),
                                kind: notice.kind,
                                action: notice.action,
                                notice_time: notice.notice_time,
                                reason: notice.reason.clone(),
                            };
                            if let Err(e) = imds_client
                                .post(format!("{imds_server_url}/v1/broker/interrupt"))
                                .json(&payload)
                                .send()
                                .await
                            {
                                tracing::error!(error = %e, "failed to report Spot notice to server");
                            }
                            if notice.kind == InterruptKind::SpotInterruption {
                                imds_interrupted.store(true, Ordering::SeqCst);
                                let mut map = imds_stop_map.lock().await;
                                for (_, tx) in map.drain() {
                                    let _ = tx.send(notice.reason.clone());
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "IMDSv2 Spot poll failed");
                    }
                }
            }
        });
    }

    tracing::info!(
        runner_id = %cfg.runner_id,
        target = %target.display_key(),
        driver = %caps.driver_name,
        server = %cfg.server_url,
        watch_ec2_spot,
        "rci-runner online"
    );

    loop {
        let gpus = discover_gpus();
        let (cores, mem_total, mem_used, load) = probe_host_metrics();
        let cur_active = active_steps.load(Ordering::Relaxed);
        let now_s = epoch_secs();
        if cur_active > 0 {
            last_busy_epoch.store(now_s, Ordering::Relaxed);
        }
        let record = RunnerRecord {
            runner_id: cfg.runner_id.clone(),
            hostname: get_hostname(),
            target: target.clone(),
            cert_fingerprint: cfg.cert_fingerprint.clone(),
            pubkey_hex: signer.pubkey_hex(),
            supervision_driver: caps.driver_name.clone(),
            workspace_fs: caps.workspace_fs.clone(),
            cpu_cores: cores,
            memory_total_bytes: mem_total,
            memory_used_bytes: mem_used,
            load_avg_1m: load,
            max_concurrent_steps: max_concurrent,
            active_steps: cur_active,
            gpus: gpus.clone(),
            status: if spot_interrupted.load(Ordering::SeqCst) {
                RunnerStatus::Cordoned
            } else {
                RunnerStatus::Online
            },
            admin_status: None,
            last_heartbeat_ns: now_ns(),
            labels: cfg.labels.clone(),
        };

        let hb_url = format!("{}/v1/broker/heartbeat", cfg.server_url);
        let resp = client
            .post(&hb_url)
            .json(&RunnerHeartbeatRequest { runner: record })
            .send()
            .await;

        if let Ok(r) = resp
            && r.status().is_success()
            && let Ok(poll) = r.json::<RunnerPollResponse>().await
        {
            last_contact_epoch.store(now_s, Ordering::Relaxed);
            for stop in poll.stop_steps {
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

            for assignment in poll.dispatches {
                let run_id = assignment.run_id.clone();
                let step_id = assignment.step_id.clone();
                let attempt = assignment.attempt;
                let (stop_tx, stop_rx) = oneshot::channel();
                stop_map
                    .lock()
                    .await
                    .insert((run_id.clone(), step_id.clone(), attempt), stop_tx);
                active_steps.fetch_add(1, Ordering::Relaxed);
                last_busy_epoch.store(epoch_secs(), Ordering::Relaxed);

                let ctx = Arc::new(StepExecContext {
                    runner_id: cfg.runner_id.clone(),
                    cert_fingerprint: cfg.cert_fingerprint.clone(),
                    signer: signer.clone(),
                    base_workspace: base_workspace.clone(),
                    work_root: work_dir.clone(),
                    cas: None,
                    host_gpus: gpus.clone(),
                });

                let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
                let runner_id = cfg.runner_id.clone();
                let cert_fp = cfg.cert_fingerprint.clone();
                let server_url = cfg.server_url.clone();
                let client_ev = client.clone();
                let signer_ev = signer.clone();
                let active_counter = active_steps.clone();
                let stop_map_cleanup = stop_map.clone();
                let interrupted_ev = spot_interrupted.clone();

                tokio::spawn(async move {
                    let mut pending_logs = Vec::new();
                    let mut emitted_subgraph: Option<String> = None;

                    while let Some(ev) = ev_rx.recv().await {
                        match ev {
                            StepExecutionEvent::LogFrame(frame) => {
                                pending_logs.push(frame);
                                if pending_logs.len() >= 8 {
                                    let batch = RunnerLogBatch {
                                        runner_id: runner_id.clone(),
                                        run_id: run_id.clone(),
                                        step_id: step_id.clone(),
                                        frames: std::mem::take(&mut pending_logs),
                                    };
                                    let _ = client_ev
                                        .post(format!("{server_url}/v1/broker/logs"))
                                        .json(&batch)
                                        .send()
                                        .await;
                                }
                            }
                            StepExecutionEvent::Started { manifest } => {
                                let _ = send_event(
                                    &client_ev,
                                    &server_url,
                                    &signer_ev,
                                    &runner_id,
                                    &cert_fp,
                                    &run_id,
                                    &step_id,
                                    attempt,
                                    NodeEvent::Started,
                                    Some(manifest),
                                    None,
                                    None,
                                )
                                .await;
                            }
                            StepExecutionEvent::Ready => {
                                let _ = send_event(
                                    &client_ev,
                                    &server_url,
                                    &signer_ev,
                                    &runner_id,
                                    &cert_fp,
                                    &run_id,
                                    &step_id,
                                    attempt,
                                    NodeEvent::Ready,
                                    None,
                                    None,
                                    None,
                                )
                                .await;
                            }
                            StepExecutionEvent::Milestone(name) => {
                                let _ = send_event(
                                    &client_ev,
                                    &server_url,
                                    &signer_ev,
                                    &runner_id,
                                    &cert_fp,
                                    &run_id,
                                    &step_id,
                                    attempt,
                                    NodeEvent::MilestoneReached { name },
                                    None,
                                    None,
                                    None,
                                )
                                .await;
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
                                if !pending_logs.is_empty() {
                                    let batch = RunnerLogBatch {
                                        runner_id: runner_id.clone(),
                                        run_id: run_id.clone(),
                                        step_id: step_id.clone(),
                                        frames: std::mem::take(&mut pending_logs),
                                    };
                                    let _ = client_ev
                                        .post(format!("{server_url}/v1/broker/logs"))
                                        .json(&batch)
                                        .send()
                                        .await;
                                }
                                if interrupted_ev.load(Ordering::SeqCst) && !succeeded {
                                    // Server already preempted and re-queued this step on Spot notice.
                                    break;
                                }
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
                                let _ = send_event(
                                    &client_ev,
                                    &server_url,
                                    &signer_ev,
                                    &runner_id,
                                    &cert_fp,
                                    &run_id,
                                    &step_id,
                                    attempt,
                                    node_ev,
                                    Some(manifest),
                                    gpu_binding,
                                    emitted_subgraph.take(),
                                )
                                .await;
                                break;
                            }
                        }
                    }

                    active_counter.fetch_sub(1, Ordering::Relaxed);
                    stop_map_cleanup
                        .lock()
                        .await
                        .remove(&(run_id, step_id, attempt));
                });

                tokio::spawn(async move {
                    let _ = execute_step(ctx, assignment, stop_rx, ev_tx).await;
                });
            }
        }

        write_watchdog_state(
            state_dir,
            started_epoch,
            last_contact_epoch.load(Ordering::Relaxed),
            last_busy_epoch.load(Ordering::Relaxed),
            active_steps.load(Ordering::Relaxed),
        );

        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_watchdog_state(
    state_dir: &Path,
    started_epoch: u64,
    last_server_contact_epoch: u64,
    last_busy_epoch: u64,
    active_steps: u32,
) {
    let body = serde_json::json!({
        "started_epoch": started_epoch,
        "last_server_contact_epoch": last_server_contact_epoch,
        "last_busy_epoch": last_busy_epoch,
        "active_steps": active_steps,
    });
    let tmp = state_dir.join("watchdog-state.json.tmp");
    let dest = state_dir.join("watchdog-state.json");
    if std::fs::write(&tmp, body.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, &dest);
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_event(
    client: &reqwest::Client,
    server_url: &str,
    signer: &LedgerSigner,
    runner_id: &str,
    cert_fp: &str,
    run_id: &str,
    step_id: &str,
    attempt: u32,
    event: NodeEvent,
    manifest: Option<rci_core::ledger::StepManifest>,
    gpu_binding: Option<rci_core::gpu::GpuBinding>,
    emitted_subgraph_toml: Option<String>,
) -> Result<()> {
    let payload_sig = signer.sign_bytes(format!("{run_id}:{step_id}:{attempt}:{event:?}").as_bytes());
    let report = RunnerStepEventReport {
        runner_id: runner_id.to_string(),
        cert_fingerprint: cert_fp.to_string(),
        run_id: run_id.to_string(),
        step_id: step_id.to_string(),
        attempt,
        event,
        manifest,
        gpu_binding,
        emitted_subgraph_toml,
        signature: payload_sig,
    };
    let _ = client
        .post(format!("{server_url}/v1/broker/events"))
        .json(&report)
        .send()
        .await?;
    Ok(())
}

fn save_config(dir: &Path, cfg: &RunnerConfig) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join("config.json"), serde_json::to_string_pretty(cfg)?)?;
    Ok(())
}

fn load_or_bootstrap_config(dir: &Path, server_override: Option<&str>) -> Result<RunnerConfig> {
    let cfg_path = dir.join("config.json");
    if cfg_path.exists() {
        let mut cfg: RunnerConfig = serde_json::from_str(&std::fs::read_to_string(cfg_path)?)?;
        if let Some(s) = server_override {
            cfg.server_url = s.trim_end_matches('/').to_string();
        }
        return Ok(cfg);
    }
    let server_url = server_override
        .unwrap_or("http://127.0.0.1:8443")
        .trim_end_matches('/')
        .to_string();
    let target = TargetTuple::host();
    let runner_id = new_runner_id(&target.os, &target.arch, &get_hostname());
    let signer = LedgerSigner::generate();
    let cfg = RunnerConfig {
        server_url,
        runner_id,
        cert_fingerprint: "dev:unassigned".to_string(),
        signing_key_hex: hex::encode(signer.to_bytes()),
        server_ledger_pubkey: String::new(),
        labels: BTreeMap::new(),
    };
    save_config(dir, &cfg)?;
    Ok(cfg)
}

fn get_hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
        .unwrap_or_else(|_| "node01".to_string())
}
