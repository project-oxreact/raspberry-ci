use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use futures::StreamExt;
use rci_core::diff::{RunDiff, diff_runs};
use rci_core::frontier::{FrontierSnapshot, StepTrace};
use rci_core::ledger::{AuditEvent, verify_audit_chain, verify_intoto_jsonl};
use rci_core::storage::{AuditQuery, SqliteStore};
use rci_core::vault::SecretMetadata;
use rci_proto::logs::{LogFrame, verify_log_frames};
use rci_proto::{
    CreateRunRequest, CreateRunResponse, FleetActionRequest, RotateMasterKeyRequest,
    SetSecretRequest,
};
use rci_runner::local::run_pipeline_locally;

#[derive(Parser)]
#[command(name = "rci", about = "Raspberry CI — Glass-Box Dynamic Frontier Operator CLI")]
struct Cli {
    /// Control plane base URL (e.g. http://127.0.0.1:8443)
    #[arg(long, env = "RCI_SERVER", default_value = "http://127.0.0.1:8443")]
    server: String,

    /// Operate against local `.rci-local` SQLite database instead of remote server
    #[arg(long, global = true)]
    local: bool,

    /// Local state directory used with `--local`
    #[arg(long, global = true, default_value = ".rci-local")]
    local_dir: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Execute a pipeline.toml remotely on rci-server or locally (`--local`).
    Run {
        pipeline: PathBuf,
        #[arg(long)]
        watch: bool,
        #[arg(long = "var", value_parser = parse_key_val)]
        vars: Vec<(String, String)>,
    },
    /// Inspect compiled DAG & live Dynamic Frontier state.
    Frontier {
        run_id: String,
        #[arg(long)]
        watch: bool,
        #[arg(long)]
        json: bool,
    },
    /// X-Ray a step's full manifest, env provenance, vault lease commitments & GPU binding.
    Inspect {
        /// Format: <run-id>:<step>
        target: String,
    },
    /// Stream structured, Merkle-framed step logs and verify Merkle chain integrity.
    Logs {
        /// Format: <run-id>:<step>
        target: String,
        #[arg(long)]
        structured: bool,
    },
    /// Query & export the immutable SHA-256 chained audit ledger.
    Audit {
        run_id: String,
        #[arg(long, default_value = "table")]
        format: String,
        #[arg(long)]
        actor: Option<String>,
        #[arg(long = "type")]
        event_type: Option<String>,
        #[arg(long)]
        step: Option<String>,
    },
    /// Verify a run's SHA-256 hash chain and Ed25519 signatures offline.
    Verify {
        run_id: Option<String>,
        #[arg(long)]
        bundle: Option<PathBuf>,
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// Explain why a step waited (dependencies, degraded soft deps, or GPU slot leases).
    Trace {
        /// Format: <run-id>:<step>
        target: String,
    },
    /// Diff two runs (argv, env provenance, secret HMAC drift, GPU driver drift, durations).
    Diff {
        run_a: String,
        run_b: String,
        #[arg(long)]
        json: bool,
    },
    /// Manage built-in XChaCha20-Poly1305 encrypted secrets.
    Secret {
        #[command(subcommand)]
        action: SecretCommands,
    },
    /// Inspect and control the 6-target GPU runner fleet.
    Fleet {
        #[command(subcommand)]
        action: FleetCommands,
    },
    /// Replay a recorded run's exact pipeline.toml locally.
    Replay {
        run_id: String,
    },
    /// Self-hosted server administration (online SQLite WAL backup).
    Admin {
        #[command(subcommand)]
        action: AdminCommands,
    },
}

#[derive(Subcommand)]
enum SecretCommands {
    Set {
        name: String,
        value: String,
        #[arg(long, default_value = "default")]
        scope: String,
        #[arg(long = "allow-step")]
        allow_steps: Vec<String>,
    },
    List,
    Rotate {
        name: Option<String>,
        value: Option<String>,
        #[arg(long)]
        master_key: bool,
    },
    Delete {
        name: String,
        #[arg(long, default_value = "default")]
        scope: String,
    },
    Audit,
}

#[derive(Subcommand)]
enum FleetCommands {
    List,
    Cordon {
        runner_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    Drain {
        runner_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    Uncordon {
        runner_id: String,
    },
}

#[derive(Subcommand)]
enum AdminCommands {
    Backup,
}

fn parse_key_val(s: &str) -> std::result::Result<(String, String), String> {
    s.split_once('=')
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .ok_or_else(|| format!("expected KEY=VALUE, got `{s}`"))
}

fn split_run_step(target: &str) -> Result<(&str, &str)> {
    target
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("expected `<run-id>:<step-id>`, got `{target}`"))
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let client = reqwest::Client::new();
    let base = cli.server.trim_end_matches('/');

    match cli.command {
        Commands::Run {
            pipeline,
            watch,
            vars,
        } => {
            let vars_map: BTreeMap<String, String> = vars.into_iter().collect();
            if cli.local {
                let res = run_pipeline_locally(&pipeline, &cli.local_dir, vars_map, true).await?;
                println!(
                    "\nRun {} finished: status={} (local ledger: {}, pubkey: {})",
                    res.run_id,
                    res.status,
                    res.data_dir.join("rci.db").display(),
                    res.ledger_pubkey_hex
                );
                if res.status != "succeeded" {
                    std::process::exit(1);
                }
            } else {
                let raw = std::fs::read_to_string(&pipeline)
                    .with_context(|| format!("failed to read {}", pipeline.display()))?;
                let resp = client
                    .post(format!("{base}/v1/runs"))
                    .json(&CreateRunRequest {
                        pipeline_toml: raw,
                        trigger_source: Some("cli".to_string()),
                        git_ref: None,
                        git_sha: None,
                        vars: vars_map,
                    })
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    bail!("create run failed: {}", resp.text().await?);
                }
                let created: CreateRunResponse = resp.json().await?;
                println!(
                    "Created run {} (pipeline={}, digest={}, status={})",
                    created.run_id, created.pipeline_name, created.pipeline_digest, created.status
                );
                if watch {
                    watch_frontier_sse(&client, base, &created.run_id, false).await?;
                }
            }
        }

        Commands::Frontier {
            run_id,
            watch,
            json,
        } => {
            if cli.local {
                let store = SqliteStore::open(cli.local_dir.join("rci.db"))?;
                let snap = store.get_run_snapshot(&run_id)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&snap)?);
                } else {
                    print_frontier_table(&snap);
                }
            } else if watch {
                watch_frontier_sse(&client, base, &run_id, json).await?;
            } else {
                let snap: FrontierSnapshot = client
                    .get(format!("{base}/v1/runs/{run_id}/frontier"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&snap)?);
                } else {
                    print_frontier_table(&snap);
                }
            }
        }

        Commands::Inspect { target } => {
            let (run_id, step_id) = split_run_step(&target)?;
            if cli.local {
                let store = SqliteStore::open(cli.local_dir.join("rci.db"))?;
                let manifest = store.get_latest_step_manifest(run_id, step_id)?;
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            } else {
                let val: serde_json::Value = client
                    .get(format!("{base}/v1/runs/{run_id}/steps/{step_id}/manifest"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
        }

        Commands::Logs { target, structured } => {
            let (run_id, step_id) = split_run_step(&target)?;
            let ndjson = if cli.local {
                let store = SqliteStore::open(cli.local_dir.join("rci.db"))?;
                store.list_log_frames(run_id, step_id)?.join("\n")
            } else {
                client
                    .get(format!("{base}/v1/runs/{run_id}/steps/{step_id}/logs"))
                    .send()
                    .await?
                    .error_for_status()?
                    .text()
                    .await?
            };

            let mut frames = Vec::new();
            for line in ndjson.lines().filter(|l| !l.trim().is_empty()) {
                if structured {
                    println!("{line}");
                }
                if let Ok(f) = serde_json::from_str::<LogFrame>(line) {
                    if !structured {
                        println!("[{:04} {:?}] {}", f.seq, f.stream, f.text);
                    }
                    frames.push(f);
                }
            }
            if !frames.is_empty() {
                let ok = verify_log_frames(&frames);
                eprintln!(
                    "--- merkle log verification: {} ({} frames, root={}) ---",
                    if ok { "VALID" } else { "TAMPERED" },
                    frames.len(),
                    frames.last().unwrap().running_merkle_root
                );
                if !ok {
                    std::process::exit(2);
                }
            }
        }

        Commands::Audit {
            run_id,
            format,
            actor,
            event_type,
            step,
        } => {
            let events: Vec<AuditEvent> = if cli.local {
                let store = SqliteStore::open(cli.local_dir.join("rci.db"))?;
                store.query_audit_events(&AuditQuery {
                    run_id: if run_id == "all" { None } else { Some(run_id) },
                    actor_id: actor,
                    event_type,
                    step_id: step,
                })?
            } else {
                let mut url = format!("{base}/v1/runs/{run_id}/audit?");
                if let Some(a) = &actor {
                    url.push_str(&format!("actor={a}&"));
                }
                if let Some(t) = &event_type {
                    url.push_str(&format!("type={t}&"));
                }
                if let Some(s) = &step {
                    url.push_str(&format!("step={s}&"));
                }
                client
                    .get(url)
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?
            };

            if format == "jsonl" {
                for ev in events {
                    println!("{}", serde_json::to_string(&ev)?);
                }
            } else {
                println!(
                    "{:<5} {:<24} {:<18} {:<24} {:<18}",
                    "SEQ", "EVENT_TYPE", "ACTOR", "STEP", "EVENT_HASH"
                );
                for ev in events {
                    println!(
                        "{:<5} {:<24} {:<18} {:<24} {}",
                        ev.seq,
                        ev.event_type,
                        ev.actor.id,
                        ev.step_id.as_deref().unwrap_or("-"),
                        &ev.event_hash[..ev.event_hash.len().min(23)]
                    );
                }
            }
        }

        Commands::Verify {
            run_id,
            bundle,
            pubkey,
        } => {
            if let Some(bundle_path) = bundle {
                let content = std::fs::read_to_string(&bundle_path)?;
                let report = verify_intoto_jsonl(&content, pubkey.as_deref())?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                if !report.valid {
                    std::process::exit(2);
                }
            } else {
                let run_id =
                    run_id.ok_or_else(|| anyhow::anyhow!("provide either <run-id> or --bundle"))?;
                let report = if cli.local {
                    let store = SqliteStore::open(cli.local_dir.join("rci.db"))?;
                    let events = store.query_audit_events(&AuditQuery {
                        run_id: Some(run_id),
                        actor_id: None,
                        event_type: None,
                        step_id: None,
                    })?;
                    verify_audit_chain(&events, pubkey.as_deref())
                } else {
                    let bundle_text = client
                        .get(format!("{base}/v1/runs/{run_id}/bundle.intoto.jsonl"))
                        .send()
                        .await?
                        .error_for_status()?
                        .text()
                        .await?;
                    verify_intoto_jsonl(&bundle_text, pubkey.as_deref())?
                };
                println!("{}", serde_json::to_string_pretty(&report)?);
                if !report.valid {
                    std::process::exit(2);
                }
            }
        }

        Commands::Trace { target } => {
            let (run_id, step_id) = split_run_step(&target)?;
            let trace: StepTrace = if cli.local {
                let store = SqliteStore::open(cli.local_dir.join("rci.db"))?;
                let snap = store.get_run_snapshot(run_id)?;
                let node = snap
                    .nodes
                    .get(step_id)
                    .ok_or_else(|| anyhow::anyhow!("step `{step_id}` not found"))?;
                let blocking_edges = snap
                    .edges
                    .iter()
                    .filter(|e| e.to == step_id && !e.already_relaxed)
                    .cloned()
                    .collect();
                StepTrace {
                    run_id: run_id.to_string(),
                    step_id: node.id.clone(),
                    state: node.state,
                    display_status: node.display_status(),
                    unresolved_count: node.unresolved_count,
                    blocking_edges,
                    waiting_reason: node.waiting_reason.clone(),
                    degraded_deps: node.degraded_deps.clone(),
                    critical_path_weight: node.critical_path_weight,
                    assigned_runner: node.assigned_runner.clone(),
                    assigned_gpus: node.assigned_gpus.clone(),
                    trace: node.trace.clone(),
                }
            } else {
                client
                    .get(format!("{base}/v1/runs/{run_id}/steps/{step_id}/trace"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?
            };
            println!("{}", serde_json::to_string_pretty(&trace)?);
        }

        Commands::Diff { run_a, run_b, json } => {
            let diff: RunDiff = if cli.local {
                let store = SqliteStore::open(cli.local_dir.join("rci.db"))?;
                let sa = store.get_run_snapshot(&run_a)?;
                let sb = store.get_run_snapshot(&run_b)?;
                let ma = store.list_run_manifests(&run_a)?;
                let mb = store.list_run_manifests(&run_b)?;
                diff_runs(&sa, &ma, &sb, &mb)
            } else {
                client
                    .get(format!("{base}/v1/diff?a={run_a}&b={run_b}"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&diff)?);
            } else {
                println!("DIFF {} ({}) -> {} ({})", diff.run_a, diff.status_a, diff.run_b, diff.status_b);
                if !diff.added_steps.is_empty() {
                    println!("  + added steps: {:?}", diff.added_steps);
                }
                if !diff.removed_steps.is_empty() {
                    println!("  - removed steps: {:?}", diff.removed_steps);
                }
                for sd in &diff.step_diffs {
                    println!(
                        "  step {:<24} status={:?}->{:?} argv_changed={} env_drifts={} gpu_drift={}",
                        sd.step_id,
                        sd.status_a,
                        sd.status_b,
                        sd.argv_changed,
                        sd.env_drifts.len(),
                        sd.gpu_drift.is_some()
                    );
                    if let Some(gd) = &sd.gpu_drift {
                        println!(
                            "      GPU DRIFT: model {:?}->{:?} driver {:?}->{:?}",
                            gd.model_before, gd.model_after, gd.driver_before, gd.driver_after
                        );
                    }
                }
            }
        }

        Commands::Secret { action } => match action {
            SecretCommands::Set {
                name,
                value,
                scope,
                allow_steps,
            } => {
                let meta: SecretMetadata = client
                    .post(format!("{base}/v1/vault/secrets/{name}"))
                    .json(&SetSecretRequest {
                        value,
                        scope,
                        allowed_steps: allow_steps,
                        actor: Some("cli".to_string()),
                    })
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!(
                    "Stored secret {}/{}@v{} (commitment: {})",
                    meta.scope, meta.name, meta.version, meta.hmac_commitment
                );
            }
            SecretCommands::List => {
                let list: Vec<SecretMetadata> = client
                    .get(format!("{base}/v1/vault/secrets"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!(
                    "{:<12} {:<26} {:<6} {:<24} {}",
                    "SCOPE", "NAME", "VER", "ALLOWED_STEPS", "HMAC_COMMITMENT"
                );
                for s in list {
                    let steps = if s.allowed_steps.is_empty() {
                        "*".to_string()
                    } else {
                        s.allowed_steps.join(",")
                    };
                    println!(
                        "{:<12} {:<26} v{:<5} {:<24} {}",
                        s.scope,
                        s.name,
                        s.version,
                        steps,
                        &s.hmac_commitment[..s.hmac_commitment.len().min(28)]
                    );
                }
            }
            SecretCommands::Rotate {
                name,
                value,
                master_key,
            } => {
                if master_key {
                    let v: serde_json::Value = client
                        .post(format!("{base}/v1/vault/rotate-master-key"))
                        .json(&RotateMasterKeyRequest {
                            new_passphrase: None,
                        })
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?;
                    println!("{}", serde_json::to_string_pretty(&v)?);
                } else {
                    let name = name.ok_or_else(|| anyhow::anyhow!("specify <name> <new-value> or --master-key"))?;
                    let value = value.ok_or_else(|| anyhow::anyhow!("specify <new-value>"))?;
                    let meta: SecretMetadata = client
                        .post(format!("{base}/v1/vault/secrets/{name}"))
                        .json(&SetSecretRequest {
                            value,
                            scope: "default".to_string(),
                            allowed_steps: vec![],
                            actor: Some("cli:rotate".to_string()),
                        })
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?;
                    println!("Rotated secret {} -> v{}", meta.name, meta.version);
                }
            }
            SecretCommands::Delete { name, scope } => {
                let v: serde_json::Value = client
                    .delete(format!("{base}/v1/vault/secrets/{name}?scope={scope}"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
            SecretCommands::Audit => {
                let events: Vec<AuditEvent> = client
                    .get(format!("{base}/v1/vault/audit"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!("{}", serde_json::to_string_pretty(&events)?);
            }
        },

        Commands::Fleet { action } => match action {
            FleetCommands::List => {
                let v: serde_json::Value = client
                    .get(format!("{base}/v1/fleet/runners"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
            FleetCommands::Cordon { runner_id, reason } => {
                let v: serde_json::Value = client
                    .post(format!("{base}/v1/fleet/runners/{runner_id}/cordon"))
                    .json(&FleetActionRequest {
                        reason,
                        actor: Some("cli".to_string()),
                    })
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
            FleetCommands::Drain { runner_id, reason } => {
                let v: serde_json::Value = client
                    .post(format!("{base}/v1/fleet/runners/{runner_id}/drain"))
                    .json(&FleetActionRequest {
                        reason,
                        actor: Some("cli".to_string()),
                    })
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
            FleetCommands::Uncordon { runner_id } => {
                let v: serde_json::Value = client
                    .post(format!("{base}/v1/fleet/runners/{runner_id}/uncordon"))
                    .json(&FleetActionRequest {
                        reason: Some("uncordon via cli".to_string()),
                        actor: Some("cli".to_string()),
                    })
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
        },

        Commands::Replay { run_id } => {
            let store = SqliteStore::open(cli.local_dir.join("rci.db"))?;
            let (_, toml, _) = store.get_run_toml(&run_id)?;
            let tmp = tempfile::NamedTempFile::new()?;
            std::fs::write(tmp.path(), &toml)?;
            let res = run_pipeline_locally(tmp.path(), &cli.local_dir, BTreeMap::new(), true).await?;
            println!("Replayed {run_id} as {} (status={})", res.run_id, res.status);
        }

        Commands::Admin { action } => match action {
            AdminCommands::Backup => {
                let v: serde_json::Value = client
                    .post(format!("{base}/v1/admin/backup"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
        },
    }

    Ok(())
}

fn print_frontier_table(snap: &FrontierSnapshot) {
    println!(
        "RUN {} | pipeline={} | status={} | active_frontier={:?}",
        snap.run_id, snap.pipeline_name, snap.status, snap.active_frontier
    );
    println!(
        "{:<24} {:<10} {:<38} {:<10} {:<18}",
        "STEP", "KIND", "STATE", "CP_MS", "RUNNER"
    );
    for (id, node) in &snap.nodes {
        let _ = id;
        println!(
            "{:<24} {:<10} {:<38} {:<10} {:<18}",
            node.id,
            format!("{:?}", node.spec.kind).to_ascii_lowercase(),
            node.display_status(),
            node.critical_path_weight,
            node.assigned_runner.as_deref().unwrap_or("-")
        );
    }
}

async fn watch_frontier_sse(
    client: &reqwest::Client,
    base: &str,
    run_id: &str,
    json_out: bool,
) -> Result<()> {
    let resp = client
        .get(format!("{base}/v1/runs/{run_id}/frontier?watch=true"))
        .header("Accept", "text/event-stream")
        .send()
        .await?
        .error_for_status()?;
    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        buf.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(pos) = buf.find('\n') {
            let line = buf[..pos].trim().to_string();
            buf.drain(..=pos);
            if let Some(data) = line.strip_prefix("data:") {
                if let Ok(snap) = serde_json::from_str::<FrontierSnapshot>(data.trim()) {
                    if json_out {
                        println!("{}", serde_json::to_string(&snap)?);
                    } else {
                        print_frontier_table(&snap);
                        println!("---");
                    }
                    if snap.is_finished {
                        return Ok(());
                    }
                }
            }
        }
    }
    Ok(())
}
