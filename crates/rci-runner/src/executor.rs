use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use rci_core::cas::LocalCas;
use rci_core::gpu::{GpuBinding, GpuDevice};
use rci_core::ledger::{
    EnvVarProvenance, LedgerSigner, ResourceUsage, StepManifest, compute_env_manifest_digest,
};
use rci_core::now_ns;
use rci_core::pipeline::{ReadinessSpec, StepKind, sha256_hex};
use rci_proto::DispatchedStepAssignment;
use rci_proto::logs::{LogFrame, LogStream, MerkleLogBuilder};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::notify::{NotifyListener, NotifySignal, wait_for_readiness_probe};
use crate::scrubber::{SecretScrubber, lock_secret_memory, unlock_secret_memory};
use crate::supervision::{SupervisedProcess, prepare_ephemeral_workspace};

#[derive(Debug, Clone)]
pub enum StepExecutionEvent {
    Started {
        manifest: StepManifest,
    },
    LogFrame(LogFrame),
    Ready,
    Milestone(String),
    SubgraphEmitted {
        toml: String,
    },
    Finished {
        exit_code: Option<i32>,
        succeeded: bool,
        reason: Option<String>,
        duration_ms: u64,
        manifest: StepManifest,
        gpu_binding: Option<GpuBinding>,
    },
}

pub struct StepExecContext {
    pub runner_id: String,
    pub cert_fingerprint: String,
    pub signer: LedgerSigner,
    pub base_workspace: Option<PathBuf>,
    pub work_root: PathBuf,
    pub cas: Option<LocalCas>,
    pub host_gpus: Vec<GpuDevice>,
}

/// Computes an isolated ephemeral workdir keyed by `(run_id, step_id, attempt)` so overlapping
/// attempts (e.g. after a false heartbeat reap) never collide on disk.
pub fn ephemeral_step_workdir(work_root: &Path, run_id: &str, step_id: &str, attempt: u32) -> PathBuf {
    let safe_step: String = step_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' })
        .collect();
    work_root.join(run_id).join(format!("{safe_step}-a{attempt}"))
}

/// Executes a single assigned step under OS-native process supervision with direct GPU binding,
/// edge secret scrubbing, Merkle log framing, readiness probes, and Ed25519 attestation signing.
pub async fn execute_step(
    ctx: Arc<StepExecContext>,
    mut assignment: DispatchedStepAssignment,
    mut stop_rx: oneshot::Receiver<String>,
    event_tx: mpsc::UnboundedSender<StepExecutionEvent>,
) -> Result<()> {
    let start = Instant::now();
    let step_id = assignment.step_id.clone();
    let run_id = assignment.run_id.clone();
    let attempt = assignment.attempt;

    // 1. Lock leased secrets in RAM and initialize runner-edge Aho-Corasick scrubber
    lock_secret_memory(&assignment.secrets);
    let scrubber = Arc::new(SecretScrubber::from_secrets(&assignment.secrets));
    let log_builder = Arc::new(Mutex::new(MerkleLogBuilder::new()));

    let emit_log = |stream: LogStream,
                    text: String,
                    scrubber: &SecretScrubber,
                    lb: &Arc<Mutex<MerkleLogBuilder>>,
                    tx: &mpsc::UnboundedSender<StepExecutionEvent>| {
        let scrubbed = scrubber.scrub(&text);
        let lb = lb.clone();
        let tx = tx.clone();
        async move {
            let frame = lb.lock().await.push(stream, scrubbed, now_ns());
            let _ = tx.send(StepExecutionEvent::LogFrame(frame));
        }
    };

    // 2. Prepare ephemeral workspace (CoW / clean copy), isolated per attempt
    let step_workdir = match &assignment.spec.workdir {
        Some(w) => PathBuf::from(w),
        None => ephemeral_step_workdir(&ctx.work_root, &run_id, &step_id, attempt),
    };
    let workspace_method = if assignment.spec.workdir.is_some() {
        "explicit-workdir".to_string()
    } else {
        prepare_ephemeral_workspace(ctx.base_workspace.as_deref(), &step_workdir)
            .unwrap_or_else(|_| "empty-dir".to_string())
    };

    // 3. Resolve GPU binding if GPU devices were leased
    let mut gpu_binding = assignment.gpu_device_ids.first().and_then(|dev_id| {
        ctx.host_gpus
            .iter()
            .find(|g| &g.device_id == dev_id)
            .map(|dev| GpuBinding::from_device(dev, assignment.spec.resources.gpu_exclusive))
    });

    // 4. Handle explicit `sys.checkout` system step
    if assignment.spec.kind == StepKind::System && step_id == "sys.checkout" {
        let manifest = execute_sys_checkout(
            &ctx,
            &assignment,
            &step_workdir,
            &workspace_method,
            &log_builder,
            &event_tx,
        )
        .await?;
        let duration_ms = start.elapsed().as_millis() as u64;
        let _ = event_tx.send(StepExecutionEvent::Finished {
            exit_code: Some(0),
            succeeded: true,
            reason: None,
            duration_ms,
            manifest,
            gpu_binding: None,
        });
        unlock_secret_memory(&assignment.secrets);
        return Ok(());
    }

    // 5. Bind per-step-attempt `rci-notify` IPC socket & dynamic subgraph output path
    let mut notify_listener = NotifyListener::bind(&run_id, &format!("{step_id}-a{attempt}")).await?;
    let subgraph_out_path = step_workdir.join(".rci_emitted_subgraph.toml");
    let _ = std::fs::remove_file(&subgraph_out_path);

    // 6. Resolve exact argv (no hidden shell wrappers!)
    let (resolved_argv, resolved_shell, script_sha256) =
        resolve_invocation(&assignment, &step_workdir)?;

    // 7. Build full environment & provenance manifest (never plaintext for secrets)
    let mut proc_env: BTreeMap<String, String> = BTreeMap::new();
    let mut provenance: Vec<EnvVarProvenance> = Vec::new();

    for (k, v) in &assignment.pipeline_env {
        proc_env.insert(k.clone(), v.clone());
        provenance.push(EnvVarProvenance {
            key: k.clone(),
            origin: "pipeline.toml".to_string(),
            is_secret: false,
            value: Some(v.clone()),
            hmac_commitment: None,
        });
    }
    for (k, v) in &assignment.spec.env {
        proc_env.insert(k.clone(), v.clone());
        provenance.push(EnvVarProvenance {
            key: k.clone(),
            origin: "step.env".to_string(),
            is_secret: false,
            value: Some(v.clone()),
            hmac_commitment: None,
        });
    }

    // Runner runtime env vars
    let runner_defaults = [
        ("RCI_RUN_ID", run_id.clone()),
        ("RCI_STEP_ID", step_id.clone()),
        ("RCI_ATTEMPT", attempt.to_string()),
        ("RCI_NOTIFY_SOCKET", notify_listener.socket_addr.clone()),
        (
            "RCI_SUBGRAPH_OUT",
            subgraph_out_path.to_string_lossy().to_string(),
        ),
    ];
    for (k, v) in runner_defaults {
        proc_env.insert(k.to_string(), v.clone());
        provenance.push(EnvVarProvenance {
            key: k.to_string(),
            origin: "runner.default".to_string(),
            is_secret: false,
            value: Some(v),
            hmac_commitment: None,
        });
    }

    if let Some(binding) = &gpu_binding {
        for (k, v) in &binding.env_vars {
            proc_env.insert(k.clone(), v.clone());
            provenance.push(EnvVarProvenance {
                key: k.clone(),
                origin: "sys.gpu.bind".to_string(),
                is_secret: false,
                value: Some(v.clone()),
                hmac_commitment: None,
            });
        }
    }

    let mut secret_commitments = Vec::new();
    for secret in &assignment.secrets {
        proc_env.insert(secret.name.clone(), secret.value.clone());
        provenance.push(EnvVarProvenance {
            key: secret.name.clone(),
            origin: format!("vault:{}@v{}", secret.name, secret.version),
            is_secret: true,
            value: None,
            hmac_commitment: Some(secret.hmac_commitment.clone()),
        });
        secret_commitments.push(secret.commitment());
    }

    let env_manifest_digest = compute_env_manifest_digest(&provenance);
    let mut manifest = StepManifest {
        run_id: run_id.clone(),
        step_id: step_id.clone(),
        attempt,
        kind: format!("{:?}", assignment.spec.kind).to_ascii_lowercase(),
        argv: resolved_argv.clone(),
        shell: resolved_shell,
        script_sha256,
        workdir: step_workdir.to_string_lossy().to_string(),
        workspace_method: Some(workspace_method),
        workspace_snapshot_hash: None,
        env_provenance: provenance,
        env_manifest_digest,
        secret_leases: secret_commitments,
        gpu_binding: gpu_binding.clone(),
        runner_id: Some(ctx.runner_id.clone()),
        runner_cert_fingerprint: Some(ctx.cert_fingerprint.clone()),
        exit_code: None,
        duration_ms: None,
        log_merkle_root: None,
        resource_usage: None,
        attestation_signature: None,
    };

    let _ = event_tx.send(StepExecutionEvent::Started {
        manifest: manifest.clone(),
    });

    emit_log(
        LogStream::System,
        format!(
            "[sys.exec] argv={:?} workdir={} gpu={}",
            resolved_argv,
            step_workdir.display(),
            gpu_binding
                .as_ref()
                .map(|g| format!("{} ({})", g.model, g.device_id))
                .unwrap_or_else(|| "none".to_string())
        ),
        &scrubber,
        &log_builder,
        &event_tx,
    )
    .await;

    // 8. Spawn child process with OS-native supervision (setpgid / cgroups v2 / Job Objects)
    let mut cmd = tokio::process::Command::new(&resolved_argv[0]);
    cmd.args(&resolved_argv[1..])
        .current_dir(&step_workdir)
        .envs(&proc_env)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    SupervisedProcess::configure_command(&mut cmd);

    let spawn_res = cmd.spawn();
    let mut child = match spawn_res {
        Ok(c) => c,
        Err(e) => {
            let msg = format!("failed to spawn {:?}: {e}", resolved_argv);
            emit_log(LogStream::Stderr, msg.clone(), &scrubber, &log_builder, &event_tx).await;
            manifest.duration_ms = Some(start.elapsed().as_millis() as u64);
            manifest.log_merkle_root = Some(log_builder.lock().await.root());
            manifest.attestation_signature = Some(sign_manifest(&ctx.signer, &manifest));
            let _ = event_tx.send(StepExecutionEvent::Finished {
                exit_code: None,
                succeeded: false,
                reason: Some(msg),
                duration_ms: start.elapsed().as_millis() as u64,
                manifest,
                gpu_binding,
            });
            unlock_secret_memory(&assignment.secrets);
            return Ok(());
        }
    };

    let pid = child.id().unwrap_or(0);
    let supervised = SupervisedProcess::attach(pid, &run_id, &step_id, &assignment.spec.resources);

    // 9. Stream stdout and stderr through edge SecretScrubber -> MerkleLogBuilder
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let out_task = {
        let scrubber = scrubber.clone();
        let lb = log_builder.clone();
        let tx = event_tx.clone();
        tokio::spawn(async move {
            if let Some(out) = stdout {
                let mut lines = BufReader::new(out).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(m) = line.strip_prefix("::rci-milestone::") {
                        let name = m.trim();
                        if !name.is_empty() {
                            let _ = tx.send(StepExecutionEvent::Milestone(name.to_string()));
                        }
                    }
                    let scrubbed = scrubber.scrub(&line);
                    let frame = lb.lock().await.push(LogStream::Stdout, scrubbed, now_ns());
                    let _ = tx.send(StepExecutionEvent::LogFrame(frame));
                }
            }
        })
    };

    let err_task = {
        let scrubber = scrubber.clone();
        let lb = log_builder.clone();
        let tx = event_tx.clone();
        tokio::spawn(async move {
            if let Some(err) = stderr {
                let mut lines = BufReader::new(err).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let scrubbed = scrubber.scrub(&line);
                    let frame = lb.lock().await.push(LogStream::Stderr, scrubbed, now_ns());
                    let _ = tx.send(StepExecutionEvent::LogFrame(frame));
                }
            }
        })
    };

    // 10. Optional readiness probe task for service steps
    let probe_task = if let Some(readiness) = assignment.spec.readiness.clone() {
        if !matches!(readiness, ReadinessSpec::RciNotify { .. }) {
            let tx = event_tx.clone();
            Some(tokio::spawn(async move {
                if let Ok(true) = wait_for_readiness_probe(&readiness).await {
                    let _ = tx.send(StepExecutionEvent::Ready);
                }
            }))
        } else {
            None
        }
    } else if assignment.spec.kind == StepKind::Service {
        // Service without explicit probe becomes Ready shortly after process stays alive
        let tx = event_tx.clone();
        Some(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = tx.send(StepExecutionEvent::Ready);
        }))
    } else {
        None
    };

    // 11. Wait for process exit, rci-notify signals, stop signal (reverse-dep teardown), or timeout
    let timeout_dur = assignment
        .spec
        .timeout_ms
        .map(Duration::from_millis)
        .unwrap_or_else(|| Duration::from_secs(3600));
    let deadline = tokio::time::sleep(timeout_dur);
    tokio::pin!(deadline);

    let mut exit_code: Option<i32> = None;
    let succeeded: bool;
    let mut failure_reason: Option<String> = None;
    let mut stopped_cleanly = false;

    loop {
        tokio::select! {
            Some(sig) = notify_listener.rx.recv() => {
                match sig {
                    NotifySignal::Ready => {
                        let _ = event_tx.send(StepExecutionEvent::Ready);
                    }
                    NotifySignal::Milestone(m) => {
                        let _ = event_tx.send(StepExecutionEvent::Milestone(m));
                    }
                }
            }
            stop_msg = &mut stop_rx => {
                let reason = stop_msg.unwrap_or_else(|_| "teardown".to_string());
                emit_log(
                    LogStream::System,
                    format!("[sys.teardown] graceful stop requested: {reason}"),
                    &scrubber,
                    &log_builder,
                    &event_tx,
                ).await;
                supervised.terminate_gracefully(&mut child, Duration::from_secs(3)).await;
                if assignment.spec.kind == StepKind::Service {
                    succeeded = true;
                    exit_code = Some(0);
                    stopped_cleanly = true;
                } else {
                    succeeded = false;
                    failure_reason = Some(format!("cancelled: {reason}"));
                }
                break;
            }
            _ = &mut deadline => {
                emit_log(
                    LogStream::System,
                    format!("[sys.timeout] step exceeded {}ms; terminating process group", timeout_dur.as_millis()),
                    &scrubber,
                    &log_builder,
                    &event_tx,
                ).await;
                supervised.terminate_gracefully(&mut child, Duration::from_secs(2)).await;
                succeeded = false;
                failure_reason = Some(format!("timeout after {}ms", timeout_dur.as_millis()));
                break;
            }
            status_res = child.wait() => {
                match status_res {
                    Ok(status) => {
                        exit_code = status.code();
                        succeeded = status.success();
                        if !succeeded {
                            failure_reason = Some(format!("exited with status {status}"));
                        }
                    }
                    Err(e) => {
                        succeeded = false;
                        failure_reason = Some(format!("wait error: {e}"));
                    }
                }
                break;
            }
        }
    }

    if let Some(t) = probe_task {
        t.abort();
    }
    let _ = out_task.await;
    let _ = err_task.await;

    // 12. Check for dynamic subgraph emission (`capabilities = ["emit-subgraph"]`)
    if succeeded
        && assignment
            .spec
            .capabilities
            .iter()
            .any(|c| c == "emit-subgraph")
        && subgraph_out_path.exists()
    {
        if let Ok(toml) = std::fs::read_to_string(&subgraph_out_path) {
            if !toml.trim().is_empty() {
                let _ = event_tx.send(StepExecutionEvent::SubgraphEmitted { toml });
            }
        }
    }

    // 13. Capture resource usage, post-step GPU telemetry, Merkle log root, and Ed25519 signature
    let usage: ResourceUsage = supervised.read_resource_usage();
    supervised.cleanup_cgroup();

    if let Some(binding) = gpu_binding.as_mut() {
        let fresh_gpus = crate::gpu_probe::discover_gpus();
        if let Some(dev) = fresh_gpus.iter().find(|g| g.device_id == binding.device_id) {
            let used = dev.vram_total_bytes.saturating_sub(dev.vram_free_bytes);
            binding.vram_after_bytes = Some(used);
            binding.peak_vram_bytes = Some(used.max(binding.vram_before_bytes.unwrap_or(0)));
        }
    }

    let duration_ms = start.elapsed().as_millis() as u64;
    manifest.exit_code = exit_code;
    manifest.duration_ms = Some(duration_ms);
    manifest.log_merkle_root = Some(log_builder.lock().await.root());
    manifest.resource_usage = Some(usage);
    manifest.gpu_binding = gpu_binding.clone();
    manifest.attestation_signature = Some(sign_manifest(&ctx.signer, &manifest));

    if stopped_cleanly {
        emit_log(
            LogStream::System,
            "[sys.teardown] service exited cleanly; resources released".to_string(),
            &scrubber,
            &log_builder,
            &event_tx,
        )
        .await;
    }

    // 14. Zeroize leased secrets & unlock RAM
    unlock_secret_memory(&assignment.secrets);
    assignment.secrets.clear();

    let _ = event_tx.send(StepExecutionEvent::Finished {
        exit_code,
        succeeded,
        reason: failure_reason,
        duration_ms,
        manifest,
        gpu_binding,
    });

    Ok(())
}

async fn execute_sys_checkout(
    ctx: &StepExecContext,
    assignment: &DispatchedStepAssignment,
    step_workdir: &Path,
    workspace_method: &str,
    log_builder: &Arc<Mutex<MerkleLogBuilder>>,
    event_tx: &mpsc::UnboundedSender<StepExecutionEvent>,
) -> Result<StepManifest> {
    let git_dir = ctx.base_workspace.as_deref().unwrap_or(step_workdir);
    let git_sha = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(git_dir)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "untracked-workspace".to_string());
    let git_ref = std::process::Command::new("git")
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .current_dir(git_dir)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "HEAD".to_string());

    let snapshot_hash = ctx
        .cas
        .as_ref()
        .and_then(|cas| cas.snapshot_directory(git_dir).ok());

    let msg = format!(
        "[sys.checkout] ref={git_ref} sha={git_sha} workspace_method={workspace_method} tree_digest={}",
        snapshot_hash.as_deref().unwrap_or("none")
    );
    let frame = log_builder
        .lock()
        .await
        .push(LogStream::System, msg, now_ns());
    let _ = event_tx.send(StepExecutionEvent::LogFrame(frame));

    let provenance = vec![
        EnvVarProvenance {
            key: "RCI_GIT_REF".to_string(),
            origin: "sys.checkout".to_string(),
            is_secret: false,
            value: Some(git_ref),
            hmac_commitment: None,
        },
        EnvVarProvenance {
            key: "RCI_GIT_SHA".to_string(),
            origin: "sys.checkout".to_string(),
            is_secret: false,
            value: Some(git_sha),
            hmac_commitment: None,
        },
    ];
    let env_manifest_digest = compute_env_manifest_digest(&provenance);
    let mut manifest = StepManifest {
        run_id: assignment.run_id.clone(),
        step_id: assignment.step_id.clone(),
        attempt: assignment.attempt,
        kind: "system".to_string(),
        argv: vec!["sys.checkout".to_string()],
        shell: None,
        script_sha256: None,
        workdir: step_workdir.to_string_lossy().to_string(),
        workspace_method: Some(workspace_method.to_string()),
        workspace_snapshot_hash: snapshot_hash,
        env_provenance: provenance,
        env_manifest_digest,
        secret_leases: vec![],
        gpu_binding: None,
        runner_id: Some(ctx.runner_id.clone()),
        runner_cert_fingerprint: Some(ctx.cert_fingerprint.clone()),
        exit_code: Some(0),
        duration_ms: Some(1),
        log_merkle_root: Some(log_builder.lock().await.root()),
        resource_usage: Some(ResourceUsage::default()),
        attestation_signature: None,
    };
    manifest.attestation_signature = Some(sign_manifest(&ctx.signer, &manifest));
    let _ = event_tx.send(StepExecutionEvent::Started {
        manifest: manifest.clone(),
    });
    Ok(manifest)
}

fn resolve_invocation(
    assignment: &DispatchedStepAssignment,
    step_workdir: &Path,
) -> Result<(Vec<String>, Option<Vec<String>>, Option<String>)> {
    if let Some(script) = &assignment.spec.script {
        let shell = assignment
            .spec
            .shell
            .clone()
            .ok_or_else(|| anyhow::anyhow!("script step missing explicit shell"))?;
        let digest = format!("sha256:{}", sha256_hex(script.as_bytes()));
        let mut argv = shell.clone();
        argv.push(script.clone());
        let _ = step_workdir;
        Ok((argv, Some(shell), Some(digest)))
    } else {
        if assignment.spec.exec.is_empty() {
            anyhow::bail!("step `{}` has empty exec argv", assignment.step_id);
        }
        Ok((assignment.spec.exec.clone(), None, None))
    }
}

fn sign_manifest(signer: &LedgerSigner, manifest: &StepManifest) -> String {
    let bytes = serde_json::to_vec(manifest).unwrap_or_default();
    signer.sign_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_step_workdir_isolates_attempts() {
        let root = Path::new("/var/tmp/rci-work");
        let a1 = ephemeral_step_workdir(root, "run_1", "build:rust", 1);
        let a2 = ephemeral_step_workdir(root, "run_1", "build:rust", 2);
        assert_ne!(a1, a2);
        assert!(a1.ends_with("run_1/build_rust-a1"));
        assert!(a2.ends_with("run_1/build_rust-a2"));
    }
}
