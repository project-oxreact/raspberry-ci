use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use rci_core::cas::CasStore;
use rci_core::diff::diff_runs;
use rci_core::gpu::RunnerStatus;
use rci_core::ledger::{Actor, ActorKind, export_intoto_jsonl};
use rci_core::now_ns;
use rci_core::pipeline::sha256_hex;
use rci_core::storage::AuditQuery;
use rci_core::vault::{MasterKey, SecretMetadata, VaultCrypto};
use rci_proto::webhooks::parse_webhook;
use rci_proto::{
    CreateRunRequest, CreateRunResponse, EmitSubgraphRequest, FleetActionRequest,
    RotateMasterKeyRequest, RunnerEnrollRequest, RunnerEnrollResponse, RunnerHeartbeatRequest,
    RunnerInterruptNotice, RunnerLogBatch, RunnerPollResponse, RunnerStepEventReport,
    ServerInfoResponse, SetSecretRequest,
};
use serde::Deserialize;
use tower_http::cors::CorsLayer;

use crate::state::{ServerState, mint_enrollment_token};

include!(concat!(env!("OUT_DIR"), "/embedded_ui.rs"));

pub fn build_router(state: Arc<ServerState>) -> Router {
    Router::new()
        // Info & Health
        .route("/v1/info", get(get_info))
        // Runs & Dynamic Frontier
        .route("/v1/runs", get(list_runs).post(create_run))
        .route("/v1/runs/{id}/frontier", get(get_frontier))
        .route("/v1/runs/{id}/steps/{step}/manifest", get(get_step_manifest))
        .route("/v1/runs/{id}/steps/{step}/logs", get(get_step_logs))
        .route("/v1/runs/{id}/steps/{step}/trace", get(get_step_trace))
        .route("/v1/runs/{id}/steps/{step}/subgraph", post(emit_subgraph))
        // Audit Ledger & SLSA .intoto.jsonl Bundle
        .route("/v1/runs/{id}/audit", get(get_run_audit))
        .route("/v1/runs/{id}/bundle.intoto.jsonl", get(get_intoto_bundle))
        // Run-to-Run Diff
        .route("/v1/diff", get(get_run_diff))
        // Built-in Encrypted Secret Vault
        .route("/v1/vault/secrets", get(list_secrets))
        .route(
            "/v1/vault/secrets/{name}",
            post(set_secret).delete(delete_secret),
        )
        .route("/v1/vault/rotate-master-key", post(rotate_master_key))
        .route("/v1/vault/audit", get(get_vault_audit))
        // 6-Target & GPU Fleet Console
        .route("/v1/fleet/runners", get(list_fleet))
        .route("/v1/fleet/tokens", post(create_enrollment_token))
        .route("/v1/fleet/runners/{id}", delete(remove_runner))
        .route("/v1/fleet/runners/{id}/cordon", post(cordon_runner))
        .route("/v1/fleet/runners/{id}/drain", post(drain_runner))
        .route("/v1/fleet/runners/{id}/uncordon", post(uncordon_runner))
        // Runner Broker (Enrollment, Heartbeat/Poll, Signed Events, Merkle Logs)
        .route("/v1/broker/enroll", post(broker_enroll))
        .route("/v1/broker/heartbeat", post(broker_heartbeat))
        .route("/v1/broker/events", post(broker_events))
        .route("/v1/broker/logs", post(broker_logs))
        .route("/v1/broker/interrupt", post(broker_interrupt))
        // Git Forge Webhooks
        .route("/v1/webhooks/{forge}", post(handle_webhook))
        // CAS & Admin Backup
        .route("/v1/cas/{digest}", get(get_cas_blob))
        .route("/v1/admin/backup", post(admin_backup))
        // Embedded Functional UI (Fallback for SPA routes)
        .route("/", get(serve_ui_index))
        .route("/{*path}", get(serve_ui_asset))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

fn err_response(status: StatusCode, msg: impl ToString) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": msg.to_string() })),
    )
        .into_response()
}

async fn get_info(State(state): State<Arc<ServerState>>) -> Response {
    let runs = state.store.list_runs(1000).unwrap_or_default();
    let runners = state.store.list_runners().unwrap_or_default();
    let secrets = state.store.list_secrets_metadata().unwrap_or_default();
    let runners_online = runners
        .iter()
        .filter(|r| r.status == RunnerStatus::Online)
        .count();
    let gpus_total = runners.iter().map(|r| r.gpus.len()).sum();

    Json(ServerInfoResponse {
        version: env!("CARGO_PKG_VERSION").to_string(),
        ledger_pubkey_hex: state.signer.pubkey_hex(),
        ca_fingerprint: state.ca.fingerprint(),
        runs_total: runs.len(),
        runners_online,
        gpus_total,
        secrets_count: secrets.len(),
    })
    .into_response()
}

#[derive(Deserialize)]
struct ListRunsQuery {
    limit: Option<usize>,
}

async fn list_runs(
    State(state): State<Arc<ServerState>>,
    Query(q): Query<ListRunsQuery>,
) -> Response {
    match state.store.list_runs(q.limit.unwrap_or(50)) {
        Ok(runs) => Json(runs).into_response(),
        Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn create_run(
    State(state): State<Arc<ServerState>>,
    Json(req): Json<CreateRunRequest>,
) -> Response {
    match state.create_run(
        &req.pipeline_toml,
        req.trigger_source.as_deref().unwrap_or("api"),
        req.git_ref.as_deref(),
        req.git_sha.as_deref(),
        req.vars,
    ) {
        Ok((run_id, pipeline_name, pipeline_digest, snap)) => (
            StatusCode::CREATED,
            Json(CreateRunResponse {
                run_id,
                pipeline_name,
                pipeline_digest,
                status: snap.status,
            }),
        )
            .into_response(),
        Err(e) => err_response(StatusCode::BAD_REQUEST, e),
    }
}

#[derive(Deserialize)]
struct FrontierQuery {
    watch: Option<bool>,
}

async fn get_frontier(
    State(state): State<Arc<ServerState>>,
    Path(run_id): Path<String>,
    Query(q): Query<FrontierQuery>,
    headers: HeaderMap,
) -> Response {
    let wants_sse = q.watch.unwrap_or(false)
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("text/event-stream"));

    let initial = {
        let active = state.active_runs.lock().unwrap();
        if let Some(run) = active.get(&run_id) {
            Ok(run.graph.snapshot())
        } else {
            state.store.get_run_snapshot(&run_id)
        }
    };

    let snap = match initial {
        Ok(s) => s,
        Err(e) => return err_response(StatusCode::NOT_FOUND, e),
    };

    if !wants_sse {
        return Json(snap).into_response();
    }

    let mut rx = state.frontier_tx.subscribe();
    let target_run_id = run_id.clone();

    let stream = async_stream::stream! {
        if let Ok(json) = serde_json::to_string(&snap) {
            yield Ok::<Event, Infallible>(Event::default().event("frontier").data(json));
        }
        if snap.is_finished {
            return;
        }
        loop {
            match rx.recv().await {
                Ok(update) if update.run_id == target_run_id => {
                    let finished = update.is_finished;
                    if let Ok(json) = serde_json::to_string(&update) {
                        yield Ok::<Event, Infallible>(Event::default().event("frontier").data(json));
                    }
                    if finished {
                        break;
                    }
                }
                Ok(_) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
    };

    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(10)))
        .into_response()
}

async fn get_step_manifest(
    State(state): State<Arc<ServerState>>,
    Path((run_id, step_id)): Path<(String, String)>,
) -> Response {
    match state.store.get_latest_step_manifest(&run_id, &step_id) {
        Ok(m) => Json(m).into_response(),
        Err(_) => {
            // If step hasn't started yet, return synthesized pre-dispatch manifest from DAG spec
            let snap = match state.store.get_run_snapshot(&run_id) {
                Ok(s) => s,
                Err(e) => return err_response(StatusCode::NOT_FOUND, e),
            };
            let Some(node) = snap.nodes.get(&step_id) else {
                return err_response(StatusCode::NOT_FOUND, format!("step `{step_id}` not found"));
            };
            Json(serde_json::json!({
                "run_id": run_id,
                "step_id": step_id,
                "attempt": node.attempt,
                "kind": format!("{:?}", node.spec.kind).to_ascii_lowercase(),
                "argv": node.spec.exec,
                "shell": node.spec.shell,
                "workdir": node.spec.workdir.clone().unwrap_or_else(|| "(pending runner assignment)".to_string()),
                "env_provenance": [],
                "env_manifest_digest": "pending",
                "secret_leases": [],
                "gpu_binding": null,
                "runner_id": node.assigned_runner,
                "state": node.state,
            }))
            .into_response()
        }
    }
}

async fn get_step_logs(
    State(state): State<Arc<ServerState>>,
    Path((run_id, step_id)): Path<(String, String)>,
) -> Response {
    match state.store.list_log_frames(&run_id, &step_id) {
        Ok(frames) => {
            let body = if frames.is_empty() {
                String::new()
            } else {
                frames.join("\n") + "\n"
            };
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")],
                body,
            )
                .into_response()
        }
        Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn get_step_trace(
    State(state): State<Arc<ServerState>>,
    Path((run_id, step_id)): Path<(String, String)>,
) -> Response {
    {
        let active = state.active_runs.lock().unwrap();
        if let Some(run) = active.get(&run_id) {
            return match run.graph.step_trace(&step_id) {
                Ok(t) => Json(t).into_response(),
                Err(e) => err_response(StatusCode::NOT_FOUND, e),
            };
        }
    }

    match state.store.get_run_snapshot(&run_id) {
        Ok(snap) => {
            let Some(node) = snap.nodes.get(&step_id) else {
                return err_response(StatusCode::NOT_FOUND, format!("step `{step_id}` not found"));
            };
            let blocking_edges: Vec<_> = snap
                .edges
                .iter()
                .filter(|e| e.to == step_id && !e.already_relaxed)
                .cloned()
                .collect();
            Json(rci_core::frontier::StepTrace {
                run_id,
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
            })
            .into_response()
        }
        Err(e) => err_response(StatusCode::NOT_FOUND, e),
    }
}

async fn emit_subgraph(
    State(state): State<Arc<ServerState>>,
    Path((run_id, step_id)): Path<(String, String)>,
    Json(req): Json<EmitSubgraphRequest>,
) -> Response {
    match state.splice_subgraph_via_api(&run_id, &step_id, &req.subgraph_toml) {
        Ok(snap) => Json(snap).into_response(),
        Err(e) => err_response(StatusCode::BAD_REQUEST, e),
    }
}

#[derive(Deserialize)]
struct AuditParams {
    actor: Option<String>,
    #[serde(rename = "type")]
    event_type: Option<String>,
    step: Option<String>,
    format: Option<String>,
}

async fn get_run_audit(
    State(state): State<Arc<ServerState>>,
    Path(run_id): Path<String>,
    Query(q): Query<AuditParams>,
) -> Response {
    let query = AuditQuery {
        run_id: if run_id == "all" { None } else { Some(run_id) },
        actor_id: q.actor.filter(|s| !s.is_empty()),
        event_type: q.event_type.filter(|s| !s.is_empty()),
        step_id: q.step.filter(|s| !s.is_empty()),
    };
    match state.store.query_audit_events(&query) {
        Ok(events) => {
            if q.format.as_deref() == Some("jsonl") {
                let body = events
                    .iter()
                    .filter_map(|e| serde_json::to_string(e).ok())
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n";
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")],
                    body,
                )
                    .into_response()
            } else {
                Json(events).into_response()
            }
        }
        Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn get_intoto_bundle(
    State(state): State<Arc<ServerState>>,
    Path(run_id): Path<String>,
) -> Response {
    let (pipeline_name, _, pipeline_digest) = match state.store.get_run_toml(&run_id) {
        Ok(v) => v,
        Err(e) => return err_response(StatusCode::NOT_FOUND, e),
    };
    let events = match state.store.query_audit_events(&AuditQuery {
        run_id: Some(run_id.clone()),
        actor_id: None,
        event_type: None,
        step_id: None,
    }) {
        Ok(ev) => ev,
        Err(e) => return err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    match export_intoto_jsonl(&run_id, &pipeline_name, &pipeline_digest, &events, &state.signer) {
        Ok(jsonl) => {
            let _ = state.cas.put_bytes(jsonl.as_bytes());
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")],
                jsonl,
            )
                .into_response()
        }
        Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Deserialize)]
struct DiffParams {
    a: String,
    b: String,
}

async fn get_run_diff(
    State(state): State<Arc<ServerState>>,
    Query(q): Query<DiffParams>,
) -> Response {
    let snap_a = match state.store.get_run_snapshot(&q.a) {
        Ok(s) => s,
        Err(e) => return err_response(StatusCode::NOT_FOUND, format!("run a: {e}")),
    };
    let snap_b = match state.store.get_run_snapshot(&q.b) {
        Ok(s) => s,
        Err(e) => return err_response(StatusCode::NOT_FOUND, format!("run b: {e}")),
    };
    let man_a = state.store.list_run_manifests(&q.a).unwrap_or_default();
    let man_b = state.store.list_run_manifests(&q.b).unwrap_or_default();
    Json(diff_runs(&snap_a, &man_a, &snap_b, &man_b)).into_response()
}

// --- Built-in Vault Endpoints (never returns plaintext after creation) ---

async fn list_secrets(State(state): State<Arc<ServerState>>) -> Response {
    match state.store.list_secrets_metadata() {
        Ok(list) => Json(list).into_response(),
        Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn set_secret(
    State(state): State<Arc<ServerState>>,
    Path(name): Path<String>,
    Json(req): Json<SetSecretRequest>,
) -> Response {
    let scope = if req.scope.is_empty() {
        "default".to_string()
    } else {
        req.scope
    };
    let version = match state.store.next_secret_version(&scope, &name) {
        Ok(v) => v,
        Err(e) => return err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let actor_id = req.actor.unwrap_or_else(|| "operator".to_string());
    let now = now_ns();
    let record = {
        let vault = state.vault.lock().unwrap();
        match vault.encrypt_secret(
            &scope,
            &name,
            version,
            req.value.as_bytes(),
            req.allowed_steps,
            now,
            actor_id.clone(),
        ) {
            Ok(r) => r,
            Err(e) => return err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
        }
    };
    if let Err(e) = state.store.put_secret_record(&record) {
        return err_response(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    let _ = state.store.append_audit_event(
        &state.signer,
        "_vault",
        None,
        if version == 1 {
            "VaultSecretCreated"
        } else {
            "VaultSecretRotated"
        },
        now,
        Actor {
            kind: ActorKind::Operator,
            id: actor_id,
            cert_fingerprint: None,
        },
        serde_json::json!({
            "scope": scope,
            "name": name,
            "version": version,
            "allowed_steps": record.allowed_steps,
            "hmac_commitment": record.hmac_commitment,
        }),
    );

    let meta = SecretMetadata::from(&record);
    (StatusCode::CREATED, Json(meta)).into_response()
}

#[derive(Deserialize)]
struct DeleteSecretQuery {
    scope: Option<String>,
}

async fn delete_secret(
    State(state): State<Arc<ServerState>>,
    Path(name): Path<String>,
    Query(q): Query<DeleteSecretQuery>,
) -> Response {
    let scope = q.scope.unwrap_or_else(|| "default".to_string());
    match state.store.soft_delete_secret(&scope, &name) {
        Ok(n) if n > 0 => {
            let _ = state.store.append_audit_event(
                &state.signer,
                "_vault",
                None,
                "VaultSecretDeleted",
                now_ns(),
                Actor {
                    kind: ActorKind::Operator,
                    id: "operator".to_string(),
                    cert_fingerprint: None,
                },
                serde_json::json!({ "scope": scope, "name": name }),
            );
            Json(serde_json::json!({ "deleted": true, "versions_removed": n })).into_response()
        }
        Ok(_) => err_response(StatusCode::NOT_FOUND, format!("secret {scope}/{name}")),
        Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn rotate_master_key(
    State(state): State<Arc<ServerState>>,
    Json(_req): Json<RotateMasterKeyRequest>,
) -> Response {
    let new_kek = MasterKey::generate();
    let records = match state.store.list_all_secret_records() {
        Ok(r) => r,
        Err(e) => return err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let mut vault = state.vault.lock().unwrap();
    let mut rewrapped_count = 0usize;
    for rec in &records {
        match vault.rewrap_dek(rec, &new_kek) {
            Ok(updated) => {
                if let Err(e) = state.store.update_wrapped_dek(&updated) {
                    return err_response(StatusCode::INTERNAL_SERVER_ERROR, e);
                }
                rewrapped_count += 1;
            }
            Err(e) => return err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
        }
    }

    if let Err(e) = new_kek.write_keyfile(&state.data_dir.join("vault.key")) {
        return err_response(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    *vault = VaultCrypto::new(new_kek);
    drop(vault);

    let _ = state.store.append_audit_event(
        &state.signer,
        "_vault",
        None,
        "VaultMasterKeyRotated",
        now_ns(),
        Actor {
            kind: ActorKind::Vault,
            id: "rci-vault".to_string(),
            cert_fingerprint: None,
        },
        serde_json::json!({ "deks_rewrapped": rewrapped_count }),
    );

    Json(serde_json::json!({
        "rotated": true,
        "deks_rewrapped": rewrapped_count,
    }))
    .into_response()
}

async fn get_vault_audit(State(state): State<Arc<ServerState>>) -> Response {
    let mut all = state
        .store
        .query_audit_events(&AuditQuery {
            run_id: Some("_vault".to_string()),
            actor_id: None,
            event_type: None,
            step_id: None,
        })
        .unwrap_or_default();
    let leases = state
        .store
        .query_audit_events(&AuditQuery {
            run_id: None,
            actor_id: None,
            event_type: Some("sys.vault.lease".to_string()),
            step_id: None,
        })
        .unwrap_or_default();
    all.extend(leases);
    all.sort_by_key(|e| std::cmp::Reverse(e.timestamp_ns));
    Json(all).into_response()
}

// --- 6-Target & GPU Fleet Console Endpoints ---

async fn list_fleet(State(state): State<Arc<ServerState>>) -> Response {
    let runners = state.store.list_runners().unwrap_or_default();
    let leases = state.active_gpu_leases();
    Json(serde_json::json!({
        "runners": runners,
        "active_gpu_leases": leases,
    }))
    .into_response()
}

async fn create_enrollment_token(State(state): State<Arc<ServerState>>) -> Response {
    match mint_enrollment_token(&state.store, 24 * 3600) {
        Ok(token) => Json(serde_json::json!({ "token": token, "ttl_secs": 86400 })).into_response(),
        Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn cordon_runner(
    State(state): State<Arc<ServerState>>,
    Path(id): Path<String>,
    Json(req): Json<FleetActionRequest>,
) -> Response {
    match state.update_runner_status_audited(
        &id,
        RunnerStatus::Cordoned,
        req.actor.as_deref().unwrap_or("operator"),
        req.reason,
    ) {
        Ok(r) => Json(r).into_response(),
        Err(e) => err_response(StatusCode::NOT_FOUND, e),
    }
}

async fn drain_runner(
    State(state): State<Arc<ServerState>>,
    Path(id): Path<String>,
    Json(req): Json<FleetActionRequest>,
) -> Response {
    match state.update_runner_status_audited(
        &id,
        RunnerStatus::Draining,
        req.actor.as_deref().unwrap_or("operator"),
        req.reason,
    ) {
        Ok(r) => Json(r).into_response(),
        Err(e) => err_response(StatusCode::NOT_FOUND, e),
    }
}

async fn uncordon_runner(
    State(state): State<Arc<ServerState>>,
    Path(id): Path<String>,
    Json(req): Json<FleetActionRequest>,
) -> Response {
    match state.update_runner_status_audited(
        &id,
        RunnerStatus::Online,
        req.actor.as_deref().unwrap_or("operator"),
        req.reason,
    ) {
        Ok(r) => {
            let _ = state.tick_frontiers();
            Json(r).into_response()
        }
        Err(e) => err_response(StatusCode::NOT_FOUND, e),
    }
}

async fn remove_runner(
    State(state): State<Arc<ServerState>>,
    Path(id): Path<String>,
) -> Response {
    if let Ok(runners) = state.store.list_runners()
        && let Some(existing) = runners.iter().find(|r| r.runner_id == id)
        && existing.status == RunnerStatus::Online
        && existing.active_steps > 0
    {
        return err_response(
            StatusCode::CONFLICT,
            format!("runner `{id}` is online with active steps; cordon/drain first"),
        );
    }
    match state.remove_runner_audited(
        &id,
        ActorKind::Operator,
        "operator",
        Some("removed via fleet API".to_string()),
    ) {
        Ok(true) => Json(serde_json::json!({ "removed": true, "runner_id": id })).into_response(),
        Ok(false) => err_response(StatusCode::NOT_FOUND, format!("runner `{id}` not found")),
        Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

// --- Runner Broker Endpoints ---

async fn broker_enroll(
    State(state): State<Arc<ServerState>>,
    Json(req): Json<RunnerEnrollRequest>,
) -> Response {
    let token_hash = format!("sha256:{}", sha256_hex(req.token.as_bytes()));
    let valid = match state
        .store
        .consume_enrollment_token(&token_hash, &req.runner_id, now_ns())
    {
        Ok(v) => v,
        Err(e) => return err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if !valid {
        return err_response(
            StatusCode::UNAUTHORIZED,
            "invalid, expired, or already used enrollment token",
        );
    }

    let cert_bundle = match state
        .ca
        .issue_runner_cert(&req.runner_id, &[req.hostname.clone(), "localhost".to_string()])
    {
        Ok(b) => b,
        Err(e) => return err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let _ = state.store.append_audit_event(
        &state.signer,
        "_system",
        None,
        "RunnerEnrolled",
        now_ns(),
        Actor {
            kind: ActorKind::Runner,
            id: req.runner_id.clone(),
            cert_fingerprint: Some(cert_bundle.fingerprint.clone()),
        },
        serde_json::json!({
            "hostname": req.hostname,
            "pubkey_hex": req.pubkey_hex,
        }),
    );

    Json(RunnerEnrollResponse {
        runner_id: req.runner_id,
        cert_bundle,
        server_ledger_pubkey: state.signer.pubkey_hex(),
    })
    .into_response()
}

async fn broker_heartbeat(
    State(state): State<Arc<ServerState>>,
    Json(mut req): Json<RunnerHeartbeatRequest>,
) -> Response {
    let now = now_ns();
    req.runner.last_heartbeat_ns = now;

    // Preserve operator cordon/drain admin status even across Offline reaps,
    // and audit recovery if a previously offline runner resumes heartbeats.
    let mut recovered_from_offline = false;
    if let Ok(existing) = state.store.list_runners()
        && let Some(prev) = existing.iter().find(|r| r.runner_id == req.runner.runner_id)
    {
        if let Some(admin) = prev.effective_admin_status() {
            req.runner.status = admin;
            req.runner.admin_status = Some(admin);
        }
        if prev.status == RunnerStatus::Offline {
            recovered_from_offline = true;
        }
    }
    let runner_id = req.runner.runner_id.clone();
    if let Err(e) = state.store.upsert_runner(&req.runner) {
        return err_response(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    if recovered_from_offline {
        let _ = state.store.append_audit_event(
            &state.signer,
            "_system",
            None,
            "FleetRunnerStatusChanged",
            now,
            Actor {
                kind: ActorKind::Runner,
                id: runner_id.clone(),
                cert_fingerprint: Some(req.runner.cert_fingerprint.clone()),
            },
            serde_json::json!({
                "runner_id": runner_id,
                "status": req.runner.status,
                "reason": "heartbeat resumed",
            }),
        );
    }
    let _ = state.tick_frontiers();

    let mut broker = state.broker.lock().unwrap();
    let (dispatches, stop_steps) =
        broker.drain_for_heartbeat(&runner_id, req.runner.active_steps);

    Json(RunnerPollResponse {
        dispatches,
        stop_steps,
    })
    .into_response()
}

async fn broker_events(
    State(state): State<Arc<ServerState>>,
    Json(report): Json<RunnerStepEventReport>,
) -> Response {
    match state.handle_runner_event(report) {
        Ok(snap) => Json(snap).into_response(),
        Err(e) => err_response(StatusCode::BAD_REQUEST, e),
    }
}

async fn broker_logs(
    State(state): State<Arc<ServerState>>,
    Json(batch): Json<RunnerLogBatch>,
) -> Response {
    for frame in batch.frames {
        if let Ok(json) = serde_json::to_string(&frame) {
            let _ = state
                .store
                .append_log_frame(&batch.run_id, &batch.step_id, frame.seq, &json);
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn broker_interrupt(
    State(state): State<Arc<ServerState>>,
    Json(notice): Json<RunnerInterruptNotice>,
) -> Response {
    match state.handle_runner_interrupt(notice) {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

// --- Git Forge Webhooks ---

async fn handle_webhook(
    State(state): State<Arc<ServerState>>,
    Path(forge): Path<String>,
    body: Bytes,
) -> Response {
    let ev = match parse_webhook(&forge, &body) {
        Ok(e) => e,
        Err(e) => return err_response(StatusCode::BAD_REQUEST, e),
    };

    let pipeline_toml = ev.pipeline_toml.unwrap_or_else(|| {
        format!(
            "[pipeline]\nname = \"{}\"\nschema_version = 1\n\n[step.sys-webhook-info]\nexec = [\"echo\", \"webhook {}:{}@{}\"]\n",
            ev.repo.replace('/', "-"),
            ev.forge,
            ev.git_ref,
            ev.git_sha
        )
    });

    match state.create_run(
        &pipeline_toml,
        &format!("webhook:{}", ev.forge),
        Some(&ev.git_ref),
        Some(&ev.git_sha),
        BTreeMap::new(),
    ) {
        Ok((run_id, pipeline_name, pipeline_digest, snap)) => (
            StatusCode::CREATED,
            Json(CreateRunResponse {
                run_id,
                pipeline_name,
                pipeline_digest,
                status: snap.status,
            }),
        )
            .into_response(),
        Err(e) => err_response(StatusCode::BAD_REQUEST, e),
    }
}

// --- CAS & Admin Backup ---

async fn get_cas_blob(
    State(state): State<Arc<ServerState>>,
    Path(digest): Path<String>,
) -> Response {
    match state.cas.get_bytes(&digest) {
        Ok(bytes) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            bytes,
        )
            .into_response(),
        Err(e) => err_response(StatusCode::NOT_FOUND, e),
    }
}

async fn admin_backup(State(state): State<Arc<ServerState>>) -> Response {
    let ts = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
    let dest = state.data_dir.join("backups").join(format!("rci-{ts}.db"));
    match state.store.backup_to(&dest) {
        Ok(()) => Json(serde_json::json!({
            "backup_path": dest.to_string_lossy(),
            "ok": true,
        }))
        .into_response(),
        Err(e) => err_response(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

// --- Embedded Functional Web UI ---

async fn serve_ui_index() -> Response {
    serve_asset_inner("index.html")
}

async fn serve_ui_asset(Path(path): Path<String>) -> Response {
    let clean = path.trim_start_matches('/');
    if let Some((bytes, mime)) = get_embedded_ui_asset(clean) {
        return (StatusCode::OK, [(header::CONTENT_TYPE, mime)], bytes).into_response();
    }
    // SPA fallback to index.html for client-side navigation routes
    serve_asset_inner("index.html")
}

fn serve_asset_inner(path: &str) -> Response {
    if let Some((bytes, mime)) = get_embedded_ui_asset(path) {
        (StatusCode::OK, [(header::CONTENT_TYPE, mime)], bytes).into_response()
    } else {
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<!doctype html><html><body style='background:#0B0D0F;color:#E5E7EB;font-family:monospace;padding:24px'><h1>Raspberry CI (rci-server)</h1><p>API online at <code>/v1/info</code>. Build <code>ui/</code> to embed the full operator console.</p></body></html>",
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use rci_core::gpu::RunnerRecord;
    use rci_core::pipeline::TargetTuple;
    use tower::ServiceExt;

    fn sample_runner(id: &str, last_hb_ns: u64) -> RunnerRecord {
        RunnerRecord {
            runner_id: id.to_string(),
            hostname: id.to_string(),
            target: TargetTuple {
                os: "linux".to_string(),
                arch: "x86_64".to_string(),
            },
            cert_fingerprint: "sha256:test".to_string(),
            pubkey_hex: "00".repeat(32),
            supervision_driver: "cgroups-v2".to_string(),
            workspace_fs: "ext4".to_string(),
            cpu_cores: 8,
            memory_total_bytes: 16 << 30,
            memory_used_bytes: 1 << 30,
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

    #[tokio::test]
    async fn http_cordon_survives_reap_and_heartbeat_return() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let app = build_router(state.clone());

        let t0 = 1_000_000_000_000u64;
        let rid = "rn_linux_x86_64_http1";
        let r = sample_runner(rid, t0);
        state.store.upsert_runner(&r).unwrap();

        // 1. Operator cordons runner via HTTP route
        let cordon_req = Request::builder()
            .method("POST")
            .uri(format!("/v1/fleet/runners/{rid}/cordon"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&FleetActionRequest {
                    reason: Some("maintenance".to_string()),
                    actor: Some("operator".to_string()),
                })
                .unwrap(),
            ))
            .unwrap();
        let cordon_resp = app.clone().oneshot(cordon_req).await.unwrap();
        assert_eq!(cordon_resp.status(), StatusCode::OK);

        // 2. Runner misses heartbeats and is reaped to Offline
        let timeout_ns = 300 * 1_000_000_000;
        let reaped = state
            .reap_stale_runners(t0 + timeout_ns + 1_000_000_000, timeout_ns)
            .unwrap();
        assert_eq!(reaped, vec![rid.to_string()]);

        // 3. Runner reconnects and self-reports Online via HTTP /v1/broker/heartbeat
        let hb_req = Request::builder()
            .method("POST")
            .uri("/v1/broker/heartbeat")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&RunnerHeartbeatRequest {
                    runner: sample_runner(rid, now_ns()),
                })
                .unwrap(),
            ))
            .unwrap();
        let hb_resp = app.clone().oneshot(hb_req).await.unwrap();
        assert_eq!(hb_resp.status(), StatusCode::OK);

        // Runner MUST remain Cordoned (admin_status restored), not silently Online!
        let stored = state
            .store
            .list_runners()
            .unwrap()
            .into_iter()
            .find(|x| x.runner_id == rid)
            .unwrap();
        assert_eq!(stored.status, RunnerStatus::Cordoned);
        assert_eq!(stored.admin_status, Some(RunnerStatus::Cordoned));
    }

    #[tokio::test]
    async fn http_delete_pinned_runner_restarts_affinity_group_on_healthy_runner() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let app = build_router(state.clone());

        let now = now_ns();
        let r1 = sample_runner("rn_linux_x86_64_a", now);
        state.store.upsert_runner(&r1).unwrap();

        let toml = r#"
            [pipeline]
            name = "delete-pin"
            schema_version = 1
            [step.a]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
            [step.b]
            target = { os = "linux", arch = "x86_64" }
            exec = ["true"]
            [step.b.dependencies]
            requires = ["a"]
        "#;
        let (run_id, _, _, _) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();

        // Start & finish step `a` via HTTP /v1/broker/events, then cordon & finish so active_steps==0
        for ev in [
            rci_core::frontier::NodeEvent::Started,
            rci_core::frontier::NodeEvent::Succeeded {
                exit_code: 0,
                duration_ms: 1,
            },
        ] {
            let ev_req = Request::builder()
                .method("POST")
                .uri("/v1/broker/events")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&RunnerStepEventReport {
                        runner_id: "rn_linux_x86_64_a".to_string(),
                        cert_fingerprint: "sha256:test".to_string(),
                        run_id: run_id.clone(),
                        step_id: "a".to_string(),
                        attempt: 1,
                        event: ev,
                        manifest: None,
                        gpu_binding: None,
                        emitted_subgraph_toml: None,
                        signature: String::new(),
                    })
                    .unwrap(),
                ))
                .unwrap();
            let resp = app.clone().oneshot(ev_req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }

        // Bring runner B online, then DELETE runner A via HTTP
        let r2 = sample_runner("rn_linux_x86_64_b", now);
        state.store.upsert_runner(&r2).unwrap();
        // Simulate runner A reporting active_steps = 0 (e.g. offline/cordoned idle)
        state
            .store
            .update_runner_status("rn_linux_x86_64_a", RunnerStatus::Offline)
            .unwrap();

        let del_req = Request::builder()
            .method("DELETE")
            .uri("/v1/fleet/runners/rn_linux_x86_64_a")
            .body(Body::empty())
            .unwrap();
        let del_resp = app.clone().oneshot(del_req).await.unwrap();
        assert_eq!(del_resp.status(), StatusCode::OK);

        let snap = state.store.get_run_snapshot(&run_id).unwrap();
        assert_eq!(
            snap.affinity_pins.get("linux/x86_64").map(String::as_str),
            Some("rn_linux_x86_64_b")
        );
        assert_eq!(snap.nodes["a"].state, rci_core::frontier::NodeState::Dispatched);
        assert_eq!(
            snap.nodes["a"].assigned_runner.as_deref(),
            Some("rn_linux_x86_64_b")
        );
    }

    #[tokio::test]
    async fn http_false_reap_cancels_old_attempt_on_reconnect_and_redispatches_new_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let app = build_router(state.clone());

        let t0 = 1_000_000_000_000u64;
        let timeout_ns = 300 * 1_000_000_000u64;
        let rid = "rn_linux_x86_64_flaky";
        state.store.upsert_runner(&sample_runner(rid, t0)).unwrap();

        let toml = r#"
            [pipeline]
            name = "false-reap"
            schema_version = 1
            [step.build]
            target = { os = "linux", arch = "x86_64" }
            exec = ["cargo", "build"]
            retries = 1
        "#;
        let (run_id, _, _, _) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();

        // Runner starts attempt 1
        let start_req = Request::builder()
            .method("POST")
            .uri("/v1/broker/events")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&RunnerStepEventReport {
                    runner_id: rid.to_string(),
                    cert_fingerprint: "sha256:test".to_string(),
                    run_id: run_id.clone(),
                    step_id: "build".to_string(),
                    attempt: 1,
                    event: rci_core::frontier::NodeEvent::Started,
                    manifest: None,
                    gpu_binding: None,
                    emitted_subgraph_toml: None,
                    signature: String::new(),
                })
                .unwrap(),
            ))
            .unwrap();
        assert_eq!(app.clone().oneshot(start_req).await.unwrap().status(), StatusCode::OK);

        // Temporary partition -> server reaps runner, queues targeted cancel for attempt 1,
        // and re-admits `build` to Frontier (since retries = 1).
        state
            .reap_stale_runners(t0 + timeout_ns + 1_000_000_000, timeout_ns)
            .unwrap();

        // Heartbeat #1 on reconnect while attempt 1 is still active (`active_steps = 1`):
        // server MUST deliver ONLY the stop for attempt 1 and hold attempt 2 so old runners
        // (which key their stop map by `(run_id, step_id)`) cannot kill attempt 2 when attempt 1 exits.
        let mut runner_busy = sample_runner(rid, now_ns());
        runner_busy.active_steps = 1;
        let hb_req = Request::builder()
            .method("POST")
            .uri("/v1/broker/heartbeat")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&RunnerHeartbeatRequest {
                    runner: runner_busy.clone(),
                })
                .unwrap(),
            ))
            .unwrap();
        let hb_resp = app.clone().oneshot(hb_req).await.unwrap();
        assert_eq!(hb_resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(hb_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let poll1: RunnerPollResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(poll1.stop_steps.len(), 1);
        assert_eq!(poll1.stop_steps[0].step_id, "build");
        assert_eq!(poll1.stop_steps[0].attempt, Some(1));
        assert!(poll1.dispatches.is_empty());

        // Heartbeat #2 while attempt 1 is still shutting down (`active_steps = 1`):
        // attempt 2 stays held until attempt 1 reports terminal.
        let hb_req2 = Request::builder()
            .method("POST")
            .uri("/v1/broker/heartbeat")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&RunnerHeartbeatRequest {
                    runner: runner_busy,
                })
                .unwrap(),
            ))
            .unwrap();
        let hb_resp2 = app.clone().oneshot(hb_req2).await.unwrap();
        let body2 = axum::body::to_bytes(hb_resp2.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let poll2: RunnerPollResponse = serde_json::from_slice(&body2).unwrap();
        assert!(poll2.stop_steps.is_empty());
        assert!(poll2.dispatches.is_empty());

        // Old attempt 1 finishes teardown and reports Failed (ignored by DAG, clears cancel hold)
        let fail_req = Request::builder()
            .method("POST")
            .uri("/v1/broker/events")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&RunnerStepEventReport {
                    runner_id: rid.to_string(),
                    cert_fingerprint: "fp".to_string(),
                    run_id: run_id.clone(),
                    step_id: "build".to_string(),
                    attempt: 1,
                    event: rci_core::frontier::NodeEvent::Failed {
                        exit_code: Some(143),
                        reason: "cancelled".to_string(),
                        duration_ms: 50,
                    },
                    manifest: None,
                    gpu_binding: None,
                    emitted_subgraph_toml: None,
                    signature: "sig".to_string(),
                })
                .unwrap(),
            ))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(fail_req).await.unwrap().status(),
            StatusCode::OK
        );

        // Heartbeat #3 after attempt 1 exited: attempt 2 is now released cleanly
        let hb_req3 = Request::builder()
            .method("POST")
            .uri("/v1/broker/heartbeat")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&RunnerHeartbeatRequest {
                    runner: sample_runner(rid, now_ns()),
                })
                .unwrap(),
            ))
            .unwrap();
        let hb_resp3 = app.clone().oneshot(hb_req3).await.unwrap();
        let body3 = axum::body::to_bytes(hb_resp3.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let poll3: RunnerPollResponse = serde_json::from_slice(&body3).unwrap();
        assert!(poll3.stop_steps.is_empty());
        assert_eq!(poll3.dispatches.len(), 1);
        assert_eq!(poll3.dispatches[0].step_id, "build");
        assert_eq!(poll3.dispatches[0].attempt, 2);
    }

    #[tokio::test]
    async fn http_restarted_runner_releases_held_dispatch_on_next_idle_heartbeat() {
        let dir = tempfile::tempdir().unwrap();
        let state = ServerState::load(dir.path(), None).unwrap();
        let app = build_router(state.clone());
        let t0 = now_ns();
        let rid = "rn_linux_x86_64_restarted";
        state
            .store
            .upsert_runner(&sample_runner(rid, t0))
            .unwrap();

        let toml = r#"
            [pipeline]
            name = "restart-fallback"
            schema_version = 1
            [step.build]
            target = { os = "linux", arch = "x86_64" }
            retries = 1
            exec = ["true"]
        "#;
        let (run_id, _, _, _) = state
            .create_run(toml, "test", None, None, BTreeMap::new())
            .unwrap();
        state.broker.lock().unwrap().pending_dispatches.clear();
        state
            .handle_runner_event(RunnerStepEventReport {
                runner_id: rid.to_string(),
                cert_fingerprint: "fp".to_string(),
                run_id,
                step_id: "build".to_string(),
                attempt: 1,
                event: rci_core::frontier::NodeEvent::Started,
                manifest: None,
                gpu_binding: None,
                emitted_subgraph_toml: None,
                signature: "sig".to_string(),
            })
            .unwrap();

        let timeout_ns = 60_000_000_000u64;
        state
            .reap_stale_runners(t0 + timeout_ns + 1_000_000_000, timeout_ns)
            .unwrap();

        // Runner crashed & restarted (so it never sends Failed for attempt 1, reports active_steps = 0):
        // Heartbeat #1 still separates stop from dispatch so stop + dispatch never share a poll reply.
        let hb1 = Request::builder()
            .method("POST")
            .uri("/v1/broker/heartbeat")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&RunnerHeartbeatRequest {
                    runner: sample_runner(rid, now_ns()),
                })
                .unwrap(),
            ))
            .unwrap();
        let poll1: RunnerPollResponse = serde_json::from_slice(
            &axum::body::to_bytes(app.clone().oneshot(hb1).await.unwrap().into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(poll1.stop_steps.len(), 1);
        assert!(poll1.dispatches.is_empty());

        // Heartbeat #2 with active_steps == 0 sees stop was already delivered -> releases attempt 2.
        let hb2 = Request::builder()
            .method("POST")
            .uri("/v1/broker/heartbeat")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&RunnerHeartbeatRequest {
                    runner: sample_runner(rid, now_ns()),
                })
                .unwrap(),
            ))
            .unwrap();
        let poll2: RunnerPollResponse = serde_json::from_slice(
            &axum::body::to_bytes(app.clone().oneshot(hb2).await.unwrap().into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(poll2.stop_steps.is_empty());
        assert_eq!(poll2.dispatches.len(), 1);
        assert_eq!(poll2.dispatches[0].step_id, "build");
        assert_eq!(poll2.dispatches[0].attempt, 2);
    }
}
