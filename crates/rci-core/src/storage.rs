use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::{RciError, Result};
use crate::frontier::FrontierSnapshot;
use crate::gpu::{RunnerRecord, RunnerStatus};
use crate::ledger::{Actor, AuditEvent, GENESIS_PREV_HASH, LedgerSigner, StepManifest};
use crate::vault::{EncryptedSecretRecord, SecretMetadata};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSummary {
    pub run_id: String,
    pub pipeline_name: String,
    pub pipeline_digest: String,
    pub status: String,
    pub trigger_source: String,
    pub git_ref: Option<String>,
    pub git_sha: Option<String>,
    pub created_at_ns: u64,
    pub finished_at_ns: Option<u64>,
    pub step_count: usize,
    pub audit_head_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditQuery {
    pub run_id: Option<String>,
    pub actor_id: Option<String>,
    pub event_type: Option<String>,
    pub step_id: Option<String>,
}

/// Embedded SQLite (WAL mode) persistence store for Raspberry CI.
pub struct SqliteStore {
    conn: Mutex<Connection>,
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path).map_err(|e| RciError::Storage(e.to_string()))?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(|e| RciError::Storage(e.to_string()))?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                pipeline_name TEXT NOT NULL,
                pipeline_toml TEXT NOT NULL,
                pipeline_digest TEXT NOT NULL,
                status TEXT NOT NULL,
                trigger_source TEXT NOT NULL,
                git_ref TEXT,
                git_sha TEXT,
                created_at_ns INTEGER NOT NULL,
                finished_at_ns INTEGER,
                frontier_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_events (
                run_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                step_id TEXT,
                event_type TEXT NOT NULL,
                timestamp_ns INTEGER NOT NULL,
                actor_kind TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                actor_cert_fp TEXT,
                payload_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                signature TEXT NOT NULL,
                signer_pubkey TEXT NOT NULL,
                PRIMARY KEY (run_id, seq)
            );

            CREATE TRIGGER IF NOT EXISTS audit_events_no_update
            BEFORE UPDATE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'audit_events is append-only; UPDATE is forbidden');
            END;

            CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
            BEFORE DELETE ON audit_events
            BEGIN
                SELECT RAISE(ABORT, 'audit_events is append-only; DELETE is forbidden');
            END;

            CREATE INDEX IF NOT EXISTS idx_audit_events_type ON audit_events(run_id, event_type);
            CREATE INDEX IF NOT EXISTS idx_audit_events_actor ON audit_events(run_id, actor_id);

            CREATE TABLE IF NOT EXISTS step_manifests (
                run_id TEXT NOT NULL,
                step_id TEXT NOT NULL,
                attempt INTEGER NOT NULL,
                manifest_json TEXT NOT NULL,
                PRIMARY KEY (run_id, step_id, attempt)
            );

            CREATE TABLE IF NOT EXISTS step_log_chunks (
                run_id TEXT NOT NULL,
                step_id TEXT NOT NULL,
                chunk_seq INTEGER NOT NULL,
                frame_json TEXT NOT NULL,
                PRIMARY KEY (run_id, step_id, chunk_seq)
            );

            CREATE TABLE IF NOT EXISTS vault_secrets (
                scope TEXT NOT NULL,
                name TEXT NOT NULL,
                version INTEGER NOT NULL,
                dek_nonce BLOB NOT NULL,
                wrapped_dek BLOB NOT NULL,
                payload_nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                hmac_commitment TEXT NOT NULL,
                allowed_steps_json TEXT NOT NULL,
                created_at_ns INTEGER NOT NULL,
                created_by TEXT NOT NULL,
                deleted INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (scope, name, version)
            );

            CREATE TABLE IF NOT EXISTS runners (
                runner_id TEXT PRIMARY KEY,
                record_json TEXT NOT NULL,
                status TEXT NOT NULL,
                last_heartbeat_ns INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS enrollment_tokens (
                token_hash TEXT PRIMARY KEY,
                created_at_ns INTEGER NOT NULL,
                expires_at_ns INTEGER NOT NULL,
                used_by_runner TEXT
            );

            CREATE TABLE IF NOT EXISTS step_durations (
                pipeline_name TEXT NOT NULL,
                step_id TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                recorded_at_ns INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_step_durations_lookup ON step_durations(pipeline_name, step_id);

            CREATE TABLE IF NOT EXISTS server_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            "#,
        )
        .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO server_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )
        .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT value FROM server_meta WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| RciError::Storage(e.to_string()))
    }

    // --- Runs ---

    #[allow(clippy::too_many_arguments)]
    pub fn insert_run(
        &self,
        run_id: &str,
        pipeline_name: &str,
        pipeline_toml: &str,
        pipeline_digest: &str,
        trigger_source: &str,
        git_ref: Option<&str>,
        git_sha: Option<&str>,
        created_at_ns: u64,
        snapshot: &FrontierSnapshot,
    ) -> Result<()> {
        let frontier_json =
            serde_json::to_string(snapshot).map_err(|e| RciError::Storage(e.to_string()))?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO runs (run_id, pipeline_name, pipeline_toml, pipeline_digest, status, trigger_source, git_ref, git_sha, created_at_ns, frontier_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                run_id,
                pipeline_name,
                pipeline_toml,
                pipeline_digest,
                snapshot.status,
                trigger_source,
                git_ref,
                git_sha,
                created_at_ns as i64,
                frontier_json
            ],
        )
        .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn update_run_snapshot(
        &self,
        run_id: &str,
        snapshot: &FrontierSnapshot,
        finished_at_ns: Option<u64>,
    ) -> Result<()> {
        let frontier_json =
            serde_json::to_string(snapshot).map_err(|e| RciError::Storage(e.to_string()))?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE runs SET status = ?1, frontier_json = ?2, finished_at_ns = COALESCE(?3, finished_at_ns) WHERE run_id = ?4",
            params![
                snapshot.status,
                frontier_json,
                finished_at_ns.map(|v| v as i64),
                run_id
            ],
        )
        .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_run_snapshot(&self, run_id: &str) -> Result<FrontierSnapshot> {
        let conn = self.conn.lock().unwrap();
        let json: String = conn
            .query_row(
                "SELECT frontier_json FROM runs WHERE run_id = ?1",
                params![run_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| RciError::Storage(e.to_string()))?
            .ok_or_else(|| RciError::NotFound(format!("run {run_id}")))?;
        serde_json::from_str(&json).map_err(|e| RciError::Storage(e.to_string()))
    }

    pub fn get_run_toml(&self, run_id: &str) -> Result<(String, String, String)> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT pipeline_name, pipeline_toml, pipeline_digest FROM runs WHERE run_id = ?1",
            params![run_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(|e| RciError::Storage(e.to_string()))?
        .ok_or_else(|| RciError::NotFound(format!("run {run_id}")))
    }

    pub fn list_runs(&self, limit: usize) -> Result<Vec<RunSummary>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT r.run_id, r.pipeline_name, r.pipeline_digest, r.status, r.trigger_source,
                        r.git_ref, r.git_sha, r.created_at_ns, r.finished_at_ns, r.frontier_json,
                        COALESCE((SELECT a.event_hash FROM audit_events a WHERE a.run_id = r.run_id ORDER BY a.seq DESC LIMIT 1), ?1)
                 FROM runs r
                 ORDER BY r.created_at_ns DESC
                 LIMIT ?2",
            )
            .map_err(|e| RciError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map(params![GENESIS_PREV_HASH, limit as i64], |row| {
                let frontier_json: String = row.get(9)?;
                let step_count = serde_json::from_str::<FrontierSnapshot>(&frontier_json)
                    .map(|s| s.nodes.len())
                    .unwrap_or(0);
                Ok(RunSummary {
                    run_id: row.get(0)?,
                    pipeline_name: row.get(1)?,
                    pipeline_digest: row.get(2)?,
                    status: row.get(3)?,
                    trigger_source: row.get(4)?,
                    git_ref: row.get(5)?,
                    git_sha: row.get(6)?,
                    created_at_ns: row.get::<_, i64>(7)? as u64,
                    finished_at_ns: row.get::<_, Option<i64>>(8)?.map(|v| v as u64),
                    step_count,
                    audit_head_hash: row.get(10)?,
                })
            })
            .map_err(|e| RciError::Storage(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| RciError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    // --- Append-Only Hash-Chained Audit Ledger ---

    #[allow(clippy::too_many_arguments)]
    pub fn append_audit_event(
        &self,
        signer: &LedgerSigner,
        run_id: &str,
        step_id: Option<String>,
        event_type: &str,
        timestamp_ns: u64,
        actor: Actor,
        payload: serde_json::Value,
    ) -> Result<AuditEvent> {
        let conn = self.conn.lock().unwrap();
        let (last_seq, prev_hash): (u64, String) = conn
            .query_row(
                "SELECT seq, event_hash FROM audit_events WHERE run_id = ?1 ORDER BY seq DESC LIMIT 1",
                params![run_id],
                |row| Ok((row.get::<_, i64>(0)? as u64, row.get(1)?)),
            )
            .optional()
            .map_err(|e| RciError::Storage(e.to_string()))?
            .unwrap_or_else(|| (0, GENESIS_PREV_HASH.to_string()));

        let seq = last_seq + 1;
        let event = signer.sign_event(
            seq,
            run_id,
            step_id,
            event_type,
            timestamp_ns,
            actor,
            payload,
            prev_hash,
        )?;

        let actor_kind = serde_json::to_string(&event.actor.kind)
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        let payload_json =
            serde_json::to_string(&event.payload).map_err(|e| RciError::Storage(e.to_string()))?;

        conn.execute(
            "INSERT INTO audit_events (run_id, seq, step_id, event_type, timestamp_ns, actor_kind, actor_id, actor_cert_fp, payload_json, prev_hash, event_hash, signature, signer_pubkey)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                event.run_id,
                event.seq as i64,
                event.step_id,
                event.event_type,
                event.timestamp_ns as i64,
                actor_kind,
                event.actor.id,
                event.actor.cert_fingerprint,
                payload_json,
                event.prev_hash,
                event.event_hash,
                event.signature,
                event.signer_pubkey,
            ],
        )
        .map_err(|e| RciError::Storage(e.to_string()))?;

        Ok(event)
    }

    pub fn query_audit_events(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>> {
        let conn = self.conn.lock().unwrap();
        let mut sql = String::from(
            "SELECT run_id, seq, step_id, event_type, timestamp_ns, actor_kind, actor_id, actor_cert_fp, payload_json, prev_hash, event_hash, signature, signer_pubkey
             FROM audit_events WHERE 1=1",
        );
        let mut bind_vals: Vec<String> = Vec::new();
        if let Some(run_id) = &query.run_id {
            bind_vals.push(run_id.clone());
            sql.push_str(&format!(" AND run_id = ?{}", bind_vals.len()));
        }
        if let Some(actor_id) = &query.actor_id {
            bind_vals.push(actor_id.clone());
            sql.push_str(&format!(" AND actor_id = ?{}", bind_vals.len()));
        }
        if let Some(event_type) = &query.event_type {
            bind_vals.push(event_type.clone());
            sql.push_str(&format!(" AND event_type = ?{}", bind_vals.len()));
        }
        if let Some(step_id) = &query.step_id {
            bind_vals.push(step_id.clone());
            sql.push_str(&format!(" AND step_id = ?{}", bind_vals.len()));
        }
        sql.push_str(" ORDER BY run_id ASC, seq ASC");

        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| RciError::Storage(e.to_string()))?;
        let params_refs: Vec<&dyn rusqlite::ToSql> =
            bind_vals.iter().map(|s| s as &dyn rusqlite::ToSql).collect();

        let rows = stmt
            .query_map(params_refs.as_slice(), |row| {
                let kind_str: String = row.get(5)?;
                let actor_kind =
                    serde_json::from_str(&format!("\"{kind_str}\"")).unwrap_or(crate::ledger::ActorKind::Server);
                let payload_str: String = row.get(8)?;
                let payload = serde_json::from_str(&payload_str).unwrap_or(serde_json::Value::Null);
                Ok(AuditEvent {
                    run_id: row.get(0)?,
                    seq: row.get::<_, i64>(1)? as u64,
                    step_id: row.get(2)?,
                    event_type: row.get(3)?,
                    timestamp_ns: row.get::<_, i64>(4)? as u64,
                    actor: Actor {
                        kind: actor_kind,
                        id: row.get(6)?,
                        cert_fingerprint: row.get(7)?,
                    },
                    payload,
                    prev_hash: row.get(9)?,
                    event_hash: row.get(10)?,
                    signature: row.get(11)?,
                    signer_pubkey: row.get(12)?,
                })
            })
            .map_err(|e| RciError::Storage(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| RciError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    // --- Step Manifests & Structured Log Chunks ---

    pub fn upsert_step_manifest(&self, manifest: &StepManifest) -> Result<()> {
        let json =
            serde_json::to_string(manifest).map_err(|e| RciError::Storage(e.to_string()))?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO step_manifests (run_id, step_id, attempt, manifest_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(run_id, step_id, attempt) DO UPDATE SET manifest_json = excluded.manifest_json",
            params![manifest.run_id, manifest.step_id, manifest.attempt as i64, json],
        )
        .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_latest_step_manifest(&self, run_id: &str, step_id: &str) -> Result<StepManifest> {
        let conn = self.conn.lock().unwrap();
        let json: String = conn
            .query_row(
                "SELECT manifest_json FROM step_manifests WHERE run_id = ?1 AND step_id = ?2 ORDER BY attempt DESC LIMIT 1",
                params![run_id, step_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| RciError::Storage(e.to_string()))?
            .ok_or_else(|| RciError::NotFound(format!("manifest {run_id}:{step_id}")))?;
        serde_json::from_str(&json).map_err(|e| RciError::Storage(e.to_string()))
    }

    pub fn list_run_manifests(&self, run_id: &str) -> Result<BTreeMap<String, StepManifest>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT step_id, manifest_json FROM step_manifests WHERE run_id = ?1 ORDER BY attempt ASC",
            )
            .map_err(|e| RciError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![run_id], |row| {
                let step_id: String = row.get(0)?;
                let json: String = row.get(1)?;
                Ok((step_id, json))
            })
            .map_err(|e| RciError::Storage(e.to_string()))?;
        let mut map = BTreeMap::new();
        for r in rows {
            let (step_id, json) = r.map_err(|e| RciError::Storage(e.to_string()))?;
            let manifest: StepManifest =
                serde_json::from_str(&json).map_err(|e| RciError::Storage(e.to_string()))?;
            map.insert(step_id, manifest);
        }
        Ok(map)
    }

    pub fn append_log_frame(
        &self,
        run_id: &str,
        step_id: &str,
        chunk_seq: u64,
        frame_json: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO step_log_chunks (run_id, step_id, chunk_seq, frame_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![run_id, step_id, chunk_seq as i64, frame_json],
        )
        .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_log_frames(&self, run_id: &str, step_id: &str) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT frame_json FROM step_log_chunks WHERE run_id = ?1 AND step_id = ?2 ORDER BY chunk_seq ASC",
            )
            .map_err(|e| RciError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![run_id, step_id], |row| row.get(0))
            .map_err(|e| RciError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| RciError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    // --- Vault Secrets ---

    pub fn next_secret_version(&self, scope: &str, name: &str) -> Result<u32> {
        let conn = self.conn.lock().unwrap();
        let max_v: Option<i64> = conn
            .query_row(
                "SELECT MAX(version) FROM vault_secrets WHERE scope = ?1 AND name = ?2",
                params![scope, name],
                |row| row.get(0),
            )
            .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(max_v.unwrap_or(0) as u32 + 1)
    }

    pub fn put_secret_record(&self, rec: &EncryptedSecretRecord) -> Result<()> {
        let allowed_json = serde_json::to_string(&rec.allowed_steps)
            .map_err(|e| RciError::Storage(e.to_string()))?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO vault_secrets (scope, name, version, dek_nonce, wrapped_dek, payload_nonce, ciphertext, hmac_commitment, allowed_steps_json, created_at_ns, created_by, deleted)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                rec.scope,
                rec.name,
                rec.version as i64,
                rec.dek_nonce,
                rec.wrapped_dek,
                rec.payload_nonce,
                rec.ciphertext,
                rec.hmac_commitment,
                allowed_json,
                rec.created_at_ns as i64,
                rec.created_by,
                if rec.deleted { 1 } else { 0 },
            ],
        )
        .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn update_wrapped_dek(&self, rec: &EncryptedSecretRecord) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE vault_secrets SET dek_nonce = ?1, wrapped_dek = ?2 WHERE scope = ?3 AND name = ?4 AND version = ?5",
            params![rec.dek_nonce, rec.wrapped_dek, rec.scope, rec.name, rec.version as i64],
        )
        .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_latest_secret(&self, scope: &str, name: &str) -> Result<EncryptedSecretRecord> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT scope, name, version, dek_nonce, wrapped_dek, payload_nonce, ciphertext, hmac_commitment, allowed_steps_json, created_at_ns, created_by, deleted
             FROM vault_secrets
             WHERE scope = ?1 AND name = ?2 AND deleted = 0
             ORDER BY version DESC LIMIT 1",
            params![scope, name],
            |row| {
                let allowed_json: String = row.get(8)?;
                let allowed_steps = serde_json::from_str(&allowed_json).unwrap_or_default();
                Ok(EncryptedSecretRecord {
                    scope: row.get(0)?,
                    name: row.get(1)?,
                    version: row.get::<_, i64>(2)? as u32,
                    dek_nonce: row.get(3)?,
                    wrapped_dek: row.get(4)?,
                    payload_nonce: row.get(5)?,
                    ciphertext: row.get(6)?,
                    hmac_commitment: row.get(7)?,
                    allowed_steps,
                    created_at_ns: row.get::<_, i64>(9)? as u64,
                    created_by: row.get(10)?,
                    deleted: row.get::<_, i64>(11)? != 0,
                })
            },
        )
        .optional()
        .map_err(|e| RciError::Storage(e.to_string()))?
        .ok_or_else(|| RciError::NotFound(format!("secret {scope}/{name}")))
    }

    pub fn list_secrets_metadata(&self) -> Result<Vec<SecretMetadata>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT v.scope, v.name, v.version, v.hmac_commitment, v.allowed_steps_json, v.created_at_ns, v.created_by
                 FROM vault_secrets v
                 INNER JOIN (
                     SELECT scope, name, MAX(version) AS max_ver
                     FROM vault_secrets
                     WHERE deleted = 0
                     GROUP BY scope, name
                 ) latest ON v.scope = latest.scope AND v.name = latest.name AND v.version = latest.max_ver
                 WHERE v.deleted = 0
                 ORDER BY v.scope ASC, v.name ASC",
            )
            .map_err(|e| RciError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map([], |row| {
                let allowed_json: String = row.get(4)?;
                let allowed_steps = serde_json::from_str(&allowed_json).unwrap_or_default();
                Ok(SecretMetadata {
                    scope: row.get(0)?,
                    name: row.get(1)?,
                    version: row.get::<_, i64>(2)? as u32,
                    hmac_commitment: row.get(3)?,
                    allowed_steps,
                    created_at_ns: row.get::<_, i64>(5)? as u64,
                    created_by: row.get(6)?,
                })
            })
            .map_err(|e| RciError::Storage(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| RciError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn list_all_secret_records(&self) -> Result<Vec<EncryptedSecretRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT scope, name, version, dek_nonce, wrapped_dek, payload_nonce, ciphertext, hmac_commitment, allowed_steps_json, created_at_ns, created_by, deleted
                 FROM vault_secrets WHERE deleted = 0",
            )
            .map_err(|e| RciError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                let allowed_json: String = row.get(8)?;
                Ok(EncryptedSecretRecord {
                    scope: row.get(0)?,
                    name: row.get(1)?,
                    version: row.get::<_, i64>(2)? as u32,
                    dek_nonce: row.get(3)?,
                    wrapped_dek: row.get(4)?,
                    payload_nonce: row.get(5)?,
                    ciphertext: row.get(6)?,
                    hmac_commitment: row.get(7)?,
                    allowed_steps: serde_json::from_str(&allowed_json).unwrap_or_default(),
                    created_at_ns: row.get::<_, i64>(9)? as u64,
                    created_by: row.get(10)?,
                    deleted: row.get::<_, i64>(11)? != 0,
                })
            })
            .map_err(|e| RciError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| RciError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn soft_delete_secret(&self, scope: &str, name: &str) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        let n = conn
            .execute(
                "UPDATE vault_secrets SET deleted = 1 WHERE scope = ?1 AND name = ?2 AND deleted = 0",
                params![scope, name],
            )
            .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(n)
    }

    // --- Runners & Enrollment Tokens ---

    pub fn upsert_runner(&self, runner: &RunnerRecord) -> Result<()> {
        let json = serde_json::to_string(runner).map_err(|e| RciError::Storage(e.to_string()))?;
        let status = serde_json::to_string(&runner.status)
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO runners (runner_id, record_json, status, last_heartbeat_ns)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(runner_id) DO UPDATE SET record_json = excluded.record_json, status = excluded.status, last_heartbeat_ns = excluded.last_heartbeat_ns",
            params![runner.runner_id, json, status, runner.last_heartbeat_ns as i64],
        )
        .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_runners(&self) -> Result<Vec<RunnerRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT record_json FROM runners ORDER BY runner_id ASC")
            .map_err(|e| RciError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| RciError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            let json = r.map_err(|e| RciError::Storage(e.to_string()))?;
            let rec: RunnerRecord =
                serde_json::from_str(&json).map_err(|e| RciError::Storage(e.to_string()))?;
            out.push(rec);
        }
        Ok(out)
    }

    pub fn update_runner_status(&self, runner_id: &str, status: RunnerStatus) -> Result<RunnerRecord> {
        let conn = self.conn.lock().unwrap();
        let existing: Option<String> = conn
            .query_row(
                "SELECT record_json FROM runners WHERE runner_id = ?1",
                params![runner_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| RciError::Storage(e.to_string()))?;
        let json = existing.ok_or_else(|| RciError::NotFound(format!("runner {runner_id}")))?;
        let mut runner: RunnerRecord =
            serde_json::from_str(&json).map_err(|e| RciError::Storage(e.to_string()))?;
        match status {
            RunnerStatus::Cordoned | RunnerStatus::Draining => {
                runner.admin_status = Some(status);
                if runner.status != RunnerStatus::Offline {
                    runner.status = status;
                }
            }
            RunnerStatus::Online => {
                runner.admin_status = None;
                runner.status = RunnerStatus::Online;
            }
            RunnerStatus::Offline => {
                if runner.admin_status.is_none()
                    && matches!(
                        runner.status,
                        RunnerStatus::Cordoned | RunnerStatus::Draining
                    )
                {
                    runner.admin_status = Some(runner.status);
                }
                runner.status = RunnerStatus::Offline;
            }
        }
        let updated_json =
            serde_json::to_string(&runner).map_err(|e| RciError::Storage(e.to_string()))?;
        let status_str = serde_json::to_string(&runner.status)
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        conn.execute(
            "UPDATE runners SET record_json = ?1, status = ?2, last_heartbeat_ns = ?3 WHERE runner_id = ?4",
            params![
                updated_json,
                status_str,
                runner.last_heartbeat_ns as i64,
                runner.runner_id
            ],
        )
        .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(runner)
    }

    /// Atomically records a runner heartbeat while preserving any persisted operator/scaler
    /// administrative status (`Cordoned` or `Draining`) under a single database lock.
    ///
    /// Returns `Ok(true)` if the runner transitioned back from `Offline`.
    pub fn record_runner_heartbeat(&self, runner: &mut RunnerRecord) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let existing: Option<String> = conn
            .query_row(
                "SELECT record_json FROM runners WHERE runner_id = ?1",
                params![runner.runner_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| RciError::Storage(e.to_string()))?;

        let mut recovered_from_offline = false;
        if let Some(prev_json) = existing
            && let Ok(prev) = serde_json::from_str::<RunnerRecord>(&prev_json)
        {
            if let Some(admin) = prev.effective_admin_status() {
                runner.status = admin;
                runner.admin_status = Some(admin);
            }
            if prev.status == RunnerStatus::Offline {
                recovered_from_offline = true;
            }
        }

        let json = serde_json::to_string(runner).map_err(|e| RciError::Storage(e.to_string()))?;
        let status = serde_json::to_string(&runner.status)
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        conn.execute(
            "INSERT INTO runners (runner_id, record_json, status, last_heartbeat_ns)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(runner_id) DO UPDATE SET record_json = excluded.record_json, status = excluded.status, last_heartbeat_ns = excluded.last_heartbeat_ns",
            params![runner.runner_id, json, status, runner.last_heartbeat_ns as i64],
        )
        .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(recovered_from_offline)
    }

    pub fn delete_runner(&self, runner_id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let deleted = conn
            .execute("DELETE FROM runners WHERE runner_id = ?1", params![runner_id])
            .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(deleted > 0)
    }

    /// Atomically updates only `active_steps` for a runner without overwriting concurrent
    /// `status`, `admin_status`, or `last_heartbeat_ns` updates.
    pub fn update_runner_active_steps(&self, runner_id: &str, active_steps: u32) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let existing: Option<String> = conn
            .query_row(
                "SELECT record_json FROM runners WHERE runner_id = ?1",
                params![runner_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| RciError::Storage(e.to_string()))?;
        let Some(json) = existing else {
            return Ok(false);
        };
        let mut rec: RunnerRecord =
            serde_json::from_str(&json).map_err(|e| RciError::Storage(e.to_string()))?;
        rec.active_steps = active_steps;
        let updated_json =
            serde_json::to_string(&rec).map_err(|e| RciError::Storage(e.to_string()))?;
        conn.execute(
            "UPDATE runners SET record_json = ?1 WHERE runner_id = ?2",
            params![updated_json, runner_id],
        )
        .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(true)
    }

    pub fn insert_enrollment_token(
        &self,
        token_hash: &str,
        created_at_ns: u64,
        expires_at_ns: u64,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO enrollment_tokens (token_hash, created_at_ns, expires_at_ns) VALUES (?1, ?2, ?3)",
            params![token_hash, created_at_ns as i64, expires_at_ns as i64],
        )
        .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn consume_enrollment_token(
        &self,
        token_hash: &str,
        runner_id: &str,
        now_ns: u64,
    ) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let updated = conn
            .execute(
                "UPDATE enrollment_tokens SET used_by_runner = ?1 WHERE token_hash = ?2 AND used_by_runner IS NULL AND expires_at_ns >= ?3",
                params![runner_id, token_hash, now_ns as i64],
            )
            .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(updated == 1)
    }

    // --- Rolling P75 Step Durations ---

    pub fn record_step_duration(
        &self,
        pipeline_name: &str,
        step_id: &str,
        duration_ms: u64,
        now_ns: u64,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO step_durations (pipeline_name, step_id, duration_ms, recorded_at_ns) VALUES (?1, ?2, ?3, ?4)",
            params![pipeline_name, step_id, duration_ms as i64, now_ns as i64],
        )
        .map_err(|e| RciError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn p75_step_durations(&self, pipeline_name: &str) -> Result<BTreeMap<String, u64>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT step_id, duration_ms FROM step_durations WHERE pipeline_name = ?1 ORDER BY step_id ASC, recorded_at_ns DESC",
            )
            .map_err(|e| RciError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![pipeline_name], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64))
            })
            .map_err(|e| RciError::Storage(e.to_string()))?;

        let mut buckets: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        for r in rows {
            let (step, dur) = r.map_err(|e| RciError::Storage(e.to_string()))?;
            let list = buckets.entry(step).or_default();
            if list.len() < 50 {
                list.push(dur);
            }
        }
        let mut out = BTreeMap::new();
        for (step, mut vals) in buckets {
            if vals.is_empty() {
                continue;
            }
            vals.sort_unstable();
            let idx = ((vals.len() as f64) * 0.75).ceil() as usize;
            let idx = idx.saturating_sub(1).min(vals.len() - 1);
            out.insert(step, vals[idx]);
        }
        Ok(out)
    }

    /// Online SQLite snapshot backup (`rci admin backup`).
    pub fn backup_to(&self, dest: &Path) -> Result<()> {
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = self.conn.lock().unwrap();
        let dest_str = dest.to_string_lossy().replace('\'', "''");
        conn.execute(&format!("VACUUM INTO '{dest_str}'"), [])
            .map_err(|e| RciError::Storage(format!("online SQLite backup failed: {e}")))?;
        Ok(())
    }

    /// Raw SQL handle helper for tests (e.g. verifying append-only triggers reject UPDATE/DELETE).
    #[cfg(test)]
    pub(crate) fn exec_raw_for_test(&self, sql: &str) -> std::result::Result<usize, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(sql, [])
    }
}
