use std::collections::BTreeMap;

use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{RciError, Result};
use crate::gpu::GpuBinding;

pub const GENESIS_PREV_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ActorKind {
    Server,
    Runner,
    Operator,
    Webhook,
    Vault,
    Scheduler,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub kind: ActorKind,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    pub event_type: String,
    pub timestamp_ns: u64,
    pub actor: Actor,
    pub payload: serde_json::Value,
    pub prev_hash: String,
    pub event_hash: String,
    pub signature: String,
    pub signer_pubkey: String,
}

/// Environment variable provenance record (never holds plaintext for secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVarProvenance {
    pub key: String,
    pub origin: String,
    pub is_secret: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_commitment: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResourceUsage {
    pub peak_rss_bytes: u64,
    pub cpu_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepManifest {
    pub run_id: String,
    pub step_id: String,
    pub attempt: u32,
    pub kind: String,
    pub argv: Vec<String>,
    pub shell: Option<Vec<String>>,
    pub script_sha256: Option<String>,
    pub workdir: String,
    pub workspace_method: Option<String>,
    pub workspace_snapshot_hash: Option<String>,
    pub env_provenance: Vec<EnvVarProvenance>,
    pub env_manifest_digest: String,
    pub secret_leases: Vec<SecretLeaseCommitment>,
    pub gpu_binding: Option<GpuBinding>,
    pub runner_id: Option<String>,
    pub runner_cert_fingerprint: Option<String>,
    pub exit_code: Option<i32>,
    pub duration_ms: Option<u64>,
    pub log_merkle_root: Option<String>,
    pub resource_usage: Option<ResourceUsage>,
    pub attestation_signature: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretLeaseCommitment {
    pub secret_name: String,
    pub scope: String,
    pub version: u32,
    pub ttl_secs: u64,
    pub hmac_commitment: String,
}

/// Ed25519 signer for audit ledger events and step attestations.
#[derive(Clone)]
pub struct LedgerSigner {
    signing_key: SigningKey,
}

impl LedgerSigner {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self { signing_key }
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(bytes),
        }
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    pub fn pubkey_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn sign_event(
        &self,
        seq: u64,
        run_id: impl Into<String>,
        step_id: Option<String>,
        event_type: impl Into<String>,
        timestamp_ns: u64,
        actor: Actor,
        payload: serde_json::Value,
        prev_hash: impl Into<String>,
    ) -> Result<AuditEvent> {
        let run_id = run_id.into();
        let event_type = event_type.into();
        let prev_hash = prev_hash.into();
        let canonical = canonical_event_preimage(
            seq,
            &run_id,
            step_id.as_deref(),
            &event_type,
            timestamp_ns,
            &actor,
            &payload,
            &prev_hash,
        )?;

        let hash_bytes = Sha256::digest(&canonical);
        let event_hash = format!("sha256:{}", hex::encode(hash_bytes));

        let sig: Signature = self.signing_key.sign(event_hash.as_bytes());
        let signature = format!("ed25519:{}", hex::encode(sig.to_bytes()));

        Ok(AuditEvent {
            seq,
            run_id,
            step_id,
            event_type,
            timestamp_ns,
            actor,
            payload,
            prev_hash,
            event_hash,
            signature,
            signer_pubkey: self.pubkey_hex(),
        })
    }

    pub fn sign_bytes(&self, data: &[u8]) -> String {
        let sig = self.signing_key.sign(data);
        format!("ed25519:{}", hex::encode(sig.to_bytes()))
    }
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_event_preimage(
    seq: u64,
    run_id: &str,
    step_id: Option<&str>,
    event_type: &str,
    timestamp_ns: u64,
    actor: &Actor,
    payload: &serde_json::Value,
    prev_hash: &str,
) -> Result<Vec<u8>> {
    // Canonicalize JSON keys recursively so SHA-256 verification is deterministic across Rust & JS WebCrypto.
    let canonical_payload = canonicalize_json(payload);
    let obj = serde_json::json!({
        "actor": canonicalize_json(&serde_json::to_value(actor).map_err(|e| RciError::LedgerIntegrity(e.to_string()))?),
        "event_type": event_type,
        "payload": canonical_payload,
        "prev_hash": prev_hash,
        "run_id": run_id,
        "seq": seq,
        "step_id": step_id,
        "timestamp_ns": timestamp_ns,
    });
    serde_json::to_vec(&obj).map_err(|e| RciError::LedgerIntegrity(e.to_string()))
}

pub fn canonicalize_json(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

pub fn compute_env_manifest_digest(env: &[EnvVarProvenance]) -> String {
    let mut sorted = env.to_vec();
    sorted.sort_by(|a, b| a.key.cmp(&b.key));
    let bytes = serde_json::to_vec(&sorted).unwrap_or_default();
    format!("sha256:{}", hex::encode(Sha256::digest(&bytes)))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainVerificationReport {
    pub valid: bool,
    pub event_count: usize,
    pub head_hash: String,
    pub errors: Vec<String>,
}

/// Offline SHA-256 hash chain + Ed25519 signature verifier.
pub fn verify_audit_chain(
    events: &[AuditEvent],
    expected_pubkey_hex: Option<&str>,
) -> ChainVerificationReport {
    let mut errors = Vec::new();
    let mut expected_prev = GENESIS_PREV_HASH.to_string();
    let mut expected_seq = 1u64;

    for ev in events {
        if ev.seq != expected_seq {
            errors.push(format!(
                "seq gap/mismatch: expected {expected_seq}, got {}",
                ev.seq
            ));
        }
        if ev.prev_hash != expected_prev {
            errors.push(format!(
                "seq {}: prev_hash mismatch (expected {}, got {})",
                ev.seq, expected_prev, ev.prev_hash
            ));
        }

        match canonical_event_preimage(
            ev.seq,
            &ev.run_id,
            ev.step_id.as_deref(),
            &ev.event_type,
            ev.timestamp_ns,
            &ev.actor,
            &ev.payload,
            &ev.prev_hash,
        ) {
            Ok(preimage) => {
                let recomputed = format!("sha256:{}", hex::encode(Sha256::digest(&preimage)));
                if recomputed != ev.event_hash {
                    errors.push(format!(
                        "seq {}: event_hash tampered (expected {recomputed}, got {})",
                        ev.seq, ev.event_hash
                    ));
                }
            }
            Err(e) => errors.push(format!("seq {}: canonicalization error: {e}", ev.seq)),
        }

        let pk_hex = expected_pubkey_hex.unwrap_or(&ev.signer_pubkey);
        if let Err(msg) = verify_ed25519_sig(pk_hex, ev.event_hash.as_bytes(), &ev.signature) {
            errors.push(format!("seq {}: signature invalid: {msg}", ev.seq));
        }

        expected_prev = ev.event_hash.clone();
        expected_seq = ev.seq + 1;
    }

    ChainVerificationReport {
        valid: errors.is_empty(),
        event_count: events.len(),
        head_hash: expected_prev,
        errors,
    }
}

pub fn verify_ed25519_sig(pubkey_hex: &str, message: &[u8], signature_str: &str) -> std::result::Result<(), String> {
    let sig_hex = signature_str
        .strip_prefix("ed25519:")
        .unwrap_or(signature_str);
    let pk_bytes = hex::decode(pubkey_hex).map_err(|e| format!("bad pubkey hex: {e}"))?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| "pubkey must be 32 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|e| format!("bad pubkey: {e}"))?;

    let sig_bytes = hex::decode(sig_hex).map_err(|e| format!("bad sig hex: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(message, &sig)
        .map_err(|e| format!("ed25519 verify failed: {e}"))
}

/// Export an immutable SLSA v1.0 `.intoto.jsonl` bundle containing DSSE-wrapped audit events + provenance statement.
pub fn export_intoto_jsonl(
    run_id: &str,
    pipeline_name: &str,
    pipeline_digest: &str,
    events: &[AuditEvent],
    signer: &LedgerSigner,
) -> Result<String> {
    let mut lines = Vec::with_capacity(events.len() + 1);

    // Line 1: SLSA v1.0 Provenance Statement in DSSE envelope
    let head_hash = events
        .last()
        .map(|e| e.event_hash.clone())
        .unwrap_or_else(|| GENESIS_PREV_HASH.to_string());

    let statement = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": format!("rci:run:{run_id}"),
            "digest": {
                "sha256": head_hash.strip_prefix("sha256:").unwrap_or(&head_hash)
            }
        }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://raspberry-ci.dev/pipeline/v1",
                "externalParameters": {
                    "pipeline_name": pipeline_name,
                    "pipeline_toml_digest": pipeline_digest,
                }
            },
            "runDetails": {
                "builder": {
                    "id": "https://raspberry-ci.dev/rci-server/v1",
                    "pubkey_ed25519": signer.pubkey_hex(),
                },
                "metadata": {
                    "invocationId": run_id,
                    "auditEventCount": events.len(),
                    "auditChainHead": head_hash,
                }
            }
        }
    });

    let payload_bytes =
        serde_json::to_vec(&statement).map_err(|e| RciError::LedgerIntegrity(e.to_string()))?;
    let payload_b64 = base64::engine::general_purpose::STANDARD.encode(&payload_bytes);
    let payload_type = "application/vnd.in-toto+json";
    let pae = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload_bytes.len()
    );
    let mut pae_bytes = pae.into_bytes();
    pae_bytes.extend_from_slice(&payload_bytes);
    let sig_hex = signer
        .sign_bytes(&pae_bytes)
        .strip_prefix("ed25519:")
        .unwrap_or_default()
        .to_string();

    let dsse = serde_json::json!({
        "payloadType": payload_type,
        "payload": payload_b64,
        "signatures": [{
            "keyid": signer.pubkey_hex(),
            "sig": sig_hex,
        }]
    });
    lines.push(serde_json::to_string(&dsse).map_err(|e| RciError::LedgerIntegrity(e.to_string()))?);

    // Subsequent lines: every chained AuditEvent in order
    for ev in events {
        lines.push(
            serde_json::to_string(ev).map_err(|e| RciError::LedgerIntegrity(e.to_string()))?,
        );
    }

    Ok(lines.join("\n") + "\n")
}

/// Parses and verifies an exported `.intoto.jsonl` bundle offline.
pub fn verify_intoto_jsonl(
    content: &str,
    expected_pubkey_hex: Option<&str>,
) -> Result<ChainVerificationReport> {
    let mut lines = content.lines().filter(|l| !l.trim().is_empty());
    let first_line = lines
        .next()
        .ok_or_else(|| RciError::LedgerIntegrity("empty .intoto.jsonl bundle".to_string()))?;

    let dsse: serde_json::Value = serde_json::from_str(first_line)
        .map_err(|e| RciError::LedgerIntegrity(format!("invalid DSSE envelope: {e}")))?;

    let mut errors = Vec::new();
    let payload_type = dsse["payloadType"].as_str().unwrap_or("");
    let payload_b64 = dsse["payload"].as_str().unwrap_or("");
    let payload_bytes = base64::engine::general_purpose::STANDARD
        .decode(payload_b64)
        .map_err(|e| RciError::LedgerIntegrity(format!("invalid DSSE payload base64: {e}")))?;

    let mut pae_bytes = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload_bytes.len()
    )
    .into_bytes();
    pae_bytes.extend_from_slice(&payload_bytes);

    let mut bundle_pubkey = expected_pubkey_hex.map(|s| s.to_string());
    if let Some(sig_obj) = dsse["signatures"].as_array().and_then(|a| a.first()) {
        let keyid = sig_obj["keyid"].as_str().unwrap_or("");
        let sig_hex = sig_obj["sig"].as_str().unwrap_or("");
        let verify_key = expected_pubkey_hex.unwrap_or(keyid);
        if bundle_pubkey.is_none() && !keyid.is_empty() {
            bundle_pubkey = Some(keyid.to_string());
        }
        if let Err(e) = verify_ed25519_sig(verify_key, &pae_bytes, sig_hex) {
            errors.push(format!("DSSE envelope signature invalid: {e}"));
        }
    } else {
        errors.push("DSSE envelope missing signatures".to_string());
    }

    let mut events = Vec::new();
    for (idx, line) in lines.enumerate() {
        let ev: AuditEvent = serde_json::from_str(line).map_err(|e| {
            RciError::LedgerIntegrity(format!("invalid audit event at line {}: {e}", idx + 2))
        })?;
        events.push(ev);
    }

    let mut report = verify_audit_chain(&events, bundle_pubkey.as_deref());
    if !errors.is_empty() {
        report.valid = false;
        errors.extend(report.errors);
        report.errors = errors;
    }
    Ok(report)
}
