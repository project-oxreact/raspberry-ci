use std::fs;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{RciError, Result};
use crate::ledger::SecretLeaseCommitment;

type HmacSha256 = Hmac<Sha256>;

/// Master Key Encryption Key (256-bit) held strictly in zeroized memory.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey {
    bytes: [u8; 32],
}

impl MasterKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Derive KEK from a passphrase via Argon2id (m=64MiB, t=3, p=4) per spec §7.1.
    pub fn derive_argon2id(passphrase: &str, salt: &[u8; 16]) -> Result<Self> {
        let params = Params::new(64 * 1024, 3, 4, Some(32))
            .map_err(|e| RciError::Vault(format!("invalid argon2 params: {e}")))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; 32];
        argon2
            .hash_password_into(passphrase.as_bytes(), salt, &mut out)
            .map_err(|e| RciError::Vault(format!("argon2id derivation failed: {e}")))?;
        Ok(Self { bytes: out })
    }

    /// Load a 256-bit hex-encoded KEK from a keyfile, enforcing strict `0600` permissions on Unix.
    pub fn load_keyfile(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(path)?;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(RciError::Vault(format!(
                    "keyfile {} has insecure permissions {:04o}; expected 0600",
                    path.display(),
                    mode
                )));
            }
        }
        let raw = fs::read_to_string(path)?;
        let decoded = hex::decode(raw.trim())
            .map_err(|e| RciError::Vault(format!("invalid hex keyfile: {e}")))?;
        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| RciError::Vault("keyfile must contain exactly 32 bytes (64 hex chars)".to_string()))?;
        Ok(Self { bytes: arr })
    }

    pub fn write_keyfile(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, hex::encode(self.bytes))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }
}

/// Envelope-encrypted secret blob stored in SQLite (`vault_secrets`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedSecretRecord {
    pub name: String,
    pub scope: String,
    pub version: u32,
    pub dek_nonce: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub payload_nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub hmac_commitment: String,
    pub allowed_steps: Vec<String>,
    pub created_at_ns: u64,
    pub created_by: String,
    pub deleted: bool,
}

/// Public metadata returned by API/UI/CLI (never contains plaintext or ciphertext).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub name: String,
    pub scope: String,
    pub version: u32,
    pub hmac_commitment: String,
    pub allowed_steps: Vec<String>,
    pub created_at_ns: u64,
    pub created_by: String,
}

impl From<&EncryptedSecretRecord> for SecretMetadata {
    fn from(r: &EncryptedSecretRecord) -> Self {
        Self {
            name: r.name.clone(),
            scope: r.scope.clone(),
            version: r.version,
            hmac_commitment: r.hmac_commitment.clone(),
            allowed_steps: r.allowed_steps.clone(),
            created_at_ns: r.created_at_ns,
            created_by: r.created_by.clone(),
        }
    }
}

/// Ephemeral decrypted secret delivered strictly over mTLS to a runner in RAM.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct EphemeralSecret {
    pub name: String,
    pub scope: String,
    pub version: u32,
    pub value: String,
    pub hmac_commitment: String,
    pub ttl_secs: u64,
}

impl EphemeralSecret {
    pub fn commitment(&self) -> SecretLeaseCommitment {
        SecretLeaseCommitment {
            secret_name: self.name.clone(),
            scope: self.scope.clone(),
            version: self.version,
            ttl_secs: self.ttl_secs,
            hmac_commitment: self.hmac_commitment.clone(),
        }
    }
}

pub struct VaultCrypto {
    kek: MasterKey,
}

impl VaultCrypto {
    pub fn new(kek: MasterKey) -> Self {
        Self { kek }
    }

    pub fn aad(scope: &str, name: &str, version: u32) -> String {
        format!("rci-secret-v1:{scope}:{name}:{version}")
    }

    /// Computes keyed HMAC-SHA256 commitment of a secret version using the KEK so reviewers
    /// can diff whether a secret changed between runs without exposing plaintext.
    pub fn hmac_commitment(&self, scope: &str, name: &str, version: u32, plaintext: &[u8]) -> String {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.kek.as_bytes())
            .expect("HMAC accepts any key size");
        mac.update(Self::aad(scope, name, version).as_bytes());
        mac.update(b":");
        mac.update(plaintext);
        format!("hmac-sha256:{}", hex::encode(mac.finalize().into_bytes()))
    }

    /// Encrypts plaintext using a fresh random 256-bit DEK and wraps DEK with KEK (XChaCha20-Poly1305).
    pub fn encrypt_secret(
        &self,
        scope: &str,
        name: &str,
        version: u32,
        plaintext: &[u8],
        allowed_steps: Vec<String>,
        created_at_ns: u64,
        created_by: String,
    ) -> Result<EncryptedSecretRecord> {
        let mut dek = [0u8; 32];
        OsRng.fill_bytes(&mut dek);

        let mut payload_nonce = [0u8; 24];
        OsRng.fill_bytes(&mut payload_nonce);

        let aad = Self::aad(scope, name, version);
        let data_cipher = XChaCha20Poly1305::new((&dek).into());
        let ciphertext = data_cipher
            .encrypt(
                XNonce::from_slice(&payload_nonce),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| RciError::Vault(format!("payload encryption failed: {e}")))?;

        let mut dek_nonce = [0u8; 24];
        OsRng.fill_bytes(&mut dek_nonce);
        let kek_cipher = XChaCha20Poly1305::new(self.kek.as_bytes().into());
        let wrapped_dek = kek_cipher
            .encrypt(
                XNonce::from_slice(&dek_nonce),
                Payload {
                    msg: &dek,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| RciError::Vault(format!("DEK wrap failed: {e}")))?;

        dek.zeroize();

        let hmac_commitment = self.hmac_commitment(scope, name, version, plaintext);

        Ok(EncryptedSecretRecord {
            name: name.to_string(),
            scope: scope.to_string(),
            version,
            dek_nonce: dek_nonce.to_vec(),
            wrapped_dek,
            payload_nonce: payload_nonce.to_vec(),
            ciphertext,
            hmac_commitment,
            allowed_steps,
            created_at_ns,
            created_by,
            deleted: false,
        })
    }

    pub fn decrypt_secret(&self, record: &EncryptedSecretRecord) -> Result<String> {
        let aad = Self::aad(&record.scope, &record.name, record.version);
        let kek_cipher = XChaCha20Poly1305::new(self.kek.as_bytes().into());
        let mut dek = kek_cipher
            .decrypt(
                XNonce::from_slice(&record.dek_nonce),
                Payload {
                    msg: &record.wrapped_dek,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| RciError::Vault(format!("DEK unwrap failed: {e}")))?;

        let dek_arr: [u8; 32] = dek
            .as_slice()
            .try_into()
            .map_err(|_| RciError::Vault("unwrapped DEK has invalid length".to_string()))?;
        let data_cipher = XChaCha20Poly1305::new((&dek_arr).into());
        dek.zeroize();

        let mut plain = data_cipher
            .decrypt(
                XNonce::from_slice(&record.payload_nonce),
                Payload {
                    msg: &record.ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| RciError::Vault(format!("payload decryption failed: {e}")))?;

        let out = String::from_utf8(plain.clone())
            .map_err(|e| RciError::Vault(format!("secret plaintext is not UTF-8: {e}")))?;
        plain.zeroize();
        Ok(out)
    }

    /// Re-wraps a secret's DEK under a new KEK without touching or re-encrypting the secret payload.
    pub fn rewrap_dek(
        &self,
        record: &EncryptedSecretRecord,
        new_kek: &MasterKey,
    ) -> Result<EncryptedSecretRecord> {
        let aad = Self::aad(&record.scope, &record.name, record.version);
        let old_cipher = XChaCha20Poly1305::new(self.kek.as_bytes().into());
        let mut dek = old_cipher
            .decrypt(
                XNonce::from_slice(&record.dek_nonce),
                Payload {
                    msg: &record.wrapped_dek,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| RciError::Vault(format!("DEK unwrap during rotation failed: {e}")))?;

        let mut new_dek_nonce = [0u8; 24];
        OsRng.fill_bytes(&mut new_dek_nonce);
        let new_cipher = XChaCha20Poly1305::new(new_kek.as_bytes().into());
        let new_wrapped = new_cipher
            .encrypt(
                XNonce::from_slice(&new_dek_nonce),
                Payload {
                    msg: &dek,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| RciError::Vault(format!("DEK re-wrap failed: {e}")))?;
        dek.zeroize();

        let mut updated = record.clone();
        updated.dek_nonce = new_dek_nonce.to_vec();
        updated.wrapped_dek = new_wrapped;
        Ok(updated)
    }

    /// Verifies step policy and mints an ephemeral secret lease in RAM.
    pub fn mint_step_lease(
        &self,
        step_id: &str,
        record: &EncryptedSecretRecord,
        ttl_secs: u64,
    ) -> Result<EphemeralSecret> {
        let allowed = record.allowed_steps.is_empty()
            || record
                .allowed_steps
                .iter()
                .any(|s| s == "*" || s == step_id);
        if !allowed {
            return Err(RciError::SecretAccessDenied {
                step: step_id.to_string(),
                secret: record.name.clone(),
            });
        }
        let value = self.decrypt_secret(record)?;
        Ok(EphemeralSecret {
            name: record.name.clone(),
            scope: record.scope.clone(),
            version: record.version,
            value,
            hmac_commitment: record.hmac_commitment.clone(),
            ttl_secs,
        })
    }
}
