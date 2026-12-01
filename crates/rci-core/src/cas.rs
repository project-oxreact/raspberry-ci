use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::{RciError, Result};

/// Storage trait for Content-Addressable Store (local filesystem default; S3-compatible behind trait).
pub trait CasStore: Send + Sync {
    fn put_bytes(&self, data: &[u8]) -> Result<String>;
    fn get_bytes(&self, digest: &str) -> Result<Vec<u8>>;
    fn exists(&self, digest: &str) -> bool;
}

/// Self-hosted Local Filesystem CAS:
/// `<root>/blobs/sha256/<ab>/<full_hex>` with atomic staging in `<root>/tmp/`.
#[derive(Debug, Clone)]
pub struct LocalCas {
    blobs_dir: PathBuf,
    tmp_dir: PathBuf,
}

impl LocalCas {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref();
        let blobs_dir = root.join("blobs").join("sha256");
        let tmp_dir = root.join("tmp");
        fs::create_dir_all(&blobs_dir)?;
        fs::create_dir_all(&tmp_dir)?;
        Ok(Self { blobs_dir, tmp_dir })
    }

    pub fn blob_path(&self, digest: &str) -> Result<PathBuf> {
        let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(RciError::Cas(format!("invalid sha256 digest `{digest}`")));
        }
        let prefix = &hex[0..2];
        Ok(self.blobs_dir.join(prefix).join(hex))
    }

    pub fn put_file(&self, path: &Path) -> Result<String> {
        let bytes = fs::read(path)?;
        self.put_bytes(&bytes)
    }

    /// Snapshot a directory tree into a deterministic manifest JSON stored in CAS.
    pub fn snapshot_directory(&self, dir: &Path) -> Result<String> {
        let mut entries = Vec::new();
        for entry in walkdir::WalkDir::new(dir).sort_by_file_name() {
            let entry = entry.map_err(|e| RciError::Cas(e.to_string()))?;
            if entry.file_type().is_file() {
                let rel = entry
                    .path()
                    .strip_prefix(dir)
                    .unwrap_or(entry.path())
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel.starts_with(".git/") || rel.starts_with("target/") {
                    continue;
                }
                let data = fs::read(entry.path())?;
                let hash = format!("sha256:{}", hex::encode(Sha256::digest(&data)));
                entries.push(serde_json::json!({
                    "path": rel,
                    "size": data.len(),
                    "digest": hash,
                }));
            }
        }
        let manifest = serde_json::to_vec(&entries).map_err(|e| RciError::Cas(e.to_string()))?;
        self.put_bytes(&manifest)
    }
}

impl CasStore for LocalCas {
    fn put_bytes(&self, data: &[u8]) -> Result<String> {
        let hex = hex::encode(Sha256::digest(data));
        let digest = format!("sha256:{hex}");
        let dest = self.blob_path(&digest)?;
        if dest.exists() {
            return Ok(digest);
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut tmp = tempfile::NamedTempFile::new_in(&self.tmp_dir)?;
        tmp.write_all(data)?;
        tmp.flush()?;
        tmp.persist(&dest)
            .map_err(|e| RciError::Cas(format!("atomic CAS persist failed: {}", e.error)))?;
        Ok(digest)
    }

    fn get_bytes(&self, digest: &str) -> Result<Vec<u8>> {
        let path = self.blob_path(digest)?;
        if !path.exists() {
            return Err(RciError::NotFound(format!("CAS blob {digest}")));
        }
        let bytes = fs::read(&path)?;
        let actual = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        let expected = if digest.starts_with("sha256:") {
            digest.to_string()
        } else {
            format!("sha256:{digest}")
        };
        if actual != expected {
            return Err(RciError::Cas(format!(
                "CAS integrity violation for {expected}: actual {actual}"
            )));
        }
        Ok(bytes)
    }

    fn exists(&self, digest: &str) -> bool {
        self.blob_path(digest).is_ok_and(|p| p.exists())
    }
}
