use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogStream {
    Stdout,
    Stderr,
    System,
}

/// Structured, Merkle-framed log chunk streamed as `application/x-ndjson`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogFrame {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub stream: LogStream,
    pub text: String,
    pub chunk_hash: String,
    pub running_merkle_root: String,
}

/// Incremental binary/chained Merkle log accumulator producing verifiable leaf hashes and root.
#[derive(Debug, Default)]
pub struct MerkleLogBuilder {
    leaf_hashes: Vec<[u8; 32]>,
    seq: u64,
}

impl MerkleLogBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, stream: LogStream, text: String, timestamp_ns: u64) -> LogFrame {
        self.seq += 1;
        let stream_tag = match stream {
            LogStream::Stdout => b"stdout:",
            LogStream::Stderr => b"stderr:",
            LogStream::System => b"system:",
        };
        let mut hasher = Sha256::new();
        hasher.update(b"rci-log-leaf-v1:");
        hasher.update(self.seq.to_be_bytes());
        hasher.update(timestamp_ns.to_be_bytes());
        hasher.update(stream_tag);
        hasher.update(text.as_bytes());
        let leaf: [u8; 32] = hasher.finalize().into();
        self.leaf_hashes.push(leaf);

        let root = compute_merkle_root(&self.leaf_hashes);
        LogFrame {
            seq: self.seq,
            timestamp_ns,
            stream,
            text,
            chunk_hash: format!("sha256:{}", hex::encode(leaf)),
            running_merkle_root: root,
        }
    }

    pub fn root(&self) -> String {
        compute_merkle_root(&self.leaf_hashes)
    }
}

pub fn compute_merkle_root(leaves: &[[u8; 32]]) -> String {
    if leaves.is_empty() {
        return format!("sha256:{}", hex::encode(Sha256::digest(b"rci-log-empty")));
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut hasher = Sha256::new();
            hasher.update(b"rci-log-node-v1:");
            hasher.update(pair[0]);
            if pair.len() == 2 {
                hasher.update(pair[1]);
            } else {
                hasher.update(pair[0]);
            }
            next.push(hasher.finalize().into());
        }
        level = next;
    }
    format!("sha256:{}", hex::encode(level[0]))
}

pub fn verify_log_frames(frames: &[LogFrame]) -> bool {
    let mut builder = MerkleLogBuilder::new();
    for frame in frames {
        let recomputed = builder.push(frame.stream, frame.text.clone(), frame.timestamp_ns);
        if recomputed.chunk_hash != frame.chunk_hash
            || recomputed.running_merkle_root != frame.running_merkle_root
            || recomputed.seq != frame.seq
        {
            return false;
        }
    }
    true
}
