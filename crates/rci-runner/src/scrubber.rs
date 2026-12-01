use aho_corasick::AhoCorasick;
use base64::Engine;
use rci_core::vault::EphemeralSecret;
use zeroize::Zeroize;

pub const REDACTED_MARKER: &str = "[REDACTED:rci-vault]";

/// Runner-edge Aho-Corasick scrubber that scrubs raw secrets as well as Base64,
/// URL-safe Base64, and percent-encoded variants before logs ever leave the runner.
pub struct SecretScrubber {
    matcher: Option<AhoCorasick>,
    patterns: Vec<String>,
}

impl SecretScrubber {
    pub fn from_secrets(secrets: &[EphemeralSecret]) -> Self {
        let mut patterns: Vec<String> = Vec::new();
        for s in secrets {
            if s.value.is_empty() {
                continue;
            }
            push_variants(&mut patterns, &s.value);
        }
        patterns.sort_by_key(|p| std::cmp::Reverse(p.len()));
        patterns.dedup();

        let matcher = if patterns.is_empty() {
            None
        } else {
            AhoCorasick::new(&patterns).ok()
        };

        Self { matcher, patterns }
    }

    pub fn scrub(&self, input: &str) -> String {
        match &self.matcher {
            Some(ac) => {
                let replacements = vec![REDACTED_MARKER; self.patterns.len()];
                ac.replace_all(input, &replacements)
            }
            None => input.to_string(),
        }
    }
}

impl Drop for SecretScrubber {
    fn drop(&mut self) {
        for p in &mut self.patterns {
            p.zeroize();
        }
        self.patterns.clear();
    }
}

fn push_variants(out: &mut Vec<String>, raw: &str) {
    out.push(raw.to_string());
    // Standard Base64
    let b64 = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
    if b64.len() >= 4 {
        out.push(b64);
    }
    // URL-safe Base64 (no pad)
    let b64_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_bytes());
    if b64_url.len() >= 4 {
        out.push(b64_url);
    }
    // Percent / URL encoded
    let url_enc = percent_encode(raw);
    if url_enc != raw {
        out.push(url_enc);
    }
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Best-effort OS memory locking (`mlock` on Unix) for secret buffers in runner RAM.
pub fn lock_secret_memory(secrets: &[EphemeralSecret]) {
    #[cfg(unix)]
    {
        for s in secrets {
            let bytes = s.value.as_bytes();
            if !bytes.is_empty() {
                // SAFETY: valid slice pointer and length; failure (e.g. RLIMIT_MEMLOCK) is non-fatal.
                unsafe {
                    let _ = libc::mlock(bytes.as_ptr() as *const libc::c_void, bytes.len());
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = secrets;
    }
}

pub fn unlock_secret_memory(secrets: &[EphemeralSecret]) {
    #[cfg(unix)]
    {
        for s in secrets {
            let bytes = s.value.as_bytes();
            if !bytes.is_empty() {
                unsafe {
                    let _ = libc::munlock(bytes.as_ptr() as *const libc::c_void, bytes.len());
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = secrets;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_raw_base64_and_url_encoded_secrets() {
        let secret = EphemeralSecret {
            name: "API_TOKEN".to_string(),
            scope: "default".to_string(),
            version: 1,
            value: "s3cr3t/tok+en=42!".to_string(),
            hmac_commitment: "hmac-sha256:00".to_string(),
            ttl_secs: 60,
        };
        let scrubber = SecretScrubber::from_secrets(&[secret.clone()]);
        let b64 = base64::engine::general_purpose::STANDARD.encode(secret.value.as_bytes());
        let line = format!(
            "raw={} b64={} url=s3cr3t%2Ftok%2Ben%3D42%21 ok=yes",
            secret.value, b64
        );
        let scrubbed = scrubber.scrub(&line);
        assert!(!scrubbed.contains("s3cr3t"));
        assert!(!scrubbed.contains(&b64));
        assert!(scrubbed.contains("ok=yes"));
        assert_eq!(scrubbed.matches(REDACTED_MARKER).count(), 3);
    }
}
