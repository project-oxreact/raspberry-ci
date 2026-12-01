use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedWebhookEvent {
    pub forge: String,
    pub repo: String,
    pub git_ref: String,
    pub git_sha: String,
    pub pusher: String,
    pub pipeline_toml: Option<String>,
}

/// Parses webhook payloads from GitHub, GitLab, Forgejo/Gitea, or bare Git post-receive hooks.
pub fn parse_webhook(forge: &str, body: &[u8]) -> anyhow::Result<NormalizedWebhookEvent> {
    let v: serde_json::Value = serde_json::from_slice(body)?;
    match forge.to_ascii_lowercase().as_str() {
        "github" | "forgejo" | "gitea" => Ok(NormalizedWebhookEvent {
            forge: forge.to_ascii_lowercase(),
            repo: v["repository"]["full_name"]
                .as_str()
                .unwrap_or("unknown/repo")
                .to_string(),
            git_ref: v["ref"].as_str().unwrap_or("refs/heads/main").to_string(),
            git_sha: v["after"]
                .as_str()
                .or_else(|| v["head_commit"]["id"].as_str())
                .unwrap_or("0000000000000000000000000000000000000000")
                .to_string(),
            pusher: v["pusher"]["name"]
                .as_str()
                .or_else(|| v["sender"]["login"].as_str())
                .unwrap_or("webhook")
                .to_string(),
            pipeline_toml: v["pipeline_toml"].as_str().map(|s| s.to_string()),
        }),
        "gitlab" => Ok(NormalizedWebhookEvent {
            forge: "gitlab".to_string(),
            repo: v["project"]["path_with_namespace"]
                .as_str()
                .unwrap_or("unknown/repo")
                .to_string(),
            git_ref: v["ref"].as_str().unwrap_or("refs/heads/main").to_string(),
            git_sha: v["checkout_sha"]
                .as_str()
                .or_else(|| v["after"].as_str())
                .unwrap_or("0000000000000000000000000000000000000000")
                .to_string(),
            pusher: v["user_username"]
                .as_str()
                .or_else(|| v["user_name"].as_str())
                .unwrap_or("gitlab-webhook")
                .to_string(),
            pipeline_toml: v["pipeline_toml"].as_str().map(|s| s.to_string()),
        }),
        "git" | "bare" | "post-receive" => Ok(NormalizedWebhookEvent {
            forge: "bare-git".to_string(),
            repo: v["repo"].as_str().unwrap_or("local-bare-repo").to_string(),
            git_ref: v["ref"].as_str().unwrap_or("refs/heads/main").to_string(),
            git_sha: v["newrev"]
                .as_str()
                .or_else(|| v["sha"].as_str())
                .unwrap_or("HEAD")
                .to_string(),
            pusher: v["pusher"].as_str().unwrap_or("git-hook").to_string(),
            pipeline_toml: v["pipeline_toml"].as_str().map(|s| s.to_string()),
        }),
        other => anyhow::bail!("unsupported webhook forge `{other}`"),
    }
}

pub fn verify_github_hmac(secret: &str, body: &[u8], signature_header: &str) -> bool {
    let Some(sig_hex) = signature_header.strip_prefix("sha256=") else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(body);
    mac.verify_slice(&sig_bytes).is_ok()
}
