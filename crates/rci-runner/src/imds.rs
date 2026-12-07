use std::time::{Duration, Instant};

use anyhow::Result;
use rci_proto::InterruptKind;
use reqwest::StatusCode;
use serde::Deserialize;

pub const DEFAULT_IMDS_BASE_URL: &str = "http://169.254.169.254";
const IMDS_TOKEN_TTL_SECS: u64 = 21_600;
const IMDS_TOKEN_REFRESH_MARGIN_SECS: u64 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImdsNotice {
    pub kind: InterruptKind,
    pub action: Option<String>,
    pub notice_time: Option<String>,
    pub reason: String,
}

#[derive(Debug, Deserialize)]
struct SpotInstanceActionPayload {
    action: String,
    time: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RebalancePayload {
    notice_time: String,
}

/// Polls EC2 IMDSv2 endpoints for Spot interruption notices (`spot/instance-action`)
/// and rebalance recommendations (`events/recommendations/rebalance`).
pub struct ImdsSpotWatcher {
    client: reqwest::Client,
    base_url: String,
    cached_token: Option<(String, Instant)>,
    reported_rebalance: bool,
    reported_interruption: bool,
}

impl ImdsSpotWatcher {
    pub fn new(base_url: impl Into<String>) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            client,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            cached_token: None,
            reported_rebalance: false,
            reported_interruption: false,
        }
    }

    async fn get_token(&mut self) -> Result<String> {
        if let Some((tok, fetched_at)) = &self.cached_token
            && fetched_at.elapsed()
                < Duration::from_secs(IMDS_TOKEN_TTL_SECS - IMDS_TOKEN_REFRESH_MARGIN_SECS)
        {
            return Ok(tok.clone());
        }

        let url = format!("{}/latest/api/token", self.base_url);
        let resp = self
            .client
            .put(&url)
            .header(
                "X-aws-ec2-metadata-token-ttl-seconds",
                IMDS_TOKEN_TTL_SECS.to_string(),
            )
            .send()
            .await?;

        if !resp.status().is_success() {
            anyhow::bail!("IMDSv2 token request failed with status {}", resp.status());
        }
        let token = resp.text().await?.trim().to_string();
        self.cached_token = Some((token.clone(), Instant::now()));
        Ok(token)
    }

    async fn get_metadata(&mut self, path: &str) -> Result<Option<String>> {
        let mut token = self.get_token().await?;
        let url = format!("{}/latest/meta-data/{}", self.base_url, path.trim_start_matches('/'));

        let mut resp = self
            .client
            .get(&url)
            .header("X-aws-ec2-metadata-token", &token)
            .send()
            .await?;

        // Retry once with a fresh IMDSv2 token if expired/rejected
        if resp.status() == StatusCode::UNAUTHORIZED {
            self.cached_token = None;
            token = self.get_token().await?;
            resp = self
                .client
                .get(&url)
                .header("X-aws-ec2-metadata-token", &token)
                .send()
                .await?;
        }

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            anyhow::bail!("IMDSv2 GET {path} failed with status {}", resp.status());
        }
        Ok(Some(resp.text().await?))
    }

    /// Performs a single IMDSv2 poll and returns any newly observed Spot interruption
    /// or rebalance recommendation notices (each kind is emitted at most once).
    pub async fn poll_once(&mut self) -> Result<Vec<ImdsNotice>> {
        let mut notices = Vec::new();

        if !self.reported_interruption
            && let Some(body) = self.get_metadata("spot/instance-action").await?
        {
            self.reported_interruption = true;
            let (action, notice_time) = match serde_json::from_str::<SpotInstanceActionPayload>(&body)
            {
                Ok(p) => (Some(p.action), Some(p.time)),
                Err(_) => (Some("terminate".to_string()), None),
            };
            let reason = format!(
                "EC2 Spot interruption notice (action={}, time={})",
                action.as_deref().unwrap_or("terminate"),
                notice_time.as_deref().unwrap_or("unknown")
            );
            notices.push(ImdsNotice {
                kind: InterruptKind::SpotInterruption,
                action,
                notice_time,
                reason,
            });
        }

        if !self.reported_rebalance
            && !self.reported_interruption
            && let Some(body) = self
                .get_metadata("events/recommendations/rebalance")
                .await?
        {
            self.reported_rebalance = true;
            let notice_time = serde_json::from_str::<RebalancePayload>(&body)
                .ok()
                .map(|p| p.notice_time);
            let reason = format!(
                "EC2 Spot rebalance recommendation (notice_time={})",
                notice_time.as_deref().unwrap_or("unknown")
            );
            notices.push(ImdsNotice {
                kind: InterruptKind::RebalanceRecommendation,
                action: None,
                notice_time,
                reason,
            });
        }

        Ok(notices)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[derive(Default)]
    struct MockImdsState {
        rebalance_json: Option<String>,
        spot_action_json: Option<String>,
    }

    async fn spawn_mock_imds(state: Arc<Mutex<MockImdsState>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let st = state.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or_default();
                    let parts: Vec<&str> = first_line.split_whitespace().collect();
                    let (method, path) = (
                        parts.first().copied().unwrap_or(""),
                        parts.get(1).copied().unwrap_or(""),
                    );
                    let has_token = req
                        .lines()
                        .any(|l| l.to_ascii_lowercase().starts_with("x-aws-ec2-metadata-token: test-token"));

                    let (status, body) = match (method, path) {
                        ("PUT", "/latest/api/token") => ("200 OK", "test-token".to_string()),
                        ("GET", "/latest/meta-data/spot/instance-action") => {
                            if !has_token {
                                ("401 Unauthorized", String::new())
                            } else if let Some(b) = st.lock().unwrap().spot_action_json.clone() {
                                ("200 OK", b)
                            } else {
                                ("404 Not Found", String::new())
                            }
                        }
                        ("GET", "/latest/meta-data/events/recommendations/rebalance") => {
                            if !has_token {
                                ("401 Unauthorized", String::new())
                            } else if let Some(b) = st.lock().unwrap().rebalance_json.clone() {
                                ("200 OK", b)
                            } else {
                                ("404 Not Found", String::new())
                            }
                        }
                        _ => ("404 Not Found", String::new()),
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn imdsv2_watcher_detects_rebalance_and_spot_interruption_once() {
        let state = Arc::new(Mutex::new(MockImdsState::default()));
        let base_url = spawn_mock_imds(state.clone()).await;
        let mut watcher = ImdsSpotWatcher::new(base_url);

        // No notices initially (404 on both endpoints)
        assert!(watcher.poll_once().await.unwrap().is_empty());

        // Rebalance recommendation appears
        state.lock().unwrap().rebalance_json =
            Some(r#"{"noticeTime":"2026-12-07T20:00:00Z"}"#.to_string());
        let first = watcher.poll_once().await.unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].kind, InterruptKind::RebalanceRecommendation);
        assert_eq!(first[0].notice_time.as_deref(), Some("2026-12-07T20:00:00Z"));

        // Deduplicated on next poll
        assert!(watcher.poll_once().await.unwrap().is_empty());

        // Spot interruption notice appears
        state.lock().unwrap().spot_action_json =
            Some(r#"{"action":"terminate","time":"2026-12-07T20:02:00Z"}"#.to_string());
        let second = watcher.poll_once().await.unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].kind, InterruptKind::SpotInterruption);
        assert_eq!(second[0].action.as_deref(), Some("terminate"));
        assert_eq!(second[0].notice_time.as_deref(), Some("2026-12-07T20:02:00Z"));

        // Deduplicated on subsequent polls
        assert!(watcher.poll_once().await.unwrap().is_empty());
    }
}
