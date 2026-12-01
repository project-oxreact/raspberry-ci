use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Result;
use rci_core::pipeline::ReadinessSpec;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifySignal {
    Ready,
    Milestone(String),
}

/// Starts a per-step `rci-notify` IPC endpoint (`RCI_NOTIFY_SOCKET`) that accepts
/// `READY=1` and `READY=milestone:<name>` messages from supervised steps.
pub struct NotifyListener {
    pub socket_addr: String,
    pub rx: mpsc::UnboundedReceiver<NotifySignal>,
    cleanup_path: Option<PathBuf>,
    handle: tokio::task::JoinHandle<()>,
}

impl NotifyListener {
    pub async fn bind(run_id: &str, step_id: &str) -> Result<Self> {
        let (tx, rx) = mpsc::unbounded_channel();

        #[cfg(unix)]
        {
            let safe: String = step_id
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' })
                .collect();
            let sock_path = std::env::temp_dir().join(format!(
                "rci-notify-{}-{}-{}.sock",
                run_id,
                safe,
                std::process::id()
            ));
            let _ = std::fs::remove_file(&sock_path);
            let listener = tokio::net::UnixListener::bind(&sock_path)?;
            let socket_addr = sock_path.to_string_lossy().to_string();
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let mut reader = BufReader::new(stream);
                        let mut line = String::new();
                        while let Ok(n) = reader.read_line(&mut line).await {
                            if n == 0 {
                                break;
                            }
                            if let Some(sig) = parse_notify_line(&line) {
                                let _ = tx.send(sig);
                            }
                            line.clear();
                        }
                    });
                }
            });
            return Ok(Self {
                socket_addr,
                rx,
                cleanup_path: Some(sock_path),
                handle,
            });
        }

        #[cfg(not(unix))]
        {
            let _ = (run_id, step_id);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?.to_string();
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let mut reader = BufReader::new(stream);
                        let mut line = String::new();
                        while let Ok(n) = reader.read_line(&mut line).await {
                            if n == 0 {
                                break;
                            }
                            if let Some(sig) = parse_notify_line(&line) {
                                let _ = tx.send(sig);
                            }
                            line.clear();
                        }
                    });
                }
            });
            Ok(Self {
                socket_addr: addr,
                rx,
                cleanup_path: None,
                handle,
            })
        }
    }
}

impl Drop for NotifyListener {
    fn drop(&mut self) {
        self.handle.abort();
        if let Some(p) = &self.cleanup_path {
            let _ = std::fs::remove_file(p);
        }
    }
}

pub fn parse_notify_line(line: &str) -> Option<NotifySignal> {
    let trimmed = line.trim();
    if trimmed == "READY=1" || trimmed == "READY=true" {
        return Some(NotifySignal::Ready);
    }
    if let Some(m) = trimmed.strip_prefix("READY=milestone:") {
        let name = m.trim();
        if !name.is_empty() {
            return Some(NotifySignal::Milestone(name.to_string()));
        }
    }
    None
}

/// Runs active readiness probes (`tcp-port`, `http`, `exec`) until ready or timeout.
pub async fn wait_for_readiness_probe(spec: &ReadinessSpec) -> Result<bool> {
    match spec {
        ReadinessSpec::TcpPort {
            port,
            host,
            interval_ms,
            timeout_ms,
        } => {
            let deadline = Instant::now() + Duration::from_millis(*timeout_ms);
            let addr = format!("{host}:{port}");
            while Instant::now() < deadline {
                if tokio::net::TcpStream::connect(&addr).await.is_ok() {
                    return Ok(true);
                }
                tokio::time::sleep(Duration::from_millis(*interval_ms)).await;
            }
            Ok(false)
        }
        ReadinessSpec::Http {
            url,
            expected_status,
            interval_ms,
            timeout_ms,
        } => {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_millis((*interval_ms).max(1000)))
                .build()?;
            let deadline = Instant::now() + Duration::from_millis(*timeout_ms);
            while Instant::now() < deadline {
                if let Ok(resp) = client.get(url).send().await {
                    if resp.status().as_u16() == *expected_status {
                        return Ok(true);
                    }
                }
                tokio::time::sleep(Duration::from_millis(*interval_ms)).await;
            }
            Ok(false)
        }
        ReadinessSpec::Exec {
            argv,
            interval_ms,
            timeout_ms,
        } => {
            if argv.is_empty() {
                return Ok(true);
            }
            let deadline = Instant::now() + Duration::from_millis(*timeout_ms);
            while Instant::now() < deadline {
                let status = tokio::process::Command::new(&argv[0])
                    .args(&argv[1..])
                    .status()
                    .await;
                if let Ok(s) = status {
                    if s.success() {
                        return Ok(true);
                    }
                }
                tokio::time::sleep(Duration::from_millis(*interval_ms)).await;
            }
            Ok(false)
        }
        ReadinessSpec::RciNotify { .. } => {
            // Handled via NotifyListener IPC directly in executor
            Ok(true)
        }
    }
}
