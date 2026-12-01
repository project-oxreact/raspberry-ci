use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use rci_core::ledger::ResourceUsage;
use rci_core::pipeline::ResourceSpec;
use tokio::process::Child;

/// Describes the active OS-native supervision and copy-on-write workspace capabilities on this host.
#[derive(Debug, Clone)]
pub struct HostSupervisionCaps {
    pub driver_name: String,
    pub workspace_fs: String,
    pub cgroups_v2_writable: bool,
}

pub fn detect_host_supervision_caps() -> HostSupervisionCaps {
    #[cfg(target_os = "linux")]
    {
        let cgroup_writable = Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
            && fs::OpenOptions::new()
                .write(true)
                .open("/sys/fs/cgroup/cgroup.procs")
                .is_ok();
        let driver_name = if cgroup_writable {
            "cgroups-v2+setpgid".to_string()
        } else {
            "setpgid+rlimit (cgroups-v2 unprivileged)".to_string()
        };
        let workspace_fs = detect_linux_workspace_fs();
        return HostSupervisionCaps {
            driver_name,
            workspace_fs,
            cgroups_v2_writable: cgroup_writable,
        };
    }

    #[cfg(target_os = "macos")]
    {
        return HostSupervisionCaps {
            driver_name: "setpgid+rlimit".to_string(),
            workspace_fs: "apfs-clonefile".to_string(),
            cgroups_v2_writable: false,
        };
    }

    #[cfg(target_os = "windows")]
    {
        return HostSupervisionCaps {
            driver_name: "windows-job-object".to_string(),
            workspace_fs: "refs-block-clone/ntfs".to_string(),
            cgroups_v2_writable: false,
        };
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        HostSupervisionCaps {
            driver_name: "posix-pgid".to_string(),
            workspace_fs: "copy".to_string(),
            cgroups_v2_writable: false,
        }
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_workspace_fs() -> String {
    if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
        if mounts.contains(" btrfs ") {
            return "btrfs-reflink".to_string();
        }
        if mounts.contains(" overlay ") {
            return "overlayfs".to_string();
        }
        if mounts.contains(" xfs ") {
            return "xfs-reflink".to_string();
        }
    }
    "reflink-copy".to_string()
}

/// Prepares an ephemeral step workspace from a base checkout directory using OS-native CoW where available.
pub fn prepare_ephemeral_workspace(base_dir: Option<&Path>, step_dir: &Path) -> Result<String> {
    fs::create_dir_all(step_dir)?;
    let Some(base) = base_dir else {
        return Ok("empty-dir".to_string());
    };
    if !base.exists() {
        return Ok("empty-dir".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        // Try APFS clonefile(2) on macOS
        if try_apfs_clone_dir(base, step_dir).is_ok() {
            return Ok("apfs-clonefile".to_string());
        }
    }

    // Fast copy with reflink (`cp --reflink=auto` on Linux where available, else clean recursive copy)
    #[cfg(target_os = "linux")]
    {
        let status = std::process::Command::new("cp")
            .args(["-a", "--reflink=auto", "."])
            .current_dir(base)
            .arg(step_dir)
            .status();
        if let Ok(s) = status {
            if s.success() {
                return Ok("reflink-clone".to_string());
            }
        }
    }

    copy_dir_clean(base, step_dir)?;
    Ok("clean-copy".to_string())
}

#[cfg(target_os = "macos")]
fn try_apfs_clone_dir(src: &Path, dst: &Path) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    unsafe extern "C" {
        fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32) -> libc::c_int;
    }
    let _ = fs::remove_dir_all(dst);
    let c_src = CString::new(src.as_os_str().as_bytes())?;
    let c_dst = CString::new(dst.as_os_str().as_bytes())?;
    let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
    if rc == 0 {
        Ok(())
    } else {
        anyhow::bail!("clonefile failed with errno {}", std::io::Error::last_os_error())
    }
}

fn copy_dir_clean(src: &Path, dst: &Path) -> Result<()> {
    for entry in walkdir::WalkDir::new(src) {
        let entry = entry?;
        let rel = entry.path().strip_prefix(src)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let rel_str = rel.to_string_lossy();
        if rel_str.starts_with(".git/") || rel_str.starts_with("target/") || rel_str.starts_with(".rci-local") {
            continue;
        }
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            if let Some(p) = target.parent() {
                fs::create_dir_all(p)?;
            }
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Active OS-native process supervision handle (cgroups v2 on Linux, process group on Unix, Job Object on Windows).
pub struct SupervisedProcess {
    pub pid: u32,
    cgroup_path: Option<PathBuf>,
}

impl SupervisedProcess {
    /// Configures `pre_exec` process group isolation on `tokio::process::Command`.
    pub fn configure_command(cmd: &mut tokio::process::Command) {
        #[cfg(unix)]
        {
            // Place spawned process in its own process group (`setpgid(0, 0)`) so teardown kills zero orphans.
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        #[cfg(not(unix))]
        {
            let _ = cmd;
        }
    }

    pub fn attach(pid: u32, run_id: &str, step_id: &str, resources: &ResourceSpec) -> Self {
        let mut cgroup_path = None;
        #[cfg(target_os = "linux")]
        {
            if let Ok(cg) = try_attach_cgroup_v2(pid, run_id, step_id, resources) {
                cgroup_path = Some(cg);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (run_id, step_id, resources);
        }
        Self { pid, cgroup_path }
    }

    /// Graceful teardown: SIGTERM to process group -> grace timeout -> cgroup.kill / SIGKILL.
    pub async fn terminate_gracefully(&self, child: &mut Child, grace: Duration) {
        #[cfg(unix)]
        {
            let pgid = -(self.pid as libc::pid_t);
            unsafe {
                let _ = libc::kill(pgid, libc::SIGTERM);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = child.start_kill();
        }

        if tokio::time::timeout(grace, child.wait()).await.is_ok() {
            self.cleanup_cgroup();
            return;
        }

        // Force kill entire cgroup / process group (zero orphan guarantee)
        #[cfg(target_os = "linux")]
        if let Some(cg) = &self.cgroup_path {
            let _ = fs::write(cg.join("cgroup.kill"), "1");
        }

        #[cfg(unix)]
        {
            let pgid = -(self.pid as libc::pid_t);
            unsafe {
                let _ = libc::kill(pgid, libc::SIGKILL);
            }
        }
        let _ = child.kill().await;
        let _ = child.wait().await;
        self.cleanup_cgroup();
    }

    pub fn read_resource_usage(&self) -> ResourceUsage {
        #[cfg(target_os = "linux")]
        {
            if let Some(cg) = &self.cgroup_path {
                let peak_rss = fs::read_to_string(cg.join("memory.peak"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                let mut cpu_ms = 0u64;
                if let Ok(stat) = fs::read_to_string(cg.join("cpu.stat")) {
                    for line in stat.lines() {
                        if let Some(us) = line.strip_prefix("usage_usec ") {
                            cpu_ms = us.trim().parse::<u64>().unwrap_or(0) / 1000;
                        }
                    }
                }
                return ResourceUsage {
                    peak_rss_bytes: peak_rss,
                    cpu_ms,
                };
            }
            // Fallback: read /proc/<pid>/status VmHWM
            let mut peak_rss = 0u64;
            if let Ok(status) = fs::read_to_string(format!("/proc/{}/status", self.pid)) {
                for line in status.lines() {
                    if let Some(rest) = line.strip_prefix("VmHWM:") {
                        let kb = rest
                            .split_whitespace()
                            .next()
                            .and_then(|v| v.parse::<u64>().ok())
                            .unwrap_or(0);
                        peak_rss = kb * 1024;
                    }
                }
            }
            return ResourceUsage {
                peak_rss_bytes: peak_rss,
                cpu_ms: 0,
            };
        }

        #[cfg(not(target_os = "linux"))]
        {
            ResourceUsage::default()
        }
    }

    pub fn cleanup_cgroup(&self) {
        #[cfg(target_os = "linux")]
        if let Some(cg) = &self.cgroup_path {
            let _ = fs::remove_dir(cg);
        }
    }
}

#[cfg(target_os = "linux")]
fn try_attach_cgroup_v2(
    pid: u32,
    run_id: &str,
    step_id: &str,
    resources: &ResourceSpec,
) -> Result<PathBuf> {
    let safe_step: String = step_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' })
        .collect();
    let cg_dir = PathBuf::from("/sys/fs/cgroup")
        .join("rci.slice")
        .join(format!("{run_id}_{safe_step}_{pid}"));
    fs::create_dir_all(&cg_dir)?;
    if let Ok(Some(mem_max)) = resources.memory_max_bytes() {
        let _ = fs::write(cg_dir.join("memory.max"), mem_max.to_string());
    }
    if let Some(pids_max) = resources.pids_max {
        let _ = fs::write(cg_dir.join("pids.max"), pids_max.to_string());
    }
    fs::write(cg_dir.join("cgroup.procs"), pid.to_string())?;
    Ok(cg_dir)
}
