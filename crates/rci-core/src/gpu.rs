use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::pipeline::{ResourceSpec, TargetTuple};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuApi {
    Cuda,
    Rocm,
    Vulkan,
    Metal,
    Dx12,
    Directml,
    Opencl,
}

impl GpuApi {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Cuda => "cuda",
            Self::Rocm => "rocm",
            Self::Vulkan => "vulkan",
            Self::Metal => "metal",
            Self::Dx12 => "dx12",
            Self::Directml => "directml",
            Self::Opencl => "opencl",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuVendor {
    Nvidia,
    Amd,
    Apple,
    Intel,
    Qualcomm,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuDevice {
    pub device_id: String,
    pub index: u32,
    pub vendor: GpuVendor,
    pub model: String,
    pub driver: String,
    pub vram_total_bytes: u64,
    pub vram_free_bytes: u64,
    pub supported_apis: Vec<GpuApi>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuBinding {
    pub device_id: String,
    pub device_index: u32,
    pub vendor: GpuVendor,
    pub model: String,
    pub driver: String,
    pub exclusive: bool,
    pub env_vars: BTreeMap<String, String>,
    pub vram_before_bytes: Option<u64>,
    pub vram_after_bytes: Option<u64>,
    pub peak_vram_bytes: Option<u64>,
}

impl GpuBinding {
    pub fn from_device(dev: &GpuDevice, exclusive: bool) -> Self {
        let mut env_vars = BTreeMap::new();
        let idx = dev.index.to_string();
        match dev.vendor {
            GpuVendor::Nvidia => {
                env_vars.insert("CUDA_VISIBLE_DEVICES".to_string(), idx.clone());
                env_vars.insert("MESA_VK_DEVICE_SELECT".to_string(), dev.device_id.clone());
            }
            GpuVendor::Amd => {
                env_vars.insert("ROCR_VISIBLE_DEVICES".to_string(), idx.clone());
                env_vars.insert("HIP_VISIBLE_DEVICES".to_string(), idx.clone());
                env_vars.insert("MESA_VK_DEVICE_SELECT".to_string(), dev.device_id.clone());
            }
            GpuVendor::Apple => {
                env_vars.insert("MTL_DEVICE".to_string(), dev.device_id.clone());
            }
            GpuVendor::Intel | GpuVendor::Qualcomm | GpuVendor::Unknown => {
                env_vars.insert("MESA_VK_DEVICE_SELECT".to_string(), dev.device_id.clone());
                env_vars.insert("DXGI_ADAPTER_INDEX".to_string(), idx.clone());
            }
        }
        env_vars.insert("RCI_GPU_DEVICE_ID".to_string(), dev.device_id.clone());
        env_vars.insert("RCI_GPU_MODEL".to_string(), dev.model.clone());
        env_vars.insert("RCI_GPU_DRIVER".to_string(), dev.driver.clone());

        Self {
            device_id: dev.device_id.clone(),
            device_index: dev.index,
            vendor: dev.vendor,
            model: dev.model.clone(),
            driver: dev.driver.clone(),
            exclusive,
            env_vars,
            vram_before_bytes: Some(dev.vram_total_bytes.saturating_sub(dev.vram_free_bytes)),
            vram_after_bytes: None,
            peak_vram_bytes: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RunnerStatus {
    Online,
    Cordoned,
    Draining,
    Offline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuSlotLease {
    pub runner_id: String,
    pub device_id: String,
    pub run_id: String,
    pub step_id: String,
    pub exclusive: bool,
    pub leased_at_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerRecord {
    pub runner_id: String,
    pub hostname: String,
    pub target: TargetTuple,
    pub cert_fingerprint: String,
    pub pubkey_hex: String,
    pub supervision_driver: String,
    pub workspace_fs: String,
    pub cpu_cores: u32,
    pub memory_total_bytes: u64,
    pub memory_used_bytes: u64,
    pub load_avg_1m: f32,
    pub max_concurrent_steps: u32,
    pub active_steps: u32,
    pub gpus: Vec<GpuDevice>,
    pub status: RunnerStatus,
    /// Persistent operator/scaler administrative status (`Cordoned` or `Draining`),
    /// preserved independently of liveness (`Offline`) across heartbeat timeouts and reconnects.
    #[serde(default)]
    pub admin_status: Option<RunnerStatus>,
    pub last_heartbeat_ns: u64,
    pub labels: BTreeMap<String, String>,
}

impl RunnerRecord {
    pub fn is_elastic(&self) -> bool {
        self.labels.get("elastic").is_some_and(|v| v == "true")
    }

    pub fn effective_admin_status(&self) -> Option<RunnerStatus> {
        self.admin_status.or_else(|| {
            matches!(self.status, RunnerStatus::Cordoned | RunnerStatus::Draining)
                .then_some(self.status)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotMatchResult {
    Matched {
        runner_id: String,
        gpu_device_ids: Vec<String>,
    },
    Waiting {
        reason: String,
    },
    /// The step is pinned to a runner whose static hardware/target can never satisfy it.
    Incompatible {
        reason: String,
    },
}

/// Stateless matcher that evaluates candidate runners and currently active GPU leases.
pub struct GpuSlotMatcher;

impl GpuSlotMatcher {
    pub fn match_step(
        target: Option<&TargetTuple>,
        resources: &ResourceSpec,
        runners: &[RunnerRecord],
        active_leases: &[GpuSlotLease],
    ) -> SlotMatchResult {
        Self::match_step_with_affinity(target, resources, runners, active_leases, None, &[])
    }

    pub fn runner_satisfies_gpu_hardware(runner: &RunnerRecord, req: &ResourceSpec) -> bool {
        if req.gpu == 0 {
            return true;
        }
        let min_vram = req.gpu_vram_min_bytes().ok().flatten().unwrap_or(0);
        let matching = runner
            .gpus
            .iter()
            .filter(|g| {
                let api_ok = match req.gpu_api {
                    Some(api) => g.supported_apis.contains(&api),
                    None => true,
                };
                api_ok && g.vram_total_bytes >= min_vram
            })
            .count();
        matching >= req.gpu as usize
    }

    pub fn match_step_with_affinity(
        target: Option<&TargetTuple>,
        resources: &ResourceSpec,
        runners: &[RunnerRecord],
        active_leases: &[GpuSlotLease],
        pinned_runner: Option<&str>,
        group_hardware_reqs: &[ResourceSpec],
    ) -> SlotMatchResult {
        let min_vram = resources.gpu_vram_min_bytes().ok().flatten().unwrap_or(0);

        if let Some(pinned_id) = pinned_runner {
            let Some(runner) = runners.iter().find(|r| r.runner_id == pinned_id) else {
                return SlotMatchResult::Waiting {
                    reason: format!("pinned_runner_unavailable[{pinned_id}]"),
                };
            };
            if runner.status != RunnerStatus::Online {
                return SlotMatchResult::Waiting {
                    reason: format!("pinned_runner_unavailable[{pinned_id}]"),
                };
            }
            if let Some(t) = target
                && &runner.target != t
            {
                return SlotMatchResult::Incompatible {
                    reason: format!(
                        "pinned_runner_target_mismatch[{pinned_id}]: runner is {}, step requires {}",
                        runner.target.display_key(),
                        t.display_key()
                    ),
                };
            }
            if resources.gpu > 0 && !Self::runner_satisfies_gpu_hardware(runner, resources) {
                let api_str = resources.gpu_api.map(|a| a.as_str()).unwrap_or("any");
                return SlotMatchResult::Incompatible {
                    reason: format!("no_capable_gpu[{api_str}] on pinned runner {pinned_id}"),
                };
            }
            if runner.active_steps >= runner.max_concurrent_steps {
                return SlotMatchResult::Waiting {
                    reason: format!("pinned_runner_busy[{pinned_id}]"),
                };
            }
            if resources.gpu == 0 {
                return SlotMatchResult::Matched {
                    runner_id: runner.runner_id.clone(),
                    gpu_device_ids: vec![],
                };
            }
            return Self::match_gpus_on_runner(runner, target, resources, min_vram, active_leases);
        }

        let target_runners: Vec<&RunnerRecord> = runners
            .iter()
            .filter(|r| {
                r.status == RunnerStatus::Online
                    && match target {
                        Some(t) => &r.target == t,
                        None => true,
                    }
            })
            .collect();

        if target_runners.is_empty() {
            let target_str = target
                .map(|t| t.display_key())
                .unwrap_or_else(|| "any".to_string());
            return SlotMatchResult::Waiting {
                reason: format!("no_online_runner[{target_str}]"),
            };
        }

        // Filter candidates so an affinity pin satisfies every step's GPU hardware in the group
        let group_capable: Vec<&RunnerRecord> = if group_hardware_reqs.is_empty() {
            target_runners
        } else {
            let filtered: Vec<&RunnerRecord> = target_runners
                .into_iter()
                .filter(|r| {
                    group_hardware_reqs
                        .iter()
                        .all(|req| Self::runner_satisfies_gpu_hardware(r, req))
                })
                .collect();
            if filtered.is_empty() {
                let target_str = target
                    .map(|t| t.display_key())
                    .unwrap_or_else(|| "any".to_string());
                let api_str = group_hardware_reqs
                    .iter()
                    .find_map(|r| r.gpu_api)
                    .map(|a| a.as_str())
                    .unwrap_or("any");
                return SlotMatchResult::Waiting {
                    reason: format!("no_capable_gpu[{api_str}] on {target_str}"),
                };
            }
            filtered
        };

        let mut saw_capable_gpu_hardware = false;
        let mut saw_capacity_busy = false;

        // Prefer on-prem runners over elastic overflow runners; within each tier pick least busy
        let mut candidates = group_capable;
        candidates.sort_by_key(|r| (r.is_elastic(), r.active_steps, r.runner_id.clone()));

        for runner in candidates {
            if runner.active_steps >= runner.max_concurrent_steps {
                saw_capacity_busy = true;
                continue;
            }

            if resources.gpu == 0 {
                return SlotMatchResult::Matched {
                    runner_id: runner.runner_id.clone(),
                    gpu_device_ids: vec![],
                };
            }

            let matching_gpus: Vec<&GpuDevice> = runner
                .gpus
                .iter()
                .filter(|g| {
                    let api_ok = match resources.gpu_api {
                        Some(api) => g.supported_apis.contains(&api),
                        None => true,
                    };
                    let vram_ok = g.vram_total_bytes >= min_vram;
                    api_ok && vram_ok
                })
                .collect();

            if matching_gpus.len() < resources.gpu as usize {
                continue;
            }
            saw_capable_gpu_hardware = true;

            let available_gpus: Vec<&GpuDevice> = matching_gpus
                .into_iter()
                .filter(|g| {
                    let leases_on_dev: Vec<&GpuSlotLease> = active_leases
                        .iter()
                        .filter(|l| l.runner_id == runner.runner_id && l.device_id == g.device_id)
                        .collect();
                    if resources.gpu_exclusive {
                        leases_on_dev.is_empty()
                    } else {
                        !leases_on_dev.iter().any(|l| l.exclusive)
                    }
                })
                .collect();

            if available_gpus.len() >= resources.gpu as usize {
                let ids = available_gpus
                    .into_iter()
                    .take(resources.gpu as usize)
                    .map(|g| g.device_id.clone())
                    .collect();
                return SlotMatchResult::Matched {
                    runner_id: runner.runner_id.clone(),
                    gpu_device_ids: ids,
                };
            }
        }

        let target_str = target
            .map(|t| t.display_key())
            .unwrap_or_else(|| "any".to_string());
        if resources.gpu > 0 {
            let api_str = resources
                .gpu_api
                .map(|a| a.as_str())
                .unwrap_or("any");
            if saw_capable_gpu_hardware {
                SlotMatchResult::Waiting {
                    reason: format!("gpu_slot[{api_str}] on {target_str}"),
                }
            } else {
                SlotMatchResult::Waiting {
                    reason: format!("no_capable_gpu[{api_str}] on {target_str}"),
                }
            }
        } else if saw_capacity_busy {
            SlotMatchResult::Waiting {
                reason: format!("runner_capacity on {target_str}"),
            }
        } else {
            SlotMatchResult::Waiting {
                reason: format!("no_eligible_runner[{target_str}]"),
            }
        }
    }

    fn match_gpus_on_runner(
        runner: &RunnerRecord,
        target: Option<&TargetTuple>,
        resources: &ResourceSpec,
        min_vram: u64,
        active_leases: &[GpuSlotLease],
    ) -> SlotMatchResult {
        let matching_gpus: Vec<&GpuDevice> = runner
            .gpus
            .iter()
            .filter(|g| {
                let api_ok = match resources.gpu_api {
                    Some(api) => g.supported_apis.contains(&api),
                    None => true,
                };
                let vram_ok = g.vram_total_bytes >= min_vram;
                api_ok && vram_ok
            })
            .collect();

        let target_str = target
            .map(|t| t.display_key())
            .unwrap_or_else(|| "any".to_string());
        let api_str = resources.gpu_api.map(|a| a.as_str()).unwrap_or("any");

        if matching_gpus.len() < resources.gpu as usize {
            return SlotMatchResult::Waiting {
                reason: format!("no_capable_gpu[{api_str}] on {target_str}"),
            };
        }

        let available_gpus: Vec<&GpuDevice> = matching_gpus
            .into_iter()
            .filter(|g| {
                let leases_on_dev: Vec<&GpuSlotLease> = active_leases
                    .iter()
                    .filter(|l| l.runner_id == runner.runner_id && l.device_id == g.device_id)
                    .collect();
                if resources.gpu_exclusive {
                    leases_on_dev.is_empty()
                } else {
                    !leases_on_dev.iter().any(|l| l.exclusive)
                }
            })
            .collect();

        if available_gpus.len() >= resources.gpu as usize {
            let ids = available_gpus
                .into_iter()
                .take(resources.gpu as usize)
                .map(|g| g.device_id.clone())
                .collect();
            SlotMatchResult::Matched {
                runner_id: runner.runner_id.clone(),
                gpu_device_ids: ids,
            }
        } else {
            SlotMatchResult::Waiting {
                reason: format!("gpu_slot[{api_str}] on {target_str}"),
            }
        }
    }
}
