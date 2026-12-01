use std::ffi::{CStr, c_char, c_int, c_uint, c_void};

use rci_core::gpu::{GpuApi, GpuDevice, GpuVendor};

/// Dynamically probes host GPUs without hard-linking vendor SDKs (`dlopen` NVML + OS sysfs/native probes).
pub fn discover_gpus() -> Vec<GpuDevice> {
    let mut devices = Vec::new();

    // 1. Try NVML via runtime dlopen (`libnvidia-ml.so.1` on Linux, `nvml.dll` on Windows)
    if let Some(nv_gpus) = probe_nvml_dlopen() {
        devices.extend(nv_gpus);
    }

    // 2. Linux DRM / ROCm sysfs probe for AMD/Intel/Vulkan GPUs not covered by NVML
    #[cfg(target_os = "linux")]
    {
        let drm = probe_linux_drm_sysfs();
        for g in drm {
            if !devices.iter().any(|existing| existing.device_id == g.device_id) {
                devices.push(g);
            }
        }
    }

    // 3. macOS Metal / Apple Silicon probe
    #[cfg(target_os = "macos")]
    {
        devices.extend(probe_macos_metal());
    }

    // 4. Optional synthetic GPU override for testing/simulation (`RCI_SIMULATE_GPU="NVIDIA RTX 4090:24GiB:560.35.03"`)
    if let Ok(sim) = std::env::var("RCI_SIMULATE_GPU") {
        let parts: Vec<&str> = sim.split(':').collect();
        let model = parts.first().copied().unwrap_or("Simulated GPU").to_string();
        let vram_bytes = parts
            .get(1)
            .and_then(|s| rci_core::pipeline::parse_byte_size(s).ok())
            .unwrap_or(8 * 1024 * 1024 * 1024);
        let driver = parts.get(2).copied().unwrap_or("sim-1.0").to_string();
        devices.push(GpuDevice {
            device_id: format!("sim:gpu:{}", devices.len()),
            index: devices.len() as u32,
            vendor: if model.to_ascii_lowercase().contains("amd") {
                GpuVendor::Amd
            } else if model.to_ascii_lowercase().contains("apple") {
                GpuVendor::Apple
            } else {
                GpuVendor::Nvidia
            },
            model,
            driver,
            vram_total_bytes: vram_bytes,
            vram_free_bytes: vram_bytes,
            supported_apis: vec![GpuApi::Cuda, GpuApi::Vulkan, GpuApi::Opencl],
        });
    }

    devices
}

#[repr(C)]
struct NvmlMemory {
    total: u64,
    free: u64,
    used: u64,
}

#[repr(C)]
struct NvmlPciInfo {
    bus_id_legacy: [c_char; 16],
    domain: c_uint,
    bus: c_uint,
    device: c_uint,
    pci_device_id: c_uint,
    pci_sub_system_id: c_uint,
    bus_id: [c_char; 32],
}

fn probe_nvml_dlopen() -> Option<Vec<GpuDevice>> {
    let lib_names: &[&str] = if cfg!(target_os = "windows") {
        &["nvml.dll"]
    } else if cfg!(target_os = "linux") {
        &["libnvidia-ml.so.1", "libnvidia-ml.so"]
    } else {
        return None;
    };

    let lib = lib_names
        .iter()
        .find_map(|name| unsafe { libloading::Library::new(name).ok() })?;

    unsafe {
        type InitFn = unsafe extern "C" fn() -> c_int;
        type ShutdownFn = unsafe extern "C" fn() -> c_int;
        type CountFn = unsafe extern "C" fn(*mut c_uint) -> c_int;
        type DriverFn = unsafe extern "C" fn(*mut c_char, c_uint) -> c_int;
        type HandleFn = unsafe extern "C" fn(c_uint, *mut *mut c_void) -> c_int;
        type NameFn = unsafe extern "C" fn(*mut c_void, *mut c_char, c_uint) -> c_int;
        type MemFn = unsafe extern "C" fn(*mut c_void, *mut NvmlMemory) -> c_int;
        type PciFn = unsafe extern "C" fn(*mut c_void, *mut NvmlPciInfo) -> c_int;

        let init: libloading::Symbol<InitFn> = lib
            .get(b"nvmlInit_v2\0")
            .or_else(|_| lib.get(b"nvmlInit\0"))
            .ok()?;
        let shutdown: libloading::Symbol<ShutdownFn> = lib.get(b"nvmlShutdown\0").ok()?;
        let get_count: libloading::Symbol<CountFn> = lib
            .get(b"nvmlDeviceGetCount_v2\0")
            .or_else(|_| lib.get(b"nvmlDeviceGetCount\0"))
            .ok()?;
        let get_driver: libloading::Symbol<DriverFn> =
            lib.get(b"nvmlSystemGetDriverVersion\0").ok()?;
        let get_handle: libloading::Symbol<HandleFn> = lib
            .get(b"nvmlDeviceGetHandleByIndex_v2\0")
            .or_else(|_| lib.get(b"nvmlDeviceGetHandleByIndex\0"))
            .ok()?;
        let get_name: libloading::Symbol<NameFn> = lib.get(b"nvmlDeviceGetName\0").ok()?;
        let get_mem: libloading::Symbol<MemFn> = lib.get(b"nvmlDeviceGetMemoryInfo\0").ok()?;
        let get_pci: libloading::Symbol<PciFn> = lib
            .get(b"nvmlDeviceGetPciInfo_v3\0")
            .or_else(|_| lib.get(b"nvmlDeviceGetPciInfo\0"))
            .ok()?;

        if init() != 0 {
            return None;
        }

        let mut driver_buf = [0 as c_char; 96];
        let driver = if get_driver(driver_buf.as_mut_ptr(), driver_buf.len() as c_uint) == 0 {
            CStr::from_ptr(driver_buf.as_ptr())
                .to_string_lossy()
                .to_string()
        } else {
            "unknown".to_string()
        };

        let mut count: c_uint = 0;
        let mut out = Vec::new();
        if get_count(&mut count) == 0 {
            for idx in 0..count {
                let mut handle: *mut c_void = std::ptr::null_mut();
                if get_handle(idx, &mut handle) != 0 {
                    continue;
                }
                let mut name_buf = [0 as c_char; 96];
                let model = if get_name(handle, name_buf.as_mut_ptr(), name_buf.len() as c_uint) == 0
                {
                    CStr::from_ptr(name_buf.as_ptr())
                        .to_string_lossy()
                        .to_string()
                } else {
                    format!("NVIDIA GPU #{idx}")
                };

                let mut mem = NvmlMemory {
                    total: 0,
                    free: 0,
                    used: 0,
                };
                let _ = get_mem(handle, &mut mem);

                let mut pci: NvmlPciInfo = std::mem::zeroed();
                let device_id = if get_pci(handle, &mut pci) == 0 {
                    let bus = CStr::from_ptr(pci.bus_id.as_ptr())
                        .to_string_lossy()
                        .to_ascii_lowercase();
                    if bus.is_empty() {
                        format!("nvidia:{idx}")
                    } else {
                        format!("pci:{bus}")
                    }
                } else {
                    format!("nvidia:{idx}")
                };

                let mut apis = vec![GpuApi::Cuda, GpuApi::Vulkan, GpuApi::Opencl];
                if cfg!(target_os = "windows") {
                    apis.push(GpuApi::Dx12);
                    apis.push(GpuApi::Directml);
                }

                out.push(GpuDevice {
                    device_id,
                    index: idx,
                    vendor: GpuVendor::Nvidia,
                    model,
                    driver: driver.clone(),
                    vram_total_bytes: mem.total,
                    vram_free_bytes: mem.free,
                    supported_apis: apis,
                });
            }
        }
        let _ = shutdown();
        Some(out)
    }
}

#[cfg(target_os = "linux")]
fn probe_linux_drm_sysfs() -> Vec<GpuDevice> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/drm") else {
        return out;
    };
    let mut cards: Vec<_> = entries
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            name.starts_with("card") && !name.contains('-')
        })
        .collect();
    cards.sort_by_key(|e| e.file_name());

    for (idx, card) in cards.into_iter().enumerate() {
        let dev_dir = card.path().join("device");
        let vendor_hex = std::fs::read_to_string(dev_dir.join("vendor"))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let vendor = match vendor_hex.as_str() {
            "0x10de" => GpuVendor::Nvidia,
            "0x1002" => GpuVendor::Amd,
            "0x8086" => GpuVendor::Intel,
            _ => continue,
        };
        let pci_slot = std::fs::read_link(&dev_dir)
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
            .unwrap_or_else(|| format!("drm-card-{idx}"));
        let device_id = format!("pci:{pci_slot}");

        let vram_total = std::fs::read_to_string(dev_dir.join("mem_info_vram_total"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let vram_used = std::fs::read_to_string(dev_dir.join("mem_info_vram_used"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let driver = std::fs::read_link(dev_dir.join("driver"))
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().to_string()))
            .unwrap_or_else(|| "drm".to_string());

        let apis = match vendor {
            GpuVendor::Amd => vec![GpuApi::Rocm, GpuApi::Vulkan, GpuApi::Opencl],
            GpuVendor::Nvidia => vec![GpuApi::Cuda, GpuApi::Vulkan, GpuApi::Opencl],
            GpuVendor::Intel => vec![GpuApi::Vulkan, GpuApi::Opencl],
            _ => vec![GpuApi::Vulkan],
        };

        out.push(GpuDevice {
            device_id,
            index: idx as u32,
            vendor,
            model: format!("{:?} GPU ({pci_slot})", vendor),
            driver,
            vram_total_bytes: vram_total,
            vram_free_bytes: vram_total.saturating_sub(vram_used),
            supported_apis: apis,
        });
    }
    out
}

#[cfg(target_os = "macos")]
fn probe_macos_metal() -> Vec<GpuDevice> {
    let model = std::process::Command::new("sysctl")
        .args(["-n", "machdep.cpu.brand_string"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Apple Metal GPU".to_string());
    let mem_bytes = std::process::Command::new("sysctl")
        .args(["-n", "hw.memsize"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok())
        .unwrap_or(8 * 1024 * 1024 * 1024);

    vec![GpuDevice {
        device_id: "metal:0".to_string(),
        index: 0,
        vendor: GpuVendor::Apple,
        model: format!("{model} (Metal)"),
        driver: "Apple Metal".to_string(),
        vram_total_bytes: mem_bytes,
        vram_free_bytes: mem_bytes / 2,
        supported_apis: vec![GpuApi::Metal],
    }]
}

/// Probes host CPU cores, memory total/used, and 1m load average.
pub fn probe_host_metrics() -> (u32, u64, u64, f32) {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(4);

    #[cfg(target_os = "linux")]
    {
        let mut total_kb = 0u64;
        let mut avail_kb = 0u64;
        if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
            for line in meminfo.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    total_kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                    avail_kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                }
            }
        }
        let load = std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f32>().ok()))
            .unwrap_or(0.0);
        let total = total_kb * 1024;
        let used = total.saturating_sub(avail_kb * 1024);
        return (cores, total, used, load);
    }

    #[cfg(not(target_os = "linux"))]
    {
        (cores, 16 * 1024 * 1024 * 1024, 4 * 1024 * 1024 * 1024, 0.25)
    }
}
