//! Hybrid-GPU startup optimization for Linux Wayland systems.

#[cfg(target_os = "linux")]
use std::path::Path;

#[cfg(target_os = "linux")]
const INTEL_VENDOR: &str = "0x8086";
#[cfg(target_os = "linux")]
const AMD_VENDOR: &str = "0x1002";
#[cfg(target_os = "linux")]
const NVIDIA_VENDOR: &str = "0x10de";

/// On hybrid Linux systems (Intel/AMD iGPU + NVIDIA dGPU), pins `VK_DRIVER_FILES`
/// to the integrated Mesa Vulkan ICD so startup skips waking the discrete GPU.
pub fn prefer_integrated_vulkan_icd() {
    #[cfg(target_os = "linux")]
    prefer_integrated_linux();
}

#[cfg(target_os = "linux")]
fn prefer_integrated_linux() {
    if has_user_gpu_override() {
        return;
    }
    let Some(icd_path) = detect_hybrid_igpu_icd() else {
        return;
    };
    // SAFETY: Called at the very start of `main()` before any worker threads are spawned.
    unsafe {
        std::env::set_var("VK_DRIVER_FILES", icd_path);
    }
}

#[cfg(target_os = "linux")]
fn has_user_gpu_override() -> bool {
    [
        "VK_DRIVER_FILES",
        "VK_ICD_FILENAMES",
        "__NV_PRIME_RENDER_OFFLOAD",
        "EDDA_USE_DGPU",
    ]
    .iter()
    .any(|key| std::env::var_os(key).is_some())
}

#[cfg(target_os = "linux")]
fn detect_hybrid_igpu_icd() -> Option<&'static str> {
    let mut has_nvidia = false;
    let mut has_intel = false;
    let mut has_amd = false;

    for idx in 0..8 {
        let vendor_path = format!("/sys/class/drm/card{idx}/device/vendor");
        let Ok(raw) = std::fs::read_to_string(vendor_path) else {
            continue;
        };
        match raw.trim() {
            NVIDIA_VENDOR => has_nvidia = true,
            INTEL_VENDOR => has_intel = true,
            AMD_VENDOR => has_amd = true,
            _ => {}
        }
    }

    if !has_nvidia {
        return None;
    }
    if has_intel {
        return first_existing(&[
            "/usr/share/vulkan/icd.d/intel_icd.json",
            "/usr/share/vulkan/icd.d/intel_icd.x86_64.json",
        ]);
    }
    if has_amd {
        return first_existing(&[
            "/usr/share/vulkan/icd.d/radeon_icd.json",
            "/usr/share/vulkan/icd.d/radeon_icd.x86_64.json",
        ]);
    }
    None
}

#[cfg(target_os = "linux")]
fn first_existing(candidates: &[&'static str]) -> Option<&'static str> {
    candidates.iter().copied().find(|p| Path::new(p).exists())
}
