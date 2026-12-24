//! Hybrid-GPU startup optimization for Linux Wayland systems.

#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_os = "linux")]
const INTEL_VENDOR: &str = "0x8086";
#[cfg(target_os = "linux")]
const AMD_VENDOR: &str = "0x1002";
#[cfg(target_os = "linux")]
const NVIDIA_VENDOR: &str = "0x10de";

#[cfg(target_os = "linux")]
static EDDA_SET_VK_DRIVER_FILES: AtomicBool = AtomicBool::new(false);

/// Returns `true` iff `prefer_integrated_vulkan_icd()` set `VK_DRIVER_FILES` on Linux.
pub fn edda_set_vk_driver_files() -> bool {
    #[cfg(target_os = "linux")]
    {
        EDDA_SET_VK_DRIVER_FILES.load(Ordering::Acquire)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// On hybrid Linux systems (Intel/AMD iGPU + NVIDIA dGPU), pins `VK_DRIVER_FILES`
/// to the integrated Mesa Vulkan ICD so startup skips waking the discrete GPU.
pub fn prefer_integrated_vulkan_icd() {
    #[cfg(target_os = "linux")]
    prefer_integrated_linux();
}

#[cfg(target_os = "linux")]
fn prefer_integrated_linux() {
    if has_user_gpu_override(|key| std::env::var_os(key).is_some()) {
        return;
    }
    let Some(icd_path) = detect_hybrid_igpu_icd() else {
        return;
    };
    // SAFETY: Called at the very start of `main()` before any worker threads are spawned.
    unsafe {
        std::env::set_var("VK_DRIVER_FILES", icd_path);
    }
    EDDA_SET_VK_DRIVER_FILES.store(true, Ordering::Release);
}

#[cfg(target_os = "linux")]
fn has_user_gpu_override(is_set: impl Fn(&str) -> bool) -> bool {
    [
        "VK_DRIVER_FILES",
        "VK_ICD_FILENAMES",
        "__NV_PRIME_RENDER_OFFLOAD",
        "EDDA_USE_DGPU",
    ]
    .into_iter()
    .any(is_set)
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

#[cfg(test)]
mod tests {
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn edda_set_vk_driver_files_is_false_off_linux() {
        assert!(!super::edda_set_vk_driver_files());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn respects_each_user_override_without_mutating_the_process_environment() {
        assert!(!super::has_user_gpu_override(|_| false));
        for key in [
            "VK_DRIVER_FILES",
            "VK_ICD_FILENAMES",
            "__NV_PRIME_RENDER_OFFLOAD",
            "EDDA_USE_DGPU",
        ] {
            assert!(super::has_user_gpu_override(|name| name == key));
        }
    }
}
