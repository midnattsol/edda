//! Minimal zero-dependency `libretro` core loader (supports NeoGeo/MAME/CPS via `fbneo_libretro.so`,
//! SNES via `snes9x_libretro.so`, GBA via `mgba_libretro.so`, GB via `gambatte_libretro.so`, etc.).

#[cfg(unix)]
use std::ffi::{CStr, CString, c_char, c_uint, c_void};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::Mutex;

use crate::kitty::JoypadState;

#[cfg(unix)]
const RETRO_ENVIRONMENT_SET_PIXEL_FORMAT: c_uint = 10;
#[cfg(unix)]
const RETRO_ENVIRONMENT_GET_SYSTEM_DIRECTORY: c_uint = 9;
#[cfg(unix)]
const RETRO_ENVIRONMENT_GET_SAVE_DIRECTORY: c_uint = 31;
#[cfg(unix)]
const RETRO_ENVIRONMENT_GET_CAN_DUPE: c_uint = 3;
#[cfg(unix)]
const RETRO_PIXEL_FORMAT_0RGB1555: c_uint = 0;
#[cfg(unix)]
const RETRO_PIXEL_FORMAT_XRGB8888: c_uint = 1;
#[cfg(unix)]
const RETRO_PIXEL_FORMAT_RGB565: c_uint = 2;

#[cfg(unix)]
const RETRO_DEVICE_JOYPAD: c_uint = 1;

#[cfg(unix)]
#[repr(C)]
struct RetroGameInfo {
    path: *const c_char,
    data: *const c_void,
    size: usize,
    meta: *const c_char,
}

#[cfg(unix)]
#[repr(C)]
struct RetroSystemInfo {
    library_name: *const c_char,
    library_version: *const c_char,
    valid_extensions: *const c_char,
    need_fullpath: bool,
    block_extract: bool,
}

#[cfg(unix)]
struct CoreSharedState {
    pixel_format: c_uint,
    width: u32,
    height: u32,
    rgb: Vec<u8>,
    frame_ready: bool,
    pad: JoypadState,
    system_dir: CString,
}

#[cfg(unix)]
static CORE_STATE: Mutex<Option<CoreSharedState>> = Mutex::new(None);

#[cfg(unix)]
unsafe extern "C" fn cb_environment(cmd: c_uint, data: *mut c_void) -> bool {
    match cmd {
        RETRO_ENVIRONMENT_SET_PIXEL_FORMAT if !data.is_null() => {
            let fmt = unsafe { *(data as *const c_uint) };
            if let Ok(mut guard) = CORE_STATE.lock()
                && let Some(st) = guard.as_mut()
            {
                st.pixel_format = fmt;
                return matches!(
                    fmt,
                    RETRO_PIXEL_FORMAT_0RGB1555
                        | RETRO_PIXEL_FORMAT_XRGB8888
                        | RETRO_PIXEL_FORMAT_RGB565
                );
            }
            false
        }
        RETRO_ENVIRONMENT_GET_CAN_DUPE if !data.is_null() => {
            unsafe { *(data as *mut bool) = true };
            true
        }
        RETRO_ENVIRONMENT_GET_SYSTEM_DIRECTORY | RETRO_ENVIRONMENT_GET_SAVE_DIRECTORY
            if !data.is_null() =>
        {
            if let Ok(guard) = CORE_STATE.lock()
                && let Some(st) = guard.as_ref()
            {
                unsafe { *(data as *mut *const c_char) = st.system_dir.as_ptr() };
                return true;
            }
            false
        }
        _ => false,
    }
}

#[cfg(unix)]
unsafe extern "C" fn cb_video_refresh(
    data: *const c_void,
    width: c_uint,
    height: c_uint,
    pitch: usize,
) {
    if data.is_null() || width == 0 || height == 0 {
        return;
    }
    let Ok(mut guard) = CORE_STATE.lock() else {
        return;
    };
    let Some(st) = guard.as_mut() else {
        return;
    };
    let w = width as usize;
    let h = height as usize;
    st.width = width;
    st.height = height;
    st.rgb.clear();
    st.rgb.reserve(w * h * 3);
    let base = data as *const u8;
    match st.pixel_format {
        RETRO_PIXEL_FORMAT_XRGB8888 => {
            for y in 0..h {
                let row = unsafe { std::slice::from_raw_parts(base.add(y * pitch), w * 4) };
                for px in row.as_chunks::<4>().0 {
                    st.rgb.push(px[2]);
                    st.rgb.push(px[1]);
                    st.rgb.push(px[0]);
                }
            }
        }
        RETRO_PIXEL_FORMAT_RGB565 => {
            for y in 0..h {
                let row = unsafe { std::slice::from_raw_parts(base.add(y * pitch), w * 2) };
                for px in row.as_chunks::<2>().0 {
                    let v = u16::from_ne_bytes([px[0], px[1]]);
                    let r = (((v >> 11) & 0x1F) * 255 / 31) as u8;
                    let g = (((v >> 5) & 0x3F) * 255 / 63) as u8;
                    let b = ((v & 0x1F) * 255 / 31) as u8;
                    st.rgb.extend_from_slice(&[r, g, b]);
                }
            }
        }
        _ => {
            // 0RGB1555
            for y in 0..h {
                let row = unsafe { std::slice::from_raw_parts(base.add(y * pitch), w * 2) };
                for px in row.as_chunks::<2>().0 {
                    let v = u16::from_ne_bytes([px[0], px[1]]);
                    let r = (((v >> 10) & 0x1F) * 255 / 31) as u8;
                    let g = (((v >> 5) & 0x1F) * 255 / 31) as u8;
                    let b = ((v & 0x1F) * 255 / 31) as u8;
                    st.rgb.extend_from_slice(&[r, g, b]);
                }
            }
        }
    }
    st.frame_ready = true;
}

#[cfg(unix)]
unsafe extern "C" fn cb_audio_sample(_left: i16, _right: i16) {}

#[cfg(unix)]
unsafe extern "C" fn cb_audio_batch(_data: *const i16, frames: usize) -> usize {
    frames
}

#[cfg(unix)]
unsafe extern "C" fn cb_input_poll() {}

#[cfg(unix)]
unsafe extern "C" fn cb_input_state(
    port: c_uint,
    device: c_uint,
    _index: c_uint,
    id: c_uint,
) -> i16 {
    if port != 0 || device != RETRO_DEVICE_JOYPAD {
        return 0;
    }
    let Ok(guard) = CORE_STATE.lock() else {
        return 0;
    };
    let Some(st) = guard.as_ref() else {
        return 0;
    };
    let pressed = match id {
        0 => st.pad.btn_b || st.pad.space,
        1 => st.pad.btn_y,
        2 => st.pad.select,
        3 => st.pad.start,
        4 => st.pad.up,
        5 => st.pad.down,
        6 => st.pad.left,
        7 => st.pad.right,
        8 => st.pad.btn_a,
        9 => st.pad.btn_x,
        _ => false,
    };
    i16::from(pressed)
}

/// Auto-discovers an installed `libretro` core `.so` / `.dylib` matching a ROM file extension.
pub fn auto_find_core(rom_path: &Path) -> Option<PathBuf> {
    let ext = rom_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let names: &[&str] = match ext.as_str() {
        "zip" | "7z" => &[
            "fbneo_libretro",
            "fbalpha_libretro",
            "mame_libretro",
            "mame2003_plus_libretro",
        ],
        "sfc" | "smc" => &["snes9x_libretro", "bsnes_libretro"],
        "gba" => &["mgba_libretro", "vba_next_libretro"],
        "gb" | "gbc" => &["gambatte_libretro", "sameboy_libretro", "mgba_libretro"],
        "nes" => &["nestopia_libretro", "fceumm_libretro", "mesen_libretro"],
        "md" | "gen" | "smd" => &["genesis_plus_gx_libretro", "picodrive_libretro"],
        _ => &[
            "fbneo_libretro",
            "mame_libretro",
            "snes9x_libretro",
            "mgba_libretro",
        ],
    };
    let mut dirs = vec![
        PathBuf::from("/usr/lib/libretro"),
        PathBuf::from("/usr/lib/x86_64-linux-gnu/libretro"),
        PathBuf::from("/usr/local/lib/libretro"),
    ];
    if let Ok(home) = std::env::var("HOME") {
        dirs.insert(0, PathBuf::from(&home).join(".config/retroarch/cores"));
        dirs.insert(0, PathBuf::from(&home).join(".config/edda/cores"));
    }
    let lib_ext = if cfg!(target_os = "macos") {
        "dylib"
    } else {
        "so"
    };
    for dir in dirs {
        for base in names {
            let p = dir.join(format!("{base}.{lib_ext}"));
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

#[cfg(unix)]
pub struct LibretroRunner {
    handle: *mut c_void,
    retro_run: unsafe extern "C" fn(),
    retro_unload_game: unsafe extern "C" fn(),
    retro_deinit: unsafe extern "C" fn(),
    pub title: String,
    _rom_buf: Vec<u8>,
}

#[cfg(unix)]
impl LibretroRunner {
    pub fn load(core_path: &Path, rom_path: &Path) -> Result<Self, String> {
        let c_core = CString::new(core_path.to_string_lossy().as_bytes())
            .map_err(|_| "invalid core path")?;
        let handle = unsafe { libc::dlopen(c_core.as_ptr(), libc::RTLD_LAZY) };
        if handle.is_null() {
            let err = unsafe {
                let p = libc::dlerror();
                if p.is_null() {
                    "dlopen failed".to_owned()
                } else {
                    CStr::from_ptr(p).to_string_lossy().into_owned()
                }
            };
            return Err(format!(
                "failed to load core {}: {err}",
                core_path.display()
            ));
        }

        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                let cname = CString::new($name).unwrap();
                let ptr = unsafe { libc::dlsym(handle, cname.as_ptr()) };
                if ptr.is_null() {
                    unsafe { libc::dlclose(handle) };
                    return Err(format!("missing libretro symbol {}", $name));
                }
                unsafe { std::mem::transmute::<*mut c_void, $ty>(ptr) }
            }};
        }

        let retro_init = sym!("retro_init", unsafe extern "C" fn());
        let retro_deinit = sym!("retro_deinit", unsafe extern "C" fn());
        let retro_set_env = sym!(
            "retro_set_environment",
            unsafe extern "C" fn(unsafe extern "C" fn(c_uint, *mut c_void) -> bool)
        );
        let retro_set_video = sym!(
            "retro_set_video_refresh",
            unsafe extern "C" fn(unsafe extern "C" fn(*const c_void, c_uint, c_uint, usize))
        );
        let retro_set_audio = sym!(
            "retro_set_audio_sample",
            unsafe extern "C" fn(unsafe extern "C" fn(i16, i16))
        );
        let retro_set_audio_batch = sym!(
            "retro_set_audio_sample_batch",
            unsafe extern "C" fn(unsafe extern "C" fn(*const i16, usize) -> usize)
        );
        let retro_set_poll = sym!(
            "retro_set_input_poll",
            unsafe extern "C" fn(unsafe extern "C" fn())
        );
        let retro_set_state = sym!(
            "retro_set_input_state",
            unsafe extern "C" fn(unsafe extern "C" fn(c_uint, c_uint, c_uint, c_uint) -> i16)
        );
        let retro_get_sys = sym!(
            "retro_get_system_info",
            unsafe extern "C" fn(*mut RetroSystemInfo)
        );
        let retro_load_game = sym!(
            "retro_load_game",
            unsafe extern "C" fn(*const RetroGameInfo) -> bool
        );
        let retro_unload_game = sym!("retro_unload_game", unsafe extern "C" fn());
        let retro_run = sym!("retro_run", unsafe extern "C" fn());

        let sys_dir = rom_path.parent().unwrap_or_else(|| Path::new("."));
        let c_sys_dir = CString::new(sys_dir.to_string_lossy().as_bytes())
            .unwrap_or_else(|_| CString::new(".").unwrap());
        if let Ok(mut guard) = CORE_STATE.lock() {
            *guard = Some(CoreSharedState {
                pixel_format: RETRO_PIXEL_FORMAT_0RGB1555,
                width: 320,
                height: 224,
                rgb: Vec::new(),
                frame_ready: false,
                pad: JoypadState::default(),
                system_dir: c_sys_dir,
            });
        }

        let mut sys_info = RetroSystemInfo {
            library_name: std::ptr::null(),
            library_version: std::ptr::null(),
            valid_extensions: std::ptr::null(),
            need_fullpath: true,
            block_extract: false,
        };
        unsafe {
            retro_get_sys(&mut sys_info);
            retro_set_env(cb_environment);
            retro_set_video(cb_video_refresh);
            retro_set_audio(cb_audio_sample);
            retro_set_audio_batch(cb_audio_batch);
            retro_set_poll(cb_input_poll);
            retro_set_state(cb_input_state);
            retro_init();
        }
        let core_name = if sys_info.library_name.is_null() {
            "libretro".to_owned()
        } else {
            unsafe {
                CStr::from_ptr(sys_info.library_name)
                    .to_string_lossy()
                    .into_owned()
            }
        };
        let rom_name = rom_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("ROM");
        let c_rom =
            CString::new(rom_path.to_string_lossy().as_bytes()).map_err(|_| "invalid rom path")?;
        let rom_buf = if sys_info.need_fullpath {
            Vec::new()
        } else {
            std::fs::read(rom_path).map_err(|e| format!("failed to read ROM: {e}"))?
        };
        let info = RetroGameInfo {
            path: c_rom.as_ptr(),
            data: if rom_buf.is_empty() {
                std::ptr::null()
            } else {
                rom_buf.as_ptr().cast()
            },
            size: rom_buf.len(),
            meta: std::ptr::null(),
        };
        let ok = unsafe { retro_load_game(&info) };
        if !ok {
            unsafe {
                retro_deinit();
                libc::dlclose(handle);
            }
            return Err(format!("{core_name} rejected ROM {}", rom_path.display()));
        }

        Ok(Self {
            handle,
            retro_run,
            retro_unload_game,
            retro_deinit,
            title: format!("{core_name} · {rom_name}"),
            _rom_buf: rom_buf,
        })
    }

    pub fn step(&mut self, pad: &JoypadState) -> Option<(u32, u32, Vec<u8>)> {
        if let Ok(mut guard) = CORE_STATE.lock()
            && let Some(st) = guard.as_mut()
        {
            st.pad = pad.clone();
            st.frame_ready = false;
        }
        unsafe { (self.retro_run)() };
        if let Ok(mut guard) = CORE_STATE.lock()
            && let Some(st) = guard.as_mut()
            && st.frame_ready
        {
            return Some((st.width, st.height, st.rgb.clone()));
        }
        None
    }
}

#[cfg(unix)]
impl Drop for LibretroRunner {
    fn drop(&mut self) {
        unsafe {
            (self.retro_unload_game)();
            (self.retro_deinit)();
            libc::dlclose(self.handle);
        }
        if let Ok(mut guard) = CORE_STATE.lock() {
            *guard = None;
        }
    }
}
