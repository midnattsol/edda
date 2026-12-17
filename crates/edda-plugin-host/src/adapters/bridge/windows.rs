use super::*;

#[cfg(windows)]
pub(super) fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
pub(super) struct WinOwnerSecurityDescriptor {
    raw_sd: *mut core::ffi::c_void,
}

#[cfg(windows)]
impl Drop for WinOwnerSecurityDescriptor {
    fn drop(&mut self) {
        if !self.raw_sd.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::LocalFree(self.raw_sd);
            }
        }
    }
}

#[cfg(windows)]
pub(super) fn build_owner_only_pipe_sd() -> Result<WinOwnerSecurityDescriptor, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    };
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token_handle = core::ptr::null_mut();
    let ok_tok =
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token_handle) };
    if ok_tok == 0 {
        return Err(format!(
            "OpenProcessToken failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(
            token_handle,
            TokenUser,
            core::ptr::null_mut(),
            0,
            &raw mut needed,
        );
    }
    if needed == 0 {
        unsafe { CloseHandle(token_handle) };
        return Err("GetTokenInformation size query returned 0".to_owned());
    }
    let mut buf = vec![0u8; needed as usize];
    let ok_info = unsafe {
        GetTokenInformation(
            token_handle,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &raw mut needed,
        )
    };
    unsafe { CloseHandle(token_handle) };
    if ok_info == 0 {
        return Err(format!(
            "GetTokenInformation failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_wstr: *mut u16 = core::ptr::null_mut();
    let ok_sid = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &raw mut sid_wstr) };
    if ok_sid == 0 || sid_wstr.is_null() {
        return Err(format!(
            "ConvertSidToStringSidW failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let sid_len = unsafe {
        let mut len = 0usize;
        while *sid_wstr.add(len) != 0 {
            len += 1;
        }
        len
    };
    let sid_slice = unsafe { core::slice::from_raw_parts(sid_wstr, sid_len) };
    let sid_string = String::from_utf16_lossy(sid_slice);
    unsafe {
        LocalFree(sid_wstr.cast());
    }

    // Protected DACL granting Generic All strictly to the current user SID.
    let sddl = format!("D:P(A;;GA;;;{sid_string})");
    let sddl_w = to_wide_null(&sddl);
    let mut sd = core::ptr::null_mut();
    let mut sd_size: u32 = 0;
    let ok_sd = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            1, // SDDL_REVISION_1
            &raw mut sd,
            &raw mut sd_size,
        )
    };
    if ok_sd == 0 || sd.is_null() {
        return Err(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(WinOwnerSecurityDescriptor { raw_sd: sd })
}

#[cfg(windows)]
pub(super) struct WinPipeStream(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Read for WinPipeStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let to_read = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::ReadFile(
                self.0,
                buf.as_mut_ptr(),
                to_read,
                &raw mut read_bytes,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            // ERROR_BROKEN_PIPE (109) indicates EOF on Windows named pipes.
            if err.raw_os_error() == Some(109) {
                return Ok(0);
            }
            return Err(err);
        }
        Ok(read_bytes as usize)
    }
}

#[cfg(windows)]
impl Write for WinPipeStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let to_write = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut written: u32 = 0;
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::WriteFile(
                self.0,
                buf.as_ptr(),
                to_write,
                &raw mut written,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let ok = unsafe { windows_sys::Win32::Storage::FileSystem::FlushFileBuffers(self.0) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(windows)]
pub(super) fn win_wake_pipe_server(pipe_name: &str) {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_EXISTING,
    };
    let name_w = to_wide_null(pipe_name);
    let h = unsafe {
        CreateFileW(
            name_w.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            core::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            core::ptr::null_mut(),
        )
    };
    if h != INVALID_HANDLE_VALUE && !h.is_null() {
        unsafe {
            CloseHandle(h);
        }
    }
}

#[cfg(windows)]
pub(super) fn win_call_pipe(
    pipe_name: &str,
    frame: &[u8],
    _timeout: Duration,
) -> Result<serde_json::Value, AdapterBridgeError> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_EXISTING,
    };
    let name_w = to_wide_null(pipe_name);
    let handle = unsafe {
        CreateFileW(
            name_w.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            core::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            core::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(AdapterBridgeError::Io(format!(
            "CreateFileW pipe failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut stream = WinPipeStream(handle);
    let res = (|| {
        stream
            .write_all(frame)
            .and_then(|()| stream.flush())
            .map_err(|e| AdapterBridgeError::Io(e.to_string()))?;
        let mut reader = BufReader::new(WinPipeStream(handle));
        let line = read_ndjson_line_bounded(&mut reader)
            .map_err(|e| AdapterBridgeError::Protocol(format!("{e:?}")))?
            .ok_or_else(|| AdapterBridgeError::Io("empty pipe response".to_owned()))?;
        let resp: RpcResponse = serde_json::from_slice(&line)
            .map_err(|e| AdapterBridgeError::Protocol(e.to_string()))?;
        if let Some(err) = resp.error {
            return Err(AdapterBridgeError::RemoteError(err));
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    })();
    unsafe {
        CloseHandle(handle);
    }
    res
}

#[cfg(windows)]
pub(super) fn win_pipe_accept_loop(
    pipe_name: String,
    expected_token: String,
    allow_legacy_token: bool,
    token_registry: Arc<ScopedAdapterTokenRegistry>,
    shutdown: Arc<AtomicBool>,
    inflight: Arc<AtomicUsize>,
    handler: Arc<dyn AdapterBridgeHandler>,
) {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
        PIPE_WAIT,
    };

    let Ok(sd) = build_owner_only_pipe_sd() else {
        return;
    };
    let name_w = to_wide_null(&pipe_name);

    while !shutdown.load(Ordering::Acquire) {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.raw_sd,
            bInheritHandle: 0,
        };
        let handle = unsafe {
            CreateNamedPipeW(
                name_w.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                MAX_FRAME_BYTES as u32,
                MAX_FRAME_BYTES as u32,
                ADAPTER_BRIDGE_TIMEOUT.as_millis() as u32,
                &raw const sa,
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            break;
        }
        let connected = unsafe { ConnectNamedPipe(handle, core::ptr::null_mut()) };
        if connected == 0 {
            let last_err = std::io::Error::last_os_error().raw_os_error();
            if last_err != Some(ERROR_PIPE_CONNECTED as i32) {
                unsafe {
                    CloseHandle(handle);
                }
                continue;
            }
        }
        if shutdown.load(Ordering::Acquire) {
            unsafe {
                DisconnectNamedPipe(handle);
                CloseHandle(handle);
            }
            break;
        }

        let prev = inflight.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_BRIDGE_INFLIGHT {
            inflight.fetch_sub(1, Ordering::AcqRel);
            let mut writer = WinPipeStream(handle);
            let busy = RpcResponse::err(
                RpcId::Number(0),
                RpcErrorObject::new(ERR_INTERNAL, "adapter bridge backpressure limit reached"),
            );
            if let Ok(frame) = encode_ndjson_frame(&busy) {
                let _ = writer.write_all(&frame);
                let _ = writer.flush();
            }
            unsafe {
                DisconnectNamedPipe(handle);
                CloseHandle(handle);
            }
            continue;
        }

        let guard = InflightGuard(Arc::clone(&inflight));
        let tok = expected_token.clone();
        let reg = Arc::clone(&token_registry);
        let h = Arc::clone(&handler);
        let mut client_pid: u32 = 0;
        let ok_pid = unsafe { GetNamedPipeClientProcessId(handle, &raw mut client_pid) };
        let peer = BridgePeerIdentity {
            os_uid: None,
            os_pid: (ok_pid != 0 && client_pid > 0).then_some(client_pid),
            trust: if ok_pid != 0 && client_pid > 0 {
                IdentityTrust::VerifiedOs
            } else {
                IdentityTrust::VerifiedChannel
            },
        };
        let handle_addr = handle as usize;
        let spawned = thread::Builder::new()
            .name("edda-adp-win".to_owned())
            .spawn(move || {
                let _guard = guard;
                let h_pipe = handle_addr as windows_sys::Win32::Foundation::HANDLE;
                let reader_stream = WinPipeStream(h_pipe);
                let mut writer_stream = WinPipeStream(h_pipe);
                process_bridge_stream(
                    reader_stream,
                    &mut writer_stream,
                    &peer,
                    &tok,
                    allow_legacy_token,
                    &reg,
                    &h,
                );
                unsafe {
                    DisconnectNamedPipe(h_pipe);
                    CloseHandle(h_pipe);
                }
            });
        if spawned.is_err() {
            unsafe {
                DisconnectNamedPipe(handle);
                CloseHandle(handle);
            }
        }
    }
}
