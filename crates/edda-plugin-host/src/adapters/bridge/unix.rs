use super::*;

#[cfg(unix)]
pub(super) fn verify_unix_peer_credentials(
    stream: &std::os::unix::net::UnixStream,
) -> Result<BridgePeerIdentity, String> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let expected_uid = unsafe { libc::geteuid() };

    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &raw mut len,
            )
        };
        if rc != 0 {
            return Err(format!(
                "SO_PEERCRED failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if cred.uid != expected_uid {
            return Err(format!(
                "unauthorized peer UID {} (expected {expected_uid})",
                cred.uid
            ));
        }
        let os_pid = (cred.pid > 0).then_some(cred.pid as u32);
        Ok(BridgePeerIdentity {
            os_uid: Some(cred.uid),
            os_pid,
            trust: IdentityTrust::VerifiedOs,
        })
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        let rc = unsafe { libc::getpeereid(fd, &raw mut uid, &raw mut gid) };
        if rc != 0 {
            return Err(format!(
                "getpeereid failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if uid != expected_uid {
            return Err(format!(
                "unauthorized peer UID {uid} (expected {expected_uid})"
            ));
        }
        #[cfg(target_os = "macos")]
        let os_pid = {
            let mut pid: libc::pid_t = 0;
            let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
            // SOL_LOCAL = 0, LOCAL_PEERPID = 0x002 on macOS
            let pid_rc =
                unsafe { libc::getsockopt(fd, 0, 0x002, (&raw mut pid).cast(), &raw mut pid_len) };
            if pid_rc == 0 && pid > 0 {
                Some(pid as u32)
            } else {
                None
            }
        };
        #[cfg(not(target_os = "macos"))]
        let os_pid = None;

        Ok(BridgePeerIdentity {
            os_uid: Some(uid),
            os_pid,
            trust: IdentityTrust::VerifiedOs,
        })
    }
}

#[cfg(unix)]
pub(super) fn unix_accept_loop(
    listener: std::os::unix::net::UnixListener,
    expected_token: String,
    allow_legacy_token: bool,
    token_registry: Arc<ScopedAdapterTokenRegistry>,
    shutdown: Arc<AtomicBool>,
    inflight: Arc<AtomicUsize>,
    handler: Arc<dyn AdapterBridgeHandler>,
) {
    while !shutdown.load(Ordering::Acquire) {
        let Ok((mut stream, _addr)) = listener.accept() else {
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            continue;
        };
        if shutdown.load(Ordering::Acquire) {
            break;
        }

        let prev = inflight.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_BRIDGE_INFLIGHT {
            inflight.fetch_sub(1, Ordering::AcqRel);
            let busy = RpcResponse::err(
                RpcId::Number(0),
                RpcErrorObject::new(ERR_INTERNAL, "adapter bridge backpressure limit reached"),
            );
            if let Ok(frame) = encode_ndjson_frame(&busy) {
                let _ = stream.write_all(&frame);
                let _ = stream.flush();
            }
            continue;
        }

        let guard = InflightGuard(Arc::clone(&inflight));
        let tok = expected_token.clone();
        let reg = Arc::clone(&token_registry);
        let h = Arc::clone(&handler);
        let spawned = thread::Builder::new()
            .name("edda-adp-conn".to_owned())
            .spawn(move || {
                let _guard = guard;
                let _ = stream.set_read_timeout(Some(ADAPTER_BRIDGE_TIMEOUT));
                let _ = stream.set_write_timeout(Some(ADAPTER_BRIDGE_TIMEOUT));
                let peer = match verify_unix_peer_credentials(&stream) {
                    Ok(p) => p,
                    Err(reason) => {
                        let resp = RpcResponse::err(
                            RpcId::Number(0),
                            RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason),
                        );
                        if let Ok(frame) = encode_ndjson_frame(&resp) {
                            let _ = stream.write_all(&frame);
                            let _ = stream.flush();
                        }
                        return;
                    }
                };
                let Ok(reader_clone) = stream.try_clone() else {
                    return;
                };
                process_bridge_stream(
                    reader_clone,
                    &mut stream,
                    &peer,
                    &tok,
                    allow_legacy_token,
                    &reg,
                    &h,
                );
            });
        if spawned.is_err() {
            // `guard` drops here and decrements `inflight`.
        }
    }
}
