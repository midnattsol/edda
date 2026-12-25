//! Single nonblocking send for an uncontended subscriber.
//! MSG_DONTWAIT only affects this call, so the reader may still block on recv.

use std::io;
use std::os::unix::net::UnixStream;

use crate::protocol::frame_header;

/// Return exactly the unwritten wire bytes. Once a tail exists the caller
/// must send it through the FIFO before writing any more frames.
pub(super) fn send_frame(socket: &UnixStream, tag: u8, data: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let header = frame_header(tag, data.len())?;
    let written = write_once(socket, &header, data)?;
    if written == header.len() + data.len() {
        return Ok(None);
    }
    let mut tail = Vec::with_capacity(header.len() + data.len() - written);
    tail.extend_from_slice(&header[written.min(header.len())..]);
    tail.extend_from_slice(&data[written.saturating_sub(header.len())..]);
    Ok(Some(tail))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn write_once(socket: &UnixStream, header: &[u8], data: &[u8]) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    let mut buffers = [header, data].map(|slice| libc::iovec {
        iov_base: slice.as_ptr().cast_mut().cast(),
        iov_len: slice.len(),
    });
    // SAFETY: an empty msghdr has no addresses or ancillary data.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = buffers.as_mut_ptr();
    message.msg_iovlen = 2;
    // SAFETY: the connected socket and both read-only buffers remain live
    // through sendmsg. No pointer is retained by the kernel on return.
    let n = unsafe {
        libc::sendmsg(
            socket.as_raw_fd(),
            &message,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if n > 0 {
        return Ok(n as usize);
    }
    if n == 0 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    let error = io::Error::last_os_error();
    match error.kind() {
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => Ok(0),
        _ => Err(error),
    }
}

// Use the bounded writer on Unix targets without these socket flags.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn write_once(_: &UnixStream, _: &[u8], _: &[u8]) -> io::Result<usize> {
    Ok(0)
}
