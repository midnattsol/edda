pub(super) fn safe_pid_t(pid: u32) -> Option<libc::pid_t> {
    libc::pid_t::try_from(pid).ok().filter(|&p| p > 0)
}

pub(super) fn decode_wait_status(status: i32) -> Option<i32> {
    if libc::WIFEXITED(status) {
        Some(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        Some(128 + libc::WTERMSIG(status))
    } else {
        None
    }
}

pub(super) fn drain_wake_pipe(wake_read_fd: i32) {
    let mut buf = [0u8; 64];
    loop {
        // SAFETY: `wake_read_fd` is a valid non-blocking pipe read fd; `buf` is 64 writable bytes.
        let n = unsafe { libc::read(wake_read_fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
    }
}
