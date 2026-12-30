#![cfg(unix)]

use libc::IPPROTO_TCP;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use libc::TCP_FASTOPEN;
#[cfg(target_os = "linux")]
pub use libc::TCP_FASTOPEN_CONNECT;
use rustix::fd::{AsFd, AsRawFd};
use rustix::io::Errno;

/// Set `IPPROTO_TCP` option `optname` to a `c_int`.
pub fn set_tcp_int<Fd: AsFd>(fd: Fd, optname: i32, value: i32) -> Result<(), Errno> {
    set_tcp_opt(fd, optname, &value.to_ne_bytes())
}

/// Set `IPPROTO_TCP` option `optname` to the raw bytes of its value.
pub fn set_tcp_opt<Fd: AsFd>(fd: Fd, optname: i32, value: &[u8]) -> Result<(), Errno> {
    let raw = fd.as_fd().as_raw_fd();
    // SAFETY: `raw` is a live TCP socket borrowed via `AsFd`, and the kernel
    // reads at most `value.len()` bytes from a pointer valid for that length.
    // Callers pass each option's native layout: a `c_int`, or tcp-brutal's
    // packed 12-byte parameters.
    let ret = unsafe {
        libc::setsockopt(
            raw,
            IPPROTO_TCP,
            optname,
            value.as_ptr().cast(),
            value.len() as libc::socklen_t,
        )
    };
    if ret == 0 { Ok(()) } else { Err(last_errno()) }
}

/// Read `IPPROTO_TCP` option `optname` as a `c_int`.
pub fn get_tcp_int<Fd: AsFd>(fd: Fd, optname: i32) -> Result<i32, Errno> {
    let raw = fd.as_fd().as_raw_fd();
    let mut value = 0i32;
    let mut len = size_of::<i32>() as libc::socklen_t;
    // SAFETY: `raw` is a live TCP socket. `value` is zeroed; the kernel writes
    // an i32 (or a prefix) for these options.
    let ret =
        unsafe { libc::getsockopt(raw, IPPROTO_TCP, optname, (&raw mut value).cast(), &mut len) };
    if ret != 0 {
        return Err(last_errno());
    }
    Ok(value)
}

fn last_errno() -> Errno {
    Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::IO)
}
