//! Direct outbound TCP and UDP sockets bound to the physical uplink.
//!
//! Used for per-app bypass flows so bypassed apps (games, P2P, etc.) leave
//! straight through the physical interface instead of bouncing through local
//! SOCKS5 and xray.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream, UdpSocket};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// One address family's physical uplink interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UplinkIf {
    pub name: String,
    pub index: u32,
}

/// Physical uplink interfaces discovered when setting up the TUN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uplink {
    pub v4: Option<UplinkIf>,
    pub v6: Option<UplinkIf>,
}

impl Uplink {
    pub fn for_family(&self, is_v4: bool) -> Option<&UplinkIf> {
        if is_v4 {
            self.v4.as_ref()
        } else {
            self.v6.as_ref()
        }
    }
}

/// Connects directly to `target` over the physical uplink, bypassing the TUN and xray.
pub async fn connect_tcp(target: SocketAddr, uplink: &Uplink) -> io::Result<TcpStream> {
    let iface = uplink.for_family(target.is_ipv4()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "no physical uplink for address family",
        )
    })?;
    let socket = if target.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    bind_to_uplink(&socket, target.is_ipv4(), iface)?;
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(target))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct tcp connect timed out"))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Opens an unconnected UDP socket bound to the physical uplink (full-cone,
/// preserves a single external source port across destinations, bypasses xray).
pub fn bind_udp(is_v4: bool, uplink: &Uplink) -> io::Result<UdpSocket> {
    let iface = uplink.for_family(is_v4).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "no physical uplink for address family",
        )
    })?;
    let bind_addr = if is_v4 { "0.0.0.0:0" } else { "[::]:0" };
    let std_sock = std::net::UdpSocket::bind(bind_addr)?;
    bind_to_uplink(&std_sock, is_v4, iface)?;
    std_sock.set_nonblocking(true)?;
    UdpSocket::from_std(std_sock)
}

#[cfg(target_os = "linux")]
fn bind_to_uplink<S: std::os::unix::io::AsRawFd>(
    sock: &S,
    _is_v4: bool,
    iface: &UplinkIf,
) -> io::Result<()> {
    let fd = sock.as_raw_fd();
    // Mark first so Linux policy routing (`ip rule fwmark ... lookup main`)
    // routes this socket directly through the main table.
    let mark = crate::sys::BYPASS_MARK;
    // SAFETY: valid fd and stack-allocated u32.
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const u32).cast(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut name = iface.name.as_bytes().to_vec();
    name.push(0);
    // SAFETY: valid fd and NUL-terminated interface name buffer.
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.len() as libc::socklen_t,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn bind_to_uplink<S: std::os::unix::io::AsRawFd>(
    sock: &S,
    is_v4: bool,
    iface: &UplinkIf,
) -> io::Result<()> {
    if iface.index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown interface index for {}", iface.name),
        ));
    }
    let fd = sock.as_raw_fd();
    let idx = iface.index;
    let (level, opt) = if is_v4 {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    };
    // SAFETY: valid fd and stack-allocated u32 interface index.
    let r = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            (&idx as *const u32).cast(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn bind_to_uplink<S: std::os::windows::io::AsRawSocket>(
    sock: &S,
    is_v4: bool,
    iface: &UplinkIf,
) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, setsockopt,
    };
    if iface.index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown interface index for {}", iface.name),
        ));
    }
    let raw = sock.as_raw_socket() as SOCKET;
    // Windows quirk: IP_UNICAST_IF expects network byte order (htonl),
    // while IPV6_UNICAST_IF expects host byte order.
    let (level, opt, val) = if is_v4 {
        (IPPROTO_IP, IP_UNICAST_IF, iface.index.to_be())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, iface.index)
    };
    // SAFETY: valid WinSock handle and 4-byte option value.
    let r = unsafe {
        setsockopt(
            raw,
            level,
            opt,
            (&val as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uplink_selects_matching_family() {
        let u = Uplink {
            v4: Some(UplinkIf {
                name: "eth0".into(),
                index: 2,
            }),
            v6: None,
        };
        assert_eq!(u.for_family(true).unwrap().index, 2);
        assert!(u.for_family(false).is_none());
    }
}
