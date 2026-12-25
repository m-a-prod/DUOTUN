//! Boundary with the embedded Go netstack. Each Next call returns either
//! an IP packet for the TUN, a UDP datagram or a pending TCP connection.
//! On Windows, asynchronous TCP buffers live until their completion callback.
use std::io;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::fd::IntoRawFd;
use std::sync::Arc;

use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::engine::Event;
use crate::nat::Flow;
use crate::tcp::Client;

#[cfg(windows)]
mod windows;

#[cfg_attr(
    all(windows, target_arch = "x86"),
    link(
        name = "duotun_netstack",
        kind = "raw-dylib",
        import_name_type = "undecorated"
    )
)]
#[cfg_attr(
    all(windows, target_arch = "x86_64"),
    link(name = "duotun_netstack", kind = "raw-dylib")
)]
unsafe extern "C" {
    fn DuoNetOpen(mtu: i32, tcp: i32) -> u64;
    fn DuoNetPush(handle: u64, packet: *const u8, len: i32);
    fn DuoNetNext(handle: u64, metadata: *mut u8, packet: *mut u8, stream: *mut u64) -> i32;
    fn DuoNetStop(handle: u64);
    fn DuoNetFree(handle: u64);
    fn DuoNetClose(stream: u64);
    #[cfg(unix)]
    fn DuoNetAttach(stream: u64, fd: i32);
    #[cfg(windows)]
    fn DuoNetIo(
        stream: u64,
        write: i32,
        data: *mut u8,
        len: i32,
        context: *mut std::ffi::c_void,
        done: unsafe extern "C" fn(*mut std::ffi::c_void, i32),
    );
}

/// Each ticket must be consumed exactly once, including on cancellation.
pub(crate) struct Ticket(u64);

#[cfg(unix)]
impl Ticket {
    pub async fn attach(mut self, upstream: TcpStream) -> io::Result<()> {
        let fd = upstream.into_std()?.into_raw_fd();
        // SAFETY: Go owns both the ticket and the connected descriptor now.
        unsafe { DuoNetAttach(std::mem::take(&mut self.0), fd) };
        Ok(())
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: an unconsumed ticket is still owned by this object.
            unsafe { DuoNetClose(self.0) };
        }
    }
}

struct Handle(u64);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the ingress and the reader have both finished.
        unsafe { DuoNetFree(self.0) };
    }
}

pub(crate) struct Gvisor {
    handle: Arc<Handle>,
}

impl Gvisor {
    pub fn start(mtu: u16, tcp: bool, events: mpsc::Sender<Event>) -> io::Result<Self> {
        // SAFETY: the result is an opaque cgo.Handle, zero indicates failure.
        let key = unsafe { DuoNetOpen(mtu.into(), tcp.into()) };
        if key == 0 {
            return Err(io::Error::other("gVisor: could not create virtual NIC"));
        }
        let handle = Arc::new(Handle(key));
        let reader = handle.clone();
        tokio::task::spawn_blocking(move || reader.read(events));
        Ok(Self { handle })
    }

    pub fn push(&self, pkt: &[u8]) {
        // SAFETY: packets come from a 64 KiB TUN buffer. Go copies the data.
        unsafe { DuoNetPush(self.handle.0, pkt.as_ptr(), pkt.len() as i32) };
    }
}

impl Drop for Gvisor {
    fn drop(&mut self) {
        // SAFETY: stop wakes a blocked Next. Arc prevents a concurrent Free.
        unsafe { DuoNetStop(self.handle.0) };
    }
}

impl Handle {
    fn read(&self, events: mpsc::Sender<Event>) {
        let mut bytes = vec![0u8; 65536];
        let mut meta = [0u8; 38];
        loop {
            let mut ticket = 0;
            // SAFETY: buffer sizes match DuoNetNext in netstack/main.go.
            let n =
                unsafe { DuoNetNext(self.0, meta.as_mut_ptr(), bytes.as_mut_ptr(), &mut ticket) };
            if n < 0 {
                break;
            }
            let event = match meta[0] {
                0 => Event::Packet(bytes[..n as usize].to_vec()),
                1 => Event::Udp(flow(&meta), bytes[..n as usize].to_vec()),
                2 => Event::Tcp(flow(&meta), Client::Gvisor(Ticket(ticket))),
                _ => break,
            };
            if events.blocking_send(event).is_err() {
                break;
            }
        }
    }
}

fn flow(meta: &[u8; 38]) -> Flow {
    let endpoint = |addr: usize, port: usize| {
        let ip = if meta[1] == 4 {
            IpAddr::from(<[u8; 4]>::try_from(&meta[addr..addr + 4]).unwrap())
        } else {
            IpAddr::from(<[u8; 16]>::try_from(&meta[addr..addr + 16]).unwrap())
        };
        SocketAddr::new(ip, u16::from_be_bytes([meta[port], meta[port + 1]]))
    };
    Flow {
        src: endpoint(2, 34),
        dst: endpoint(18, 36),
    }
}
