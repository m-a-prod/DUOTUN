//! UDP over SOCKS5 UDP ASSOCIATE: one association per app socket (full-cone,
//! replies from any remote are delivered back). DNS is handled by `dns`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};

use crate::direct;
use crate::packet;
use crate::socks5::{self, Socks5};
use crate::{Route, Routes};

const QUEUE: usize = 256;
const IDLE: Duration = Duration::from_secs(60);
/// Each session costs two sockets; keep well below the fd limit.
const MAX_SESSIONS: usize = 1024;

pub trait PacketSink: Send + Sync + 'static {
    fn send(&self, pkt: Vec<u8>) -> impl std::future::Future<Output = ()> + Send;
}

pub struct UdpStack<S: PacketSink> {
    sink: Arc<S>,
    routes: Arc<Routes>,
    cancel: CancellationToken,
    sessions: Mutex<HashMap<SocketAddr, Session>>,
    next_id: AtomicU64,
}

struct Session {
    id: u64,
    tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
}

impl<S: PacketSink> UdpStack<S> {
    pub fn new(sink: Arc<S>, routes: Arc<Routes>, cancel: CancellationToken) -> Arc<Self> {
        Arc::new(Self {
            sink,
            routes,
            cancel,
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(0),
        })
    }

    pub fn handle(self: &Arc<Self>, src: SocketAddr, dst: SocketAddr, payload: &[u8]) {
        let mut sessions = self.sessions.lock().unwrap();
        let tx = match sessions.get(&src) {
            Some(s) if !s.tx.is_closed() => s.tx.clone(),
            _ => {
                if sessions.len() >= MAX_SESSIONS {
                    trace!(%src, "udp session limit reached, dropping");
                    return;
                }
                let (tx, rx) = mpsc::channel(QUEUE);
                let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                sessions.insert(src, Session { id, tx: tx.clone() });
                let this = self.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        r = this.run_session(src, rx) => {
                            if let Err(e) = r {
                                warn!(%src, "udp session ended: {e}");
                            }
                        }
                        _ = this.cancel.cancelled() => {}
                    }
                    let mut sessions = this.sessions.lock().unwrap();
                    if sessions.get(&src).is_some_and(|s| s.id == id) {
                        sessions.remove(&src);
                    }
                });
                tx
            }
        };
        drop(sessions);

        if tx.try_send((dst, payload.to_vec())).is_err() {
            trace!(%src, %dst, "udp queue full, dropping datagram");
        }
    }

    async fn run_session(
        &self,
        app: SocketAddr,
        mut rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    ) -> std::io::Result<()> {
        match self.routes.route(app, false).await {
            Route::Proxy(socks) => self.run_socks_session(app, rx, &socks).await,
            Route::Direct {
                uplink: Some(uplink),
                ..
            } => {
                let socket = direct::bind_udp(app.is_ipv4(), &uplink)?;
                Self::run_direct_session(&self.sink, app, rx, socket).await
            }
            Route::Direct {
                fallback: Some(socks),
                ..
            } => self.run_socks_session(app, rx, &socks).await,
            Route::Direct { .. } => Ok(()),
            Route::Drop => {
                self.routes.note_loop_drop("udp", app, None);
                // Keep draining this socket until idle so bursts of looping
                // datagrams do not respawn sessions and rescan sockets.
                loop {
                    tokio::select! {
                        msg = rx.recv() => {
                            if msg.is_none() {
                                return Ok(());
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_secs(10)) => return Ok(()),
                    }
                }
            }
        }
    }

    async fn run_direct_session(
        sink: &S,
        app: SocketAddr,
        mut rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        socket: tokio::net::UdpSocket,
    ) -> std::io::Result<()> {
        trace!(%app, "udp direct uplink session open");
        let mut buf = vec![0u8; 65536];
        let mut recv_errors = 0;
        loop {
            tokio::select! {
                msg = rx.recv() => {
                    let Some((target, data)) = msg else { return Ok(()) };
                    if target.is_ipv4() != app.is_ipv4() {
                        continue;
                    }
                    // A per-destination send error (e.g. unreachable relay or MTU)
                    // must not tear down the whole game socket.
                    if let Err(e) = socket.send_to(&data, target).await {
                        debug!(%app, %target, "direct udp send failed: {e}");
                    }
                }
                r = socket.recv_from(&mut buf) => {
                    let (n, mut from) = match r {
                        Ok(pair) => {
                            recv_errors = 0;
                            pair
                        }
                        Err(e) => {
                            // A single error may be an ICMP reply for one destination.
                            // A broken Winsock socket can stay readable forever. Retire
                            // it on repeated errors so the next packet gets a new one.
                            recv_errors += 1;
                            if recv_errors >= 4 {
                                return Err(e);
                            }
                            debug!(%app, "direct udp recv failed: {e}");
                            if recv_errors > 1 {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                            continue;
                        }
                    };
                    from.set_ip(from.ip().to_canonical());
                    if from.is_ipv4() != app.is_ipv4() {
                        continue;
                    }
                    if let Some(pkt) = packet::build_udp(from, app, &buf[..n]) {
                        sink.send(pkt).await;
                    }
                }
                _ = tokio::time::sleep(IDLE) => return Ok(()),
            }
        }
    }

    async fn run_socks_session(
        &self,
        app: SocketAddr,
        mut rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        socks: &Socks5,
    ) -> std::io::Result<()> {
        let socks5::UdpAssociation { mut ctrl, socket } = socks.udp_associate().await?;
        trace!(%app, "udp association open");

        let mut buf = vec![0u8; 65536];
        let mut ctrl_buf = [0u8; 1];
        loop {
            tokio::select! {
                msg = rx.recv() => {
                    let Some((target, data)) = msg else { return Ok(()) };
                    socket.send(&socks5::encode_udp(target, &data)).await?;
                }
                n = socket.recv(&mut buf) => {
                    let n = n?;
                    let Some((from, data)) = socks5::decode_udp(&buf[..n]) else { continue };
                    if from.is_ipv4() != app.is_ipv4() {
                        trace!(%from, %app, "udp reply family mismatch");
                        continue;
                    }
                    if let Some(pkt) = packet::build_udp(from, app, data) {
                        self.sink.send(pkt).await;
                    }
                }
                // The proxy closing the control connection ends the association.
                r = ctrl.read(&mut ctrl_buf) => {
                    r?;
                    return Ok(());
                }
                _ = tokio::time::sleep(IDLE) => return Ok(()),
            }
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::os::windows::io::AsRawSocket;
    use tokio::net::UdpSocket;
    use windows_sys::Win32::Networking::WinSock::{SD_RECEIVE, shutdown};

    struct Sink;

    impl PacketSink for Sink {
        async fn send(&self, _: Vec<u8>) {}
    }

    #[tokio::test]
    async fn direct_udp_releases_a_persistently_failing_socket() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.send_to(b"ready", socket.local_addr().unwrap())
            .await
            .unwrap();
        socket.readable().await.unwrap();
        // Winsock leaves the socket readable, but every recv_from now fails.
        // SAFETY: the socket owns this live handle throughout shutdown.
        assert_eq!(
            unsafe { shutdown(socket.as_raw_socket() as usize, SD_RECEIVE) },
            0
        );
        let (_tx, rx) = mpsc::channel(1);
        let session = UdpStack::run_direct_session(&Sink, peer.local_addr().unwrap(), rx, socket);
        let result = tokio::time::timeout(Duration::from_secs(1), session).await;
        assert!(matches!(result, Ok(Err(_))), "session result: {result:?}");
    }
}
