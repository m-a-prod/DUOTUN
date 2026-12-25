//! Per-app routing: finds the process that owns the app side of a flow and
//! decides whether it goes through the proxy or the direct SOCKS.
//!
//! The lookup goes by the app socket's local port: a table of port → pid is
//! built from the OS socket list and rebuilt on a miss. Concurrent lookups
//! may share a scan only if it started after their lookup began.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppMode {
    /// The listed apps bypass the proxy.
    Bypass,
    /// Only the listed apps use the proxy.
    Only,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRules {
    pub mode: AppMode,
    /// Executable names (`steam.exe`, `curl`), macOS app names (`Telegram`)
    /// or full paths. Case-insensitive.
    pub apps: Vec<String>,
}

impl AppRules {
    /// Does this executable match one of the entries?
    pub fn matches(&self, exe: &Path) -> bool {
        let path = exe.to_string_lossy().to_lowercase();
        let file = exe
            .file_name()
            .map(|f| f.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let stem = file.strip_suffix(".exe").unwrap_or(&file);
        self.apps.iter().any(|entry| {
            let entry = entry.trim().to_lowercase();
            if entry.is_empty() {
                return false;
            }
            if entry.contains('/') || entry.contains('\\') {
                return path == entry
                    || path.starts_with(&format!("{}/", entry.trim_end_matches('/')));
            }
            let name = entry.strip_suffix(".exe").unwrap_or(&entry);
            // A macOS bundle: everything inside Telegram.app belongs to "Telegram".
            stem == name || path.contains(&format!("/{}.app/", entry.trim_end_matches(".app")))
        })
    }

    /// `true` if a flow of this executable (or of an unknown one) goes direct.
    /// Unknown processes always use the proxy: never leak by mistake.
    pub fn is_direct(&self, exe: Option<&Path>) -> bool {
        self.is_direct_owner(
            exe.map(|e| Owner {
                exe: e.to_path_buf(),
                argv0: None,
            })
            .as_ref(),
        )
    }

    /// Like [`Self::is_direct`]; the process also matches by its `argv[0]`.
    pub fn is_direct_owner(&self, owner: Option<&Owner>) -> bool {
        let Some(o) = owner else { return false };
        let matched = self.matches(&o.exe) || o.argv0.as_deref().is_some_and(|a| self.matches(a));
        match self.mode {
            AppMode::Bypass => matched,
            AppMode::Only => !matched,
        }
    }
}

/// The process behind a flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub exe: PathBuf,
    /// Linux: the name the program was started as, when it differs from the
    /// executable. Apps run by a shared runtime (Electron, Python, a JVM) are
    /// only recognizable by it: Discord's executable is /usr/lib/electron*/electron.
    pub argv0: Option<PathBuf>,
}

// A burst of sockets can otherwise occupy the entire blocking pool with
// workers waiting for the same Windows IP Helper table. Queue asynchronously,
// keeping the original observation time so waiters can share a snapshot.
#[cfg(windows)]
async fn scan_permit(tcp: bool) -> tokio::sync::SemaphorePermit<'static> {
    use tokio::sync::Semaphore;
    static TCP: Semaphore = Semaphore::const_new(1);
    static UDP: Semaphore = Semaphore::const_new(1);
    let gate = if tcp { &TCP } else { &UDP };
    gate.acquire().await.expect("scan gates never close")
}

#[derive(Default)]
struct Table {
    sockets: HashMap<SocketAddr, u32>,
    /// Scan start, not completion: sockets created during a scan can be missed.
    scanned: Option<Instant>,
}

impl Table {
    fn lookup(&self, local: SocketAddr) -> Option<u32> {
        let port = local.port();
        if let Some(&pid) = self.sockets.get(&local) {
            return Some(pid);
        }
        match local.ip() {
            IpAddr::V4(_) => self
                .sockets
                .get(&SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port))
                .or_else(|| {
                    self.sockets
                        .get(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port))
                })
                .copied(),
            IpAddr::V6(_) => self
                .sockets
                .get(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port))
                .copied(),
        }
    }

    fn owner(
        &mut self,
        local: SocketAddr,
        asked: Instant,
        scan: impl FnOnce() -> HashMap<SocketAddr, u32>,
    ) -> Option<u32> {
        self.owner_if(local, asked, |_| true, scan)
    }

    fn owner_if(
        &mut self,
        local: SocketAddr,
        observed: Instant,
        cacheable: impl FnOnce(u32) -> bool,
        scan: impl FnOnce() -> HashMap<SocketAddr, u32>,
    ) -> Option<u32> {
        let found = self.lookup(local);
        let fresh = self
            .scanned
            .is_some_and(|s| s.elapsed() < Duration::from_secs(1));
        // A miss is authoritative only if the socket existed at scan start.
        if (fresh && found.is_some_and(cacheable))
            || self.scanned.is_some_and(|started| started > observed)
        {
            return found;
        }
        self.scanned = Some(Instant::now());
        self.sockets = scan();
        self.lookup(local)
    }
}

#[derive(Default)]
pub struct Finder {
    /// Only for logging decisions.
    rules: Option<AppRules>,
    tcp: Mutex<Table>,
    udp: Mutex<Table>,
    paths: Mutex<HashMap<u32, (Option<Owner>, Instant)>>,
}

impl Finder {
    /// Executable of the process owning the local socket `local`. Blocking.
    ///
    /// On a miss the table is rescanned, unless another lookup already
    /// rescanned it after this one started (the socket existed by then, so
    /// a second scan would not find it either). Lookups queue on the lock,
    /// so a burst of new connections shares one scan.
    pub fn lookup(&self, tcp: bool, local: SocketAddr) -> Option<PathBuf> {
        self.lookup_owner(tcp, local).map(|o| o.exe)
    }

    /// PID of the process owning the local socket `local`. Blocking.
    pub fn lookup_pid(&self, tcp: bool, local: SocketAddr) -> Option<u32> {
        self.lookup_pid_at(tcp, local, Instant::now())
    }

    fn lookup_pid_at(&self, tcp: bool, local: SocketAddr, observed: Instant) -> Option<u32> {
        let mut t = if tcp {
            self.tcp.lock().unwrap()
        } else {
            self.udp.lock().unwrap()
        };
        t.owner(local, observed, || imp::scan(tcp))
    }

    /// Like [`Self::lookup`], with the process's `argv[0]` (Linux).
    pub fn lookup_owner(&self, tcp: bool, local: SocketAddr) -> Option<Owner> {
        self.lookup_pid_and_owner(tcp, local).and_then(|(_, o)| o)
    }

    /// Returns `(pid, owner)` for the local socket `local`. Blocking.
    pub fn lookup_pid_and_owner(&self, tcp: bool, local: SocketAddr) -> Option<(u32, Option<Owner>)> {
        self.lookup_owner_at(tcp, local, Instant::now())
    }

    fn lookup_owner_at(
        &self,
        tcp: bool,
        local: SocketAddr,
        observed: Instant,
    ) -> Option<(u32, Option<Owner>)> {
        let pid = self.lookup_pid_at(tcp, local, observed)?;
        let owner = self.owner_for_pid(pid, tcp, local);
        Some((pid, owner))
    }

    fn owner_for_pid(&self, pid: u32, tcp: bool, local: SocketAddr) -> Option<Owner> {
        let mut paths = self.paths.lock().unwrap();
        if let Some((p, at)) = paths.get(&pid)
            && at.elapsed() < Duration::from_secs(60)
        {
            return p.clone();
        }
        if paths.len() > 4096 {
            paths.clear();
        }
        let p = imp::exe_path(pid).map(|exe| Owner {
            argv0: imp::argv0(pid, &exe),
            exe,
        });
        debug!(pid, owner = ?p, port = local.port(), tcp, "flow owner");
        // Once per process: what per-app routing decided for it.
        if let Some(o) = &p {
            let direct = self
                .rules
                .as_ref()
                .is_some_and(|r| r.is_direct_owner(Some(o)));
            match &o.argv0 {
                Some(a) => {
                    info!(pid, exe = %o.exe.display(), argv0 = %a.display(), "app {}", if direct { "→ direct" } else { "→ proxy" })
                }
                None => {
                    info!(pid, exe = %o.exe.display(), "app {}", if direct { "→ direct" } else { "→ proxy" })
                }
            }
        }
        // A transient proc_pidpath failure must not proxy this PID for a minute.
        if p.is_some() {
            paths.insert(pid, (p.clone(), Instant::now()));
        }
        p
    }
}

/// Port → pid of every socket of one protocol (diagnostics).
pub fn scan_table(tcp: bool) -> HashMap<u16, u32> {
    imp::scan(tcp)
        .into_iter()
        .map(|(addr, pid)| (addr.port(), pid))
        .collect()
}

/// Executable of a process (diagnostics).
pub fn exe_path(pid: u32) -> Option<PathBuf> {
    imp::exe_path(pid)
}

/// Executable and `argv[0]` of a process.
pub fn owner_of_pid(pid: u32) -> Option<Owner> {
    imp::exe_path(pid).map(|exe| Owner {
        argv0: imp::argv0(pid, &exe),
        exe,
    })
}

/// Decides per flow; shared by the TCP and UDP stacks.
pub struct AppRouter {
    pub rules: AppRules,
    finder: Finder,
}

impl AppRouter {
    pub fn new(rules: AppRules) -> Arc<Self> {
        let finder = Finder {
            rules: Some(rules.clone()),
            ..Default::default()
        };
        Arc::new(Self { rules, finder })
    }

    /// `true` if the flow from the app socket `src` should go direct.
    pub async fn is_direct(self: &Arc<Self>, src: SocketAddr, tcp: bool) -> bool {
        let owner = self
            .lookup_pid_and_owner(src, tcp)
            .await
            .and_then(|(_, o)| o);
        let direct = self.rules.is_direct_owner(owner.as_ref());
        debug!(%src, tcp, owner = ?owner, direct, "per-app flow decision");
        direct
    }

    /// Resolves `(pid, owner)` for `src` off the async runtime.
    pub async fn lookup_pid_and_owner(
        self: &Arc<Self>,
        src: SocketAddr,
        tcp: bool,
    ) -> Option<(u32, Option<Owner>)> {
        let this = self.clone();
        let observed = Instant::now();
        #[cfg(windows)]
        let permit = scan_permit(tcp).await;
        tokio::task::spawn_blocking(move || {
            #[cfg(windows)]
            let _permit = permit;
            this.finder.lookup_owner_at(tcp, src, observed)
        })
        .await
        .ok()
        .flatten()
    }
}

/// Detects flows originating from the local proxy process (e.g. xray) so the
/// TUN can drop them before they loop back into the proxy.
pub struct LoopGuard {
    pid: Mutex<u32>,
    exe: Option<PathBuf>,
    tcp: Mutex<Table>,
    udp: Mutex<Table>,
    #[cfg(windows)]
    process: Mutex<imp::GuardProcess>,
    #[cfg(not(windows))]
    last_rediscover: Mutex<Option<Instant>>,
    warn_state: Mutex<(Option<Instant>, u64)>,
}

impl LoopGuard {
    pub fn new(pid: u32) -> Arc<Self> {
        let exe = imp::exe_path(pid);
        info!(pid, exe = ?exe, "proxy loop guard active");
        Arc::new(Self {
            pid: Mutex::new(pid),
            exe,
            tcp: Mutex::new(Table::default()),
            udp: Mutex::new(Table::default()),
            #[cfg(windows)]
            process: Mutex::new(imp::GuardProcess::new(pid)),
            #[cfg(not(windows))]
            last_rediscover: Mutex::new(None),
            warn_state: Mutex::new((None, 0)),
        })
    }

    /// Checks whether an already-resolved `(pid, owner)` belongs to the proxy.
    pub fn matches(&self, pid: u32, owner: Option<&Owner>) -> bool {
        let cur = *self.pid.lock().unwrap();
        if pid == cur {
            return true;
        }
        if let Some(want) = &self.exe
            && owner.is_some_and(|o| o.exe == *want)
        {
            *self.pid.lock().unwrap() = pid;
            return true;
        }
        false
    }

    /// Blocking check used when per-app routing is inactive (or for DNS): only
    /// inspects the single guarded PID on Linux/macOS to avoid scanning every process.
    pub fn owns_sync(&self, tcp: bool, local: SocketAddr) -> bool {
        self.owns_at(tcp, local, Instant::now())
    }

    #[cfg(windows)]
    fn owns_at(&self, tcp: bool, local: SocketAddr, observed: Instant) -> bool {
        let table = if tcp { &self.tcp } else { &self.udp };
        let guarded = *self.pid.lock().unwrap();
        // Cache only positive proxy matches. A port previously held by
        // another application could already be in use by a new xray.
        let owner = table.lock().unwrap().owner_if(
            local,
            observed,
            |pid| pid == guarded,
            || {
                let running = self.process.lock().unwrap().running(guarded);
                // While the proxy is alive, avoid hashing unrelated rows.
                // On exit, use the same snapshot to find its replacement.
                imp::scan_filtered(tcp, running.then_some(guarded))
            },
        );
        let Some(pid) = owner else { return false };
        if pid == guarded {
            return true;
        }
        if let Some(want) = &self.exe
            && imp::exe_path(pid).as_ref() == Some(want)
        {
            *self.pid.lock().unwrap() = pid;
            return true;
        }
        false
    }

    #[cfg(not(windows))]
    fn owns_at(&self, tcp: bool, local: SocketAddr, asked: Instant) -> bool {
        let cur_pid = *self.pid.lock().unwrap();
        let mut exited = false;
        let found = {
            let mut t = if tcp {
                self.tcp.lock().unwrap()
            } else {
                self.udp.lock().unwrap()
            };
            let owner = t.owner(local, asked, || match imp::scan_pid(cur_pid, tcp) {
                Some(map) => map,
                None => {
                    exited = true;
                    HashMap::new()
                }
            });
            if exited {
                // A missing process is not a snapshot of its replacement.
                t.scanned = None;
            }
            owner
        };
        if found.is_some() {
            return true;
        }
        // If the proxy was restarted in place (new PID, same executable), re-acquire it.
        if exited
            && let Some(want) = &self.exe
        {
            let should_scan = {
                let mut last = self.last_rediscover.lock().unwrap();
                let due = last.is_none_or(|t| t.elapsed() >= Duration::from_secs(1));
                if due {
                    *last = Some(Instant::now());
                }
                due
            };
            if should_scan {
                let all = imp::scan(tcp);
                let probe = Table {
                    sockets: all,
                    scanned: Some(Instant::now()),
                };
                if let Some(pid) = probe.lookup(local)
                    && imp::exe_path(pid).as_ref() == Some(want)
                {
                    *self.pid.lock().unwrap() = pid;
                    // Refresh the table next time for the new PID.
                    let mut t = if tcp {
                        self.tcp.lock().unwrap()
                    } else {
                        self.udp.lock().unwrap()
                    };
                    t.scanned = None;
                    info!(old = cur_pid, new = pid, exe = %want.display(), "proxy loop guard followed restarted process");
                    return true;
                }
            }
        }
        false
    }

    pub async fn owns(self: &Arc<Self>, src: SocketAddr, tcp: bool) -> bool {
        self.owns_since(src, tcp, Instant::now()).await
    }

    pub(crate) async fn owns_since(
        self: &Arc<Self>,
        src: SocketAddr,
        tcp: bool,
        observed: Instant,
    ) -> bool {
        #[cfg(windows)]
        let permit = scan_permit(tcp).await;
        // The DNS queue often contains a whole burst covered by the last
        // scan. Avoid a thread-pool round trip for each of those misses.
        let table = if tcp { &self.tcp } else { &self.udp };
        if let Ok(table) = table.try_lock()
            && table.scanned.is_some_and(|start| start > observed)
            && table.lookup(src).is_none()
        {
            return false;
        }
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            #[cfg(windows)]
            let _permit = permit;
            this.owns_at(tcp, src, observed)
        })
        .await
        .unwrap_or(false)
    }

    /// Logs a rate-limited warning when a loopback flow from the proxy is dropped.
    pub fn note_drop(&self, proto: &'static str, src: SocketAddr, dst: Option<SocketAddr>) {
        debug!(proto, %src, ?dst, "dropped loopback flow from proxy process");
        let mut st = self.warn_state.lock().unwrap();
        st.1 += 1;
        let should_warn = st
            .0
            .is_none_or(|last| last.elapsed() >= Duration::from_secs(5));
        if should_warn {
            let count = st.1;
            st.0 = Some(Instant::now());
            st.1 = 0;
            let pid = *self.pid.lock().unwrap();
            warn!(
                proto,
                pid,
                %src,
                ?dst,
                dropped = count,
                "blocked proxy loopback flow through TUN"
            );
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    //! libproc: every process's socket descriptors (needs root for other users).
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::path::PathBuf;

    unsafe extern "C" {
        fn proc_listallpids(buffer: *mut c_void, buffersize: i32) -> i32;
        fn proc_pidinfo(
            pid: i32,
            flavor: i32,
            arg: u64,
            buffer: *mut c_void,
            buffersize: i32,
        ) -> i32;
        fn proc_pidfdinfo(
            pid: i32,
            fd: i32,
            flavor: i32,
            buffer: *mut c_void,
            buffersize: i32,
        ) -> i32;
        fn proc_pidpath(pid: i32, buffer: *mut c_void, buffersize: u32) -> i32;
    }

    const PROC_PIDLISTFDS: i32 = 1;
    const PROC_PIDFDSOCKETINFO: i32 = 3;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    // struct socket_fdinfo (sys/proc_info.h): size and field offsets.
    const SOCKET_FDINFO_SIZE: usize = 792;
    const OFF_PROTOCOL: usize = 180;
    const OFF_FAMILY: usize = 184;
    const OFF_KIND: usize = 256;
    const OFF_LPORT: usize = 268;
    const SOCKINFO_IN: i32 = 1;
    const SOCKINFO_TCP: i32 = 2;

    fn i32_at(b: &[u8], off: usize) -> i32 {
        i32::from_ne_bytes(b[off..off + 4].try_into().unwrap())
    }

    fn scan_one_pid(
        pid: i32,
        want_proto: i32,
        fds: &mut Vec<[u32; 2]>,
        info: &mut [u8],
        out: &mut HashMap<SocketAddr, u32>,
    ) -> bool {
        // SAFETY: plain libproc calls on buffers we own, sized as passed.
        unsafe {
            let size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0);
            if size <= 0 {
                return false;
            }
            fds.resize(size as usize / 8 + 16, [0, 0]);
            let size = proc_pidinfo(
                pid,
                PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast(),
                (fds.len() * 8) as i32,
            );
            for &[fd, kind] in &fds[..size.max(0) as usize / 8] {
                if kind != PROX_FDTYPE_SOCKET {
                    continue;
                }
                let r = proc_pidfdinfo(
                    pid,
                    fd as i32,
                    PROC_PIDFDSOCKETINFO,
                    info.as_mut_ptr().cast(),
                    SOCKET_FDINFO_SIZE as i32,
                );
                if r < SOCKET_FDINFO_SIZE as i32 {
                    continue;
                }
                let family = i32_at(info, OFF_FAMILY);
                let kind = i32_at(info, OFF_KIND);
                if !(family == libc::AF_INET || family == libc::AF_INET6)
                    || !(kind == SOCKINFO_IN || kind == SOCKINFO_TCP)
                    || i32_at(info, OFF_PROTOCOL) != want_proto
                {
                    continue;
                }
                // insi_lport holds the port in network byte order.
                let port = u16::from_be(i32_at(info, OFF_LPORT) as u16);
                if port != 0 {
                    let ip: IpAddr = if family == libc::AF_INET {
                        Ipv4Addr::UNSPECIFIED.into()
                    } else {
                        Ipv6Addr::UNSPECIFIED.into()
                    };
                    out.insert(SocketAddr::new(ip, port), pid as u32);
                }
            }
        }
        true
    }

    pub fn scan(tcp: bool) -> HashMap<SocketAddr, u32> {
        let mut out = HashMap::new();
        let want_proto = if tcp {
            libc::IPPROTO_TCP
        } else {
            libc::IPPROTO_UDP
        };
        // SAFETY: plain libproc calls on buffers we own, sized as passed.
        unsafe {
            let n = proc_listallpids(std::ptr::null_mut(), 0);
            if n <= 0 {
                return out;
            }
            let mut pids = vec![0i32; n as usize + 64];
            let n = proc_listallpids(pids.as_mut_ptr().cast(), (pids.len() * 4) as i32);
            pids.truncate(n.max(0) as usize);
            let mut fds: Vec<[u32; 2]> = vec![];
            let mut info = vec![0u8; SOCKET_FDINFO_SIZE];
            for pid in pids {
                scan_one_pid(pid, want_proto, &mut fds, &mut info, &mut out);
            }
        }
        out
    }

    pub fn scan_pid(pid: u32, tcp: bool) -> Option<HashMap<SocketAddr, u32>> {
        let want_proto = if tcp {
            libc::IPPROTO_TCP
        } else {
            libc::IPPROTO_UDP
        };
        let mut out = HashMap::new();
        let mut fds: Vec<[u32; 2]> = vec![];
        let mut info = vec![0u8; SOCKET_FDINFO_SIZE];
        scan_one_pid(pid as i32, want_proto, &mut fds, &mut info, &mut out).then_some(out)
    }

    pub fn argv0(_pid: u32, _exe: &std::path::Path) -> Option<PathBuf> {
        None
    }

    pub fn exe_path(pid: u32) -> Option<PathBuf> {
        let mut buf = vec![0u8; 4096];
        // SAFETY: buffer of the size passed.
        let n = unsafe { proc_pidpath(pid as i32, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n <= 0 {
            return None;
        }
        buf.truncate(n as usize);
        Some(PathBuf::from(String::from_utf8_lossy(&buf).into_owned()))
    }
}

#[cfg(target_os = "linux")]
mod imp {
    //! /proc/net/{tcp,udp}{,6} for (local ip, port) → socket inode, then /proc/*/fd for the owner.
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::path::PathBuf;

    /// Parses a `/proc/net/{tcp,udp}{,6}` local-address token (`HEXIP:HEXPORT`).
    pub(super) fn parse_proc_addr(token: &str) -> Option<SocketAddr> {
        let (hex_ip, hex_port) = token.split_once(':')?;
        let port = u16::from_str_radix(hex_port, 16).ok()?;
        let ip = match hex_ip.len() {
            8 => {
                let raw = u32::from_str_radix(hex_ip, 16).ok()?;
                IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))
            }
            32 => {
                let mut bytes = [0u8; 16];
                for i in 0..4 {
                    let word = u32::from_str_radix(&hex_ip[i * 8..(i + 1) * 8], 16).ok()?;
                    bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
                }
                IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()
            }
            _ => return None,
        };
        Some(SocketAddr::new(ip, port))
    }

    fn proc_net_inodes(tcp: bool) -> HashMap<u64, SocketAddr> {
        let proto = if tcp { "tcp" } else { "udp" };
        let mut inodes: HashMap<u64, SocketAddr> = HashMap::new();
        for file in [format!("/proc/net/{proto}"), format!("/proc/net/{proto}6")] {
            let Ok(text) = std::fs::read_to_string(&file) else {
                continue;
            };
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                let (Some(local), Some(state), Some(inode)) =
                    (cols.get(1), cols.get(3), cols.get(9))
                else {
                    continue;
                };
                // Skip TIME_WAIT (06) and LISTEN (0A) TCP sockets so they never
                // shadow an active flow that reuses the same port.
                if tcp && matches!(*state, "06" | "0A") {
                    continue;
                }
                if let (Some(addr), Ok(inode)) = (parse_proc_addr(local), inode.parse::<u64>())
                    && addr.port() != 0
                    && inode != 0
                {
                    inodes.insert(inode, addr);
                }
            }
        }
        inodes
    }

    pub fn scan(tcp: bool) -> HashMap<SocketAddr, u32> {
        let inodes = proc_net_inodes(tcp);
        let mut out = HashMap::new();
        let Ok(procs) = std::fs::read_dir("/proc") else {
            return out;
        };
        for p in procs.flatten() {
            let Ok(pid) = p.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                let Ok(link) = std::fs::read_link(fd.path()) else {
                    continue;
                };
                let link = link.to_string_lossy();
                if let Some(inode) = link
                    .strip_prefix("socket:[")
                    .and_then(|s| s.strip_suffix(']'))
                    && let Some(&addr) = inode.parse::<u64>().ok().and_then(|i| inodes.get(&i))
                {
                    out.insert(addr, pid);
                }
            }
        }
        out
    }

    /// Scans sockets owned by a single PID without iterating over every process in `/proc`.
    /// Returns `None` if `/proc/{pid}/fd` is gone (the process exited).
    pub fn scan_pid(pid: u32, tcp: bool) -> Option<HashMap<SocketAddr, u32>> {
        let fds = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
        let mut pid_inodes = std::collections::HashSet::new();
        for fd in fds.flatten() {
            let Ok(link) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let link = link.to_string_lossy();
            if let Some(inode) = link
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
                && let Ok(inode) = inode.parse::<u64>()
            {
                pid_inodes.insert(inode);
            }
        }
        let mut out = HashMap::new();
        if pid_inodes.is_empty() {
            return Some(out);
        }
        let inodes = proc_net_inodes(tcp);
        for inode in pid_inodes {
            if let Some(&addr) = inodes.get(&inode) {
                out.insert(addr, pid);
            }
        }
        Some(out)
    }

    pub fn exe_path(pid: u32) -> Option<PathBuf> {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok()
    }

    /// `argv[0]` when its file name differs from the executable's.
    pub fn argv0(pid: u32, exe: &std::path::Path) -> Option<PathBuf> {
        let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let first = cmdline
            .split(|b| *b == 0)
            .next()
            .filter(|a| !a.is_empty())?;
        let argv0 = PathBuf::from(String::from_utf8_lossy(first).into_owned());
        (argv0.file_name() != exe.file_name()).then_some(argv0)
    }
}

/// Where the fields sit in one row of a Windows IP Helper owner table.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Copy)]
struct RowLayout {
    size: usize,
    addr: usize,
    v6: bool,
    port: usize,
    pid: usize,
    /// TCP only: MIB_TCP_STATE.
    state: Option<usize>,
}

/// MIB_TCP_STATE_TIME_WAIT: a closed connection lingering on its port.
#[cfg_attr(not(windows), allow(dead_code))]
const TCP_TIME_WAIT: u32 = 11;

/// Adds the (local addr → pid) rows of an IP Helper table (a u32 count, then
/// fixed-size rows). Rows without an owner (pid 0) and TIME_WAIT leftovers are
/// skipped: a port is reused while its old connection still lingers, and the
/// leftover must not hide the process that owns the port now (its flows
/// would go to the proxy as "unknown").
#[cfg_attr(not(windows), allow(dead_code))]
fn read_rows(
    buf: &[u8],
    layout: RowLayout,
    guard: Option<u32>,
    out: &mut HashMap<SocketAddr, u32>,
) {
    let u32_at = |off: usize| u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap());
    if buf.len() < 4 {
        return;
    }
    let n = u32_at(0) as usize;
    for i in 0..n {
        let base = 4 + i * layout.size;
        if base + layout.size > buf.len() {
            break;
        }
        let pid = u32_at(base + layout.pid);
        if guard.is_some_and(|want| want != pid) {
            continue;
        }
        let port = u16::from_be(u32_at(base + layout.port) as u16);
        let lingering = layout
            .state
            .is_some_and(|s| u32_at(base + s) == TCP_TIME_WAIT);
        if port != 0 && pid != 0 && !lingering {
            let ip: IpAddr = if layout.v6 {
                let octets: [u8; 16] = buf[base + layout.addr..base + layout.addr + 16]
                    .try_into()
                    .unwrap();
                IpAddr::V6(Ipv6Addr::from(octets)).to_canonical()
            } else {
                let octets: [u8; 4] = buf[base + layout.addr..base + layout.addr + 4]
                    .try_into()
                    .unwrap();
                IpAddr::V4(Ipv4Addr::from(octets))
            };
            out.insert(SocketAddr::new(ip, port), pid);
        }
    }
}

#[cfg(windows)]
mod imp {
    //! IP Helper tables with owning pids.
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::PathBuf;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR, WAIT_TIMEOUT};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        QueryFullProcessImageNameW, WaitForSingleObject,
    };

    /// Rows: (local port in network order in the low 16 bits, pid) at the
    /// given offsets of each fixed-size row after a u32 count.
    fn table(tcp: bool, family: u16, buf: &mut Vec<u8>) -> &[u8] {
        if buf.is_empty() {
            buf.resize(16 * 1024, 0);
        }
        for _ in 0..4 {
            let mut size = buf.len() as u32;
            // SAFETY: the buffer has `size` bytes; the API reports the size needed.
            let r = unsafe {
                if tcp {
                    GetExtendedTcpTable(
                        buf.as_mut_ptr().cast(),
                        &mut size,
                        0,
                        family as u32,
                        TCP_TABLE_OWNER_PID_ALL,
                        0,
                    )
                } else {
                    GetExtendedUdpTable(
                        buf.as_mut_ptr().cast(),
                        &mut size,
                        0,
                        family as u32,
                        UDP_TABLE_OWNER_PID,
                        0,
                    )
                }
            };
            if r == NO_ERROR {
                return buf.get(..size as usize).unwrap_or_default();
            }
            if r != ERROR_INSUFFICIENT_BUFFER {
                break;
            }
            buf.resize(size.saturating_add(4096) as usize, 0);
        }
        &[]
    }

    pub fn scan(tcp: bool) -> HashMap<SocketAddr, u32> {
        scan_filtered(tcp, None)
    }

    // Keep the handle across scans: Windows may still open an exited
    // process, and opening/closing a handle per flow is expensive.
    pub(super) struct GuardProcess {
        pid: u32,
        handle: Option<OwnedHandle>,
    }

    impl GuardProcess {
        pub(super) fn new(pid: u32) -> Self {
            // SAFETY: OpenProcess transfers ownership of a non-null handle.
            let handle = unsafe {
                let raw = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
                (!raw.is_null()).then(|| OwnedHandle::from_raw_handle(raw))
            };
            Self { pid, handle }
        }

        pub(super) fn running(&mut self, pid: u32) -> bool {
            if self.pid != pid || self.handle.is_none() {
                *self = Self::new(pid);
            }
            self.handle.as_ref().is_some_and(|handle| {
                // SAFETY: the handle remains owned throughout this non-blocking wait.
                unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) == WAIT_TIMEOUT }
            })
        }
    }

    pub(super) fn scan_filtered(tcp: bool, guard: Option<u32>) -> HashMap<SocketAddr, u32> {
        let mut out = HashMap::new();
        let layouts = if tcp {
            // MIB_TCPROW_OWNER_PID: state, laddr, lport, raddr, rport, pid
            // MIB_TCP6ROW_OWNER_PID: laddr[16], lscope, lport, raddr[16], rscope, rport, state, pid
            [
                (
                    AF_INET,
                    super::RowLayout {
                        size: 24,
                        addr: 4,
                        v6: false,
                        port: 8,
                        pid: 20,
                        state: Some(0),
                    },
                ),
                (
                    AF_INET6,
                    super::RowLayout {
                        size: 56,
                        addr: 0,
                        v6: true,
                        port: 20,
                        pid: 52,
                        state: Some(48),
                    },
                ),
            ]
        } else {
            // MIB_UDPROW_OWNER_PID: laddr, lport, pid
            // MIB_UDP6ROW_OWNER_PID: laddr[16], lscope, lport, pid
            [
                (
                    AF_INET,
                    super::RowLayout {
                        size: 12,
                        addr: 0,
                        v6: false,
                        port: 4,
                        pid: 8,
                        state: None,
                    },
                ),
                (
                    AF_INET6,
                    super::RowLayout {
                        size: 28,
                        addr: 0,
                        v6: true,
                        port: 20,
                        pid: 24,
                        state: None,
                    },
                ),
            ]
        };
        // Reuse a sized buffer to avoid a second IP Helper walk just to
        // query the size. Never hold this lock during the OS call or keep
        // one large allocation per thread in the blocking pool.
        static TCP: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());
        static UDP: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());
        let spare = if tcp { &TCP } else { &UDP };
        let mut buf = std::mem::take(&mut *spare.lock().unwrap());
        for (family, layout) in layouts {
            super::read_rows(table(tcp, family, &mut buf), layout, guard, &mut out);
        }
        *spare.lock().unwrap() = buf;
        out
    }

    pub fn argv0(_pid: u32, _exe: &std::path::Path) -> Option<PathBuf> {
        None
    }

    pub fn exe_path(pid: u32) -> Option<PathBuf> {
        // SAFETY: handle checked and closed; buffer of the size passed.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = vec![0u16; 32768];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
            CloseHandle(h);
            (ok != 0).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lingering_rows_do_not_hide_the_owner() {
        // MIB_TCPROW_OWNER_PID rows: state, laddr, lport (network order), raddr, rport, pid.
        let row = |state: u32, port: u16, pid: u32| {
            [state, 0, u32::from(port.to_be()), 0, 0, pid]
                .iter()
                .flat_map(|v| v.to_ne_bytes())
                .collect::<Vec<u8>>()
        };
        let mut buf = 3u32.to_ne_bytes().to_vec();
        buf.extend(row(5, 50000, 4242)); // ESTABLISHED, the real owner
        buf.extend(row(TCP_TIME_WAIT, 50000, 0)); // the port's previous connection
        buf.extend(row(5, 50001, 0)); // no owner
        let layout = RowLayout {
            size: 24,
            addr: 4,
            v6: false,
            port: 8,
            pid: 20,
            state: Some(0),
        };
        let mut out = HashMap::new();
        read_rows(&buf, layout, None, &mut out);
        let expected: SocketAddr = "0.0.0.0:50000".parse().unwrap();
        assert_eq!(out, HashMap::from([(expected, 4242)]));
        // A truncated table is read up to its last whole row.
        out.clear();
        read_rows(&buf[..4 + 24 + 10], layout, None, &mut out);
        assert_eq!(out, HashMap::from([(expected, 4242)]));

        out.clear();
        read_rows(&buf, layout, Some(7), &mut out);
        assert!(out.is_empty());
        read_rows(&buf, layout, Some(4242), &mut out);
        assert_eq!(out, HashMap::from([(expected, 4242)]));
    }

    #[test]
    fn dns_burst_shares_one_scan_but_a_reused_port_is_checked_again() {
        let mut table = Table::default();
        let observed = Instant::now() - Duration::from_millis(1);
        let mut scans = 0;
        let guarded = 42;
        let addr = |port| SocketAddr::from(([198, 19, 233, 1], port));
        for port in 40000..40256 {
            let owner = table.owner_if(
                addr(port),
                observed,
                |pid| pid == guarded,
                || {
                    scans += 1;
                    HashMap::from([(addr(40000), 8), (addr(40255), guarded)])
                },
            );
            assert_eq!(owner == Some(guarded), port == 40255);
        }
        assert_eq!(scans, 1);

        // If the old proxy exited, the full snapshot had unrelated owners
        // as well. A new packet on such a port must trigger a fresh scan.
        let owner = table.owner_if(
            addr(40000),
            Instant::now(),
            |pid| pid == guarded,
            || HashMap::from([(addr(40000), guarded)]),
        );
        assert_eq!(owner, Some(guarded));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn queued_windows_lookups_share_only_snapshots_taken_after_arrival() {
        let guard = LoopGuard::new(std::process::id());
        let sockets: Vec<_> = (0..32)
            .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        let mut tasks = tokio::task::JoinSet::new();
        for socket in &sockets {
            let addr = socket.local_addr().unwrap();
            let guard = guard.clone();
            tasks.spawn(async move { guard.owns(addr, false).await });
        }
        while let Some(result) = tasks.join_next().await {
            assert!(result.unwrap());
        }
        let later = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(guard.owns(later.local_addr().unwrap(), false).await);
        assert!(!guard.owns("127.0.0.1:1".parse().unwrap(), false).await);
    }

    #[cfg(windows)]
    #[test]
    fn guard_follows_restart_while_old_process_handle_is_open() {
        let mut old = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--list")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        old.wait().unwrap();
        let guard = LoopGuard::new(std::process::id());
        *guard.pid.lock().unwrap() = old.id();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(guard.owns_sync(false, udp.local_addr().unwrap()));
        assert_eq!(*guard.pid.lock().unwrap(), std::process::id());
        drop(old);
    }

    #[test]
    fn miss_during_scan_is_rescanned() {
        let mut table = Table::default();
        let a: SocketAddr = "198.19.233.1:1000".parse().unwrap();
        let b: SocketAddr = "198.19.233.1:2000".parse().unwrap();
        let mut asked_during_scan = None;
        assert_eq!(
            table.owner(a, Instant::now(), || {
                asked_during_scan = Some(Instant::now());
                HashMap::from([(a, 10)])
            }),
            Some(10)
        );
        assert_eq!(
            table.owner(b, asked_during_scan.unwrap(), || HashMap::from([(b, 20)])),
            Some(20)
        );
    }

    #[test]
    fn miss_shares_scan_started_after_lookup() {
        let mut table = Table::default();
        let a: SocketAddr = "198.19.233.1:1000".parse().unwrap();
        let b: SocketAddr = "198.19.233.1:2000".parse().unwrap();
        let asked = Instant::now() - Duration::from_millis(1);
        table.owner(a, Instant::now(), || HashMap::from([(a, 10)]));
        assert_eq!(
            table.owner(b, asked, || panic!("scan already covered this lookup")),
            None
        );
    }

    #[test]
    fn same_port_on_loopback_or_uplink_does_not_collide_with_tun() {
        let mut table = Table::default();
        let tun_sock: SocketAddr = "198.19.233.1:40000".parse().unwrap();
        let lo_sock: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let uplink_sock: SocketAddr = "192.168.3.77:40000".parse().unwrap();
        let wild_v4: SocketAddr = "0.0.0.0:40001".parse().unwrap();
        let wild_v6: SocketAddr = "[::]:40002".parse().unwrap();

        let snap = HashMap::from([
            (lo_sock, 111),     // duoray-helper / xray loopback
            (uplink_sock, 222), // xray uplink
            (tun_sock, 333),    // cs2 on TUN
            (wild_v4, 444),     // udp bound to 0.0.0.0
            (wild_v6, 555),     // dual-stack udp bound to [::]
        ]);
        assert_eq!(table.owner(tun_sock, Instant::now(), || snap.clone()), Some(333));
        assert_eq!(table.lookup("198.19.233.1:40001".parse().unwrap()), Some(444));
        assert_eq!(table.lookup("198.19.233.1:40002".parse().unwrap()), Some(555));
        // A port owned only by 127.0.0.1 must not match a TUN flow.
        let lo_only: SocketAddr = "127.0.0.1:40003".parse().unwrap();
        let mut t2 = Table::default();
        assert_eq!(
            t2.owner("198.19.233.1:40003".parse().unwrap(), Instant::now(), || {
                HashMap::from([(lo_only, 111)])
            }),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parses_proc_net_addresses() {
        assert_eq!(
            imp::parse_proc_addr("0100007F:0035"),
            Some("127.0.0.1:53".parse().unwrap())
        );
        assert_eq!(
            imp::parse_proc_addr("01E913C6:9C40"),
            Some("198.19.233.1:40000".parse().unwrap())
        );
        assert_eq!(
            imp::parse_proc_addr("00000000000000000000000001000000:1F90"),
            Some("[::1]:8080".parse().unwrap())
        );
        assert_eq!(
            imp::parse_proc_addr("0000000000000000FFFF000001E913C6:9C40"),
            Some("198.19.233.1:40000".parse().unwrap())
        );
    }

    #[test]
    fn matching() {
        let r = AppRules {
            mode: AppMode::Bypass,
            apps: vec![
                "Steam.exe".into(),
                "Telegram".into(),
                "/usr/bin/curl".into(),
            ],
        };
        assert!(
            r.matches(Path::new(r"C:\Program Files (x86)\Steam\steam.exe")) || cfg!(not(windows))
        );
        assert!(r.matches(Path::new("/opt/steam/steam")));
        assert!(r.matches(Path::new(
            "/Applications/Telegram.app/Contents/MacOS/Telegram"
        )));
        assert!(r.matches(Path::new(
            "/Applications/Telegram.app/Contents/Frameworks/Helper"
        )));
        assert!(r.matches(Path::new("/usr/bin/curl")));
        assert!(!r.matches(Path::new("/usr/local/bin/curl")));
        assert!(!r.matches(Path::new("/usr/bin/wget")));

        assert!(r.is_direct(Some(Path::new("/opt/steam/steam"))));
        assert!(!r.is_direct(None), "unknown owner stays on the proxy");
        let only = AppRules {
            mode: AppMode::Only,
            ..r
        };
        assert!(!only.is_direct(Some(Path::new("/opt/steam/steam"))));
        assert!(only.is_direct(Some(Path::new("/usr/bin/wget"))));
        assert!(!only.is_direct(None));

        let discord = Owner {
            exe: "/usr/lib/electron36/electron".into(),
            argv0: Some("/usr/lib/discord/Discord".into()),
        };
        let r = AppRules {
            mode: AppMode::Bypass,
            apps: vec!["discord".into()],
        };
        assert!(
            r.is_direct_owner(Some(&discord)),
            "Electron app matched by argv[0]"
        );
        let r = AppRules {
            mode: AppMode::Bypass,
            apps: vec!["electron".into()],
        };
        assert!(r.is_direct_owner(Some(&discord)), "and by its executable");
    }

    /// Our own sockets must be found with our own executable.
    #[test]
    fn finds_own_sockets() {
        let finder = Finder::default();
        let me = std::env::current_exe().unwrap().canonicalize().unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let exe = finder
            .lookup(true, client.local_addr().unwrap())
            .expect("tcp owner");
        assert_eq!(exe.canonicalize().unwrap(), me);

        let udp = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let exe = finder
            .lookup(false, udp.local_addr().unwrap())
            .expect("udp owner");
        assert_eq!(exe.canonicalize().unwrap(), me);
    }

    #[test]
    fn loop_guard_detects_own_tcp_and_udp_sockets() {
        let guard = LoopGuard::new(std::process::id());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let tcp_local = client.local_addr().unwrap();
        assert!(guard.owns_sync(true, tcp_local));
        assert!(!guard.owns_sync(true, "127.0.0.1:1".parse().unwrap()));

        let udp = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let udp_local = udp.local_addr().unwrap();
        assert!(guard.owns_sync(false, udp_local));
        assert!(!guard.owns_sync(false, "127.0.0.1:1".parse().unwrap()));
    }
}
