//! Linux kernel-level per-app bypass using a tiny zero-dependency cgroup2 eBPF
//! `BPF_CGROUP_INET_SOCK_CREATE` program.
//!
//! When attached to `/sys/fs/cgroup`, any socket created by a matching bypass
//! process (matched either by TGID in `pid_map` or by 15-byte `comm` in
//! `comm_map`) gets `sk->mark = BYPASS_MARK` right inside the kernel. Combined
//! with `ip rule fwmark BYPASS_MARK lookup main`, its packets go straight out
//! the physical uplink with zero userspace hops, native MTU and native ICMP.

use std::collections::HashSet;
use std::fs::File;
use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result, bail};
use tracing::{debug, info, warn};

use crate::process::{self, AppMode, AppRules};
use crate::sys::BYPASS_MARK;

const BPF_MAP_CREATE: i64 = 0;
const BPF_MAP_UPDATE_ELEM: i64 = 2;
const BPF_MAP_DELETE_ELEM: i64 = 3;
const BPF_PROG_LOAD: i64 = 5;
const BPF_PROG_ATTACH: i64 = 8;
const BPF_PROG_DETACH: i64 = 9;
const BPF_LINK_CREATE: i64 = 28;

const BPF_MAP_TYPE_HASH: u32 = 1;
const BPF_PROG_TYPE_CGROUP_SOCK: u32 = 9;
const BPF_CGROUP_INET_SOCK_CREATE: u32 = 2;
const BPF_F_ALLOW_MULTI: u32 = 2;

const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
const BPF_FUNC_GET_CURRENT_PID_TGID: i32 = 14;
const BPF_FUNC_GET_CURRENT_COMM: i32 = 16;
const BPF_PSEUDO_MAP_FD: u8 = 1;
const BPF_SOCK_MARK_OFFSET: i16 = 16;

const PID_MAP_MAX: u32 = 2048;
const COMM_MAP_MAX: u32 = 128;

#[repr(C)]
#[derive(Clone, Copy)]
struct BpfInsn {
    code: u8,
    regs: u8,
    off: i16,
    imm: i32,
}

impl BpfInsn {
    const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        #[cfg(target_endian = "little")]
        let regs = (src << 4) | (dst & 0x0f);
        #[cfg(target_endian = "big")]
        let regs = (dst << 4) | (src & 0x0f);
        Self {
            code,
            regs,
            off,
            imm,
        }
    }
}

/// Builds the 28-instruction `cgroup/sock_create` program that sets
/// `ctx->mark = mark` if the caller's TGID is in `pid_map_fd` or its `comm`
/// is in `comm_map_fd`. Always returns `1` (allow socket creation).
fn build_program(pid_map_fd: i32, comm_map_fd: i32, mark: u32) -> [BpfInsn; 28] {
    let i = BpfInsn::new;
    [
        // 0: r6 = r1 (save struct bpf_sock *ctx)
        i(0xbf, 6, 1, 0, 0),
        // 1: r0 = bpf_get_current_pid_tgid()
        i(0x85, 0, 0, 0, BPF_FUNC_GET_CURRENT_PID_TGID),
        // 2: r0 >>= 32 (tgid / process PID)
        i(0x77, 0, 0, 0, 32),
        // 3: *(u32 *)(r10 - 20) = r0
        i(0x63, 10, 0, -20, 0),
        // 4..5: r1 = pid_map_fd (LD_IMM64 with BPF_PSEUDO_MAP_FD)
        i(0x18, 1, BPF_PSEUDO_MAP_FD, 0, pid_map_fd),
        i(0x00, 0, 0, 0, 0),
        // 6: r2 = r10
        i(0xbf, 2, 10, 0, 0),
        // 7: r2 += -20
        i(0x07, 2, 0, 0, -20),
        // 8: r0 = bpf_map_lookup_elem(pid_map, &tgid)
        i(0x85, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        // 9: if r0 != 0 goto 24 (mark_socket: 9 + 1 + 14 = 24)
        i(0x55, 0, 0, 14, 0),
        // 10: r1 = 0
        i(0xb7, 1, 0, 0, 0),
        // 11: *(u64 *)(r10 - 16) = 0
        i(0x7b, 10, 1, -16, 0),
        // 12: *(u64 *)(r10 - 8) = 0
        i(0x7b, 10, 1, -8, 0),
        // 13: r1 = r10
        i(0xbf, 1, 10, 0, 0),
        // 14: r1 += -16
        i(0x07, 1, 0, 0, -16),
        // 15: r2 = 16
        i(0xb7, 2, 0, 0, 16),
        // 16: r0 = bpf_get_current_comm(r10 - 16, 16)
        i(0x85, 0, 0, 0, BPF_FUNC_GET_CURRENT_COMM),
        // 17: if r0 != 0 goto 26 (allow: 17 + 1 + 8 = 26)
        i(0x55, 0, 0, 8, 0),
        // 18..19: r1 = comm_map_fd
        i(0x18, 1, BPF_PSEUDO_MAP_FD, 0, comm_map_fd),
        i(0x00, 0, 0, 0, 0),
        // 20: r2 = r10
        i(0xbf, 2, 10, 0, 0),
        // 21: r2 += -16
        i(0x07, 2, 0, 0, -16),
        // 22: r0 = bpf_map_lookup_elem(comm_map, comm)
        i(0x85, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        // 23: if r0 == 0 goto 26 (allow: 23 + 1 + 2 = 26)
        i(0x15, 0, 0, 2, 0),
        // 24 (mark_socket): r1 = mark
        i(0xb4, 1, 0, 0, mark as i32),
        // 25: *(u32 *)(r6 + 16) = r1  (ctx->mark = mark)
        i(0x63, 6, 1, BPF_SOCK_MARK_OFFSET, 0),
        // 26 (allow): r0 = 1
        i(0xb7, 0, 0, 0, 1),
        // 27: exit
        i(0x95, 0, 0, 0, 0),
    ]
}

fn bpf_syscall(cmd: i64, attr: &mut [u8; 168]) -> io::Result<i64> {
    // SAFETY: standard Linux bpf(2) syscall with a properly sized zero-initialized attr buffer.
    let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.as_mut_ptr(), attr.len()) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_ne_bytes());
}

fn create_hash_map(key_size: u32, value_size: u32, max_entries: u32) -> io::Result<OwnedFd> {
    let mut attr = [0u8; 168];
    put_u32(&mut attr, 0, BPF_MAP_TYPE_HASH);
    put_u32(&mut attr, 4, key_size);
    put_u32(&mut attr, 8, value_size);
    put_u32(&mut attr, 12, max_entries);
    let fd = bpf_syscall(BPF_MAP_CREATE, &mut attr)? as i32;
    // SAFETY: kernel returned a fresh owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn map_update(map_fd: i32, key: &[u8], value: &[u8]) -> io::Result<()> {
    let mut attr = [0u8; 168];
    put_u32(&mut attr, 0, map_fd as u32);
    put_u64(&mut attr, 8, key.as_ptr() as u64);
    put_u64(&mut attr, 16, value.as_ptr() as u64);
    put_u64(&mut attr, 24, 0); // BPF_ANY
    bpf_syscall(BPF_MAP_UPDATE_ELEM, &mut attr)?;
    Ok(())
}

fn map_delete(map_fd: i32, key: &[u8]) -> io::Result<()> {
    let mut attr = [0u8; 168];
    put_u32(&mut attr, 0, map_fd as u32);
    put_u64(&mut attr, 8, key.as_ptr() as u64);
    bpf_syscall(BPF_MAP_DELETE_ELEM, &mut attr)?;
    Ok(())
}

fn load_prog(insns: &[BpfInsn]) -> Result<OwnedFd> {
    const LICENSE: &[u8] = b"GPL\0";
    let mut attr = [0u8; 168];
    put_u32(&mut attr, 0, BPF_PROG_TYPE_CGROUP_SOCK);
    put_u32(&mut attr, 4, insns.len() as u32);
    put_u64(&mut attr, 8, insns.as_ptr() as u64);
    put_u64(&mut attr, 16, LICENSE.as_ptr() as u64);
    put_u32(&mut attr, 68, BPF_CGROUP_INET_SOCK_CREATE);
    match bpf_syscall(BPF_PROG_LOAD, &mut attr) {
        Ok(fd) => {
            // SAFETY: kernel returned a fresh owned file descriptor.
            Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
        }
        Err(first_err) => {
            // Retry once with verifier log enabled so any failure is diagnosable.
            let mut log_buf = vec![0u8; 4096];
            put_u32(&mut attr, 24, 1);
            put_u32(&mut attr, 28, log_buf.len() as u32);
            put_u64(&mut attr, 32, log_buf.as_mut_ptr() as u64);
            let _ = bpf_syscall(BPF_PROG_LOAD, &mut attr);
            let nul = log_buf.iter().position(|&b| b == 0).unwrap_or(log_buf.len());
            let verifier = String::from_utf8_lossy(&log_buf[..nul]);
            let verifier = verifier.trim();
            if verifier.is_empty() {
                bail!("BPF_PROG_LOAD failed: {first_err}");
            }
            bail!("BPF_PROG_LOAD failed: {first_err} ({verifier})");
        }
    }
}

enum Attachment {
    /// Kernel >= 5.7 bpf_link: closing this fd automatically detaches the program.
    Link(#[allow(dead_code)] OwnedFd),
    /// Legacy fallback: explicitly detached on Drop.
    Legacy { cgroup: File, prog_fd: i32 },
}

impl Drop for Attachment {
    fn drop(&mut self) {
        if let Attachment::Legacy { cgroup, prog_fd } = self {
            let mut attr = [0u8; 168];
            put_u32(&mut attr, 0, cgroup.as_raw_fd() as u32);
            put_u32(&mut attr, 4, *prog_fd as u32);
            put_u32(&mut attr, 8, BPF_CGROUP_INET_SOCK_CREATE);
            let _ = bpf_syscall(BPF_PROG_DETACH, &mut attr);
        }
    }
}

struct State {
    pids: HashSet<u32>,
    comms: HashSet<[u8; 16]>,
    ignore_exe: Option<std::path::PathBuf>,
}

/// Active Linux cgroup2 eBPF bypass filter. Detached cleanly when dropped.
pub struct BypassFilter {
    pid_map: OwnedFd,
    comm_map: OwnedFd,
    _prog: OwnedFd,
    _attach: Attachment,
    state: Mutex<State>,
}

impl BypassFilter {
    /// Attaches the `cgroup/sock_create` filter to the root cgroup v2 mount.
    pub fn attach() -> Result<Self> {
        let cgroup_path = Path::new("/sys/fs/cgroup");
        if !cgroup_path.join("cgroup.controllers").exists() {
            bail!("cgroup v2 not mounted at /sys/fs/cgroup");
        }
        let cgroup = File::open(cgroup_path).context("opening /sys/fs/cgroup")?;
        let pid_map = create_hash_map(4, 4, PID_MAP_MAX).context("creating BPF pid_map")?;
        let comm_map = create_hash_map(16, 4, COMM_MAP_MAX).context("creating BPF comm_map")?;
        let insns = build_program(pid_map.as_raw_fd(), comm_map.as_raw_fd(), BYPASS_MARK);
        let prog = load_prog(&insns)?;

        // Prefer BPF_LINK_CREATE so a helper crash can never leak an attached program.
        let mut link_attr = [0u8; 168];
        put_u32(&mut link_attr, 0, prog.as_raw_fd() as u32);
        put_u32(&mut link_attr, 4, cgroup.as_raw_fd() as u32);
        put_u32(&mut link_attr, 8, BPF_CGROUP_INET_SOCK_CREATE);
        put_u32(&mut link_attr, 12, 0);
        let attach = match bpf_syscall(BPF_LINK_CREATE, &mut link_attr) {
            Ok(fd) => {
                // SAFETY: kernel returned a fresh owned link fd.
                let link = unsafe { OwnedFd::from_raw_fd(fd as i32) };
                info!(mark = format_args!("{BYPASS_MARK:#x}"), "Linux eBPF cgroup2 bypass active (bpf_link)");
                Attachment::Link(link)
            }
            Err(e) => {
                debug!("BPF_LINK_CREATE unavailable ({e}), falling back to BPF_PROG_ATTACH");
                let mut attr = [0u8; 168];
                put_u32(&mut attr, 0, cgroup.as_raw_fd() as u32);
                put_u32(&mut attr, 4, prog.as_raw_fd() as u32);
                put_u32(&mut attr, 8, BPF_CGROUP_INET_SOCK_CREATE);
                put_u32(&mut attr, 12, BPF_F_ALLOW_MULTI);
                bpf_syscall(BPF_PROG_ATTACH, &mut attr)
                    .context("BPF_PROG_ATTACH on /sys/fs/cgroup")?;
                info!(mark = format_args!("{BYPASS_MARK:#x}"), "Linux eBPF cgroup2 bypass active (legacy attach)");
                Attachment::Legacy {
                    cgroup,
                    prog_fd: prog.as_raw_fd(),
                }
            }
        };

        Ok(Self {
            pid_map,
            comm_map,
            _prog: prog,
            _attach: attach,
            state: Mutex::new(State {
                pids: HashSet::new(),
                comms: HashSet::new(),
                ignore_exe: None,
            }),
        })
    }

    /// Synchronizes `comm_map` and `pid_map` with the active bypass rules and
    /// proxy PID (`ignore_pid`). Only marks apps in `AppMode::Bypass`; in
    /// `AppMode::Only`, per-app routing stays in userspace (`direct.rs`) so
    /// brand-new processes never race ahead of PID discovery.
    pub fn sync(&self, rules: Option<&AppRules>, ignore_pid: Option<u32>) {
        let mut st = self.state.lock().unwrap();
        let mut want_comms = HashSet::new();
        let mut want_pids = HashSet::new();
        if let Some(pid) = ignore_pid {
            want_pids.insert(pid);
            if let Some(exe) = process::exe_path(pid) {
                st.ignore_exe = Some(exe);
            }
            if let Some(exe) = &st.ignore_exe {
                for other in pids_matching_exe(exe) {
                    want_pids.insert(other);
                }
            }
        } else {
            st.ignore_exe = None;
        }
        if let Some(rules) = rules
            && rules.mode == AppMode::Bypass
        {
            for app in &rules.apps {
                if let Some(key) = comm_key(app) {
                    want_comms.insert(key);
                }
            }
            for pid in pids_matching_rules(rules) {
                want_pids.insert(pid);
            }
        }

        let one = 1u32.to_ne_bytes();

        for &pid in want_pids.difference(&st.pids) {
            if let Err(e) = map_update(self.pid_map.as_raw_fd(), &pid.to_ne_bytes(), &one) {
                warn!(pid, "eBPF pid_map insert failed: {e}");
            }
        }
        for &pid in st.pids.difference(&want_pids) {
            let _ = map_delete(self.pid_map.as_raw_fd(), &pid.to_ne_bytes());
        }
        st.pids = want_pids;

        for &comm in want_comms.difference(&st.comms) {
            if let Err(e) = map_update(self.comm_map.as_raw_fd(), &comm, &one) {
                warn!("eBPF comm_map insert failed: {e}");
            }
        }
        for &comm in st.comms.difference(&want_comms) {
            let _ = map_delete(self.comm_map.as_raw_fd(), &comm);
        }
        st.comms = want_comms;
    }
}

/// Converts a plain short app name (`cs2`, `steam`, `qbittorrent`) into a
/// zero-padded 16-byte Linux `TASK_COMM_LEN` key for immediate `comm_map`
/// matching on socket creation. Paths and names longer than 15 bytes are
/// skipped here and matched by full executable path via `pid_map`.
fn comm_key(entry: &str) -> Option<[u8; 16]> {
    let trimmed = entry.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\\') {
        return None;
    }
    let name = trimmed.strip_suffix(".exe").unwrap_or(trimmed);
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 15 {
        return None;
    }
    let mut key = [0u8; 16];
    key[..bytes.len()].copy_from_slice(bytes);
    Some(key)
}

fn pids_matching_rules(rules: &AppRules) -> Vec<u32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return vec![];
    };
    let mut out = vec![];
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Some(owner) = process::owner_of_pid(pid) else {
            continue;
        };
        if rules.is_direct_owner(Some(&owner)) {
            out.push(pid);
        }
    }
    out
}

fn pids_matching_exe(want: &Path) -> Vec<u32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return vec![];
    };
    let mut out = vec![];
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if process::exe_path(pid).as_deref() == Some(want) {
            out.push(pid);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comm_key_handles_short_names_and_skips_paths_or_long_names() {
        let cs2 = comm_key("cs2").unwrap();
        assert_eq!(&cs2[..4], b"cs2\0");
        assert!(cs2[3..].iter().all(|&b| b == 0));

        assert_eq!(comm_key("cs2.exe"), Some(cs2));
        assert!(comm_key("steamwebhelper").is_some()); // 14 bytes
        assert!(comm_key("steam-runtime-launch-client").is_none()); // >15 bytes
        assert!(comm_key("/usr/bin/cs2").is_none());
        assert!(comm_key(r"S:\Games\cs2.exe").is_none());
        assert!(comm_key("").is_none());
    }

    #[test]
    fn bpf_program_jump_targets_are_in_bounds() {
        let prog = build_program(3, 4, BYPASS_MARK);
        assert_eq!(prog.len(), 28);
        // Slot 9 jumps to slot 24 (mark_socket), slots 17 & 23 jump to slot 26 (allow).
        assert_eq!(9 + 1 + prog[9].off as usize, 24);
        assert_eq!(17 + 1 + prog[17].off as usize, 26);
        assert_eq!(23 + 1 + prog[23].off as usize, 26);
        assert_eq!(prog[24].imm, BYPASS_MARK as i32);
        assert_eq!(prog[25].off, BPF_SOCK_MARK_OFFSET);
        assert_eq!(prog[27].code, 0x95); // EXIT
    }
}
