use std::net::IpAddr;
use std::sync::Mutex;

use anyhow::{Context, Result, bail};
use tracing::{debug, info, warn};

use super::{SysConfig, UndoLog, run, run_full};
use crate::direct::{Uplink, UplinkIf};

const PF_ANCHOR: &str = "com.apple/250.Duotun";
const PF_RULES: &str = "/var/run/duotun.pf.conf";

static UPLINK: Mutex<Option<Uplink>> = Mutex::new(None);

pub fn current_uplink() -> Option<Uplink> {
    UPLINK.lock().unwrap().clone()
}

fn if_index(name: &str) -> u32 {
    let Ok(c) = std::ffi::CString::new(name) else {
        return 0;
    };
    // SAFETY: NUL-terminated C string passed to POSIX if_nametoindex.
    unsafe { libc::if_nametoindex(c.as_ptr()) }
}

struct DefaultRoute {
    gateway: Option<String>,
    iface: String,
}

pub fn apply(cfg: &SysConfig, log: &mut UndoLog) -> Result<()> {
    let v4 = default_route(false).context("no IPv4 default route")?;
    let v6 = default_route(true).ok();
    info!(
        "uplink: {} via {}",
        v4.iface,
        v4.gateway.as_deref().unwrap_or("link")
    );

    // IP_BOUND_IF (xray's sockopt.interface) needs a scoped physical route.
    // An unscoped default alone is not enough once the TUN /1 routes win:
    // bound direct connections can fail with ENETUNREACH instead of using it.
    ensure_scoped_default(false, &v4, log)?;
    if let Some(v6) = &v6 {
        ensure_scoped_default(true, v6, log)?;
    }

    // 1. Proxy servers keep using the physical uplink; must precede the split routes.
    add_bypass_routes(&cfg.bypass, &v4, v6.as_ref(), log)?;

    // 2. Everything else into the TUN. Two /1 halves beat 0.0.0.0/0 without touching the default route.
    let tun = cfg.tun_name.as_str();
    for net in ["0.0.0.0/1", "128.0.0.0/1"] {
        add_network("-inet", net, tun, log)?;
    }
    if cfg.ipv6.is_some() {
        for net in ["::/1", "8000::/1"] {
            add_network("-inet6", net, tun, log)?;
        }
    }

    if cfg.route_private {
        route_private_nets(cfg, log)?;
    }

    // 3. Point every network service's resolver into the TUN, so LAN DNS servers
    //    (which stay reachable through their more specific on-link route) are not used.
    set_dns(&cfg.dns.to_string(), log)?;
    flush_dns_cache();

    if cfg.strict_dns {
        block_dns_outside_tun(tun, log)?;
    }
    *UPLINK.lock().unwrap() = Some(Uplink {
        v4: Some(UplinkIf {
            index: if_index(&v4.iface),
            name: v4.iface,
        }),
        v6: v6.map(|r| UplinkIf {
            index: if_index(&r.iface),
            name: r.iface,
        }),
    });
    Ok(())
}

/// Loads rules into a sub-anchor of the stock `anchor "com.apple/*"`, so
/// /etc/pf.conf is never edited, and enables pf with a reference token so we
/// only turn it off again if nobody else needs it.
fn block_dns_outside_tun(tun: &str, log: &mut UndoLog) -> Result<()> {
    let main = run(&["/sbin/pfctl", "-s", "rules"]).unwrap_or_default();
    if !main.contains("anchor \"com.apple/*\"") {
        warn!("pf main ruleset has no com.apple anchor; strict DNS is NOT active");
        return Ok(());
    }

    let rules = format!(
        "pass out quick on lo0 proto {{ tcp udp }} to any port 53\n\
         pass out quick on {tun} proto {{ tcp udp }} to any port 53\n\
         block return out quick proto {{ tcp udp }} to any port 53\n"
    );
    std::fs::write(PF_RULES, rules)?;
    log.push_cmd(&["/sbin/pfctl", "-a", PF_ANCHOR, "-F", "all"])?;
    run(&["/sbin/pfctl", "-a", PF_ANCHOR, "-f", PF_RULES])?;

    let (out, err) = run_full(&["/sbin/pfctl", "-E"])?;
    let token = format!("{out}\n{err}")
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("Token :")
                .map(|t| t.trim().to_string())
        })
        .context("pfctl -E returned no token")?;
    log.push_cmd(&["/sbin/pfctl", "-X", &token])?;
    info!("strict dns: port 53 blocked outside {tun} (pf anchor {PF_ANCHOR})");
    Ok(())
}

fn add_network(family: &str, net: &str, tun: &str, log: &mut UndoLog) -> Result<()> {
    log.add_route(
        &[
            "/sbin/route",
            "-n",
            "add",
            family,
            "-net",
            net,
            "-interface",
            tun,
        ],
        &[
            "/sbin/route",
            "-n",
            "delete",
            family,
            "-net",
            net,
            "-interface",
            tun,
        ],
    )
}

fn route_private_nets(cfg: &SysConfig, log: &mut UndoLog) -> Result<()> {
    let tun = cfg.tun_name.as_str();
    let mut routes = Vec::new();
    if let Ok(out4) = run(&["/usr/sbin/netstat", "-rn", "-f", "inet"]) {
        routes.extend(super::parse_netstat_routes(&out4, false, tun));
    }
    if cfg.ipv6.is_some()
        && let Ok(out6) = run(&["/usr/sbin/netstat", "-rn", "-f", "inet6"])
    {
        routes.extend(super::parse_netstat_routes(&out6, true, tun));
    }
    for cidr in super::private_split_routes(&routes) {
        let half = cidr.format();
        let family = if cidr.is_ipv4() { "-inet" } else { "-inet6" };
        add_network(family, &half, tun, log)?;
        info!("private route {half} -> {tun}");
    }
    Ok(())
}

fn default_route(v6: bool) -> Result<DefaultRoute> {
    let out = if v6 {
        run(&["/sbin/route", "-n", "get", "-inet6", "default"])?
    } else {
        run(&["/sbin/route", "-n", "get", "default"])?
    };
    let field = |name: &str| {
        out.lines()
            .find_map(|l| l.trim().strip_prefix(name))
            .map(|v| v.trim().to_string())
    };
    let iface = field("interface:").context("default route has no interface")?;
    if iface.starts_with("utun") {
        bail!("default route already points at {iface}; another VPN is active");
    }
    Ok(DefaultRoute {
        gateway: field("gateway:"),
        iface,
    })
}

fn has_scoped_default(output: &str, iface: &str) -> bool {
    let scoped = output.lines().any(|line| {
        line.trim().strip_prefix("flags:").is_some_and(|flags| {
            flags
                .trim()
                .trim_matches(['<', '>'])
                .split(',')
                .any(|flag| flag.trim() == "IFSCOPE")
        })
    });
    let same_interface = output.lines().any(|line| {
        line.trim()
            .strip_prefix("interface:")
            .is_some_and(|value| value.trim() == iface)
    });
    scoped && same_interface
}

/// Retain an existing scoped default; record only the route we need to add.
fn ensure_scoped_default(v6: bool, via: &DefaultRoute, log: &mut UndoLog) -> Result<()> {
    let family = if v6 { "-inet6" } else { "-inet" };
    let current = run(&[
        "/sbin/route",
        "-n",
        "get",
        family,
        "-ifscope",
        &via.iface,
        "default",
    ])
    .unwrap_or_default();
    if has_scoped_default(&current, &via.iface) {
        return Ok(());
    }

    let mut add = vec!["/sbin/route", "-n", "add", family, "default"];
    match &via.gateway {
        Some(gateway) => add.push(gateway),
        None => add.extend(["-interface", via.iface.as_str()]),
    }
    add.extend(["-ifscope", via.iface.as_str()]);
    // Best effort: without it only direct (bypassing) traffic breaks, the tunnel still works.
    let mut undo = add.clone();
    undo[2] = "delete";
    match log.add_route(&add, &undo) {
        Ok(_) => {
            info!(iface = %via.iface, ipv6 = v6, "scoped uplink route ready for direct connections")
        }
        Err(e) => {
            warn!(iface = %via.iface, ipv6 = v6, "no scoped uplink route, direct connections may fail: {e}")
        }
    }
    Ok(())
}

fn add_host_route(ip: IpAddr, via: &DefaultRoute, log: &mut UndoLog) -> Result<()> {
    let ip_s = ip.to_string();
    let family = if ip.is_ipv6() { "-inet6" } else { "-inet" };
    let target: Vec<&str> = match &via.gateway {
        Some(gw) => vec![gw.as_str()],
        None => vec!["-interface", via.iface.as_str()],
    };

    let mut add = vec!["/sbin/route", "-n", "add", family, "-host", &ip_s];
    add.extend(&target);
    let mut undo = add.clone();
    undo[2] = "delete";
    log.add_route(&add, &undo)?;
    info!("bypass {ip} -> {}", via.iface);
    Ok(())
}

// A scoped entry only applies to sockets bound to its interface. An
// unscoped host route already beats our /1 routes and must stay untouched.
fn host_routes(output: &str) -> impl Iterator<Item = IpAddr> + '_ {
    output.lines().filter_map(|line| {
        let mut cols = line.split_whitespace();
        let dst = cols.next()?;
        let flags = cols.nth(1)?;
        if flags.contains('I') {
            return None;
        }
        let (addr, suffix) = dst.split_once('/').unwrap_or((dst, ""));
        let ip: IpAddr = addr.split('%').next()?.parse().ok()?;
        let host = if ip.is_ipv4() { "32" } else { "128" };
        (suffix == host || (suffix.is_empty() && flags.contains('H'))).then_some(ip)
    })
}

fn add_bypass_routes(
    ips: &[IpAddr],
    v4: &DefaultRoute,
    v6: Option<&DefaultRoute>,
    log: &mut UndoLog,
) -> Result<()> {
    let mut existing = std::collections::HashSet::new();
    for (v4_family, name) in [(true, "inet"), (false, "inet6")] {
        if ips.iter().any(|ip| ip.is_ipv4() == v4_family) {
            let out = run(&["/usr/sbin/netstat", "-rn", "-f", name])?;
            existing.extend(host_routes(&out));
        }
    }
    for ip in ips {
        if !existing.insert(*ip) {
            debug!("preserving existing host route for {ip}");
            continue;
        }
        let route = match ip {
            IpAddr::V4(_) => v4,
            IpAddr::V6(_) => match v6 {
                Some(r) => r,
                None => {
                    warn!("no IPv6 default route, cannot bypass {ip}");
                    continue;
                }
            },
        };
        add_host_route(*ip, route, log)?;
    }
    Ok(())
}

pub fn add_bypass(_tun: &str, ips: &[IpAddr], log: &mut UndoLog) -> Result<()> {
    let v4 = default_route(false).context("no IPv4 default route")?;
    let v6 = default_route(true).ok();
    add_bypass_routes(ips, &v4, v6.as_ref(), log)
}

pub fn remove_bypass(ips: &[IpAddr], log: &mut UndoLog) -> Result<()> {
    for ip in ips {
        let family = if ip.is_ipv4() { "-inet" } else { "-inet6" };
        log.remove_route(&[
            "/sbin/route",
            "-n",
            "delete",
            family,
            "-host",
            &ip.to_string(),
        ])?;
    }
    Ok(())
}

fn networksetup(args: &[&str]) -> Result<String> {
    let mut cmd = vec!["/usr/sbin/networksetup"];
    cmd.extend_from_slice(args);
    let output = run(&cmd)?;
    if output.contains("** Error") {
        bail!("networksetup: {}", output.trim());
    }
    Ok(output)
}

fn dns_servers(output: &str) -> Vec<String> {
    output
        .lines()
        .map(str::trim)
        .filter(|s| {
            s.split('%')
                .next()
                .is_some_and(|addr| addr.parse::<IpAddr>().is_ok())
        })
        .map(String::from)
        .collect()
}

pub(super) fn restore_dns(service: &str, server: &str, previous: &[String]) -> Result<()> {
    let current = networksetup(&["-getdnsservers", service])?;
    if dns_servers(&current) != [server] {
        info!("DNS for {service} was changed externally, keeping it");
        return Ok(());
    }
    let mut args = vec!["-setdnsservers", service];
    args.extend(previous.iter().map(String::as_str));
    networksetup(&args)?;
    Ok(())
}

fn set_dns(server: &str, log: &mut UndoLog) -> Result<()> {
    let services = networksetup(&["-listallnetworkservices"])?;
    // First line is a legend; disabled services are prefixed with '*'.
    for svc in services
        .lines()
        .skip(1)
        .filter(|s| !s.starts_with('*') && !s.is_empty())
    {
        let current = networksetup(&["-getdnsservers", svc])?;
        let mut previous = dns_servers(&current);
        previous.retain(|s| s != server);
        if previous.is_empty() {
            previous.push("Empty".into());
        }
        log.push(super::Undo::MacDns {
            service: svc.to_owned(),
            server: server.to_owned(),
            previous,
        })?;
        networksetup(&["-setdnsservers", svc, server])?;
        info!("dns for \"{svc}\" -> {server}");
    }
    log.push_cmd(&["/usr/bin/killall", "-HUP", "mDNSResponder"])?;
    Ok(())
}

fn flush_dns_cache() {
    let _ = run(&["/usr/bin/dscacheutil", "-flushcache"]);
    let _ = run(&["/usr/bin/killall", "-HUP", "mDNSResponder"]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unscoped_exact_hosts_are_preserved() {
        let table = "Destination Gateway Flags Netif
203.0.113.1 192.0.2.1 UGHS en0
203.0.113.2 192.0.2.1 UGHIS en1
203.0.113.0/24 192.0.2.1 UGS en0
203.0.113.3/32 link#4 UCS en0
2001:db8::1 fe80::1%en0 UGHS en0";
        let hosts: Vec<_> = host_routes(table).map(|ip| ip.to_string()).collect();
        assert_eq!(hosts, ["203.0.113.1", "203.0.113.3", "2001:db8::1"]);
    }

    #[test]
    fn recognizes_manual_dns_changes_and_scoped_servers() {
        let server = "198.19.233.2";
        assert_eq!(dns_servers("198.19.233.2\n"), [server]);
        assert_ne!(dns_servers("198.19.233.2\n1.1.1.1"), [server]);
        assert_eq!(dns_servers("fe80::1%en0\n"), ["fe80::1%en0"]);
        assert!(dns_servers("There aren't any DNS Servers set on Wi-Fi.").is_empty());
    }

    #[test]
    fn unscoped_default_is_not_enough_for_bound_connections() {
        let output = "destination: default\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,GLOBAL>\n";
        assert!(!has_scoped_default(output, "en0"));
    }

    #[test]
    fn existing_scoped_default_must_belong_to_the_uplink() {
        let output = "destination: default\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,IFSCOPE>\n";
        assert!(has_scoped_default(output, "en0"));
        assert!(!has_scoped_default(output, "en1"));
    }
}
