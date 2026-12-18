//! Linux: policy routing sends every packet without our mark into the TUN, and
//! nftables marks only what must not go there: the carrier's own connection,
//! replies, and traffic that stays on the local network (ADR 0017). Until the
//! carrier has joined, the rest is refused, and a kill switch refuses whatever
//! leaves elsewhere, so nothing leaks if the routing rule is removed.

use super::{ADDRESS6, PEER};
use crate::core::os::run;
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

const TABLE: &str = "inet kuroko";
/// The mark on packets that bypass the TUN, and the routing table that sends the rest into it.
pub const MARK: u32 = 0x209;
const ROUTES: &str = "209";

/// The nftables table for one state of the carrier, replacing the previous one in
/// one transaction.
pub fn rules(tun: Option<&str>) -> String {
    let bypass = format!("meta mark set {MARK:#x} accept");
    // From either way in: what bypasses the TUN is marked; the rest is left for the TUN once joined, refused until then.
    let mut classify = String::new();
    // Replies to connections that came in go back the way they came: ingress is not steered (ADR 0004).
    classify += &format!("ct direction reply {bypass}\n");
    // Traffic that never leaves the local network, and that the proxy cannot carry.
    classify += &format!("udp sport 68 udp dport 67 {bypass}\n");
    classify += &format!("ip daddr {{ 224.0.0.0/4, 255.255.255.255, 169.254.0.0/16 }} {bypass}\n");
    classify += &format!("ip6 daddr ff00::/8 {bypass}\n");
    // ping could carry data out past the proxy (ADR 0010).
    classify += "icmp type echo-request reject\n";
    classify += "icmpv6 type echo-request reject\n";
    // A link-local peer is tied to its own interface and cannot be carried.
    classify += "ip6 daddr fe80::/10 meta l4proto { tcp, udp } reject\n";
    // The proxy carries only TCP and UDP; the rest (neighbour discovery, ICMP errors) stays local.
    classify += &format!("meta l4proto != {{ tcp, udp }} {bypass}\n");
    if tun.is_none() {
        classify += "meta l4proto tcp reject with tcp reset\n";
        classify += "meta l4proto udp reject\n";
    }

    let mut steer = String::from("type route hook output priority mangle; policy accept;\n");
    steer += "oifname \"lo\" accept\n";
    // The carrier's own connection to the proxy, marked on its socket (`core::join`) so
    // that its source address is chosen by the normal routes too.
    steer += &format!("meta mark {MARK:#x} accept\n");
    steer += "jump classify\n";
    // Traffic the host forwards (containers, VMs) is steered too (ADR 0015).
    let mut forwarded = String::from("type filter hook prerouting priority mangle; policy accept;\n");
    // Addressed to this host: ingress (ADR 0004). This runs before DNAT, so the mark
    // also keeps connections to published container ports out of the TUN.
    forwarded += &format!("fib daddr type {{ local, broadcast, multicast }} {bypass}\n");
    forwarded += "jump classify\n";
    // The kill switch: if the routing rule is gone, unmarked traffic would leave by the normal routes.
    let mut leaving = String::from("type filter hook postrouting priority filter; policy accept;\n");
    leaving += "oifname \"lo\" accept\n";
    if let Some(tun) = tun {
        leaving += &format!("oifname \"{tun}\" accept\n");
    }
    leaving += &format!("meta mark {MARK:#x} accept\n");
    leaving += "drop\n";
    let chains = format!(
        "chain classify {{\n{classify}}}\nchain steer {{\n{steer}}}\nchain forwarded {{\n{forwarded}}}\nchain leaving {{\n{leaving}}}\n"
    );
    format!("table {TABLE}\ndelete table {TABLE}\ntable {TABLE} {{\n{chains}}}\n")
}

fn nft(script: &str) -> Result<(), String> {
    let mut child = Command::new("/usr/sbin/nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("nft: {e} (is nftables installed?)"))?;
    child.stdin.take().expect("piped").write_all(script.as_bytes()).map_err(|e| format!("nft: {e}"))?;
    let out = child.wait_with_output().map_err(|e| format!("nft: {e}"))?;
    if !out.status.success() {
        return Err(format!("nft: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

pub struct Steering {
    lock: Mutex<()>,
}

/// Sends what is not marked into the TUN's table.
fn add_rule(family: &str) -> Result<String, String> {
    run("/usr/sbin/ip", &[family, "rule", "add", "not", "fwmark", &format!("{MARK:#x}"), "lookup", ROUTES, "priority", ROUTES])
}

/// Removes our rule, and the one earlier versions added the other way round.
fn remove_rules(family: &str) {
    let _ = run("/usr/sbin/ip", &[family, "rule", "del", "not", "fwmark", &format!("{MARK:#x}"), "lookup", ROUTES]);
    let _ = run("/usr/sbin/ip", &[family, "rule", "del", "fwmark", &format!("{MARK:#x}"), "lookup", ROUTES]);
}

impl Steering {
    /// Blocks the host's traffic, and routes unmarked packets into the TUN once it exists.
    pub fn start() -> Result<Steering, String> {
        let steering = Steering { lock: Mutex::new(()) };
        steering.set(None, None)?;
        for family in ["-4", "-6"] {
            remove_rules(family);
            add_rule(family)?;
        }
        // systemd-networkd removes routing rules it did not make when it starts (issue #7).
        // The kill switch stops traffic meanwhile; this puts the rule back.
        std::thread::spawn(|| {
            loop {
                std::thread::sleep(Duration::from_secs(5));
                for family in ["-4", "-6"] {
                    let rules = run("/usr/sbin/ip", &[family, "rule", "show", "priority", ROUTES]).unwrap_or_default();
                    if !rules.contains(&format!("lookup {ROUTES}")) && add_rule(family).is_ok() {
                        eprintln!("kuroko-client: put back the routing rule ({family}) something removed");
                    }
                }
            }
        });
        Ok(steering)
    }

    /// `proxy` is for macOS, which tells the carrier's connection by its address.
    pub fn set(&self, tun: Option<&str>, _proxy: Option<SocketAddr>) -> Result<(), String> {
        let _held = self.lock.lock().unwrap();
        nft(&rules(tun))
    }
}

/// Gives the TUN its IPv6 address, and makes it the way out for unmarked packets.
pub fn tun_ready(name: &str) -> Result<(), String> {
    run("/usr/sbin/ip", &["-6", "addr", "replace", &format!("{ADDRESS6}/64"), "dev", name])?;
    for family in ["-4", "-6"] {
        run("/usr/sbin/ip", &[family, "route", "replace", "default", "dev", name, "table", ROUTES])?;
    }
    // Replies come back through the TUN from addresses routed elsewhere; strict
    // reverse-path filtering would drop them.
    run("/usr/sbin/sysctl", &["-qw", &format!("net.ipv4.conf.{name}.rp_filter=0")])?;
    point_resolved(name, PEER)
}

/// systemd-resolved sends each query out through the link of its server, so with the
/// servers on the physical link the kill switch would stop them: send every query to
/// the proxy through the TUN instead, as macOS does. The setting goes with the link.
fn point_resolved(link: &str, server: &str) -> Result<(), String> {
    if !std::path::Path::new("/run/systemd/resolve").exists() {
        return Ok(()); // without resolved, lookups go out unbound and follow the routes
    }
    run("/usr/bin/resolvectl", &["dns", link, server])?;
    run("/usr/bin/resolvectl", &["domain", link, "~."])?;
    run("/usr/bin/resolvectl", &["default-route", link, "yes"]).map(|_| ())
}

/// Without a TUN (ADR 0019), queries go to the proxy's DNS socket over the tailnet. The
/// setting is resolved's global one, not tailscale0's: tailscaled clears that link's
/// settings on every `tailscale set`, even with `--accept-dns=false` (seen on 1.106).
/// Restarting resolved is needed only when the file changes.
pub fn point_dns_for_tailscale(proxy_ip: &str) -> Result<(), String> {
    if !std::path::Path::new("/run/systemd/resolve").exists() {
        return Ok(());
    }
    let wanted = resolved_drop_in(proxy_ip);
    if std::fs::read_to_string(RESOLVED_DROP_IN).ok().as_deref() == Some(wanted.as_str()) {
        return Ok(());
    }
    std::fs::create_dir_all(std::path::Path::new(RESOLVED_DROP_IN).parent().unwrap()).map_err(|e| e.to_string())?;
    std::fs::write(RESOLVED_DROP_IN, wanted).map_err(|e| format!("{RESOLVED_DROP_IN}: {e}"))?;
    restart_resolved()
}

const RESOLVED_DROP_IN: &str = "/etc/systemd/resolved.conf.d/kuroko-client.conf";

/// Back to the host's own resolver. While the proxy is out of reach, lookups must not
/// go to it: tailscaled itself resolves its control server through the host's resolver,
/// and would never come back up after a reboot with the proxy's tailnet address there.
pub fn unpoint_dns_for_tailscale() -> Result<(), String> {
    if std::fs::remove_file(RESOLVED_DROP_IN).is_ok() {
        return restart_resolved();
    }
    Ok(())
}

fn resolved_drop_in(proxy_ip: &str) -> String {
    format!("# kuroko-client (ADR 0019): every lookup goes to the proxy's DNS socket.\n[Resolve]\nDNS={proxy_ip}\nDomains=~.\n")
}

fn restart_resolved() -> Result<(), String> {
    run("/usr/bin/systemctl", &["restart", "systemd-resolved"]).map(|_| ())
}

/// At setup. Name lookups are pointed at the proxy when the TUN comes up (`tun_ready`).
pub fn prepare() -> Result<(), String> {
    Ok(())
}

/// At uninstall: our table, rules and routes go.
pub fn release() -> Result<(), String> {
    let _ = unpoint_dns_for_tailscale();
    let _ = nft(&format!("table {TABLE}\ndelete table {TABLE}\n"));
    for family in ["-4", "-6"] {
        remove_rules(family);
        let _ = run("/usr/sbin/ip", &[family, "route", "flush", "table", ROUTES]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain<'a>(r: &'a str, name: &str) -> &'a str {
        let start = r.find(&format!("chain {name} {{")).unwrap_or_else(|| panic!("no {name}: {r}"));
        &r[start..start + r[start..].find("\n}").unwrap()]
    }

    #[test]
    fn the_resolved_drop_in_sends_every_name_to_the_proxy() {
        let d = resolved_drop_in("100.64.0.10");
        assert!(d.contains("\n[Resolve]\nDNS=100.64.0.10\nDomains=~.\n"), "{d}");
    }

    #[test]
    fn not_joined_refuses_everything_leaving() {
        let r = rules(None);
        assert!(chain(&r, "classify").contains("meta l4proto tcp reject with tcp reset"));
        assert!(!chain(&r, "leaving").contains("oifname \"tun"), "no TUN to leave by");
        assert!(r.starts_with("table inet kuroko\ndelete table inet kuroko\n"), "replaced in one transaction");
    }

    #[test]
    fn joined_leaves_tcp_and_udp_unmarked_for_the_tun() {
        let r = rules(Some("tun0"));
        let c = chain(&r, "classify");
        assert!(!c.contains("reject with tcp reset"), "{r}");
        assert!(c.find("ct direction reply meta mark set 0x209 accept") < c.find("icmp type echo-request reject"), "replies go first");
        assert!(c.contains("udp sport 68 udp dport 67 meta mark set 0x209 accept"), "DHCP stays local");
        assert!(c.find("icmp type echo-request reject") < c.find("meta l4proto != { tcp, udp }"), "ping is stopped before other protocols bypass");
    }

    #[test]
    fn the_carrier_reaches_the_proxy_before_anything_is_refused() {
        let steer = chain(&rules(None), "steer").to_string();
        assert!(steer.find("meta mark 0x209 accept") < steer.find("jump classify"), "{steer}");
    }

    #[test]
    fn connections_coming_in_bypass_and_forwarded_traffic_is_classified() {
        let r = rules(Some("tun0"));
        let f = chain(&r, "forwarded");
        assert!(f.contains("hook prerouting"));
        assert!(f.find("fib daddr type { local, broadcast, multicast } meta mark set 0x209 accept") < f.find("jump classify"), "{r}");
    }

    #[test]
    fn the_kill_switch_lets_out_only_the_tun_loopback_and_marked() {
        let r = rules(Some("tun0"));
        let k = chain(&r, "leaving");
        assert!(k.contains("hook postrouting"));
        assert!(k.contains("oifname \"tun0\" accept") && k.contains("meta mark 0x209 accept"));
        assert!(k.ends_with("drop"), "{k}");
    }
}
