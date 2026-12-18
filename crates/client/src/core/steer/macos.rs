//! macOS: pf rules in the `com.apple/kuroko` anchor steer the host's traffic into
//! the TUN; /etc/pf.conf is left alone. The host's name resolution is pointed at
//! the proxy too.

use super::{ADDRESS6, PEER};
use crate::core::os::run;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Mutex;

const PF_TOKEN: &str = "/var/run/kuroko-client.pf-token";
const ANCHOR: &str = "com.apple/kuroko";
/// Where the host's name resolution is pointed: it is routed into the TUN, where the proxy answers.
const RESOLVER: &str = PEER;
const SAVED_DNS: &str = "/var/db/kuroko-client.dns";

/// The pf rules for one state of the carrier. The host's traffic is blocked unless
/// the carrier has joined (`tun` is set), so nothing leaks while it is down.
pub fn rules(tun: Option<&str>, proxy: Option<SocketAddr>) -> String {
    // Replies to connections that came in are outbound packets; a state made here
    // lets them through untouched. Ingress is not steered (see ADR 0004).
    let mut rules = String::from("pass in quick proto { tcp udp } from any to any keep state\n");
    // Traffic that never leaves the local network, and that the proxy cannot carry.
    rules += "pass out quick inet proto udp from any port 68 to any port 67\n";
    rules += "pass out quick inet from any to { 224.0.0.0/4, 255.255.255.255, 169.254.0.0/16 }\n";
    rules += "pass out quick inet6 from any to ff00::/8\n";
    // ping could carry data out past the proxy (ADR 0010).
    rules += "block return out quick inet proto icmp icmp-type echoreq\n";
    rules += "block return out quick inet6 proto icmp6 icmp6-type echoreq\n";
    if let Some(proxy) = proxy {
        // The carrier's own connection to the proxy is the host's traffic too.
        rules += &format!("pass out quick proto tcp from any to {} port {}\n", proxy.ip(), proxy.port());
    }
    // A link-local peer is tied to its own interface: macOS drops a reply that comes
    // back through the TUN (tested on 26.5), so it cannot be carried and is refused.
    rules += "block return-icmp6 out quick inet6 proto { tcp udp } from any to fe80::/10\n";
    if let Some(tun) = tun {
        rules += &format!("pass out quick route-to ({tun} {PEER}) inet proto {{ tcp udp }} from any to ! 127.0.0.0/8\n");
        rules += &format!("pass out quick route-to {tun} inet6 proto {{ tcp udp }} from any to ! ::1\n");
    }
    // shortcut: no IPv4 block form fails a local connect at once (tested on macOS 26.5), so blocked IPv4 times out; answer from the TUN if that wait matters
    rules += "block return out quick inet proto { tcp udp } from any to ! 127.0.0.0/8\n";
    rules += "block return-icmp6 out quick inet6 proto { tcp udp } from any to ! ::1\n";
    rules
}

fn pfctl(args: &[&str], input: Option<&str>) -> Result<String, String> {
    let mut child = Command::new("/sbin/pfctl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("pfctl: {e}"))?;
    child.stdin.take().expect("piped").write_all(input.unwrap_or("").as_bytes()).map_err(|e| format!("pfctl: {e}"))?;
    let out = child.wait_with_output().map_err(|e| format!("pfctl: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(format!("pfctl {}: {}", args.join(" "), text.trim()));
    }
    Ok(text)
}

pub struct Steering {
    lock: Mutex<()>,
}

impl Steering {
    /// Makes sure our anchor is evaluated, enables pf, and blocks steered traffic.
    pub fn start() -> Result<Steering, String> {
        let has_anchor = |rules: &str| rules.contains("anchor \"com.apple/*\"");
        if !has_anchor(&pfctl(&["-s", "rules"], None)?) {
            pfctl(&["-f", "/etc/pf.conf"], None)?;
            if !has_anchor(&pfctl(&["-s", "rules"], None)?) {
                return Err("pf's main rules do not evaluate the com.apple anchors; /etc/pf.conf may be modified".into());
            }
        }
        release_pf();
        let enabled = pfctl(&["-E"], None)?;
        if let Some(token) = enabled.lines().find_map(|line| line.strip_prefix("Token : ")) {
            fs::write(PF_TOKEN, token.trim()).map_err(|e| format!("{PF_TOKEN}: {e}"))?;
        }
        let pf = Steering { lock: Mutex::new(()) };
        pf.set(None, None)?;
        Ok(pf)
    }

    pub fn set(&self, tun: Option<&str>, proxy: Option<SocketAddr>) -> Result<(), String> {
        let _held = self.lock.lock().unwrap();
        pfctl(&["-a", ANCHOR, "-f", "-"], Some(&rules(tun, proxy))).map(|_| ())
    }
}

/// Gives the TUN its IPv6 address: IPv6 packets reach it only then (tested on 26.5).
pub fn tun_ready(name: &str) -> Result<(), String> {
    run("/sbin/ifconfig", &[name, "inet6", ADDRESS6, "prefixlen", "64"]).map(|_| ())
}

/// At setup. Name lookups go out from a shared system service; pointing it at the proxy steers them.
pub fn prepare() -> Result<(), String> {
    point_dns_at(RESOLVER)
}

/// Without a TUN (ADR 0019), queries go to the proxy's DNS socket over the tailnet.
pub fn point_dns_for_tailscale(proxy_ip: &str) -> Result<(), String> {
    point_dns_at(proxy_ip)
}

/// Back to the host's own resolver, for while the proxy is out of reach (ADR 0019).
pub fn unpoint_dns_for_tailscale() -> Result<(), String> {
    restore_dns()
}

/// At uninstall: our rules go, and pf and name resolution are as they were.
pub fn release() -> Result<(), String> {
    // Best effort: with --tailscale the anchor was never filled, and name resolution
    // must be restored whatever pf says.
    let _ = pfctl(&["-a", ANCHOR, "-F", "all"], None);
    release_pf();
    restore_dns()
}

/// Drops the pf reference a previous run took, so pf goes back to how it was.
fn release_pf() {
    if let Ok(token) = fs::read_to_string(PF_TOKEN) {
        let _ = pfctl(&["-X", token.trim()], None);
        let _ = fs::remove_file(PF_TOKEN);
    }
}

/// The enabled network services, as `networksetup` names them.
fn network_services() -> Result<Vec<String>, String> {
    let listed = run("/usr/sbin/networksetup", &["-listallnetworkservices"])?;
    // The first line is a notice; a leading '*' marks a disabled service.
    Ok(listed.lines().skip(1).filter(|l| !l.starts_with('*') && !l.is_empty()).map(str::to_string).collect())
}

/// Sends the host's name resolution to the proxy. The previous servers are
/// saved once, so a second setup does not save our own setting as the original.
/// The setting overrides what DHCP hands out, and stays across reboots until uninstall.
fn point_dns_at(server: &str) -> Result<(), String> {
    let services = network_services()?;
    if !std::path::Path::new(SAVED_DNS).exists() {
        let mut saved = String::new();
        for service in &services {
            let current = run("/usr/sbin/networksetup", &["-getdnsservers", service])?;
            let servers: Vec<&str> = current.split_whitespace().filter(|s| s.parse::<std::net::IpAddr>().is_ok()).collect();
            saved += &format!("{service}\t{}\n", if servers.is_empty() { "Empty".to_string() } else { servers.join(" ") });
        }
        fs::write(SAVED_DNS, saved).map_err(|e| format!("{SAVED_DNS}: {e}"))?;
    }
    for service in &services {
        // Set only when it differs: this runs on a timer in Tailscale mode, and setting
        // the servers flushes the resolver's cache.
        if run("/usr/sbin/networksetup", &["-getdnsservers", service])?.trim() != server {
            run("/usr/sbin/networksetup", &["-setdnsservers", service, server])?;
        }
    }
    Ok(())
}

fn restore_dns() -> Result<(), String> {
    let Ok(saved) = fs::read_to_string(SAVED_DNS) else { return Ok(()) };
    for line in saved.lines() {
        let Some((service, servers)) = line.split_once('\t') else { continue };
        let mut args = vec!["-setdnsservers", service];
        args.extend(servers.split_whitespace());
        run("/usr/sbin/networksetup", &args)?;
    }
    fs::remove_file(SAVED_DNS).map_err(|e| format!("{SAVED_DNS}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_joined_blocks_everything_leaving() {
        let r = rules(None, None);
        assert!(!r.contains("route-to"));
        assert!(r.contains("block return out quick inet proto { tcp udp } from any to ! 127.0.0.0/8\n"));
        assert!(r.contains("block return-icmp6 out quick inet6 proto { tcp udp } from any to ! ::1\n"));
    }
    #[test]
    fn replies_to_incoming_connections_get_a_state_first() {
        let r = rules(Some("utun4"), None);
        assert_eq!(r.lines().next().unwrap(), "pass in quick proto { tcp udp } from any to any keep state");
    }
    #[test]
    fn joined_routes_before_blocking() {
        let r = rules(Some("utun4"), None);
        let route = r.find("route-to (utun4 10.209.0.2)").unwrap();
        assert!(route < r.find("block return out quick inet proto { tcp").unwrap(), "pf takes the first quick match, so routing must come first");
        let route6 = r.find("route-to utun4 inet6").unwrap();
        assert!(r.find("to fe80::/10").unwrap() < route6, "link-local is refused before IPv6 is routed");
        assert!(route6 < r.find("block return-icmp6 out quick inet6 proto { tcp udp } from any to ! ::1").unwrap());
    }
    #[test]
    fn the_carrier_reaches_the_proxy_and_local_traffic_stays_local() {
        let proxy: SocketAddr = "192.168.64.1:7000".parse().unwrap();
        let r = rules(Some("utun4"), Some(proxy));
        assert!(r.contains("pass out quick proto tcp from any to 192.168.64.1 port 7000\n"));
        assert!(r.contains("pass out quick inet6 from any to ff00::/8"), "IPv6 multicast must not be steered");
        assert!(r.contains("port 68 to any port 67"), "DHCP must not be steered");
        assert!(r.contains("224.0.0.0/4"), "multicast must not be steered");
        assert!(r.find("port 67").unwrap() < r.find("route-to").unwrap());
        assert!(r.contains("block return out quick inet proto icmp icmp-type echoreq"));
    }
}
