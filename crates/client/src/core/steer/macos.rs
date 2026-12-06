//! macOS: pf rules in the `com.apple/kuroko` anchor steer the chosen traffic into
//! the TUN; /etc/pf.conf is left alone. With --all the host's name resolution is
//! pointed at the proxy too (ADR 0005).

use super::{ADDRESS6, PEER, Steer};
use crate::core::os::run;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Mutex;

const PF_TOKEN: &str = "/var/run/kuroko-client.pf-token";
const ANCHOR: &str = "com.apple/kuroko";
/// Where --all points the host's name resolution: it is routed into the TUN, where the proxy answers.
const RESOLVER: &str = PEER;
const SAVED_DNS: &str = "/var/db/kuroko-client.dns";

/// The pf rules for one state of the carrier. Steered traffic is blocked unless
/// the carrier has joined (`tun` is set), so nothing leaks while it is down.
pub fn rules(steer: &Steer, tun: Option<&str>, proxy: Option<SocketAddr>) -> String {
    let who = match steer {
        Steer::User(name) => format!(" user {name}"),
        Steer::All => String::new(),
    };
    // Replies to connections that came in are outbound packets; a state made here
    // lets them through untouched. Ingress is not steered (see ADR 0004).
    let mut rules = format!("pass in quick proto {{ tcp udp }} from any to any{who} keep state\n");
    if let Steer::All = steer {
        // Traffic that never leaves the local network, and that the proxy cannot carry.
        rules += "pass out quick inet proto udp from any port 68 to any port 67\n";
        rules += "pass out quick inet from any to { 224.0.0.0/4, 255.255.255.255, 169.254.0.0/16 }\n";
        rules += "pass out quick inet6 from any to ff00::/8\n";
        // ping could carry data out past the proxy; pf cannot tell users apart for ICMP, so only --all stops it (ADR 0010).
        rules += "block return out quick inet proto icmp icmp-type echoreq\n";
        rules += "block return out quick inet6 proto icmp6 icmp6-type echoreq\n";
    }
    if let (Steer::All, Some(proxy)) = (steer, proxy) {
        // With --all the carrier's own connection to the proxy is steered traffic too.
        rules += &format!("pass out quick proto tcp from any to {} port {}\n", proxy.ip(), proxy.port());
    }
    // A link-local peer is tied to its own interface: macOS drops a reply that comes
    // back through the TUN (tested on 26.5), so it cannot be carried and is refused.
    rules += &format!("block return-icmp6 out quick inet6 proto {{ tcp udp }} from any to fe80::/10{who}\n");
    if let Some(tun) = tun {
        rules += &format!("pass out quick route-to ({tun} {PEER}) inet proto {{ tcp udp }} from any to ! 127.0.0.0/8{who}\n");
        rules += &format!("pass out quick route-to {tun} inet6 proto {{ tcp udp }} from any to ! ::1{who}\n");
    }
    // shortcut: no IPv4 block form fails a local connect at once (tested on macOS 26.5), so blocked IPv4 times out; answer from the TUN if that wait matters
    rules += &format!("block return out quick inet proto {{ tcp udp }} from any to ! 127.0.0.0/8{who}\n");
    rules += &format!("block return-icmp6 out quick inet6 proto {{ tcp udp }} from any to ! ::1{who}\n");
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
    steer: Steer,
    lock: Mutex<()>,
}

impl Steering {
    /// Makes sure our anchor is evaluated, enables pf, and blocks steered traffic.
    pub fn start(steer: Steer) -> Result<Steering, String> {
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
        let pf = Steering { steer, lock: Mutex::new(()) };
        pf.set(None, None)?;
        Ok(pf)
    }

    pub fn set(&self, tun: Option<&str>, proxy: Option<SocketAddr>) -> Result<(), String> {
        let _held = self.lock.lock().unwrap();
        pfctl(&["-a", ANCHOR, "-f", "-"], Some(&rules(&self.steer, tun, proxy))).map(|_| ())
    }
}

/// Gives the TUN its IPv6 address: IPv6 packets reach it only then (tested on 26.5).
pub fn tun_ready(name: &str) -> Result<(), String> {
    run("/sbin/ifconfig", &[name, "inet6", ADDRESS6, "prefixlen", "64"]).map(|_| ())
}

/// At setup. Name lookups go out from a shared system service, so only --all can steer them (ADR 0005).
pub fn prepare(steer: &Steer) -> Result<(), String> {
    match steer {
        Steer::All => point_dns_at_proxy(),
        Steer::User(_) => restore_dns(),
    }
}

/// At uninstall: our rules go, and pf and name resolution are as they were.
pub fn release() -> Result<(), String> {
    pfctl(&["-a", ANCHOR, "-F", "all"], None)?;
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

/// --all: sends the host's name resolution to the proxy. The previous servers are
/// saved once, so a second setup does not save our own setting as the original.
/// The setting overrides what DHCP hands out, and stays across reboots until uninstall.
fn point_dns_at_proxy() -> Result<(), String> {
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
        run("/usr/sbin/networksetup", &["-setdnsservers", service, RESOLVER])?;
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
    fn not_joined_blocks_only_the_steered_user() {
        let r = rules(&Steer::User("agent".into()), None, None);
        assert!(!r.contains("route-to"));
        assert!(r.contains("block return out quick inet proto { tcp udp } from any to ! 127.0.0.0/8 user agent"));
        assert!(r.contains("block return-icmp6 out quick inet6 proto { tcp udp } from any to ! ::1 user agent"));
    }
    #[test]
    fn replies_to_incoming_connections_get_a_state_first() {
        for steer in [Steer::User("agent".into()), Steer::All] {
            let r = rules(&steer, Some("utun4"), None);
            assert!(r.starts_with("pass in quick proto { tcp udp } from any to any"), "{r}");
            assert!(r.lines().next().unwrap().ends_with("keep state"));
        }
        assert!(!rules(&Steer::User("agent".into()), None, None).contains("port 67"), "--user leaves DHCP to root anyway");
    }
    #[test]
    fn joined_routes_before_blocking() {
        let r = rules(&Steer::User("agent".into()), Some("utun4"), None);
        let route = r.find("route-to (utun4 10.209.0.2)").unwrap();
        assert!(route < r.find("block return out").unwrap(), "pf takes the first quick match, so routing must come first");
        let route6 = r.find("route-to utun4 inet6").unwrap();
        assert!(r.find("to fe80::/10").unwrap() < route6, "link-local is refused before IPv6 is routed");
        assert!(route6 < r.find("block return-icmp6 out quick inet6 proto { tcp udp } from any to ! ::1").unwrap());
        assert!(!r.contains("pass out quick inet proto tcp from any to"), "--user needs no hole for the proxy");
    }
    #[test]
    fn all_lets_the_carrier_reach_the_proxy_and_steers_everyone() {
        let proxy: SocketAddr = "192.168.64.1:7000".parse().unwrap();
        let r = rules(&Steer::All, Some("utun4"), Some(proxy));
        assert!(r.contains("pass out quick proto tcp from any to 192.168.64.1 port 7000\n"));
        assert!(r.contains("pass out quick inet6 from any to ff00::/8"), "IPv6 multicast must not be steered");
        assert!(r.contains("port 68 to any port 67"), "DHCP must not be steered");
        assert!(r.contains("224.0.0.0/4"), "multicast must not be steered");
        assert!(r.find("port 67").unwrap() < r.find("route-to").unwrap());
        assert!(!r.contains(" user "));
        assert!(r.contains("block return out quick inet proto icmp icmp-type echoreq"));
        assert!(!rules(&Steer::User("agent".into()), None, None).contains("icmp-type"), "--user cannot stop ICMP");
    }
}
