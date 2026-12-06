//! Linux: nftables marks the chosen traffic, and policy routing sends what is
//! marked into the TUN (ADR 0012). Until the carrier has joined, that traffic is
//! refused instead, so nothing leaks while it is down.

use super::{ADDRESS6, Steer};
use crate::core::os::run;
use std::io::Write;
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Mutex;

const TABLE: &str = "inet kuroko";
/// The mark on steered packets, and the routing table that sends them into the TUN.
const MARK: &str = "0x209";
const ROUTES: &str = "209";

/// The nftables table for one state of the carrier, replacing the previous one in
/// one transaction. `uid` is the steered user's, None with --all.
pub fn rules(uid: Option<u32>, tun: Option<&str>, proxy: Option<SocketAddr>) -> String {
    let who = uid.map(|uid| format!("meta skuid {uid} ")).unwrap_or_default();
    let mut chain = String::from("type route hook output priority mangle; policy accept;\n");
    chain += "oifname \"lo\" accept\n";
    // Replies to connections that came in are left alone: ingress is not steered (ADR 0004).
    chain += "ct direction reply accept\n";
    if uid.is_none() {
        // Traffic that never leaves the local network, and that the proxy cannot carry.
        chain += "udp sport 68 udp dport 67 accept\n";
        chain += "ip daddr { 224.0.0.0/4, 255.255.255.255, 169.254.0.0/16 } accept\n";
        chain += "ip6 daddr ff00::/8 accept\n";
    }
    if let (None, Some(proxy)) = (uid, proxy) {
        // With --all the carrier's own connection to the proxy is steered traffic too.
        let family = if proxy.is_ipv4() { "ip" } else { "ip6" };
        chain += &format!("{family} daddr {} tcp dport {} accept\n", proxy.ip(), proxy.port());
    }
    // ping could carry data out past the proxy; Linux knows the user of a ping socket, so --user stops it too (ADR 0010).
    chain += &format!("{who}icmp type echo-request reject\n");
    chain += &format!("{who}icmpv6 type echo-request reject\n");
    // A link-local peer is tied to its own interface and cannot be carried.
    chain += &format!("{who}ip6 daddr fe80::/10 meta l4proto {{ tcp, udp }} reject\n");
    if tun.is_some() {
        chain += &format!("{who}meta l4proto {{ tcp, udp }} meta mark set {MARK} accept\n");
    }
    chain += &format!("{who}meta l4proto tcp reject with tcp reset\n");
    chain += &format!("{who}meta l4proto udp reject\n");
    format!("table {TABLE}\ndelete table {TABLE}\ntable {TABLE} {{\nchain steer {{\n{chain}}}\n}}\n")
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
    uid: Option<u32>,
    lock: Mutex<()>,
}

impl Steering {
    /// Blocks steered traffic, and routes marked packets into the TUN once it exists.
    pub fn start(steer: Steer) -> Result<Steering, String> {
        let uid = match &steer {
            Steer::User(name) => Some(run("/usr/bin/id", &["-u", name])?.trim().parse().map_err(|_| format!("{name}: no uid"))?),
            Steer::All => None,
        };
        let steering = Steering { uid, lock: Mutex::new(()) };
        steering.set(None, None)?;
        for family in ["-4", "-6"] {
            let _ = run("/usr/sbin/ip", &[family, "rule", "del", "fwmark", MARK, "lookup", ROUTES]);
            run("/usr/sbin/ip", &[family, "rule", "add", "fwmark", MARK, "lookup", ROUTES, "priority", ROUTES])?;
        }
        Ok(steering)
    }

    pub fn set(&self, tun: Option<&str>, proxy: Option<SocketAddr>) -> Result<(), String> {
        let _held = self.lock.lock().unwrap();
        nft(&rules(self.uid, tun, proxy))
    }
}

/// Gives the TUN its IPv6 address, and makes it the way out for marked packets.
pub fn tun_ready(name: &str) -> Result<(), String> {
    run("/usr/sbin/ip", &["-6", "addr", "replace", &format!("{ADDRESS6}/64"), "dev", name])?;
    for family in ["-4", "-6"] {
        run("/usr/sbin/ip", &[family, "route", "replace", "default", "dev", name, "table", ROUTES])?;
    }
    // Replies come back through the TUN from addresses routed elsewhere; strict
    // reverse-path filtering would drop them.
    run("/usr/sbin/sysctl", &["-qw", &format!("net.ipv4.conf.{name}.rp_filter=0")]).map(|_| ())
}

/// At setup. Name lookups go out from a shared system service: --all steers them
/// with everything else, and --user leaves them alone (ADR 0005).
pub fn prepare(_: &Steer) -> Result<(), String> {
    Ok(())
}

/// At uninstall: our table, rules and routes go.
pub fn release() -> Result<(), String> {
    let _ = nft(&format!("table {TABLE}\ndelete table {TABLE}\n"));
    for family in ["-4", "-6"] {
        let _ = run("/usr/sbin/ip", &[family, "rule", "del", "fwmark", MARK, "lookup", ROUTES]);
        let _ = run("/usr/sbin/ip", &[family, "route", "flush", "table", ROUTES]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_joined_refuses_only_the_steered_user() {
        let r = rules(Some(1001), None, None);
        assert!(r.contains("meta skuid 1001 meta l4proto tcp reject with tcp reset"));
        assert!(r.contains("meta skuid 1001 meta l4proto udp reject"));
        assert!(!r.contains("meta mark set"), "nothing is routed before joining");
        assert!(r.starts_with("table inet kuroko\ndelete table inet kuroko\n"), "replaced in one transaction");
    }

    #[test]
    fn joined_marks_before_refusing_and_replies_go_first() {
        let r = rules(Some(1001), Some("tun0"), None);
        let (reply, mark, refuse) = (r.find("ct direction reply accept"), r.find("meta mark set 0x209"), r.find("tcp reset"));
        assert!(reply < mark && mark < refuse, "{r}");
        assert!(r.contains("meta skuid 1001 icmp type echo-request reject"), "--user stops ping too");
    }

    #[test]
    fn all_lets_the_carrier_reach_the_proxy_and_steers_everyone() {
        let r = rules(None, Some("tun0"), Some("192.0.2.1:7000".parse().unwrap()));
        assert!(r.contains("ip daddr 192.0.2.1 tcp dport 7000 accept"));
        assert!(r.contains("udp sport 68 udp dport 67 accept"));
        assert!(!r.contains("skuid"));
        assert!(r.find("tcp dport 7000 accept") < r.find("meta mark set"));
    }
}
