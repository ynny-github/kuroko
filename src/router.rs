use crate::dns;
use crate::fakeip::{self, FakeIpPool};
use crate::policy::{Policy, normalize};
use crate::sniff::{self, Sniff};
use crate::ssh;
use futures::{SinkExt, StreamExt};
use netstack_smoltcp::{StackBuilder, TcpListener, UdpSocket, udp::UdpMsg};
use serde_json::json;
use std::collections::HashMap;
use std::fmt::Display;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::mpsc;
use tokio_util::bytes::Bytes;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

const UDP_IDLE: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PACKET: usize = 65535;
const SNIFF_TIMEOUT: Duration = Duration::from_secs(3);
const SNIFF_LIMIT: usize = 16384;

#[derive(Debug, PartialEq)]
pub enum Target {
    /// Reached through a stand-in address; the router resolves the name itself.
    Host(String, u16),
    /// A literal address that the policy lists in `allow_ip`.
    Ip(Ipv4Addr, u16),
}

/// Where a packet addressed to `dst` may go, or why it may not go anywhere.
pub fn decide(dst: SocketAddr, policy: &Policy, pool: &FakeIpPool) -> Result<Target, &'static str> {
    let IpAddr::V4(ip) = dst.ip() else {
        return Err("ipv6 is not supported");
    };
    if fakeip::is_fake(ip) {
        let name = pool.name_of(ip).ok_or("address was not handed out by dns")?;
        if policy.host_denied(name) {
            return Err("host is on the deny list");
        }
        return Ok(Target::Host(name.to_string(), dst.port()));
    }
    if policy.ip_allowed(ip, dst.port()) {
        return Ok(Target::Ip(ip, dst.port()));
    }
    Err("literal ip is not in allow_ip")
}

/// The same decision for a destination the client named itself (SOCKS, HTTP CONNECT)
/// instead of reaching through a stand-in address.
pub fn decide_named(host: &str, port: u16, policy: &Policy) -> Result<Target, &'static str> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(ip) if policy.ip_allowed(ip, port) => Ok(Target::Ip(ip, port)),
            IpAddr::V4(_) => Err("literal ip is not in allow_ip"),
            IpAddr::V6(_) => Err("ipv6 is not supported"),
        };
    }
    // Resolvers also read forms like "2130706433" or "0x7f.1" as addresses, which
    // would slip a literal IP past the check above as if it were a name.
    let last = host.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    let numeric = last.bytes().all(|b| b.is_ascii_digit()) || last.to_ascii_lowercase().starts_with("0x");
    if last.is_empty() || numeric {
        return Err("host is not a valid name");
    }
    if policy.host_denied(host) {
        return Err("host is on the deny list");
    }
    Ok(Target::Host(normalize(host), port))
}

/// Addresses a public host name has no business resolving to. Without this check a
/// name the client controls could point the router at its own loopback or LAN.
pub fn is_internal(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || fakeip::is_fake(ip)
}

async fn resolve(target: &Target, policy: &Policy) -> io::Result<SocketAddr> {
    let (name, port) = match target {
        Target::Ip(ip, port) => return Ok(SocketAddr::from((*ip, *port))),
        Target::Host(name, port) => (name.as_str(), *port),
    };
    let mut refused = false;
    for addr in tokio::net::lookup_host((name, port)).await? {
        let IpAddr::V4(ip) = addr.ip() else { continue };
        if !is_internal(ip) || policy.ip_allowed(ip, port) {
            return Ok(addr);
        }
        refused = true;
    }
    Err(io::Error::other(if refused {
        "name resolves to an internal address that is not in allow_ip"
    } else {
        "name has no ipv4 address"
    }))
}

pub(crate) struct Shared {
    client: String,
    policy: Policy,
    pool: Mutex<FakeIpPool>,
    ssh_host_key: russh::keys::PrivateKey,
    /// Login key per `policy.ssh` rule, loaded once at startup; None means ssh-agent.
    ssh_keys: Vec<Option<Arc<russh::keys::PrivateKey>>>,
}

impl Shared {
    /// Loads every key first: one that cannot be read must stop the router from starting.
    pub(crate) fn new(client: String, policy: Policy) -> io::Result<Arc<Self>> {
        let ssh_keys = policy.ssh.iter().map(|rule| ssh::load_key(&rule.key));
        let ssh_keys = ssh_keys.collect::<Result<Vec<_>, _>>().map_err(io::Error::other)?;
        let ssh_host_key = ssh::host_key(policy.ssh_host_key.as_ref()).map_err(io::Error::other)?;
        Ok(Arc::new(Shared { client, policy, pool: Mutex::default(), ssh_host_key, ssh_keys }))
    }


    fn decide(&self, dst: SocketAddr) -> Result<Target, &'static str> {
        decide(dst, &self.policy, &self.pool.lock().unwrap())
    }

    pub(crate) fn log(&self, proto: &str, src: SocketAddr, dst: impl Display, host: Option<&str>, action: &str, reason: &str) {
        eprintln!("{}", log_line(&self.client, proto, src, dst, host, action, reason));
    }
}

pub fn log_line(
    client: &str,
    proto: &str,
    src: SocketAddr,
    dst: impl Display,
    host: Option<&str>,
    action: &str,
    reason: &str,
) -> String {
    let mut line = json!({
        "client": client, "proto": proto, "src": src.to_string(), "dst": dst.to_string(), "action": action,
    });
    if let Some(host) = host {
        line["host"] = host.into();
    }
    if !reason.is_empty() {
        line["reason"] = reason.into();
    }
    line.to_string()
}

fn host_of(target: &Target) -> Option<&str> {
    match target {
        Target::Host(name, _) => Some(name),
        Target::Ip(..) => None,
    }
}

/// Routes one client's traffic. `io` carries IP packets, each prefixed with its
/// length as 4 bytes big-endian. Returns when the client side closes.
pub async fn run<T>(io: T, client: String, policy: Policy) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Send + 'static,
{
    run_with(io, Shared::new(client, policy)?).await
}

/// `run` for a client whose rules and keys are already loaded.
pub(crate) async fn run_with<T>(io: T, shared: Arc<Shared>) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Send + 'static,
{
    let (stack, runner, udp, tcp) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .enable_icmp(false)
        .add_ip_filter_fn(|src, dst| src.is_ipv4() && dst.is_ipv4())
        .build()?;
    if let Some(runner) = runner {
        tokio::spawn(runner);
    }
    tokio::spawn(serve_tcp(tcp.expect("tcp enabled"), shared.clone()));
    tokio::spawn(serve_udp(udp.expect("udp enabled"), shared));

    let codec = LengthDelimitedCodec::builder().max_frame_length(MAX_PACKET).new_codec();
    let (mut io_sink, mut io_stream) = Framed::new(io, codec).split();
    let (mut stack_sink, mut stack_stream) = stack.split();

    let outbound = async {
        while let Some(packet) = stack_stream.next().await {
            io_sink.send(Bytes::from(packet?)).await?;
        }
        Ok::<_, io::Error>(())
    };
    let inbound = async {
        while let Some(packet) = io_stream.next().await {
            stack_sink.send(packet?.to_vec()).await?;
        }
        Ok::<_, io::Error>(())
    };
    tokio::select! {
        result = outbound => result,
        result = inbound => result,
    }
}

async fn serve_tcp(mut listener: TcpListener, shared: Arc<Shared>) {
    while let Some((stream, src, dst)) = listener.next().await {
        let shared = shared.clone();
        tokio::spawn(async move {
            match shared.decide(dst) {
                Ok(target) => forward(shared, stream, src, dst.to_string(), target).await,
                Err(_) if shared.policy.sniff && is_bare_ip(dst) => by_bare_ip(shared, stream, src, dst).await,
                // Dropping the stream closes it, so the client fails fast instead of timing out.
                Err(reason) => shared.log("tcp", src, dst, None, "deny", reason),
            }
        });
    }
}

fn is_bare_ip(dst: SocketAddr) -> bool {
    matches!(dst.ip(), IpAddr::V4(ip) if !fakeip::is_fake(ip))
}

/// The `ssh` rule host that a bare IP stands for, if any. Wildcard rules cannot
/// match: there would be no name to log in to.
async fn ssh_host_by_ip(policy: &Policy, ip: Ipv4Addr, port: u16) -> Option<String> {
    for rule in policy.ssh.iter().filter(|rule| rule.port == port && !rule.host.contains('*')) {
        let matched = if rule.ip.is_empty() {
            let resolved = tokio::net::lookup_host((rule.host.as_str(), port)).await;
            resolved.is_ok_and(|mut addrs| addrs.any(|addr| addr.ip() == IpAddr::V4(ip)))
        } else {
            rule.ip.iter().any(|cidr| cidr.contains(ip))
        };
        if matched {
            return Some(normalize(&rule.host));
        }
    }
    None
}

/// Works out which host a connection to a bare IP is meant for, then treats it
/// exactly like a connection that named that host. The address the client chose
/// is not used again: the router resolves the name itself.
async fn by_bare_ip<S>(shared: Arc<Shared>, mut stream: S, src: SocketAddr, dst: SocketAddr)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let IpAddr::V4(ip) = dst.ip() else { return };
    if let Some(name) = ssh_host_by_ip(&shared.policy, ip, dst.port()).await {
        return forward(shared, stream, src, dst.to_string(), Target::Host(name, dst.port())).await;
    }
    let mut seen = Vec::new();
    let read = async {
        loop {
            match sniff::host(&seen) {
                Sniff::Host(name) => return Ok(name),
                Sniff::Unknown => return Err("no host name in the first bytes"),
                Sniff::NeedMore if seen.len() >= SNIFF_LIMIT => return Err("no host name in the first bytes"),
                Sniff::NeedMore => {}
            }
            match stream.read_buf(&mut seen).await {
                Ok(n) if n > 0 => {}
                _ => return Err("closed before sending a host name"),
            }
        }
    };
    // A protocol where the server speaks first never sends anything here.
    let name = match tokio::time::timeout(SNIFF_TIMEOUT, read).await {
        Ok(Ok(name)) => name,
        Ok(Err(reason)) => return shared.log("tcp", src, dst, None, "deny", reason),
        Err(_) => return shared.log("tcp", src, dst, None, "deny", "sent nothing to read a host name from"),
    };
    match decide_named(&name, dst.port(), &shared.policy) {
        Ok(target) => {
            // Hand the bytes already read back in front of the rest of the stream.
            let (rest, write) = tokio::io::split(stream);
            let replayed = tokio::io::join(std::io::Cursor::new(seen).chain(rest), write);
            forward(shared, replayed, src, dst.to_string(), target).await
        }
        Err(reason) => shared.log("tcp", src, dst, Some(&name), "deny", reason),
    }
}

/// Carries one allowed TCP connection to its target: through the SSH login for
/// destinations with an `ssh` rule, untouched otherwise. `dst` is only for the log.
pub(crate) async fn forward<S>(shared: Arc<Shared>, mut stream: S, src: SocketAddr, dst: String, target: Target)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let host = host_of(&target);
    if let Target::Host(name, port) = &target
        && let Some(rule) = shared.policy.ssh_rule(name, *port)
    {
        return match resolve(&target, &shared.policy).await {
            Ok(addr) => {
                let (logger, name) = (shared.clone(), name.clone());
                let report = {
                    let name = name.clone();
                    move |action: &str, reason: &str| logger.log("ssh", src, &dst, Some(&name), action, reason)
                };
                let (host_key, key) = (shared.ssh_host_key.clone(), shared.ssh_keys[rule].clone());
                ssh::proxy(stream, host_key, key, addr, name, *port, report).await
            }
            Err(e) => shared.log("ssh", src, &dst, host, "error", &e.to_string()),
        };
    }
    let connect = async {
        let addr = resolve(&target, &shared.policy).await?;
        tokio::net::TcpStream::connect(addr).await
    };
    // Without a limit, an unreachable host holds the client open and never shows up in the log.
    let upstream = match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::other("upstream connect timed out")),
    };
    match upstream {
        Ok(mut upstream) => {
            shared.log("tcp", src, &dst, host, "allow", "");
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        }
        Err(e) => shared.log("tcp", src, &dst, host, "error", &e.to_string()),
    }
}

async fn serve_udp(socket: UdpSocket, shared: Arc<Shared>) {
    let (mut from_client, mut to_client) = socket.split();
    let (reply_tx, mut reply_rx) = mpsc::channel::<UdpMsg>(256);
    tokio::spawn(async move {
        while let Some(msg) = reply_rx.recv().await {
            let _ = to_client.send(msg).await;
        }
    });

    let mut flows: HashMap<(SocketAddr, SocketAddr), mpsc::Sender<Vec<u8>>> = HashMap::new();
    while let Some((data, src, dst)) = from_client.next().await {
        // Every DNS query is answered here, whatever resolver address the client used.
        if dst.port() == 53 {
            let answer = dns::answer(&data, &shared.policy, &mut shared.pool.lock().unwrap());
            if let Some(answer) = answer {
                let action = if answer.denied { "deny" } else { "allow" };
                shared.log("dns", src, dst, Some(&answer.name), action, "");
                let _ = reply_tx.send((answer.bytes, dst, src)).await;
            }
            continue;
        }
        let data = match flows.get(&(src, dst)) {
            Some(flow) => match flow.try_send(data) {
                Ok(()) => continue,
                Err(mpsc::error::TrySendError::Full(_)) => continue, // UDP may drop under pressure
                Err(mpsc::error::TrySendError::Closed(data)) => data,
            },
            None => data,
        };
        let target = match shared.decide(dst) {
            Ok(target) => target,
            Err(reason) => {
                shared.log("udp", src, dst, None, "deny", reason);
                continue;
            }
        };
        flows.retain(|_, flow| !flow.is_closed());
        let (flow_tx, flow_rx) = mpsc::channel(64);
        let _ = flow_tx.try_send(data);
        flows.insert((src, dst), flow_tx);
        tokio::spawn(udp_flow(target, src, dst, flow_rx, reply_tx.clone(), shared.clone()));
    }
}

/// Relays one (client address, destination) pair until it has been quiet for UDP_IDLE.
async fn udp_flow(
    target: Target,
    src: SocketAddr,
    dst: SocketAddr,
    mut from_client: mpsc::Receiver<Vec<u8>>,
    to_client: mpsc::Sender<UdpMsg>,
    shared: Arc<Shared>,
) {
    let host = host_of(&target);
    let upstream = async {
        let addr = resolve(&target, &shared.policy).await?;
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        socket.connect(addr).await?;
        Ok::<_, io::Error>(socket)
    };
    let socket = match upstream.await {
        Ok(socket) => socket,
        Err(e) => return shared.log("udp", src, dst, host, "error", &e.to_string()),
    };
    shared.log("udp", src, dst, host, "allow", "");

    let mut buf = vec![0u8; MAX_PACKET];
    loop {
        let step = async {
            tokio::select! {
                data = from_client.recv() => match data {
                    Some(data) => socket.send(&data).await.is_ok(),
                    None => false,
                },
                received = socket.recv(&mut buf) => match received {
                    Ok(n) => to_client.send((buf[..n].to_vec(), dst, src)).await.is_ok(),
                    Err(_) => false,
                },
            }
        };
        if !matches!(tokio::time::timeout(UDP_IDLE, step).await, Ok(true)) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(toml: &str) -> Policy {
        toml::from_str(toml).unwrap()
    }

    fn sock(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn stand_in_address_maps_back_to_its_host() {
        let mut pool = FakeIpPool::default();
        let ip = pool.assign("example.com");
        let got = decide(SocketAddr::from((ip, 443)), &Policy::default(), &pool);
        assert_eq!(got, Ok(Target::Host("example.com".into(), 443)));
    }

    #[test]
    fn stand_in_address_nobody_was_given_is_denied() {
        let pool = FakeIpPool::default();
        assert!(decide(sock("198.18.0.9:443"), &Policy::default(), &pool).is_err());
    }

    #[test]
    fn host_denied_after_it_was_resolved_is_still_denied() {
        let mut pool = FakeIpPool::default();
        let ip = pool.assign("evil.example");
        let p = policy(r#"dns.deny = ["evil.example"]"#);
        assert!(decide(SocketAddr::from((ip, 443)), &p, &pool).is_err());
    }

    #[test]
    fn literal_ip_needs_allow_ip() {
        let pool = FakeIpPool::default();
        let p = policy("[[allow_ip]]\ncidr = \"192.168.1.10\"\nport = 5432");
        assert_eq!(
            decide(sock("192.168.1.10:5432"), &p, &pool),
            Ok(Target::Ip(Ipv4Addr::new(192, 168, 1, 10), 5432))
        );
        assert!(decide(sock("192.168.1.10:22"), &p, &pool).is_err());
        assert!(decide(sock("1.1.1.1:443"), &p, &pool).is_err());
        assert!(decide(sock("1.1.1.1:443"), &Policy::default(), &pool).is_err());
    }

    #[test]
    fn named_destinations() {
        let p = policy("dns.deny = [\"evil.example\"]\n[[allow_ip]]\ncidr = \"192.168.1.10\"\nport = 5432");
        assert_eq!(decide_named("Example.com.", 443, &p), Ok(Target::Host("example.com".into(), 443)));
        assert!(decide_named("evil.example", 443, &p).is_err());
        // A literal address is held to allow_ip even when it arrives where a name is expected.
        assert_eq!(decide_named("192.168.1.10", 5432, &p), Ok(Target::Ip(Ipv4Addr::new(192, 168, 1, 10), 5432)));
        assert!(decide_named("192.168.1.10", 22, &p).is_err());
        assert!(decide_named("1.1.1.1", 443, &p).is_err());
        assert!(decide_named("::1", 443, &p).is_err());
        for sneaky in ["2130706433", "0x7f.1", "0x7f000001", "127.1", "1.1.1.1.", "017700000001", "", "."] {
            assert!(decide_named(sneaky, 443, &p).is_err(), "{sneaky}");
        }
    }

    #[test]
    fn ipv6_is_denied() {
        let pool = FakeIpPool::default();
        let p = policy("[[allow_ip]]\ncidr = \"0.0.0.0/0\"");
        assert!(decide(sock("[2001:db8::1]:443"), &p, &pool).is_err());
    }

    #[test]
    fn internal_addresses() {
        for ip in ["127.0.0.1", "10.1.2.3", "192.168.0.1", "172.16.0.1", "169.254.169.254", "0.0.0.0", "198.18.0.1"] {
            assert!(is_internal(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "140.82.112.3", "172.32.0.1"] {
            assert!(!is_internal(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn literal_target_resolves_without_dns() {
        let target = Target::Ip(Ipv4Addr::new(192, 168, 1, 10), 5432);
        let addr = resolve(&target, &Policy::default()).await.unwrap();
        assert_eq!(addr, sock("192.168.1.10:5432"));
    }

    #[tokio::test]
    async fn name_resolving_to_loopback_needs_allow_ip() {
        let target = Target::Host("localhost".into(), 8080);
        assert!(resolve(&target, &Policy::default()).await.is_err());
        let p = policy("[[allow_ip]]\ncidr = \"127.0.0.1\"");
        assert_eq!(resolve(&target, &p).await.unwrap(), sock("127.0.0.1:8080"));
    }

    #[test]
    fn log_line_is_one_json_object() {
        let line = log_line("agent", "tcp", sock("10.0.0.2:5000"), sock("198.18.0.1:443"), Some("example.com"), "allow", "");
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["client"], "agent");
        assert_eq!(v["host"], "example.com");
        assert_eq!(v["action"], "allow");
        assert!(v.get("reason").is_none());
        assert!(!line.contains('\n'));
    }
}
