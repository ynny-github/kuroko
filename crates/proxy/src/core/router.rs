use crate::features::apps::claude_code;
use crate::features::network::dns;
use kuroko_shared::env;
use kuroko_shared::join::{HELLO_LIMIT, read_frame, write_frame};
use kuroko_shared::ssh;
use crate::features::network::fakeip::{self, FakeIpPool};
use crate::features::http;
use crate::core::policy::{Hidden, Http, Policy, SecretSource, normalize};
use crate::features::network::sniff::{self, Sniff};
use crate::features::ssh::agent;
use futures::{SinkExt, StreamExt};
use netstack_smoltcp::{StackBuilder, TcpListener, UdpSocket, udp::UdpMsg};
use serde_json::json;
use std::collections::HashMap;
use std::fmt::Display;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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
    /// A literal address that an allow range covers.
    Ip(IpAddr, u16),
}

/// Where a packet addressed to `dst` may go, or why it may not go anywhere.
pub fn decide(dst: SocketAddr, policy: &Policy, pool: &FakeIpPool) -> Result<Target, String> {
    let (ip, port) = (dst.ip(), dst.port());
    if fakeip::is_fake(ip) {
        let name = pool.name_of(ip).ok_or("address was not handed out by dns")?;
        return by_name(name, port, policy);
    }
    by_ip(ip, port, policy)
}

fn by_name(name: &str, port: u16, policy: &Policy) -> Result<Target, String> {
    let verdict = policy.decide_name(name, port);
    match verdict.allowed {
        true => Ok(Target::Host(normalize(name), port)),
        false => Err(verdict.by),
    }
}

fn by_ip(ip: IpAddr, port: u16, policy: &Policy) -> Result<Target, String> {
    let verdict = policy.decide_ip(ip, port);
    match verdict.allowed {
        true => Ok(Target::Ip(ip, port)),
        false => Err(verdict.by),
    }
}

/// The same decision for a destination the client named itself (SOCKS, HTTP CONNECT)
/// instead of reaching through a stand-in address.
pub fn decide_named(host: &str, port: u16, policy: &Policy) -> Result<Target, String> {
    // HTTP Host headers and URLs bracket IPv6 literals.
    if let Ok(ip) = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
        return by_ip(ip, port, policy);
    }
    // Resolvers also read forms like "2130706433" or "0x7f.1" as addresses, which
    // would slip a literal IP past the check above as if it were a name.
    let last = host.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    let numeric = last.bytes().all(|b| b.is_ascii_digit()) || last.to_ascii_lowercase().starts_with("0x");
    if last.is_empty() || numeric {
        return Err("host is not a valid name".into());
    }
    by_name(host, port, policy)
}

/// Addresses a public host name has no business resolving to. Without this check a
/// name the client controls could point the router at its own loopback or LAN.
pub fn is_internal(ip: IpAddr) -> bool {
    fakeip::is_fake(ip)
        || match ip {
            IpAddr::V4(ip) => {
                ip.is_loopback()
                    || ip.is_private()
                    || ip.is_link_local()
                    || ip.is_unspecified()
                    || ip.is_broadcast()
                    || ip.is_multicast()
            }
            IpAddr::V6(ip) => {
                ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_unicast_link_local()
                    || ip.is_unique_local()
                    // An IPv4 address written as IPv6 must not slip past the checks above.
                    || ip.to_ipv4_mapped().is_some()
            }
        }
}

/// The addresses to try, in the order the resolver gave them, either family.
async fn resolve(target: &Target, policy: &Policy) -> io::Result<Vec<SocketAddr>> {
    let (name, port) = match target {
        Target::Ip(ip, port) => return Ok(vec![SocketAddr::new(*ip, *port)]),
        Target::Host(name, port) => (name.as_str(), *port),
    };
    let (mut usable, mut refused) = (Vec::new(), false);
    for addr in tokio::net::lookup_host((name, port)).await? {
        if !is_internal(addr.ip()) || policy.decide_ip(addr.ip(), port).allowed {
            usable.push(addr);
        } else {
            refused = true;
        }
    }
    match (usable.is_empty(), refused) {
        (false, _) => Ok(usable),
        (true, true) => Err(io::Error::other("name resolves to an internal address that no allow range covers")),
        (true, false) => Err(io::Error::other("name has no address")),
    }
}

/// What clients hold as GH_TOKEN, so gh acts as logged in and sends it for the proxy to replace.
const GITHUB_DUMMY: &str = "kuroko-dummy";

/// The `github` app's rules: the API and its upload and raw-file hosts take the
/// token as a bearer, git over HTTPS on github.com as Basic with GitHub's fixed user name.
fn github_rules(token: &str) -> Vec<Http> {
    let rule = |host: &str, value: &str, secret: String| Http {
        host: host.to_string(),
        header: "Authorization".to_string(),
        value: value.to_string(),
        secret: SecretSource::Value(Hidden(secret)),
    };
    let basic = data_encoding::BASE64.encode(format!("x-access-token:{token}").as_bytes());
    let mut rules: Vec<Http> = ["api.github.com", "uploads.github.com", "raw.githubusercontent.com"]
        .iter()
        .map(|host| rule(host, "Bearer {secret}", token.to_string()))
        .collect();
    rules.push(rule("github.com", "Basic {secret}", basic));
    rules
}

pub(crate) struct Shared {
    client: String,
    policy: Policy,
    pool: Mutex<FakeIpPool>,
    /// The keys this client's ssh-agent signs with, loaded once at startup.
    ssh_keys: Arc<Vec<agent::Key>>,
    /// Present when the policy has `http` rules.
    http: Option<Arc<http::Inserter>>,
    /// Environment variables for the client's tools, sent when it connects.
    pub(crate) env: Vec<(String, String)>,
}

impl Shared {
    /// Loads every key first: one that cannot be read must stop the router from starting.
    pub(crate) fn new(client: String, mut policy: Policy, ca: Option<Arc<http::Ca>>) -> io::Result<Arc<Self>> {
        let mut env = Vec::new();
        if policy.claude_code.is_some() {
            let login = claude_code::login().map_err(io::Error::other)?;
            env.extend(login.env());
            policy.http.extend(claude_code::HOSTS.map(|host| Http {
                host: host.to_string(),
                header: "Authorization".to_string(),
                value: "Bearer {secret}".to_string(),
                secret: SecretSource::ClaudeCodeLogin,
            }));
        }
        if let Some(github) = &policy.github {
            env.push(("GH_TOKEN".to_string(), GITHUB_DUMMY.to_string()));
            policy.http.extend(github_rules(&github.token.read().map_err(|e| io::Error::other(format!("github token: {e}")))?));
        }
        for (i, (name, value)) in env.iter().enumerate() {
            env::check(name, value).map_err(io::Error::other)?;
            if env[..i].iter().any(|(other, _)| other == name) {
                return Err(io::Error::other(format!("{name} is set by two apps")));
            }
        }
        let ssh_keys = Arc::new(agent::load(&policy.ssh_agent).map_err(io::Error::other)?);
        let http = match (policy.http.is_empty(), ca) {
            (true, _) => None,
            (false, None) => return Err(io::Error::other("http rules need the proxy's CA")),
            (false, Some(ca)) => {
                let upstream = http::upstream_config().map_err(io::Error::other)?;
                Some(Arc::new(http::Inserter::new(&policy.http, ca, upstream).map_err(io::Error::other)?))
            }
        };
        Ok(Arc::new(Shared { client, policy, pool: Mutex::default(), ssh_keys, http, env }))
    }


    /// Another client under the same rules and secrets, with its own stand-in addresses.
    pub(crate) fn named(&self, client: String) -> Arc<Self> {
        let (policy, ssh_keys, http, env) = (self.policy.clone(), self.ssh_keys.clone(), self.http.clone(), self.env.clone());
        Arc::new(Shared { client, policy, pool: Mutex::default(), ssh_keys, http, env })
    }

    fn decide(&self, dst: SocketAddr) -> Result<Target, String> {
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
/// `ca` is needed only when the policy has `http` rules.
pub async fn run<T>(io: T, client: String, policy: Policy, ca: Option<Arc<http::Ca>>) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Send + 'static,
{
    run_with(io, Shared::new(client, policy, ca)?).await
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
            if dst == kuroko_shared::ssh::AGENT_ADDR {
                let report = |action: &str, reason: &str| shared.log("ssh-agent", src, dst, None, action, reason);
                return agent::serve(stream, &shared.ssh_keys, report).await;
            }
            if dst == kuroko_shared::ssh::CONNECT_ADDR {
                return ssh_connect(shared, stream, src).await;
            }
            match shared.decide(dst) {
                Ok(target) => forward(shared, stream, src, dst.to_string(), target).await,
                Err(_) if shared.policy.sniff && is_bare_ip(dst) => by_bare_ip(shared, stream, src, dst).await,
                // Dropping the stream closes it, so the client fails fast instead of timing out.
                Err(reason) => shared.log("tcp", src, dst, None, "deny", &reason),
            }
        });
    }
}

fn is_bare_ip(dst: SocketAddr) -> bool {
    !fakeip::is_fake(dst.ip())
}

/// Works out which host a connection to a bare IP is meant for, then treats it
/// exactly like a connection that named that host. The address the client chose
/// is not used again: the router resolves the name itself.
async fn by_bare_ip<S>(shared: Arc<Shared>, mut stream: S, src: SocketAddr, dst: SocketAddr)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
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
        Err(reason) => shared.log("tcp", src, dst, Some(&name), "deny", &reason),
    }
}

/// HTTPS to the real host, verified against the proxy host's trust store.
async fn upstream_tls(
    shared: &Shared,
    inserter: &http::Inserter,
    name: &str,
    port: u16,
) -> io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let connect = async {
        let addrs = resolve(&Target::Host(name.to_string(), port), &shared.policy).await?;
        let tcp = tokio::net::TcpStream::connect(&addrs[..]).await?;
        let server = http::server_name(name).map_err(io::Error::other)?;
        tokio_rustls::TlsConnector::from(inserter.upstream.clone()).connect(server, tcp).await
    };
    tokio::time::timeout(CONNECT_TIMEOUT, connect).await.unwrap_or_else(|_| Err(io::Error::other("connect timed out")))
}

/// The HTTPS port a request goes on to. HTTP's default port means HTTPS's default
/// port; any other port is taken to serve HTTPS itself.
fn upstream_port(tls: bool, port: u16) -> u16 {
    if !tls && port == 80 { 443 } else { port }
}

/// Relays a host with an `http` rule, setting the rule's header on each request.
/// HTTPS from the client is opened with a certificate from the proxy's CA; plain
/// HTTP is taken as is. Either way the request goes on over verified HTTPS, so the
/// secret only ever travels encrypted.
async fn intercept<S>(shared: Arc<Shared>, mut stream: S, src: SocketAddr, dst: String, name: String, port: u16, rule: usize)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(inserter) = &shared.http else { return };
    let mut first = [0u8; 1];
    if !matches!(tokio::time::timeout(CONNECT_TIMEOUT, stream.read_exact(&mut first)).await, Ok(Ok(_))) {
        return shared.log("http", src, &dst, Some(&name), "deny", "sent nothing");
    }
    // Hand the byte read back in front of the rest of the stream.
    let (rest, write) = tokio::io::split(stream);
    let stream = tokio::io::join(std::io::Cursor::new(first.to_vec()).chain(rest), write);
    // A TLS connection opens with a handshake record, type 0x16; HTTP opens with a method name.
    let tls = first[0] == 0x16;
    let port = upstream_port(tls, port);
    let proto = if tls { "https" } else { "http" };

    let header = inserter.headers[rule].clone();
    let (logger, host, log_dst) = (shared.clone(), name.clone(), dst.clone());
    let report: http::Report = Box::new(move |action, reason| logger.log(proto, src, &log_dst, Some(&host), action, reason));
    if !tls {
        return match upstream_tls(&shared, inserter, &name, port).await {
            Ok(upstream) => http::relay(stream, upstream, &name, port, header, report).await,
            Err(e) => shared.log(proto, src, &dst, Some(&name), "error", &format!("upstream: {e}")),
        };
    }
    let accepted = async {
        let config = inserter.ca.server_config(&name).map_err(io::Error::other)?;
        tokio_rustls::TlsAcceptor::from(config).accept(stream).await
    };
    let client = match tokio::time::timeout(CONNECT_TIMEOUT, accepted).await {
        Ok(Ok(client)) => client,
        _ => return shared.log(proto, src, &dst, Some(&name), "deny", "the client does not trust the proxy's CA"),
    };
    match upstream_tls(&shared, inserter, &name, port).await {
        Ok(upstream) => http::relay(client, upstream, &name, port, header, report).await,
        Err(e) => shared.log(proto, src, &dst, Some(&name), "error", &format!("upstream: {e}")),
    }
}

/// Carries one allowed TCP connection to its target: through secret insertion for
/// hosts with an `http` rule, untouched otherwise. `dst` is only for the log.
pub(crate) async fn forward<S>(shared: Arc<Shared>, stream: S, src: SocketAddr, dst: String, target: Target)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if let Target::Host(name, port) = &target
        && let Some(rule) = shared.policy.http_rule(name)
    {
        return intercept(shared.clone(), stream, src, dst, name.clone(), *port, rule).await;
    }
    relay(shared, stream, src, dst, target).await
}

/// Connects to the target and passes the bytes both ways, untouched.
async fn relay<S>(shared: Arc<Shared>, mut stream: S, src: SocketAddr, dst: String, target: Target)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let host = host_of(&target);
    let connect = async {
        let addrs = resolve(&target, &shared.policy).await?;
        // Tries each address in turn until one connects.
        tokio::net::TcpStream::connect(&addrs[..]).await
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

/// A client's ssh asking for a host by name (ADR 0009). SSH carries no host name
/// of its own, so this is how the network rules get a name to judge it by.
async fn ssh_connect<S>(shared: Arc<Shared>, mut stream: S, src: SocketAddr)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(request) = tokio::time::timeout(CONNECT_TIMEOUT, read_frame(&mut stream, HELLO_LIMIT)).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())) else {
        return;
    };
    let request = String::from_utf8_lossy(&request).into_owned();
    let decided = match ssh::parse_request(&request) {
        None => Err("bad request".to_string()),
        Some((host, port)) => decide_named(host, port, &shared.policy).map(|target| (format!("{host}:{port}"), target)),
    };
    match decided {
        Ok((dst, target)) => {
            if write_frame(&mut stream, ssh::answer(Ok(())).as_bytes()).await.is_ok() {
                // Not `forward`: an http rule for the same name must not take SSH for HTTP.
                relay(shared, stream, src, dst, target).await;
            }
        }
        Err(reason) => {
            shared.log("ssh", src, kuroko_shared::ssh::CONNECT_ADDR, Some(&request), "deny", &reason);
            let _ = write_frame(&mut stream, ssh::answer(Err(&reason)).as_bytes()).await;
        }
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
                shared.log("udp", src, dst, None, "deny", &reason);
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
        // shortcut: UDP uses the first address only, try the others if a client meets a dead one
        let addr = resolve(&target, &shared.policy).await?[0];
        let any: IpAddr = if addr.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        let socket = tokio::net::UdpSocket::bind((any, 0)).await?;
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

    /// ssh's named request reaches an allowed host and the bytes pass untouched,
    /// even for a name that also has an http rule; a name the rules deny is refused.
    #[tokio::test]
    async fn ssh_connect_reaches_allowed_names_only() {
        use tokio::io::AsyncWriteExt;
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut conn, _) = server.accept().await.unwrap();
            let mut buf = [0u8; 8];
            let n = conn.read(&mut buf).await.unwrap();
            conn.write_all(&buf[..n]).await.unwrap();
        });
        let (cert, key) = http::Ca::generate();
        let ca = Arc::new(http::Ca::new(&cert, &key).unwrap());
        let toml = format!(
            "[network]\ndefault = \"deny\"\nallow = [\"localhost:{port}\", \"127.0.0.1\"]\n[[http]]\nhost = \"localhost\"\nheader = \"X\"\nvalue = \"{{secret}}\"\nsecret.command = [\"printf\", \"s\"]"
        );
        let shared = Shared::new("c".into(), policy(&toml), Some(ca)).unwrap();
        let src: SocketAddr = "10.0.0.1:1".parse().unwrap();

        let (mut client, proxy_side) = tokio::io::duplex(1024);
        tokio::spawn(ssh_connect(shared.clone(), proxy_side, src));
        write_frame(&mut client, ssh::request("localhost", port).as_bytes()).await.unwrap();
        assert_eq!(read_frame(&mut client, HELLO_LIMIT).await.unwrap(), b"ok");
        client.write_all(b"SSH-2.0").await.unwrap();
        let mut echoed = [0u8; 7];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"SSH-2.0");

        let (mut client, proxy_side) = tokio::io::duplex(1024);
        tokio::spawn(ssh_connect(shared, proxy_side, src));
        write_frame(&mut client, ssh::request("evil.example", 22).as_bytes()).await.unwrap();
        let answer = read_frame(&mut client, HELLO_LIMIT).await.unwrap();
        assert!(ssh::parse_answer(&String::from_utf8_lossy(&answer)).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn github_app_inserts_the_token_and_gives_clients_a_dummy() {
        let (cert, key) = http::Ca::generate();
        let ca = Arc::new(http::Ca::new(&cert, &key).unwrap());
        let p = policy("[github]\ntoken.command = [\"printf\", \"gho_real\"]");
        let shared = Shared::new("c".into(), p, Some(ca)).unwrap();
        assert_eq!(shared.env, vec![("GH_TOKEN".to_string(), GITHUB_DUMMY.to_string())]);
        let header = |host: &str| shared.http.as_ref().unwrap().headers[shared.policy.http_rule(host).unwrap()].1.get().unwrap();
        assert_eq!(header("api.github.com"), "Bearer gho_real");
        assert_eq!(header("raw.githubusercontent.com"), "Bearer gho_real");
        // "x-access-token:gho_real" in base64
        assert_eq!(header("github.com"), "Basic eC1hY2Nlc3MtdG9rZW46Z2hvX3JlYWw=");
        assert!(shared.policy.http_rule("gist.github.com").is_none());
        assert!(Shared::new("c".into(), policy("[github]\ntoken.command = [\"false\"]"), None).is_err());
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
        let p = policy("[network]\ndeny = [\"evil.example\"]");
        assert!(decide(SocketAddr::from((ip, 443)), &p, &pool).is_err());
    }

    #[test]
    fn literal_ip_needs_an_allow_range() {
        let pool = FakeIpPool::default();
        let p = policy("[network]\nallow = [\"192.168.1.10:5432\"]");
        assert_eq!(
            decide(sock("192.168.1.10:5432"), &p, &pool),
            Ok(Target::Ip(Ipv4Addr::new(192, 168, 1, 10).into(), 5432))
        );
        assert!(decide(sock("192.168.1.10:22"), &p, &pool).is_err());
        assert!(decide(sock("1.1.1.1:443"), &p, &pool).is_err());
        assert!(decide(sock("1.1.1.1:443"), &Policy::default(), &pool).is_err());
    }

    #[test]
    fn named_destinations() {
        let p = policy("[network]\ndeny = [\"evil.example\"]\nallow = [\"192.168.1.10:5432\"]");
        assert_eq!(decide_named("Example.com.", 443, &p), Ok(Target::Host("example.com".into(), 443)));
        assert!(decide_named("evil.example", 443, &p).is_err());
        // A literal address needs an allow range even when it arrives where a name is expected.
        assert_eq!(decide_named("192.168.1.10", 5432, &p), Ok(Target::Ip(Ipv4Addr::new(192, 168, 1, 10).into(), 5432)));
        assert!(decide_named("192.168.1.10", 22, &p).is_err());
        assert!(decide_named("1.1.1.1", 443, &p).is_err());
        assert!(decide_named("::1", 443, &p).is_err());
        for sneaky in ["2130706433", "0x7f.1", "0x7f000001", "127.1", "1.1.1.1.", "017700000001", "", "."] {
            assert!(decide_named(sneaky, 443, &p).is_err(), "{sneaky}");
        }
    }

    #[test]
    fn ipv6_stand_in_maps_back_and_literals_need_an_allow_range() {
        let mut pool = FakeIpPool::default();
        let ip = pool.assign_v6("example.com");
        let got = decide(SocketAddr::from((ip, 443)), &Policy::default(), &pool);
        assert_eq!(got, Ok(Target::Host("example.com".into(), 443)));

        let p = policy("[network]\nallow = [\"2001:db8::/32\"]");
        assert_eq!(decide(sock("[2001:db8::1]:443"), &p, &pool), Ok(Target::Ip("2001:db8::1".parse().unwrap(), 443)));
        assert!(decide(sock("[2001:4860::1]:443"), &p, &pool).is_err());
        assert!(decide(sock("[2001:db8::1]:443"), &policy("[network]\nallow = [\"0.0.0.0/0\"]"), &pool).is_err());
        assert_eq!(decide_named("[2001:db8::1]", 443, &p), Ok(Target::Ip("2001:db8::1".parse().unwrap(), 443)));
    }

    #[test]
    fn internal_addresses() {
        for ip in ["127.0.0.1", "10.1.2.3", "192.168.0.1", "172.16.0.1", "169.254.169.254", "0.0.0.0", "198.18.0.1"] {
            assert!(is_internal(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["::1", "::", "fe80::1", "fd00::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:8.8.8.8", "2001:2::1"] {
            assert!(is_internal(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "140.82.112.3", "172.32.0.1", "2001:4860:4860::8888", "2606:4700::1"] {
            assert!(!is_internal(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn literal_target_resolves_without_dns() {
        let target = Target::Ip(Ipv4Addr::new(192, 168, 1, 10).into(), 5432);
        let addrs = resolve(&target, &Policy::default()).await.unwrap();
        assert_eq!(addrs, vec![sock("192.168.1.10:5432")]);
    }

    #[tokio::test]
    async fn name_resolving_to_loopback_needs_an_allow_range() {
        let target = Target::Host("localhost".into(), 8080);
        assert!(resolve(&target, &Policy::default()).await.is_err());
        let p = policy("[network]\nallow = [\"127.0.0.1\"]");
        // localhost also resolves to ::1, which no range covers, so only 127.0.0.1 is kept.
        assert_eq!(resolve(&target, &p).await.unwrap(), vec![sock("127.0.0.1:8080")]);
    }

    /// An IPv6 TCP SYN from `src` to `dst`, with a valid checksum.
    fn syn6(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16) -> Vec<u8> {
        let mut tcp = Vec::new();
        tcp.extend(sport.to_be_bytes());
        tcp.extend(dport.to_be_bytes());
        tcp.extend(1000u32.to_be_bytes()); // seq
        tcp.extend(0u32.to_be_bytes()); // ack
        tcp.extend([0x50, 0x02]); // 20-byte header, SYN
        tcp.extend(65535u16.to_be_bytes());
        tcp.extend([0, 0, 0, 0]); // checksum, urgent
        let mut sum: u32 = 0;
        let mut add = |b: &[u8]| b.chunks(2).for_each(|c| sum += u32::from(c[0]) << 8 | u32::from(c[1]));
        add(&src.octets());
        add(&dst.octets());
        add(&(tcp.len() as u32).to_be_bytes());
        add(&[0, 0, 0, 6]);
        add(&tcp);
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        tcp[16..18].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        let mut ip = vec![0x60, 0, 0, 0];
        ip.extend((tcp.len() as u16).to_be_bytes());
        ip.extend([6, 64]);
        ip.extend(src.octets());
        ip.extend(dst.octets());
        ip.extend(tcp);
        ip
    }

    #[tokio::test]
    async fn ipv6_tcp_handshake_is_answered() {
        use futures::{SinkExt, StreamExt};
        let (router_side, client_side) = tokio::io::duplex(1 << 16);
        tokio::spawn(run(router_side, "t".into(), Policy::default(), None));
        let mut wire = Framed::new(client_side, LengthDelimitedCodec::new());
        let (src, dst): (Ipv6Addr, Ipv6Addr) = ("fd00::2".parse().unwrap(), "2001:db8::1".parse().unwrap());
        wire.send(Bytes::from(syn6(src, dst, 40000, 443))).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), wire.next()).await;
        let reply = reply.expect("no reply to an IPv6 SYN").unwrap().unwrap();
        assert_eq!(reply[0] >> 4, 6, "an IPv6 packet");
        assert_eq!(reply[6], 6, "carrying TCP");
        assert_eq!(&reply[8..24], &dst.octets(), "from the address the client called");
        assert_eq!(&reply[24..40], &src.octets());
        assert_eq!(reply[40 + 13] & 0x12, 0x12, "SYN and ACK set");
    }

    #[test]
    fn plain_http_goes_on_to_the_matching_https_port() {
        assert_eq!(upstream_port(false, 80), 443);
        assert_eq!(upstream_port(false, 8443), 8443);
        assert_eq!(upstream_port(false, 8080), 8080);
        assert_eq!(upstream_port(true, 443), 443);
        assert_eq!(upstream_port(true, 80), 80, "TLS keeps the port it came to");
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
