//! The router: carries one client's packets through a userspace network stack and
//! hands each connection to whoever takes it. It names no feature (ADR 0011): the
//! client's network rules, the services at fixed addresses, and the interceptors of
//! named hosts are plugged in through the traits here.

use futures::{Sink, SinkExt, StreamExt};
use netstack_smoltcp::{StackBuilder, TcpListener, UdpSocket, udp::UdpMsg};
use serde_json::json;
use std::collections::HashMap;
use std::fmt::Display;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::mpsc;
use tokio_util::bytes::Bytes;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

const UDP_IDLE: Duration = Duration::from_secs(60);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PACKET: usize = 65535;
const SNIFF_TIMEOUT: Duration = Duration::from_secs(3);
const SNIFF_LIMIT: usize = 16384;

#[derive(Debug, PartialEq)]
pub enum Target {
    /// A name; the router resolves it itself.
    Host(String, u16),
    /// A literal address that the rules let through.
    Ip(IpAddr, u16),
}

/// What a DNS query got, for the client and for the log.
pub struct DnsAnswer {
    pub bytes: Vec<u8>,
    pub name: String,
    pub denied: bool,
}

/// One client's network rules, with whatever state they keep for that client.
pub trait Destinations: Send + Sync {
    /// Where a packet addressed to `dst` may go, or why not.
    fn target(&self, dst: SocketAddr) -> Result<Target, String>;
    /// The same for a host the traffic itself names, as a name or an address.
    fn named(&self, host: &str, port: u16) -> Result<Target, String>;
    /// Whether an address a name resolved to may be used.
    fn resolved(&self, addr: SocketAddr) -> bool;
    /// Whether a refused connection to `dst` should be read for a host name.
    fn reads_names(&self, dst: SocketAddr) -> bool;
    /// The name the first bytes of a connection carry: Ok(None) until they are enough,
    /// Err when they never will be.
    fn name_in(&self, first: &[u8]) -> Result<Option<String>, &'static str>;
    /// The answer to a DNS query, unless it is not one.
    fn answer_dns(&self, query: &[u8]) -> Option<DnsAnswer>;
}

/// A connection's two directions, boxed so features need not be generic over the stack.
pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}
pub type Stream = Box<dyn Duplex>;
pub type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Serves every connection to one fixed address across the TUN.
pub trait Endpoint: Send + Sync {
    fn addr(&self) -> SocketAddr;
    fn serve(&self, stream: Stream, src: SocketAddr, client: Arc<Client>) -> Task;
}

/// Takes allowed connections to the hosts it covers.
pub trait Interceptor: Send + Sync {
    fn covers(&self, host: &str) -> bool;
    fn serve(&self, stream: Stream, conn: Conn, client: Arc<Client>) -> Task;
}

/// An allowed connection to a named host; `dst` is only for the log.
pub struct Conn {
    pub src: SocketAddr,
    pub dst: String,
    pub host: String,
    pub port: u16,
}

/// A connection being opened through an upstream.
pub type Connecting = Pin<Box<dyn Future<Output = io::Result<tokio::net::TcpStream>> + Send>>;

/// Reaches some hosts through another proxy instead of directly.
pub trait Upstream: Send + Sync {
    fn covers(&self, host: &str) -> bool;
    /// For a host it covers: the upstream's address, for the log, and the connection through it.
    fn route(&self, host: &str, port: u16) -> Option<(String, Connecting)>;
}

/// What every client shares.
#[derive(Default)]
pub struct Plugins {
    pub endpoints: Vec<Arc<dyn Endpoint>>,
    pub interceptors: Vec<Arc<dyn Interceptor>>,
    pub upstream: Option<Arc<dyn Upstream>>,
}

/// One joined client: its name, its rules and the plugins.
pub struct Client {
    name: String,
    destinations: Box<dyn Destinations>,
    plugins: Arc<Plugins>,
}

impl Client {
    pub fn new(name: String, destinations: Box<dyn Destinations>, plugins: Arc<Plugins>) -> Arc<Self> {
        Arc::new(Client { name, destinations, plugins })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn log(&self, proto: &str, src: SocketAddr, dst: impl Display, host: Option<&str>, action: &str, reason: &str) {
        eprintln!("{}", self.entry(proto, src, dst, host, action, reason));
    }

    /// A log line still open for more fields, such as the upstream it went through.
    pub fn entry(&self, proto: &str, src: SocketAddr, dst: impl Display, host: Option<&str>, action: &str, reason: &str) -> serde_json::Value {
        entry(&self.name, proto, src, dst, host, action, reason)
    }

    /// The rules' decision on a host the traffic names.
    pub fn named(&self, host: &str, port: u16) -> Result<Target, String> {
        self.destinations.named(host, port)
    }

    /// The answer to a DNS query under the client's rules, with its stand-in addresses.
    pub fn answer_dns(&self, query: &[u8]) -> Option<DnsAnswer> {
        self.destinations.answer_dns(query)
    }

    /// The addresses to try, in the order the resolver gave them, either family.
    pub async fn resolve(&self, target: &Target) -> io::Result<Vec<SocketAddr>> {
        let (name, port) = match target {
            Target::Ip(ip, port) => return Ok(vec![SocketAddr::new(*ip, *port)]),
            Target::Host(name, port) => (name.as_str(), *port),
        };
        let (mut usable, mut refused) = (Vec::new(), false);
        for addr in tokio::net::lookup_host((name, port)).await? {
            if self.destinations.resolved(addr) {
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

    /// Opens a connection to the target: through the upstream that covers its name, or
    /// directly to the addresses it resolves to. Also returns the upstream, for the log.
    pub async fn connect(&self, target: &Target) -> io::Result<(tokio::net::TcpStream, Option<String>)> {
        if let (Target::Host(name, port), Some(upstream)) = (target, &self.plugins.upstream)
            && let Some((via, connecting)) = upstream.route(name, *port)
        {
            // The upstream resolves the name, so the internal-address check does not apply:
            // whoever listed the name trusts where it leads (ADR 0018).
            return Ok((connecting.await?, Some(via)));
        }
        let addrs = self.resolve(target).await?;
        // Tries each address in turn until one connects.
        Ok((tokio::net::TcpStream::connect(&addrs[..]).await?, None))
    }

    /// Connects to the target and passes the bytes both ways, untouched.
    pub async fn relay(self: Arc<Self>, mut stream: Stream, src: SocketAddr, dst: String, target: Target) {
        let host = host_of(&target);
        // Without a limit, an unreachable host holds the client open and never shows up in the log.
        let upstream = match tokio::time::timeout(CONNECT_TIMEOUT, self.connect(&target)).await {
            Ok(result) => result,
            Err(_) => Err(io::Error::other("upstream connect timed out")),
        };
        match upstream {
            Ok((mut upstream, via)) => {
                let mut entry = self.entry("tcp", src, &dst, host, "allow", "");
                if let Some(via) = via {
                    entry["via"] = via.into();
                }
                eprintln!("{entry}");
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            }
            Err(e) => self.log("tcp", src, &dst, host, "error", &e.to_string()),
        }
    }

    /// Carries an allowed connection: through the interceptor covering its host, if any.
    async fn forward(self: Arc<Self>, stream: Stream, src: SocketAddr, dst: String, target: Target) {
        if let Target::Host(host, port) = &target
            && let Some(interceptor) = self.plugins.interceptors.iter().find(|i| i.covers(host)).cloned()
        {
            let conn = Conn { src, dst, host: host.clone(), port: *port };
            return interceptor.serve(stream, conn, self).await;
        }
        self.relay(stream, src, dst, target).await
    }
}

pub fn log_line(client: &str, proto: &str, src: SocketAddr, dst: impl Display, host: Option<&str>, action: &str, reason: &str) -> String {
    entry(client, proto, src, dst, host, action, reason).to_string()
}

fn entry(client: &str, proto: &str, src: SocketAddr, dst: impl Display, host: Option<&str>, action: &str, reason: &str) -> serde_json::Value {
    let mut line = json!({
        "client": client, "proto": proto, "src": src.to_string(), "dst": dst.to_string(), "action": action,
    });
    if let Some(host) = host {
        line["host"] = host.into();
    }
    if !reason.is_empty() {
        line["reason"] = reason.into();
    }
    line
}

/// For tests: an upstream that takes every host to one address, noting what it was asked for.
#[cfg(test)]
pub struct FixedUpstream(pub SocketAddr, pub std::sync::Mutex<Vec<String>>);

#[cfg(test)]
impl Upstream for FixedUpstream {
    fn covers(&self, _: &str) -> bool {
        true
    }
    fn route(&self, host: &str, port: u16) -> Option<(String, Connecting)> {
        self.1.lock().unwrap().push(format!("{host}:{port}"));
        let addr = self.0;
        Some(("upstream".into(), Box::pin(async move { tokio::net::TcpStream::connect(addr).await })))
    }
}

fn host_of(target: &Target) -> Option<&str> {
    match target {
        Target::Host(name, _) => Some(name),
        Target::Ip(..) => None,
    }
}

/// Routes one client's traffic. `io` carries IP packets, each prefixed with its
/// length as 4 bytes big-endian. Returns when the client side closes.
pub async fn run<T>(io: T, client: Arc<Client>) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Send + 'static,
{
    let codec = LengthDelimitedCodec::builder().max_frame_length(MAX_PACKET).new_codec();
    let (io_sink, io_stream) = Framed::new(io, codec).split();
    let from_client = io_stream.map(|packet| packet.map(|bytes| bytes.to_vec()));
    let to_client = io_sink.with(|packet: Vec<u8>| futures::future::ready(Ok::<_, io::Error>(Bytes::from(packet))));
    run_packets(from_client, to_client, client).await
}

/// Routes one client's traffic, given as IP packets from wherever they come (the
/// carrier's connection, a TUN). Returns when `from_client` ends or either side fails.
pub async fn run_packets<I, O>(mut from_client: I, mut to_client: O, client: Arc<Client>) -> io::Result<()>
where
    I: futures::Stream<Item = io::Result<Vec<u8>>> + Unpin + Send + 'static,
    O: Sink<Vec<u8>, Error = io::Error> + Unpin + Send + 'static,
{
    let (stack, runner, udp, tcp) = StackBuilder::default().enable_tcp(true).enable_udp(true).enable_icmp(false).build()?;
    if let Some(runner) = runner {
        tokio::spawn(runner);
    }
    tokio::spawn(serve_tcp(tcp.expect("tcp enabled"), client.clone()));
    tokio::spawn(serve_udp(udp.expect("udp enabled"), client));

    let (mut stack_sink, mut stack_stream) = stack.split();
    let outbound = async {
        while let Some(packet) = stack_stream.next().await {
            to_client.send(packet?).await?;
        }
        Ok::<_, io::Error>(())
    };
    let inbound = async {
        while let Some(packet) = from_client.next().await {
            stack_sink.send(packet?).await?;
        }
        Ok::<_, io::Error>(())
    };
    tokio::select! {
        result = outbound => result,
        result = inbound => result,
    }
}

async fn serve_tcp(mut listener: TcpListener, client: Arc<Client>) {
    while let Some((stream, src, dst)) = listener.next().await {
        let client = client.clone();
        tokio::spawn(async move {
            let stream: Stream = Box::new(stream);
            if let Some(endpoint) = client.plugins.endpoints.iter().find(|e| e.addr() == dst).cloned() {
                return endpoint.serve(stream, src, client).await;
            }
            match client.destinations.target(dst) {
                Ok(target) => client.forward(stream, src, dst.to_string(), target).await,
                Err(_) if client.destinations.reads_names(dst) => by_name_in_traffic(client, stream, src, dst).await,
                // Dropping the stream closes it, so the client fails fast instead of timing out.
                Err(reason) => client.log("tcp", src, dst, None, "deny", &reason),
            }
        });
    }
}

/// Works out which host a connection is meant for from its first bytes, then
/// treats it exactly like a connection that named that host. The address the
/// client chose is not used again: the router resolves the name itself.
async fn by_name_in_traffic(client: Arc<Client>, mut stream: Stream, src: SocketAddr, dst: SocketAddr) {
    let mut seen = Vec::new();
    let read = async {
        loop {
            match client.destinations.name_in(&seen) {
                Ok(Some(name)) => return Ok(name),
                Err(reason) => return Err(reason),
                Ok(None) if seen.len() >= SNIFF_LIMIT => return Err("no host name in the first bytes"),
                Ok(None) => {}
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
        Ok(Err(reason)) => return client.log("tcp", src, dst, None, "deny", reason),
        Err(_) => return client.log("tcp", src, dst, None, "deny", "sent nothing to read a host name from"),
    };
    match client.named(&name, dst.port()) {
        Ok(target) => {
            // Hand the bytes already read back in front of the rest of the stream.
            let (rest, write) = tokio::io::split(stream);
            let replayed: Stream = Box::new(tokio::io::join(std::io::Cursor::new(seen).chain(rest), write));
            client.forward(replayed, src, dst.to_string(), target).await
        }
        Err(reason) => client.log("tcp", src, dst, Some(&name), "deny", &reason),
    }
}

async fn serve_udp(socket: UdpSocket, client: Arc<Client>) {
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
            if let Some(answer) = client.destinations.answer_dns(&data) {
                let action = if answer.denied { "deny" } else { "allow" };
                client.log("dns", src, dst, Some(&answer.name), action, "");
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
        let target = match client.destinations.target(dst) {
            Ok(target) => target,
            Err(reason) => {
                client.log("udp", src, dst, None, "deny", &reason);
                continue;
            }
        };
        flows.retain(|_, flow| !flow.is_closed());
        let (flow_tx, flow_rx) = mpsc::channel(64);
        let _ = flow_tx.try_send(data);
        flows.insert((src, dst), flow_tx);
        tokio::spawn(udp_flow(target, src, dst, flow_rx, reply_tx.clone(), client.clone()));
    }
}

/// Relays one (client address, destination) pair until it has been quiet for UDP_IDLE.
async fn udp_flow(
    target: Target,
    src: SocketAddr,
    dst: SocketAddr,
    mut from_client: mpsc::Receiver<Vec<u8>>,
    to_client: mpsc::Sender<UdpMsg>,
    client: Arc<Client>,
) {
    let host = host_of(&target);
    let upstream = async {
        if let (Some(name), Some(upstream)) = (host, &client.plugins.upstream)
            && upstream.covers(name)
        {
            // An upstream carries TCP only (ADR 0018); going direct would bypass it.
            return Err(io::Error::other("UDP is not carried to a host behind an upstream"));
        }
        // shortcut: UDP uses the first address only, try the others if a client meets a dead one
        let addr = client.resolve(&target).await?[0];
        let any: IpAddr = if addr.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        let socket = tokio::net::UdpSocket::bind((any, 0)).await?;
        socket.connect(addr).await?;
        Ok::<_, io::Error>(socket)
    };
    let socket = match upstream.await {
        Ok(socket) => socket,
        Err(e) => return client.log("udp", src, dst, host, "error", &e.to_string()),
    };
    client.log("udp", src, dst, host, "allow", "");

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

    /// Rules that let everything through, for testing the router alone.
    struct Open;

    impl Destinations for Open {
        fn target(&self, dst: SocketAddr) -> Result<Target, String> {
            Ok(Target::Ip(dst.ip(), dst.port()))
        }
        fn named(&self, host: &str, port: u16) -> Result<Target, String> {
            Ok(Target::Host(host.to_string(), port))
        }
        fn resolved(&self, addr: SocketAddr) -> bool {
            !addr.ip().is_loopback()
        }
        fn reads_names(&self, _: SocketAddr) -> bool {
            false
        }
        fn name_in(&self, _: &[u8]) -> Result<Option<String>, &'static str> {
            Err("not read")
        }
        fn answer_dns(&self, _: &[u8]) -> Option<DnsAnswer> {
            None
        }
    }

    fn sock(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn open_client() -> Arc<Client> {
        Client::new("t".into(), Box::new(Open), Arc::default())
    }

    #[tokio::test]
    async fn literal_target_resolves_without_dns() {
        let target = Target::Ip(Ipv4Addr::new(192, 168, 1, 10).into(), 5432);
        assert_eq!(open_client().resolve(&target).await.unwrap(), vec![sock("192.168.1.10:5432")]);
    }

    #[tokio::test]
    async fn names_an_upstream_covers_go_through_it_and_addresses_do_not() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = Arc::new(FixedUpstream(listener.local_addr().unwrap(), Default::default()));
        let plugins = Plugins { upstream: Some(upstream.clone()), ..Default::default() };
        let client = Client::new("t".into(), Box::new(Open), Arc::new(plugins));
        let (_, via) = client.connect(&Target::Host("db.internal.example".into(), 5432)).await.unwrap();
        assert_eq!(via.as_deref(), Some("upstream"));
        assert_eq!(*upstream.1.lock().unwrap(), ["db.internal.example:5432"], "the name, unresolved");
        let (_, via) = client.connect(&Target::Ip(Ipv4Addr::LOCALHOST.into(), listener.local_addr().unwrap().port())).await.unwrap();
        assert_eq!(via, None, "a literal address is never routed by name");
    }

    /// Like Open, but loopback addresses are usable too.
    struct Trusting;

    impl Destinations for Trusting {
        fn target(&self, dst: SocketAddr) -> Result<Target, String> {
            Open.target(dst)
        }
        fn named(&self, host: &str, port: u16) -> Result<Target, String> {
            Open.named(host, port)
        }
        fn resolved(&self, _: SocketAddr) -> bool {
            true
        }
        fn reads_names(&self, dst: SocketAddr) -> bool {
            Open.reads_names(dst)
        }
        fn name_in(&self, first: &[u8]) -> Result<Option<String>, &'static str> {
            Open.name_in(first)
        }
        fn answer_dns(&self, query: &[u8]) -> Option<DnsAnswer> {
            Open.answer_dns(query)
        }
    }

    /// Going direct would bypass the upstream, so the flow gives up at once instead of
    /// opening a socket and waiting for packets.
    #[tokio::test]
    async fn udp_to_a_host_behind_an_upstream_is_refused() {
        let upstream = Arc::new(FixedUpstream(sock("127.0.0.1:9"), Default::default()));
        let plugins = Plugins { upstream: Some(upstream), ..Default::default() };
        let client = Client::new("t".into(), Box::new(Trusting), Arc::new(plugins));
        let (_to_flow, from_client) = mpsc::channel(1);
        let (to_client, _) = mpsc::channel(1);
        let flow = udp_flow(Target::Host("localhost".into(), 123), sock("10.0.0.2:5000"), sock("198.18.0.1:123"), from_client, to_client, client);
        tokio::time::timeout(Duration::from_secs(2), flow).await.expect("refused without waiting");
    }

    #[tokio::test]
    async fn resolved_addresses_the_rules_refuse_are_dropped() {
        let target = Target::Host("localhost".into(), 8080);
        assert!(open_client().resolve(&target).await.is_err(), "localhost only has loopback addresses");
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
        let (router_side, client_side) = tokio::io::duplex(1 << 16);
        tokio::spawn(run(router_side, open_client()));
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

    #[tokio::test]
    async fn packets_go_through_without_a_byte_stream() {
        let (mut to_router, from_client) = futures::channel::mpsc::channel::<io::Result<Vec<u8>>>(8);
        let (to_client, mut from_router) = futures::channel::mpsc::channel::<Vec<u8>>(8);
        let to_client = to_client.sink_map_err(|e| io::Error::other(e.to_string()));
        tokio::spawn(run_packets(from_client, to_client, open_client()));
        let (src, dst): (Ipv6Addr, Ipv6Addr) = ("fd00::2".parse().unwrap(), "2001:db8::1".parse().unwrap());
        to_router.send(Ok(syn6(src, dst, 40000, 443))).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), from_router.next()).await.expect("no reply").unwrap();
        assert_eq!(reply[40 + 13] & 0x12, 0x12, "SYN and ACK set");
    }

    #[test]
    fn a_client_answers_dns_through_its_destinations() {
        assert!(open_client().answer_dns(b"\x00\x01").is_none(), "Open answers nothing");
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
