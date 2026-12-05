//! Lets ordinary tools such as curl talk through the router, for trying it by hand.
//! Not part of the router: it plays the client environment. A SOCKS5 listener turns
//! each connection into IP packets with a small client-side TCP/IP stack and feeds
//! them to `kuroko::router::run`, the same way a VM or TUN device would.
//!
//!   cargo run --example socks -- config.toml [client]
//!   curl -x socks5h://127.0.0.1:1080 http://example.com/

use futures::{SinkExt, StreamExt};
use kuroko::policy::Config;
use netstack_smoltcp::smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use netstack_smoltcp::smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use netstack_smoltcp::smoltcp::socket::{tcp, udp};
use netstack_smoltcp::smoltcp::time::Instant;
use netstack_smoltcp::smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use simple_dns::rdata::RData;
use simple_dns::{CLASS, Name, Packet, Question, TYPE};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_util::bytes::Bytes;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

#[derive(Default)]
struct Queue {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push(packet);
        result
    }
}
impl Device for Queue {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((Rx(packet), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

struct Pipe {
    to_stack: mpsc::UnboundedSender<Vec<u8>>,
    from_stack: mpsc::UnboundedReceiver<Vec<u8>>,
}
enum Cmd {
    Resolve(String, oneshot::Sender<Ipv4Addr>),
    Connect(Ipv4Addr, u16, oneshot::Sender<Pipe>),
}
struct Conn {
    from_app: mpsc::UnboundedReceiver<Vec<u8>>,
    to_app: Option<mpsc::UnboundedSender<Vec<u8>>>,
    out: Vec<u8>,
    app_closed: bool,
}

/// Owns the client-side stack and moves packets between it and the router.
async fn drive(router: DuplexStream, mut cmds: mpsc::Receiver<Cmd>) {
    let mut wire = Framed::new(router, LengthDelimitedCodec::new());
    let mut dev = Queue::default();
    let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut dev, Instant::now());
    iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(IpAddress::Ipv4(CLIENT_IP), 24)).unwrap());
    iface.routes_mut().add_default_ipv4_route(GATEWAY).unwrap();

    let mut sockets = SocketSet::new(vec![]);
    let udp_buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 8192]);
    let mut dns_socket = udp::Socket::new(udp_buffer(), udp_buffer());
    dns_socket.bind(5353).unwrap();
    let dns = sockets.add(dns_socket);
    let mut resolving: HashMap<u16, oneshot::Sender<Ipv4Addr>> = HashMap::new();
    let mut conns: HashMap<SocketHandle, Conn> = HashMap::new();
    let (mut next_id, mut next_port) = (1u16, 40000u16);

    loop {
        iface.poll(Instant::now(), &mut dev, &mut sockets);

        let socket = sockets.get_mut::<udp::Socket>(dns);
        while let Ok((data, _)) = socket.recv() {
            let Ok(reply) = Packet::parse(data) else { continue };
            let Some(waiter) = resolving.remove(&reply.id()) else { continue };
            // No A record (NXDOMAIN included) drops the waiter, which the SOCKS side sees as failure.
            if let Some(RData::A(a)) = reply.answers.first().map(|r| &r.rdata) {
                let _ = waiter.send(Ipv4Addr::from(a.address));
            }
        }

        let mut finished = vec![];
        for (handle, conn) in conns.iter_mut() {
            let socket = sockets.get_mut::<tcp::Socket>(*handle);
            while socket.can_recv() {
                let data = socket.recv(|buf| (buf.len(), buf.to_vec())).unwrap();
                if let Some(to_app) = &conn.to_app {
                    let _ = to_app.send(data);
                }
            }
            let connecting = matches!(socket.state(), tcp::State::SynSent | tcp::State::SynReceived);
            if !socket.may_recv() && !connecting {
                conn.to_app = None; // the far side finished: signal end of stream to the app
            }
            if conn.out.is_empty() && !conn.app_closed {
                match conn.from_app.try_recv() {
                    Ok(data) => conn.out = data,
                    Err(mpsc::error::TryRecvError::Empty) => {}
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        conn.app_closed = true;
                        socket.close();
                    }
                }
            }
            if !conn.out.is_empty() && socket.can_send() {
                let sent = socket.send_slice(&conn.out).unwrap_or(0);
                conn.out.drain(..sent);
            }
            if (conn.to_app.is_none() && conn.app_closed) || !socket.is_open() {
                finished.push(*handle);
            }
        }
        iface.poll(Instant::now(), &mut dev, &mut sockets);
        for handle in finished {
            conns.remove(&handle);
            sockets.remove(handle);
        }

        for packet in dev.tx.drain(..) {
            if wire.send(Bytes::from(packet)).await.is_err() {
                return;
            }
        }
        tokio::select! {
            packet = wire.next() => match packet {
                Some(Ok(packet)) => dev.rx.push_back(packet.to_vec()),
                _ => return,
            },
            cmd = cmds.recv() => match cmd {
                Some(Cmd::Resolve(name, waiter)) => {
                    let mut query = Packet::new_query(next_id);
                    let Ok(qname) = Name::new(&name) else { continue };
                    query.questions.push(Question::new(qname, TYPE::A.into(), CLASS::IN.into(), false));
                    let bytes = query.build_bytes_vec().unwrap();
                    let _ = sockets.get_mut::<udp::Socket>(dns).send_slice(&bytes, (IpAddress::Ipv4(GATEWAY), 53));
                    resolving.insert(next_id, waiter);
                    next_id = next_id.wrapping_add(1);
                }
                Some(Cmd::Connect(ip, port, waiter)) => {
                    let buffer = || tcp::SocketBuffer::new(vec![0; 65536]);
                    let mut socket = tcp::Socket::new(buffer(), buffer());
                    if socket.connect(iface.context(), (IpAddress::Ipv4(ip), port), next_port).is_err() {
                        continue;
                    }
                    next_port = if next_port == u16::MAX { 40000 } else { next_port + 1 };
                    let (to_stack, from_app) = mpsc::unbounded_channel();
                    let (to_app, from_stack) = mpsc::unbounded_channel();
                    conns.insert(sockets.add(socket), Conn { from_app, to_app: Some(to_app), out: vec![], app_closed: false });
                    let _ = waiter.send(Pipe { to_stack, from_stack });
                }
                None => return,
            },
            // Coarse timer instead of wake-ups: fine for a hand-testing tool.
            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
    }
}

/// Minimal SOCKS5: no authentication, CONNECT only, IPv4 or domain name targets.
async fn socks(mut app: TcpStream, cmds: mpsc::Sender<Cmd>) -> io::Result<()> {
    let refused = || io::Error::other("refused");
    let mut buf = [0u8; 256];
    app.read_exact(&mut buf[..2]).await?;
    let methods = buf[1] as usize;
    app.read_exact(&mut buf[..methods]).await?;
    app.write_all(&[5, 0]).await?;

    app.read_exact(&mut buf[..4]).await?;
    let ip = match buf[3] {
        1 => {
            app.read_exact(&mut buf[..4]).await?;
            Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3])
        }
        3 => {
            app.read_exact(&mut buf[..1]).await?;
            let len = buf[0] as usize;
            app.read_exact(&mut buf[..len]).await?;
            let name = String::from_utf8_lossy(&buf[..len]).into_owned();
            let (waiter, answer) = oneshot::channel();
            cmds.send(Cmd::Resolve(name, waiter)).await.map_err(|_| refused())?;
            match tokio::time::timeout(Duration::from_secs(5), answer).await {
                Ok(Ok(ip)) => ip,
                _ => {
                    app.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await?; // host unreachable
                    return Ok(());
                }
            }
        }
        _ => {
            app.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?; // address type not supported
            return Ok(());
        }
    };
    app.read_exact(&mut buf[..2]).await?;
    let port = u16::from_be_bytes([buf[0], buf[1]]);

    let (waiter, pipe) = oneshot::channel();
    cmds.send(Cmd::Connect(ip, port, waiter)).await.map_err(|_| refused())?;
    let Pipe { to_stack, mut from_stack } = pipe.await.map_err(|_| refused())?;
    app.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;

    let (mut reader, mut writer) = app.into_split();
    let upload = async move {
        let mut chunk = vec![0; 16384];
        while let Ok(n) = reader.read(&mut chunk).await {
            if n == 0 || to_stack.send(chunk[..n].to_vec()).is_err() {
                break;
            }
        }
    };
    let download = async move {
        while let Some(data) = from_stack.recv().await {
            if writer.write_all(&data).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    };
    tokio::join!(upload, download);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let path = args.next().ok_or("usage: socks <config.toml> [client]")?;
    let client = args.next().unwrap_or_else(|| "default".into());
    let mut config: Config = toml::from_str(&std::fs::read_to_string(&path)?)?;
    let policy = config.client.remove(&client).ok_or("no such client in the config")?;

    let (router_side, client_side) = tokio::io::duplex(1 << 20);
    tokio::spawn(kuroko::router::run(router_side, client, policy, None));
    let (cmd_tx, cmd_rx) = mpsc::channel(64);
    tokio::spawn(drive(client_side, cmd_rx));

    let listener = TcpListener::bind("127.0.0.1:1080").await?;
    eprintln!("socks5h://127.0.0.1:1080");
    loop {
        let (app, _) = listener.accept().await?;
        let cmds = cmd_tx.clone();
        tokio::spawn(async move {
            let _ = socks(app, cmds).await;
        });
    }
}
