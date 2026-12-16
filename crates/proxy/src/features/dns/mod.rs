//! Name resolution on a socket, for clients whose queries cannot come through the
//! packet flow (ADR 0019): a tailnet's own names are passed to the host's resolver
//! as they are; every other name is answered under the TUN client's rules, with its
//! stand-in addresses, exactly as a query inside the packets would be.

use crate::core::names::matches;
use crate::core::router::Client;
use serde::Deserialize;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_QUERY: usize = 4096;

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where queries are taken.
    pub listen: SocketAddr,
    /// Names (or `*.` patterns) asked of `upstream` instead of being answered here.
    #[serde(default)]
    pub passthrough: Vec<String>,
    /// Tailscale's own resolver on this host, by default.
    #[serde(default = "default_upstream")]
    pub upstream: SocketAddr,
}

fn default_upstream() -> SocketAddr {
    "100.100.100.100:53".parse().unwrap()
}

/// Whether `name` is one the upstream answers: the patterns match as `[network]`'s do.
pub fn passes_through(patterns: &[String], name: &str) -> bool {
    patterns.iter().any(|pattern| matches(pattern, name))
}

/// Serves queries on `socket` until it fails.
pub async fn serve(socket: UdpSocket, client: Arc<Client>, config: Config) -> io::Result<()> {
    let socket = Arc::new(socket);
    let mut buf = vec![0u8; MAX_QUERY];
    loop {
        let (n, src) = socket.recv_from(&mut buf).await?;
        let query = buf[..n].to_vec();
        let Some(name) = question(&query) else { continue };
        let (socket, client, config) = (socket.clone(), client.clone(), config.clone());
        tokio::spawn(async move {
            if passes_through(&config.passthrough, &name) {
                match ask(&config.upstream, &query).await {
                    Ok(reply) => {
                        client.log("dns", src, config.upstream, Some(&name), "pass", "");
                        let _ = socket.send_to(&reply, src).await;
                    }
                    Err(e) => client.log("dns", src, config.upstream, Some(&name), "error", &e.to_string()),
                }
            } else if let Some(answer) = client.answer_dns(&query) {
                let action = if answer.denied { "deny" } else { "allow" };
                client.log("dns", src, config.listen, Some(&answer.name), action, "");
                let _ = socket.send_to(&answer.bytes, src).await;
            }
        });
    }
}

/// The name a query asks about, unless it is not a query.
fn question(packet: &[u8]) -> Option<String> {
    let packet = simple_dns::Packet::parse(packet).ok()?;
    if packet.has_flags(simple_dns::PacketFlag::RESPONSE) {
        return None;
    }
    Some(packet.questions.first()?.qname.to_string())
}

/// Sends the query to the upstream as it is and returns its reply as it is. The socket
/// is connected, so only the upstream's datagrams count as the reply, and a closed
/// port fails at once.
async fn ask(upstream: &SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let any: std::net::IpAddr = if upstream.is_ipv4() { std::net::Ipv4Addr::UNSPECIFIED.into() } else { std::net::Ipv6Addr::UNSPECIFIED.into() };
    let socket = UdpSocket::bind((any, 0)).await?;
    socket.connect(upstream).await?;
    socket.send(query).await?;
    let mut buf = vec![0u8; MAX_QUERY];
    let n = match tokio::time::timeout(UPSTREAM_TIMEOUT, socket.recv(&mut buf)).await {
        Ok(received) => received?,
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "upstream timed out")),
    };
    buf.truncate(n);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::router::{Destinations, DnsAnswer, Target};
    use std::net::Ipv4Addr;

    /// One A query.
    fn ask_for(name: &str) -> Vec<u8> {
        use simple_dns::{CLASS, Name, Packet, Question, TYPE};
        let mut q = Packet::new_query(7);
        q.questions.push(Question::new(Name::new_unchecked(name), TYPE::A.into(), CLASS::IN.into(), false));
        q.build_bytes_vec().unwrap()
    }

    /// The first A record of a reply.
    fn first_a(reply: &[u8]) -> Ipv4Addr {
        let r = simple_dns::Packet::parse(reply).unwrap();
        match &r.answers[0].rdata {
            simple_dns::rdata::RData::A(a) => Ipv4Addr::from(a.address),
            other => panic!("{other:?}"),
        }
    }

    /// A reply to `query` with one A record, whatever was asked.
    fn reply_with(query: &[u8], addr: Ipv4Addr) -> Vec<u8> {
        use simple_dns::rdata::{A, RData};
        use simple_dns::{CLASS, Packet, ResourceRecord};
        let q = Packet::parse(query).unwrap();
        let question = q.questions[0].clone();
        let mut r = Packet::new_reply(q.id());
        r.answers.push(ResourceRecord::new(question.qname.clone(), CLASS::IN, 60, RData::A(A { address: u32::from(addr) })));
        r.questions.push(question);
        r.build_bytes_vec().unwrap()
    }

    /// Rules that hand out 198.18.0.1 for every name and are never asked anything else.
    struct StandIn;

    impl Destinations for StandIn {
        fn target(&self, _: SocketAddr) -> Result<Target, String> {
            Err("not used".into())
        }
        fn named(&self, _: &str, _: u16) -> Result<Target, String> {
            Err("not used".into())
        }
        fn resolved(&self, _: SocketAddr) -> bool {
            false
        }
        fn reads_names(&self, _: SocketAddr) -> bool {
            false
        }
        fn name_in(&self, _: &[u8]) -> Result<Option<String>, &'static str> {
            Err("not read")
        }
        fn answer_dns(&self, query: &[u8]) -> Option<DnsAnswer> {
            let name = question(query)?;
            Some(DnsAnswer { bytes: reply_with(query, Ipv4Addr::new(198, 18, 0, 1)), name, denied: false })
        }
    }

    async fn listening(passthrough: Vec<String>, upstream: SocketAddr) -> SocketAddr {
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listen = listener.local_addr().unwrap();
        let config = Config { listen, passthrough, upstream };
        tokio::spawn(serve(listener, Client::new("tailnet".into(), Box::new(StandIn), Arc::default()), config));
        listen
    }

    #[test]
    fn passthrough_matches_like_network_rules() {
        let p = vec!["*.ts.net".to_string(), "box.lan".to_string()];
        assert!(passes_through(&p, "host.tail1234.ts.net"));
        assert!(passes_through(&p, "Box.LAN."));
        assert!(!passes_through(&p, "ts.net"));
        assert!(!passes_through(&p, "evil-ts.net"));
        assert!(!passes_through(&p, "example.com"));
    }

    #[tokio::test]
    async fn a_query_is_answered_by_the_client_and_a_tailnet_name_goes_upstream() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = upstream.recv_from(&mut buf).await.unwrap();
                upstream.send_to(&reply_with(&buf[..n], Ipv4Addr::new(100, 64, 0, 9)), from).await.unwrap();
            }
        });
        let listen = listening(vec!["*.ts.net".into()], upstream_addr).await;

        let asker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 512];
        asker.send_to(&ask_for("example.com"), listen).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), asker.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(first_a(&buf[..n]), Ipv4Addr::new(198, 18, 0, 1), "the client's stand-in");
        asker.send_to(&ask_for("box.tail1234.ts.net"), listen).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), asker.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(first_a(&buf[..n]), Ipv4Addr::new(100, 64, 0, 9), "the upstream's answer, untouched");
    }

    #[tokio::test]
    async fn garbage_and_responses_are_dropped_without_a_reply() {
        let listen = listening(vec![], "127.0.0.1:9".parse().unwrap()).await;
        let asker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut response = ask_for("example.com");
        response[2] |= 0x80;
        for bad in [b"\x00\x01".to_vec(), response] {
            asker.send_to(&bad, listen).await.unwrap();
        }
        let mut buf = [0u8; 512];
        assert!(tokio::time::timeout(Duration::from_millis(500), asker.recv_from(&mut buf)).await.is_err(), "no reply");
        asker.send_to(&ask_for("example.com"), listen).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(2), asker.recv_from(&mut buf)).await.is_ok(), "still serving");
    }

    /// The socket is connected to the upstream, so a closed port fails at once instead
    /// of waiting out the timeout, and a datagram from anyone else is not taken as the reply.
    #[tokio::test]
    async fn a_dead_upstream_fails_fast() {
        let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let asked = tokio::time::timeout(Duration::from_secs(1), ask(&closed, &ask_for("x.ts.net"))).await;
        assert!(asked.expect("waited for the timeout instead of failing").is_err());
    }

    #[test]
    fn the_upstream_defaults_to_tailscales_resolver() {
        let c: Config = toml::from_str("listen = \"100.64.0.1:53\"").unwrap();
        assert_eq!(c.upstream, "100.100.100.100:53".parse().unwrap());
        assert!(c.passthrough.is_empty());
        assert!(toml::from_str::<Config>("listen = \"100.64.0.1:53\"\nport = 53").is_err());
    }
}
