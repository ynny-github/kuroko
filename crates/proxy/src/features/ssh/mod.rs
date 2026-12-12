//! SSH (ADR 0009): an agent that lends signatures for the client's own key, and
//! connections by name, which ssh asks for through `kuroko-client ssh-connect`.
//! Both are served at fixed addresses across the client's TUN.

pub mod agent;

use crate::core::router::{CONNECT_TIMEOUT, Client, Endpoint, Stream, Task};
use crate::core::secret::SecretSource;
use kuroko_shared::join::{HELLO_LIMIT, read_frame, write_frame};
use kuroko_shared::ssh;
use serde::Deserialize;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

/// A private key the proxy signs SSH logins with for the client. Where it can log
/// in is wherever it is registered, so it should be the client's own key.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct KeyConfig {
    pub key: SecretSource,
}

/// The agent, with every key loaded at startup.
pub struct Agent {
    keys: Arc<Vec<agent::Key>>,
}

impl Agent {
    pub fn new(keys: &[KeyConfig]) -> Result<Agent, String> {
        Ok(Agent { keys: Arc::new(agent::load(keys)?) })
    }
}

impl Endpoint for Agent {
    fn addr(&self) -> SocketAddr {
        ssh::AGENT_ADDR
    }

    fn serve(&self, stream: Stream, src: SocketAddr, client: Arc<Client>) -> Task {
        let keys = self.keys.clone();
        Box::pin(async move {
            let report = |action: &str, reason: &str| client.log("ssh-agent", src, ssh::AGENT_ADDR, None, action, reason);
            agent::serve(stream, &keys, report).await
        })
    }
}

/// ssh asking for a host by name. SSH carries no host name of its own, so this is
/// how the network rules get a name to judge it by.
pub struct Connect;

impl Endpoint for Connect {
    fn addr(&self) -> SocketAddr {
        ssh::CONNECT_ADDR
    }

    fn serve(&self, stream: Stream, src: SocketAddr, client: Arc<Client>) -> Task {
        Box::pin(connect(stream, src, client))
    }
}

async fn connect(mut stream: Stream, src: SocketAddr, client: Arc<Client>) {
    let read = tokio::time::timeout(CONNECT_TIMEOUT, read_frame(&mut stream, HELLO_LIMIT));
    let Ok(request) = read.await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())) else {
        return;
    };
    let request = String::from_utf8_lossy(&request).into_owned();
    let decided = match ssh::parse_request(&request) {
        None => Err("bad request".to_string()),
        Some((host, port)) => client.named(host, port).map(|target| (format!("{host}:{port}"), target)),
    };
    match decided {
        Ok((dst, target)) => {
            if write_frame(&mut stream, ssh::answer(Ok(())).as_bytes()).await.is_ok() {
                // Relayed untouched: an interceptor for the same name must not take SSH for HTTP.
                client.relay(stream, src, dst, target).await;
            }
        }
        Err(reason) => {
            client.log("ssh", src, ssh::CONNECT_ADDR, Some(&request), "deny", &reason);
            let _ = write_frame(&mut stream, ssh::answer(Err(&reason)).as_bytes()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::router::{Destinations, DnsAnswer, Plugins, Target};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Rules that allow one name and refuse everything else.
    struct Only(String);

    impl Destinations for Only {
        fn target(&self, _: SocketAddr) -> Result<Target, String> {
            Err("no".into())
        }
        fn named(&self, host: &str, port: u16) -> Result<Target, String> {
            match host == self.0 {
                true => Ok(Target::Ip("127.0.0.1".parse().unwrap(), port)),
                false => Err("default deny".into()),
            }
        }
        fn resolved(&self, _: SocketAddr) -> bool {
            true
        }
        fn reads_names(&self, _: SocketAddr) -> bool {
            false
        }
        fn name_in(&self, _: &[u8]) -> Result<Option<String>, &'static str> {
            Err("no")
        }
        fn answer_dns(&self, _: &[u8]) -> Option<DnsAnswer> {
            None
        }
    }

    /// ssh-connect to a name an upstream covers goes through the upstream, by name.
    #[tokio::test]
    async fn ssh_connect_goes_through_an_upstream() {
        use crate::core::router::FixedUpstream;
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = Arc::new(FixedUpstream(server.local_addr().unwrap(), Default::default()));
        tokio::spawn(async move {
            let (mut conn, _) = server.accept().await.unwrap();
            conn.write_all(b"SSH-2.0").await.unwrap();
        });
        let plugins = Plugins { upstream: Some(upstream.clone()), ..Default::default() };
        let client = Client::new("c".into(), Box::new(ByName), Arc::new(plugins));
        let (mut ssh_side, proxy_side) = tokio::io::duplex(1024);
        tokio::spawn(Connect.serve(Box::new(proxy_side), "10.0.0.1:1".parse().unwrap(), client));
        write_frame(&mut ssh_side, ssh::request("git.internal.example", 22).as_bytes()).await.unwrap();
        assert_eq!(read_frame(&mut ssh_side, HELLO_LIMIT).await.unwrap(), b"ok");
        let mut banner = [0u8; 7];
        ssh_side.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0");
        assert_eq!(*upstream.1.lock().unwrap(), ["git.internal.example:22"]);
    }

    /// Rules that allow every name, as a name.
    struct ByName;

    impl Destinations for ByName {
        fn target(&self, _: SocketAddr) -> Result<Target, String> {
            Err("no".into())
        }
        fn named(&self, host: &str, port: u16) -> Result<Target, String> {
            Ok(Target::Host(host.to_string(), port))
        }
        fn resolved(&self, _: SocketAddr) -> bool {
            true
        }
        fn reads_names(&self, _: SocketAddr) -> bool {
            false
        }
        fn name_in(&self, _: &[u8]) -> Result<Option<String>, &'static str> {
            Err("no")
        }
        fn answer_dns(&self, _: &[u8]) -> Option<DnsAnswer> {
            None
        }
    }

    /// An allowed name is reached and the bytes pass untouched; a refused one is answered with why.
    #[tokio::test]
    async fn named_connections_reach_allowed_names_only() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut conn, _) = server.accept().await.unwrap();
            let mut buf = [0u8; 8];
            let n = conn.read(&mut buf).await.unwrap();
            conn.write_all(&buf[..n]).await.unwrap();
        });
        let client = Client::new("c".into(), Box::new(Only("git.example".into())), Arc::new(Plugins::default()));
        let src: SocketAddr = "10.0.0.1:1".parse().unwrap();

        let (mut ssh_side, proxy_side) = tokio::io::duplex(1024);
        tokio::spawn(Connect.serve(Box::new(proxy_side), src, client.clone()));
        write_frame(&mut ssh_side, ssh::request("git.example", port).as_bytes()).await.unwrap();
        assert_eq!(read_frame(&mut ssh_side, HELLO_LIMIT).await.unwrap(), b"ok");
        ssh_side.write_all(b"SSH-2.0").await.unwrap();
        let mut echoed = [0u8; 7];
        ssh_side.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"SSH-2.0");

        let (mut ssh_side, proxy_side) = tokio::io::duplex(1024);
        tokio::spawn(Connect.serve(Box::new(proxy_side), src, client));
        write_frame(&mut ssh_side, ssh::request("evil.example", 22).as_bytes()).await.unwrap();
        let answer = read_frame(&mut ssh_side, HELLO_LIMIT).await.unwrap();
        assert_eq!(ssh::parse_answer(&String::from_utf8_lossy(&answer)), Err("default deny"));
    }
}
