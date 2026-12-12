//! Hosts reached through an upstream SOCKS5 proxy instead of directly (ADR 0018), for
//! names only a jump host can resolve and reach. The upstream gets the name as is.
//! Whether a host may be reached at all is still `[network]`'s to decide.

use crate::core::names::{matches, normalize};
use crate::core::router::{Connecting, Upstream};
use serde::Deserialize;
use std::io;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// One `[[upstream]]` section.
#[derive(Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Names, or `*.` wildcards covering subdomains.
    pub hosts: Vec<String>,
    /// A SOCKS5 proxy without authentication, as an IP and port (`ssh -D` makes one).
    pub socks5: SocketAddr,
}

pub struct Upstreams(Vec<(String, SocketAddr)>);

impl Upstreams {
    pub fn new(configs: &[Config]) -> Result<Upstreams, String> {
        let mut hosts: Vec<(String, SocketAddr)> = Vec::new();
        for config in configs {
            for host in &config.hosts {
                let name = host.strip_prefix("*.").unwrap_or(host);
                let bad = |c: char| c.is_whitespace() || matches!(c, ':' | '/' | '*' | '[' | ']');
                if name.is_empty() || name.contains(bad) {
                    return Err(format!("upstream: {host:?} is not a name or a *. wildcard"));
                }
                if hosts.iter().any(|(listed, _)| normalize(listed) == normalize(host)) {
                    return Err(format!("upstream: {host} is listed twice"));
                }
                hosts.push((host.clone(), config.socks5));
            }
        }
        Ok(Upstreams(hosts))
    }

    /// The upstream for `host`: the most specific entry wins, as in `[network]` (ADR 0010).
    fn find(&self, host: &str) -> Option<SocketAddr> {
        let rank = |pattern: &str| (!pattern.starts_with("*."), pattern.len());
        self.0.iter().filter(|(pattern, _)| matches(pattern, host)).max_by_key(|(pattern, _)| rank(pattern)).map(|(_, socks5)| *socks5)
    }
}

impl Upstream for Upstreams {
    fn covers(&self, host: &str) -> bool {
        self.find(host).is_some()
    }

    fn route(&self, host: &str, port: u16) -> Option<(String, Connecting)> {
        let socks5 = self.find(host)?;
        Some((socks5.to_string(), Box::pin(connect(socks5, normalize(host), port))))
    }
}

/// SOCKS5 CONNECT without authentication (RFC 1928), handing over the name for the upstream to resolve.
async fn connect(socks5: SocketAddr, host: String, port: u16) -> io::Result<TcpStream> {
    let failed = |what: String| io::Error::other(format!("upstream {socks5}: {what}"));
    let len = u8::try_from(host.len()).map_err(|_| failed("name too long".into()))?;
    let mut tcp = TcpStream::connect(socks5).await.map_err(|e| failed(e.to_string()))?;
    tcp.write_all(&[5, 1, 0]).await?;
    let mut chosen = [0u8; 2];
    tcp.read_exact(&mut chosen).await?;
    if chosen != [5, 0] {
        return Err(failed("does not accept connections without authentication".into()));
    }
    let mut request = vec![5, 1, 0, 3, len];
    request.extend(host.as_bytes());
    request.extend(port.to_be_bytes());
    tcp.write_all(&request).await?;
    let mut reply = [0u8; 4];
    tcp.read_exact(&mut reply).await?;
    if reply[0] != 5 {
        return Err(failed("not a SOCKS5 reply".into()));
    }
    if reply[1] != 0 {
        return Err(failed(format!("could not connect to {host}:{port} (SOCKS5 reply {})", reply[1])));
    }
    // The reply ends with the address the upstream connected from, which is of no use here.
    let address = match reply[3] {
        1 => 4,
        4 => 16,
        3 => tcp.read_u8().await? as usize,
        _ => return Err(failed("not a SOCKS5 reply".into())),
    };
    let mut rest = vec![0u8; address + 2];
    tcp.read_exact(&mut rest).await?;
    Ok(tcp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    fn upstreams(sections: &[(&[&str], &str)]) -> Result<Upstreams, String> {
        let configs: Vec<Config> = sections
            .iter()
            .map(|(hosts, socks5)| Config { hosts: hosts.iter().map(|h| h.to_string()).collect(), socks5: socks5.parse().unwrap() })
            .collect();
        Upstreams::new(&configs)
    }

    #[test]
    fn the_most_specific_entry_wins() {
        let u = upstreams(&[(&["*.example.com"], "127.0.0.1:1"), (&["*.internal.example.com", "grafana.example.com"], "127.0.0.1:2")]).unwrap();
        assert_eq!(u.find("wiki.example.com"), Some("127.0.0.1:1".parse().unwrap()));
        assert_eq!(u.find("db.internal.example.com"), Some("127.0.0.1:2".parse().unwrap()), "a longer wildcard wins");
        assert_eq!(u.find("Grafana.Example.com."), Some("127.0.0.1:2".parse().unwrap()), "an exact name wins");
        assert_eq!(u.find("example.com"), None, "*. covers subdomains only");
        assert_eq!(u.find("github.com"), None);
    }

    #[test]
    fn hosts_must_be_names_listed_once() {
        for bad in ["", "*.", "10.0.0.0/8", "a.example:22", "*.*.example", "a b"] {
            assert!(upstreams(&[(&[bad], "127.0.0.1:1")]).is_err(), "{bad:?}");
        }
        assert!(upstreams(&[(&["a.example"], "127.0.0.1:1"), (&["A.example."], "127.0.0.1:2")]).is_err());
    }

    /// A SOCKS5 server that records the name it is asked for and connects to `target` instead.
    async fn socks5(target: SocketAddr) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (addr, asked) = (listener.local_addr().unwrap(), Arc::new(Mutex::new(Vec::new())));
        let record = asked.clone();
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                let mut head = [0u8; 3];
                conn.read_exact(&mut head).await.unwrap();
                conn.write_all(&[5, 0]).await.unwrap();
                let mut request = [0u8; 5];
                conn.read_exact(&mut request).await.unwrap();
                assert_eq!(request[3], 3, "the name is handed over, not an address");
                let mut name = vec![0u8; request[4] as usize + 2];
                conn.read_exact(&mut name).await.unwrap();
                let port = u16::from_be_bytes([name[name.len() - 2], name[name.len() - 1]]);
                record.lock().unwrap().push(format!("{}:{port}", String::from_utf8_lossy(&name[..name.len() - 2])));
                let mut real = TcpStream::connect(target).await.unwrap();
                conn.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
                tokio::spawn(async move {
                    let _ = tokio::io::copy_bidirectional(&mut conn, &mut real).await;
                });
            }
        });
        (addr, asked)
    }

    #[tokio::test]
    async fn the_name_goes_to_the_upstream_and_the_bytes_come_back() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut conn, _) = echo.accept().await.unwrap();
            let mut buf = [0u8; 5];
            conn.read_exact(&mut buf).await.unwrap();
            conn.write_all(&buf).await.unwrap();
        });
        let (socks, asked) = socks5(echo_addr).await;
        let u = upstreams(&[(&["*.internal.example"], &socks.to_string())]).unwrap();

        let (via, connecting) = u.route("Grafana.internal.example", 3000).expect("covered");
        assert_eq!(via, socks.to_string());
        let mut tcp = connecting.await.unwrap();
        tcp.write_all(b"hello").await.unwrap();
        let mut back = [0u8; 5];
        tcp.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"hello");
        assert_eq!(*asked.lock().unwrap(), ["grafana.internal.example:3000"]);
        assert!(u.route("github.com", 443).is_none(), "other hosts go directly");
    }

    #[tokio::test]
    async fn an_upstream_that_is_down_fails_rather_than_going_direct() {
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let u = upstreams(&[(&["a.internal.example"], &closed.to_string())]).unwrap();
        let (_, connecting) = u.route("a.internal.example", 80).unwrap();
        let e = connecting.await.unwrap_err();
        assert!(e.to_string().starts_with(&format!("upstream {closed}:")), "{e}");
    }
}
