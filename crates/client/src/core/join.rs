//! The client's side of joining: connect, say hello, and take what the proxy hands over.

use crate::core::tls;
use kuroko_shared::join::identity::Identity;
use kuroko_shared::join::{CA_LIMIT, ENV_LIMIT, HELLO_LIMIT, Hello, Reply, read_frame, write_frame};
use std::fmt;
use std::io;
use std::sync::Arc;
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

#[derive(Debug)]
pub enum JoinError {
    /// The proxy answered and said no; trying again will not help.
    Refused(String),
    Io(io::Error),
}

impl From<io::Error> for JoinError {
    fn from(e: io::Error) -> Self {
        JoinError::Io(e)
    }
}

impl fmt::Display for JoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JoinError::Refused(reason) => write!(f, "the proxy refused: {reason}"),
            JoinError::Io(e) => write!(f, "{e}"),
        }
    }
}

/// What the proxy tells a client it has let in.
pub struct Joined {
    /// The client name the proxy knows us by.
    pub name: String,
    /// The proxy's CA certificate (PEM), for hosts with `http` rules.
    pub ca_pem: String,
    /// Environment variables for the client's tools, already checked.
    pub env: Vec<(String, String)>,
    /// Why any others were dropped.
    pub rejected_env: Vec<String>,
}

/// Connects to the proxy whose key has `proxy_id`.
pub async fn connect(address: &str, proxy_id: &str, me: &Identity, hello: Hello<'_>) -> Result<(TlsStream<TcpStream>, Joined), JoinError> {
    let config = tls::client_config(me, proxy_id).map_err(io::Error::other)?;
    let addr = tokio::net::lookup_host(address).await?.next().ok_or_else(|| io::Error::other(format!("{address}: no address")))?;
    let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    // Marked, so it goes out by the normal routes rather than into the TUN (ADR 0017).
    // Loopback never reaches the TUN, and marking needs root, which tests do not have.
    #[cfg(target_os = "linux")]
    if !addr.ip().is_loopback() {
        socket2::SockRef::from(&socket).set_mark(crate::core::steer::linux::MARK)?;
    }
    let tcp = socket.connect(addr).await?;
    let mut stream = TlsConnector::from(Arc::new(config)).connect(tls::server_name(), tcp).await?;
    write_frame(&mut stream, hello.encode().as_bytes()).await?;
    let reply = String::from_utf8_lossy(&read_frame(&mut stream, HELLO_LIMIT).await?).into_owned();
    match Reply::parse(&reply) {
        Some(Reply::Ok(name)) => {
            let ca_pem = read_frame(&mut stream, CA_LIMIT).await?;
            let ca_pem = String::from_utf8(ca_pem).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "CA is not text"))?;
            let env = read_frame(&mut stream, ENV_LIMIT).await?;
            let (env, rejected_env) = kuroko_shared::env::decode(&String::from_utf8_lossy(&env));
            Ok((stream, Joined { name: name.to_string(), ca_pem, env, rejected_env }))
        }
        Some(Reply::Refused(reason)) => Err(JoinError::Refused(reason.to_string())),
        None => Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected reply from the proxy").into()),
    }
}
