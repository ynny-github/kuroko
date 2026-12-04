//! How a client joins the proxy: the invitation it is given, and the exchange
//! that opens a connection before packets flow.

use crate::identity::Identity;
use crate::tls;
use std::fmt;
use std::io;
use std::str::FromStr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// The opening messages are short; anything longer is not a client of ours.
pub const HELLO_LIMIT: usize = 256;

#[derive(Debug, PartialEq)]
pub struct Invitation {
    pub address: String,
    pub proxy_id: String,
    pub secret: String,
}

impl FromStr for Invitation {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        let bad = || "an invitation looks like kuroko://<address>/<proxy id>#<secret>".to_string();
        let rest = text.trim().strip_prefix("kuroko://").ok_or_else(bad)?;
        let (address, rest) = rest.split_once('/').ok_or_else(bad)?;
        let (proxy_id, secret) = rest.split_once('#').ok_or_else(bad)?;
        if [address, proxy_id, secret].iter().any(|part| part.is_empty()) {
            return Err(bad());
        }
        Ok(Invitation { address: address.into(), proxy_id: proxy_id.into(), secret: secret.into() })
    }
}

impl fmt::Display for Invitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "kuroko://{}/{}#{}", self.address, self.proxy_id, self.secret)
    }
}

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> io::Result<()> {
    w.write_u32(data.len() as u32).await?;
    w.write_all(data).await?;
    w.flush().await
}

/// Reads exactly one frame and nothing after it, so the stream can be handed on.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, limit: usize) -> io::Result<Vec<u8>> {
    let len = r.read_u32().await? as usize;
    if len > limit {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too long"));
    }
    let mut data = vec![0; len];
    r.read_exact(&mut data).await?;
    Ok(data)
}

pub enum Hello<'a> {
    /// First connection: present the invitation's secret.
    Join(&'a str),
    /// Later connections: the key alone shows we joined before.
    Resume,
}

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
    let tcp = TcpStream::connect(address).await?;
    let mut stream = TlsConnector::from(Arc::new(config)).connect(tls::server_name(), tcp).await?;
    let hello = match hello {
        Hello::Join(secret) => format!("join {secret}"),
        Hello::Resume => "resume".to_string(),
    };
    write_frame(&mut stream, hello.as_bytes()).await?;
    let reply = String::from_utf8_lossy(&read_frame(&mut stream, HELLO_LIMIT).await?).into_owned();
    match reply.split_once(' ') {
        Some(("ok", name)) => {
            let ca_pem = read_frame(&mut stream, 16 * 1024).await?;
            let ca_pem = String::from_utf8(ca_pem).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "CA is not text"))?;
            let env = read_frame(&mut stream, 16 * 1024).await?;
            let (env, rejected_env) = crate::env::decode(&String::from_utf8_lossy(&env));
            Ok((stream, Joined { name: name.to_string(), ca_pem, env, rejected_env }))
        }
        Some(("error", reason)) => Err(JoinError::Refused(reason.to_string())),
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected reply from the proxy").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitation_round_trip_and_rejects() {
        let text = "kuroko://127.0.0.1:7000/ABCD-EFGH#SECRET";
        let invitation: Invitation = format!("  {text}\n").parse().unwrap();
        assert_eq!(invitation.address, "127.0.0.1:7000");
        assert_eq!(invitation.proxy_id, "ABCD-EFGH");
        assert_eq!(invitation.secret, "SECRET");
        assert_eq!(invitation.to_string(), text);
        for bad in ["", "http://a/b#c", "kuroko://a/b", "kuroko://a#c", "kuroko:///b#c", "kuroko://a/#c", "kuroko://a/b#"] {
            assert!(bad.parse::<Invitation>().is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn frames_round_trip_and_long_ones_are_refused() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        write_frame(&mut a, b"hello").await.unwrap();
        write_frame(&mut a, &[0; 300]).await.unwrap();
        assert_eq!(read_frame(&mut b, HELLO_LIMIT).await.unwrap(), b"hello");
        assert!(read_frame(&mut b, HELLO_LIMIT).await.is_err());
    }
}
