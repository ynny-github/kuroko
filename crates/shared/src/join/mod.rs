//! What a client and the proxy say when a connection opens, before packets flow:
//! the proxy's location, the invitation, the frames, the client's hello and the
//! proxy's reply.

pub mod identity;
pub mod tls;

use std::fmt;
use std::io;
use std::str::FromStr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The opening messages are short; anything longer is not a client of ours.
pub const HELLO_LIMIT: usize = 256;

/// Where a proxy is and which key it holds: public, so it can be kept and passed
/// around freely. A client with this alone can ask to be let in (`Hello::Request`).
#[derive(Debug, Clone, PartialEq)]
pub struct Location {
    pub address: String,
    pub proxy_id: String,
}

impl FromStr for Location {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        let bad = || "a proxy's location looks like kuroko://<address>/<proxy id>".to_string();
        let rest = text.trim().strip_prefix("kuroko://").ok_or_else(bad)?;
        let (address, proxy_id) = rest.split_once('/').ok_or_else(bad)?;
        if address.is_empty() || proxy_id.is_empty() || proxy_id.contains(['/', '#']) {
            return Err(bad());
        }
        Ok(Location { address: address.into(), proxy_id: proxy_id.into() })
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "kuroko://{}/{}", self.address, self.proxy_id)
    }
}

/// A location and a one-time secret: the right to join under a name the proxy chose.
#[derive(Debug, Clone, PartialEq)]
pub struct Invitation {
    pub address: String,
    pub proxy_id: String,
    pub secret: String,
}

impl Invitation {
    pub fn location(&self) -> Location {
        Location { address: self.address.clone(), proxy_id: self.proxy_id.clone() }
    }
}

impl FromStr for Invitation {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        let bad = || "an invitation looks like kuroko://<address>/<proxy id>#<secret>".to_string();
        let (location, secret) = text.trim().split_once('#').ok_or_else(bad)?;
        let location: Location = location.parse().map_err(|_| bad())?;
        if secret.is_empty() {
            return Err(bad());
        }
        Ok(Invitation { address: location.address, proxy_id: location.proxy_id, secret: secret.into() })
    }
}

impl fmt::Display for Invitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}#{}", self.location(), self.secret)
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

/// After a reply of `Ok`, the proxy sends its CA certificate (PEM) in a frame of at most this size,
pub const CA_LIMIT: usize = 16 * 1024;
/// then the client's environment list (`env::encode`) in one of at most this size,
pub const ENV_LIMIT: usize = 16 * 1024;
/// then a fresh resume token (at most HELLO_LIMIT), for the client to keep on disk and
/// present after it has lost its key. The client answers with `TOKEN_SAVED` once the
/// token is on disk; only then does the proxy let the one before it die.
pub const TOKEN_SAVED: &str = "saved";

/// The client's first message.
#[derive(Debug, PartialEq)]
pub enum Hello<'a> {
    /// First connection: present the invitation's secret.
    Join(&'a str),
    /// First connection without an invitation: ask to be let in under this name,
    /// and wait on this connection for someone at the proxy to approve.
    Request(&'a str),
    /// First connection of a new key, after a reboot: the resume token the proxy
    /// handed to the key before shows which client this is.
    Token(&'a str),
    /// Later connections: the key alone shows we joined before.
    Resume,
}

impl<'a> Hello<'a> {
    pub fn encode(&self) -> String {
        match self {
            Hello::Join(secret) => format!("join {secret}"),
            Hello::Request(name) => format!("request {name}"),
            Hello::Token(token) => format!("token {token}"),
            Hello::Resume => "resume".to_string(),
        }
    }

    pub fn parse(text: &'a str) -> Option<Self> {
        match text.split_once(' ') {
            Some(("join", secret)) => Some(Hello::Join(secret)),
            Some(("request", name)) => Some(Hello::Request(name)),
            Some(("token", token)) => Some(Hello::Token(token)),
            None if text == "resume" => Some(Hello::Resume),
            _ => None,
        }
    }
}

/// The proxy's answer to a hello.
#[derive(Debug, PartialEq)]
pub enum Reply<'a> {
    /// Let in, under this client name.
    Ok(&'a str),
    /// Not yet: show this approval code to the person, and keep the connection open.
    /// `Ok` or `Refused` follows on it once they decide or the request expires.
    Pending(&'a str),
    /// Not let in, and why.
    Refused(&'a str),
}

impl<'a> Reply<'a> {
    pub fn encode(&self) -> String {
        match self {
            Reply::Ok(name) => format!("ok {name}"),
            Reply::Pending(code) => format!("pending {code}"),
            Reply::Refused(reason) => format!("error {reason}"),
        }
    }

    pub fn parse(text: &'a str) -> Option<Self> {
        match text.split_once(' ')? {
            ("ok", name) => Some(Reply::Ok(name)),
            ("pending", code) => Some(Reply::Pending(code)),
            ("error", reason) => Some(Reply::Refused(reason)),
            _ => None,
        }
    }
}

/// Names become file names, so only a safe set of characters is allowed.
pub fn check_name(name: &str) -> io::Result<()> {
    let safe = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if name.is_empty() || name.len() > 64 || name.starts_with('.') || !name.chars().all(safe) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid client name: {name:?}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_that_could_escape_the_folder_are_refused() {
        for bad in ["", "../x", "a/b", ".hidden", "a b", &"x".repeat(65)] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
        for good in ["agent-mac", "vm_1", "host.local"] {
            assert!(check_name(good).is_ok(), "{good:?}");
        }
    }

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
        assert_eq!(invitation.location().to_string(), "kuroko://127.0.0.1:7000/ABCD-EFGH");
    }

    #[test]
    fn location_round_trip_and_rejects() {
        let text = "kuroko://192.168.64.1:7000/ABCD-EFGH";
        let location: Location = format!(" {text}\n").parse().unwrap();
        assert_eq!(location, Location { address: "192.168.64.1:7000".into(), proxy_id: "ABCD-EFGH".into() });
        assert_eq!(location.to_string(), text);
        for bad in ["", "kuroko://a", "kuroko://a/", "kuroko:///b", "kuroko://a/b#secret", "kuroko://a/b/c", "http://a/b"] {
            assert!(bad.parse::<Location>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn hello_and_reply_round_trip() {
        for hello in [Hello::Join("SECRET"), Hello::Request("agent-vm"), Hello::Token("TOKEN"), Hello::Resume] {
            assert_eq!(Hello::parse(&hello.encode()), Some(hello));
        }
        assert_eq!(Hello::parse("resume now"), None);
        assert_eq!(Hello::parse("hello"), None);
        for reply in [Reply::Ok("agent"), Reply::Pending("ABCD-EFGH-IJKL-MNOP"), Reply::Refused("the invitation is unknown, used or expired")] {
            assert_eq!(Reply::parse(&reply.encode()), Some(reply));
        }
        assert_eq!(Reply::parse("ok"), None);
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
