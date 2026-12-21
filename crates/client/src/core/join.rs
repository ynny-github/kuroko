//! The client's side of joining: connect, say hello, and take what the proxy hands over.

use crate::core::tls;
use kuroko_shared::join::identity::Identity;
use kuroko_shared::join::{CA_LIMIT, ENV_LIMIT, HELLO_LIMIT, Hello, Reply, TOKEN_SAVED, read_frame, write_frame};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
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
    /// For after the next reboot: shows the proxy which client a new key belongs to (ADR 0021).
    pub token: String,
}

/// A request the proxy has parked: someone there must approve it, with the code.
pub struct Waiting {
    stream: TlsStream<TcpStream>,
    keep: Option<PathBuf>,
    /// For the person to read here and type at the proxy.
    pub code: String,
}

impl Waiting {
    /// Waits on the connection for the decision: let in, or refused (expired, or the
    /// proxy gave up on it).
    pub async fn decided(mut self) -> Result<(TlsStream<TcpStream>, Joined), JoinError> {
        match answer(&mut self.stream, self.keep.as_deref()).await? {
            Answer::In(joined) => Ok((self.stream, joined)),
            Answer::Pending(_) => Err(io::Error::new(io::ErrorKind::InvalidData, "the proxy issued a second code").into()),
        }
    }
}

/// What the proxy said to a request.
pub enum Requested {
    /// Let in at once: this key was already joined under that name.
    In(TlsStream<TcpStream>, Joined),
    /// Parked, until someone at the proxy approves.
    Pending(Waiting),
}

/// Connects to the proxy whose key has `proxy_id` and joins: with an invitation, with a
/// resume token, or as a key that joined before. `keep` is where the resume token the
/// proxy hands over is written, as root's alone, before the proxy is told it is saved.
pub async fn connect(address: &str, proxy_id: &str, me: &Identity, hello: Hello<'_>, keep: Option<&Path>) -> Result<(TlsStream<TcpStream>, Joined), JoinError> {
    let mut stream = open(address, proxy_id, me, hello).await?;
    match answer(&mut stream, keep).await? {
        Answer::In(joined) => Ok((stream, joined)),
        Answer::Pending(_) => Err(io::Error::new(io::ErrorKind::InvalidData, "the proxy asked for approval of a joined key").into()),
    }
}

/// Connects to the proxy whose key has `proxy_id` and asks to be let in as `name`.
pub async fn request(address: &str, proxy_id: &str, me: &Identity, name: &str, keep: Option<&Path>) -> Result<Requested, JoinError> {
    let mut stream = open(address, proxy_id, me, Hello::Request(name)).await?;
    match answer(&mut stream, keep).await? {
        Answer::In(joined) => Ok(Requested::In(stream, joined)),
        Answer::Pending(code) => Ok(Requested::Pending(Waiting { stream, keep: keep.map(Path::to_path_buf), code })),
    }
}

enum Answer {
    In(Joined),
    Pending(String),
}

/// The handshake, pinned to the proxy's key, and the opening message.
async fn open(address: &str, proxy_id: &str, me: &Identity, hello: Hello<'_>) -> io::Result<TlsStream<TcpStream>> {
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
    Ok(stream)
}

/// One reply from the proxy; after `Ok`, what it hands over with it. The token is on
/// disk (if wanted) before the proxy hears that it is, so a crash in between leaves
/// the client with a token the proxy still takes.
async fn answer(stream: &mut TlsStream<TcpStream>, keep: Option<&Path>) -> Result<Answer, JoinError> {
    let reply = String::from_utf8_lossy(&read_frame(stream, HELLO_LIMIT).await?).into_owned();
    match Reply::parse(&reply) {
        Some(Reply::Ok(name)) => {
            let ca_pem = read_frame(stream, CA_LIMIT).await?;
            let ca_pem = String::from_utf8(ca_pem).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "CA is not text"))?;
            let env = read_frame(stream, ENV_LIMIT).await?;
            let (env, rejected_env) = kuroko_shared::env::decode(&String::from_utf8_lossy(&env));
            let token = String::from_utf8(read_frame(stream, HELLO_LIMIT).await?).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "token is not text"))?;
            if let Some(path) = keep {
                write_token(path, &token)?;
            }
            write_frame(stream, TOKEN_SAVED.as_bytes()).await?;
            Ok(Answer::In(Joined { name: name.to_string(), ca_pem, env, rejected_env, token }))
        }
        Some(Reply::Pending(code)) => Ok(Answer::Pending(code.to_string())),
        Some(Reply::Refused(reason)) => Err(JoinError::Refused(reason.to_string())),
        None => Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected reply from the proxy").into()),
    }
}

/// Written whole under a temporary name, readable by its owner alone, then moved into place.
fn write_token(path: &Path, token: &str) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let temp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut options = fs::File::options();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    io::Write::write_all(&mut options.open(&temp)?, format!("{token}\n").as_bytes())?;
    fs::rename(&temp, path)
}

/// The token kept at `path`, if there is one.
pub fn read_token(path: &Path) -> Option<String> {
    let token = fs::read_to_string(path).ok()?.trim().to_string();
    (!token.is_empty()).then_some(token)
}
