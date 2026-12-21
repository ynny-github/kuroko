//! The long-running proxy: accepts clients that hold an invitation, that have
//! joined before, that bring back a resume token, or that ask and are approved
//! here, and routes each one's packets under that client's rules.

use kuroko_shared::join::identity::peer_id;
use kuroko_shared::join::{HELLO_LIMIT, Hello, Reply, TOKEN_SAVED, check_name, read_frame, write_frame};
use crate::core::router::{Client, Destinations, Plugins, log_line, run};
use crate::core::state::{REQUEST_TTL, Source, State, TokenOutcome, unix_now};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::AbortHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a client has to say it saved the token it was handed.
const SAVED_TIMEOUT: Duration = Duration::from_secs(10);
/// How soon a revoked or replaced client is cut off.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// How many requests may wait for approval at once. More are refused at once, so
/// a flood of them holds at most this many connections and never stalls the rest.
pub const MAX_REQUESTS: usize = 16;
/// How soon an approval lets the waiting client in.
pub const APPROVAL_CHECK: Duration = Duration::from_secs(1);

/// What serving needs, put together by the composition root.
pub struct Setup {
    pub acceptor: TlsAcceptor,
    /// The proxy's id, for the log.
    pub id: String,
    /// Sent to each client on joining, for it to trust.
    pub ca_pem: String,
    /// Sent to each client on joining, for its tools.
    pub env: Vec<(String, String)>,
    /// The rules for one more client, each with its own state.
    pub destinations: Box<dyn Fn() -> Box<dyn Destinations> + Send + Sync>,
    pub plugins: Arc<Plugins>,
}

struct Proxy {
    state: State,
    setup: Setup,
    /// The one live connection per client name, so a newer one can end it.
    active: Mutex<HashMap<String, (u64, AbortHandle)>>,
    next: AtomicU64,
    /// Connections waiting for approval, at most MAX_REQUESTS.
    waiting: AtomicUsize,
}

/// One of the MAX_REQUESTS places, given back when dropped.
struct Place<'a>(&'a AtomicUsize);

impl<'a> Place<'a> {
    fn take(count: &'a AtomicUsize) -> Option<Self> {
        let taken = count.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| (n < MAX_REQUESTS).then_some(n + 1));
        taken.ok().map(|_| Place(count))
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// What the opening message led to.
enum Admitted<'a> {
    /// Let in, as this name with this key.
    In(TlsStream<TcpStream>, String, String),
    /// Asked to be let in as this name; the person decides, with the code.
    Waiting { stream: TlsStream<TcpStream>, name: String, id: String, code: String, place: Place<'a> },
}

pub async fn serve(listener: TcpListener, state: State, setup: Setup) -> io::Result<()> {
    // Larger than the client reads, they would be cut off: refuse to start instead.
    if setup.ca_pem.len() > kuroko_shared::join::CA_LIMIT {
        return Err(io::Error::other("the proxy's CA certificate is too long to hand to clients"));
    }
    if kuroko_shared::env::encode(&setup.env).len() > kuroko_shared::join::ENV_LIMIT {
        return Err(io::Error::other("the environment list is too long"));
    }
    // No connection survived to the restart, so no request did either.
    state.clear_requests()?;
    eprintln!("kuroko: listening on {}, proxy id {}", listener.local_addr()?, setup.id);
    let proxy = Arc::new(Proxy { state, setup, active: Mutex::default(), next: AtomicU64::new(0), waiting: AtomicUsize::new(0) });
    loop {
        let (tcp, src) = listener.accept().await?;
        // shortcut: no cap on connections still in the handshake (each lasts at most 10s), add one before listening beyond a trusted network
        tokio::spawn(handle(proxy.clone(), tcp, src));
    }
}

fn log(name: Option<&str>, src: SocketAddr, action: &str, reason: &str) {
    eprintln!("{}", log_line(name.unwrap_or(""), "join", src, "-", None, action, reason));
}

async fn handle(proxy: Arc<Proxy>, tcp: TcpStream, src: SocketAddr) {
    let (stream, name, id) = match tokio::time::timeout(HANDSHAKE_TIMEOUT, admit(&proxy, tcp, src)).await {
        Ok(Ok(Admitted::In(stream, name, id))) => (stream, name, id),
        Ok(Ok(Admitted::Waiting { stream, name, id, code, place })) => {
            log(Some(&name), src, "wait", "asked to join; approve with the code it shows");
            let decided = await_approval(&proxy, stream, &name, &id, &code).await;
            drop(place);
            match decided {
                Ok(stream) => (stream, name, id),
                Err(reason) => return log(Some(&name), src, "deny", &reason),
            }
        }
        Ok(Err(reason)) => return log(None, src, "deny", &reason),
        Err(_) => return log(None, src, "deny", "did not finish joining in time"),
    };
    log(Some(&name), src, "allow", "");

    let client = Client::new(name.clone(), (proxy.setup.destinations)(), proxy.setup.plugins.clone());
    let watcher = proxy.clone();
    let (watched, watched_id) = (name.clone(), id.clone());
    let task = tokio::spawn(async move {
        let routed = run(stream, client);
        let watch = async {
            loop {
                tokio::time::sleep(CHECK_INTERVAL).await;
                if !watcher.state.still_valid(&watched, &watched_id, unix_now()) {
                    return log(Some(&watched), src, "deny", "revoked or replaced");
                }
            }
        };
        tokio::select! {
            _ = routed => {}
            _ = watch => {}
        }
    });
    let serial = proxy.next.fetch_add(1, Ordering::Relaxed);
    let replaced = proxy.active.lock().unwrap().insert(name.clone(), (serial, task.abort_handle()));
    if let Some((_, older)) = replaced {
        older.abort();
    }
    let _ = task.await;
    let mut active = proxy.active.lock().unwrap();
    if active.get(&name).is_some_and(|(s, _)| *s == serial) {
        active.remove(&name);
    }
}

/// The handshake and the opening message. On refusal the client is told why.
async fn admit<'a>(proxy: &'a Proxy, tcp: TcpStream, src: SocketAddr) -> Result<Admitted<'a>, String> {
    let mut stream = proxy.setup.acceptor.accept(tcp).await.map_err(|e| format!("tls: {e}"))?;
    let cert = stream.get_ref().1.peer_certificates().and_then(|certs| certs.first());
    let id = peer_id(cert.ok_or("no client key")?).map_err(|e| e.to_string())?;
    let hello = read_frame(&mut stream, HELLO_LIMIT).await.map_err(|e| e.to_string())?;
    let hello = String::from_utf8_lossy(&hello).into_owned();
    let now = unix_now();

    let decided = match Hello::parse(&hello) {
        Some(Hello::Join(secret)) => match proxy.state.redeem(secret, now) {
            Some((name, any_source)) => {
                let source = Source::pinned(src.ip(), any_source);
                proxy.state.record(&name, &id, source, now).map(|_| name).map_err(|e| e.to_string())
            }
            None => Err("the invitation is unknown, used or expired".to_string()),
        },
        Some(Hello::Resume) => match proxy.state.lookup(&id, now) {
            Some(name) => Ok(name),
            None => Err("this key has not joined, or was revoked or expired".to_string()),
        },
        Some(Hello::Token(token)) => match proxy.state.redeem_token(token, src.ip(), &id, now).map_err(|e| e.to_string())? {
            TokenOutcome::Accepted(name) => Ok(name),
            TokenOutcome::Reused(name) => Err(format!("this token was used before, so it was copied: {name} is revoked; approve or invite it again")),
            TokenOutcome::Refused => Err("the token is unknown, expired, or presented from another address".to_string()),
        },
        // A key that is already joined under that name has nothing to wait for.
        Some(Hello::Request(name)) if proxy.state.lookup(&id, now).as_deref() == Some(name) => Ok(name.to_string()),
        Some(Hello::Request(name)) => match park(proxy, name, &id, src, now) {
            Ok((code, place)) => {
                write_frame(&mut stream, Reply::Pending(&code).encode().as_bytes()).await.map_err(|e| e.to_string())?;
                return Ok(Admitted::Waiting { stream, name: name.to_string(), id, code, place });
            }
            Err(reason) => Err(reason),
        },
        None => Err("unexpected opening message".to_string()),
    };
    match decided {
        Ok(name) => {
            let_in(proxy, &mut stream, &name, now).await?;
            Ok(Admitted::In(stream, name, id))
        }
        Err(reason) => {
            let _ = write_frame(&mut stream, Reply::Refused(&reason).encode().as_bytes()).await;
            Err(reason)
        }
    }
}

/// Records a request to join as `name`, if there is room for one more.
fn park<'a>(proxy: &'a Proxy, name: &str, id: &str, src: SocketAddr, now: u64) -> Result<(String, Place<'a>), String> {
    check_name(name).map_err(|e| e.to_string())?;
    let place = Place::take(&proxy.waiting).ok_or("too many requests are waiting for approval; try again later")?;
    let code = proxy.state.request(name, id, &src.to_string(), now).map_err(|e| e.to_string())?;
    Ok((code, place))
}

/// Holds the connection until the request is approved, expires, or the client leaves.
/// Approval is `kuroko approve` recording the client, in another process; it is looked for here.
async fn await_approval(proxy: &Proxy, mut stream: TlsStream<TcpStream>, name: &str, id: &str, code: &str) -> Result<TlsStream<TcpStream>, String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(REQUEST_TTL);
    let mut byte = [0u8; 1];
    let decided = loop {
        tokio::select! {
            // The client says nothing while it waits: anything read means it left or is not ours.
            read = stream.read(&mut byte) => break Err(match read {
                Ok(0) => "left before being approved".to_string(),
                Ok(_) => "spoke while waiting for approval".to_string(),
                Err(e) => format!("left before being approved: {e}"),
            }),
            _ = tokio::time::sleep(APPROVAL_CHECK) => {
                if proxy.state.still_valid(name, id, unix_now()) {
                    break Ok(());
                }
                if tokio::time::Instant::now() >= deadline {
                    break Err("not approved in time".to_string());
                }
            }
        }
    };
    proxy.state.forget_request(code);
    match decided {
        Ok(()) => {
            let_in(proxy, &mut stream, name, unix_now()).await?;
            Ok(stream)
        }
        Err(reason) => {
            let _ = write_frame(&mut stream, Reply::Refused(&reason).encode().as_bytes()).await;
            Err(reason)
        }
    }
}

/// Tells the client it is in, and hands it what it needs: the CA, the environment,
/// and a resume token for after its next reboot. The token before it stays good
/// until the client says this one is on disk.
async fn let_in(proxy: &Proxy, stream: &mut TlsStream<TcpStream>, name: &str, now: u64) -> Result<(), String> {
    let token = proxy.state.issue_token(name, now).map_err(|e| e.to_string())?;
    write_frame(stream, Reply::Ok(name).encode().as_bytes()).await.map_err(|e| e.to_string())?;
    write_frame(stream, proxy.setup.ca_pem.as_bytes()).await.map_err(|e| e.to_string())?;
    let env = kuroko_shared::env::encode(&proxy.setup.env);
    write_frame(stream, env.as_bytes()).await.map_err(|e| e.to_string())?;
    write_frame(stream, token.as_bytes()).await.map_err(|e| e.to_string())?;
    let saved = tokio::time::timeout(SAVED_TIMEOUT, read_frame(stream, HELLO_LIMIT)).await;
    match saved {
        Ok(Ok(frame)) if frame == TOKEN_SAVED.as_bytes() => proxy.state.token_saved(name, now).map_err(|e| e.to_string()),
        Ok(Ok(_)) => Err("unexpected message in place of the token confirmation".to_string()),
        Ok(Err(e)) => Err(format!("left before confirming the token: {e}")),
        Err(_) => Err("did not confirm the token in time".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_limited_and_given_back() {
        let count = AtomicUsize::new(0);
        let taken: Vec<Place<'_>> = (0..MAX_REQUESTS).map(|_| Place::take(&count).expect("room")).collect();
        assert!(Place::take(&count).is_none(), "full");
        drop(taken);
        assert!(Place::take(&count).is_some());
    }
}
