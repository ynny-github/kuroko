//! The long-running proxy: accepts clients that hold an invitation or have
//! joined before, and routes each one's packets under that client's rules.

use kuroko_shared::join::identity::peer_id;
use kuroko_shared::join::{HELLO_LIMIT, Hello, Reply, read_frame, write_frame};
use crate::core::router::{Client, Destinations, Plugins, log_line, run};
use crate::core::state::{State, unix_now};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::AbortHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How soon a revoked or replaced client is cut off.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(5);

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
}

pub async fn serve(listener: TcpListener, state: State, setup: Setup) -> io::Result<()> {
    // Larger than the client reads, they would be cut off: refuse to start instead.
    if setup.ca_pem.len() > kuroko_shared::join::CA_LIMIT {
        return Err(io::Error::other("the proxy's CA certificate is too long to hand to clients"));
    }
    if kuroko_shared::env::encode(&setup.env).len() > kuroko_shared::join::ENV_LIMIT {
        return Err(io::Error::other("the environment list is too long"));
    }
    eprintln!("kuroko: listening on {}, proxy id {}", listener.local_addr()?, setup.id);
    let proxy = Arc::new(Proxy { state, setup, active: Mutex::default(), next: AtomicU64::new(0) });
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
    let (stream, name, id) = match tokio::time::timeout(HANDSHAKE_TIMEOUT, admit(&proxy, tcp)).await {
        Ok(Ok(admitted)) => admitted,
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
async fn admit(proxy: &Proxy, tcp: TcpStream) -> Result<(TlsStream<TcpStream>, String, String), String> {
    let mut stream = proxy.setup.acceptor.accept(tcp).await.map_err(|e| format!("tls: {e}"))?;
    let cert = stream.get_ref().1.peer_certificates().and_then(|certs| certs.first());
    let id = peer_id(cert.ok_or("no client key")?).map_err(|e| e.to_string())?;
    let hello = read_frame(&mut stream, HELLO_LIMIT).await.map_err(|e| e.to_string())?;
    let hello = String::from_utf8_lossy(&hello).into_owned();
    let now = unix_now();

    let decided = match Hello::parse(&hello) {
        Some(Hello::Join(secret)) => match proxy.state.redeem(secret, now) {
            Some(name) => proxy.state.record(&name, &id, now).map(|_| name).map_err(|e| e.to_string()),
            None => Err("the invitation is unknown, used or expired".to_string()),
        },
        Some(Hello::Resume) => match proxy.state.lookup(&id, now) {
            Some(name) => Ok(name),
            None => Err("this key has not joined, or was revoked or expired".to_string()),
        },
        None => Err("unexpected opening message".to_string()),
    };
    match decided {
        Ok(name) => {
            write_frame(&mut stream, Reply::Ok(&name).encode().as_bytes()).await.map_err(|e| e.to_string())?;
            write_frame(&mut stream, proxy.setup.ca_pem.as_bytes()).await.map_err(|e| e.to_string())?;
            let env = kuroko_shared::env::encode(&proxy.setup.env);
            write_frame(&mut stream, env.as_bytes()).await.map_err(|e| e.to_string())?;
            Ok((stream, name, id))
        }
        Err(reason) => {
            let _ = write_frame(&mut stream, Reply::Refused(&reason).encode().as_bytes()).await;
            Err(reason)
        }
    }
}
