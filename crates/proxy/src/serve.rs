//! The long-running proxy: accepts clients that hold an invitation or have
//! joined before, and routes each one's packets under that client's rules.

use kuroko_shared::identity::peer_id;
use kuroko_shared::join::{HELLO_LIMIT, Hello, Reply, read_frame, write_frame};
use crate::policy::Config;
use crate::http::Ca;
use crate::router::{Shared, log_line, run_with};
use crate::state::{State, unix_now};
use crate::tls;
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

struct Proxy {
    state: State,
    /// Sent to each client on joining, for it to trust.
    ca_pem: String,
    acceptor: TlsAcceptor,
    clients: HashMap<String, Arc<Shared>>,
    /// The one live connection per client name, so a newer one can end it.
    active: Mutex<HashMap<String, (u64, AbortHandle)>>,
    next: AtomicU64,
}

pub async fn serve(listener: TcpListener, state: State, config: Config) -> io::Result<()> {
    let me = state.proxy_identity()?;
    let acceptor = TlsAcceptor::from(Arc::new(tls::server_config(&me).map_err(io::Error::other)?));
    let (ca_cert, ca_key) = state.proxy_ca()?;
    if ca_cert.len() > kuroko_shared::join::CA_LIMIT {
        return Err(io::Error::other("the proxy's CA certificate is too long to hand to clients"));
    }
    let ca = Arc::new(Ca::new(&ca_cert, &ca_key).map_err(io::Error::other)?);
    let mut hosts: Vec<String> = config.client.values().flat_map(|p| p.ssh_agent.iter().flat_map(|k| k.hosts.clone())).collect();
    hosts.sort();
    hosts.dedup();
    // In the background: an unreachable host must not hold up the proxy.
    tokio::spawn(crate::sshagent::pin_host_keys(state.ssh_host_keys(), hosts));
    let mut clients = HashMap::new();
    for (name, policy) in config.client {
        let shared = Shared::new(name.clone(), policy, Some(ca.clone()))?;
        // Larger than the client reads, it would be cut off: refuse to start instead.
        if kuroko_shared::env::encode(&shared.env).len() > kuroko_shared::join::ENV_LIMIT {
            return Err(io::Error::other(format!("client {name}: the environment list is too long")));
        }
        clients.insert(name, shared);
    }
    eprintln!("kuroko: listening on {}, proxy id {}", listener.local_addr()?, me.id);
    let proxy = Arc::new(Proxy { state, ca_pem: ca_cert, acceptor, clients, active: Mutex::default(), next: AtomicU64::new(0) });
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

    let shared = proxy.clients[&name].clone();
    let watcher = proxy.clone();
    let (watched, watched_id) = (name.clone(), id.clone());
    let task = tokio::spawn(async move {
        let routed = run_with(stream, shared);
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
    let mut stream = proxy.acceptor.accept(tcp).await.map_err(|e| format!("tls: {e}"))?;
    let cert = stream.get_ref().1.peer_certificates().and_then(|certs| certs.first());
    let id = peer_id(cert.ok_or("no client key")?).map_err(|e| e.to_string())?;
    let hello = read_frame(&mut stream, HELLO_LIMIT).await.map_err(|e| e.to_string())?;
    let hello = String::from_utf8_lossy(&hello).into_owned();
    let now = unix_now();

    let decided = match Hello::parse(&hello) {
        Some(Hello::Join(secret)) => match proxy.state.redeem(secret, now) {
            Some(name) if proxy.clients.contains_key(&name) => proxy.state.record(&name, &id, now).map(|_| name).map_err(|e| e.to_string()),
            Some(name) => Err(format!("no rules for client {name}")),
            None => Err("the invitation is unknown, used or expired".to_string()),
        },
        Some(Hello::Resume) => match proxy.state.lookup(&id, now) {
            Some(name) if proxy.clients.contains_key(&name) => Ok(name),
            _ => Err("this key has not joined, or was revoked or expired".to_string()),
        },
        None => Err("unexpected opening message".to_string()),
    };
    match decided {
        Ok(name) => {
            write_frame(&mut stream, Reply::Ok(&name).encode().as_bytes()).await.map_err(|e| e.to_string())?;
            write_frame(&mut stream, proxy.ca_pem.as_bytes()).await.map_err(|e| e.to_string())?;
            let env = kuroko_shared::env::encode(&proxy.clients[&name].env);
            write_frame(&mut stream, env.as_bytes()).await.map_err(|e| e.to_string())?;
            Ok((stream, name, id))
        }
        Err(reason) => {
            let _ = write_frame(&mut stream, Reply::Refused(&reason).encode().as_bytes()).await;
            Err(reason)
        }
    }
}
