//! The resident carrier and the commands that install, join and remove it. What
//! differs by OS is how traffic is steered (`core::steer`) and how the carrier is
//! run as a service (`macos`, `linux`).

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "linux")]
use crate::core::steer::linux as os;
#[cfg(target_os = "macos")]
use crate::core::steer::macos as os;
#[cfg(target_os = "linux")]
use linux as service;
#[cfg(target_os = "macos")]
use macos as service;

use crate::core::carrier::carry;
use crate::core::feature::{Feature, Features, connected};
use crate::core::join::{JoinError, Joined, connect};
use crate::core::steer::{ADDRESS, PEER};
use futures::{SinkExt, StreamExt};
use kuroko_shared::join::identity::Identity;
use kuroko_shared::join::{Hello, Invitation};
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinHandle;

pub const BIN: &str = "/usr/local/libexec/kuroko-client";
/// Only root can open it, so only root can hand the carrier an invitation.
const SOCKET: &str = "/var/run/kuroko-client.sock";
const RETRY_MAX: Duration = Duration::from_secs(30);

type TunFramed = tokio_util::codec::Framed<tun::AsyncDevice, tun::TunPacketCodec>;

/// How this host's packets reach the proxy.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Carry {
    /// Our TUN and steering: the whole host's traffic, carried over the TLS connection.
    Tun,
    /// A Tailscale exit node running the proxy carries them (ADR 0019); we only join,
    /// set the host up and point its resolver at the proxy.
    Tailscale,
}

/// What `Carry::Tun` holds while the daemon runs.
struct Tunnel {
    pf: Arc<os::Steering>,
    tun: Arc<tokio::sync::Mutex<TunFramed>>,
    name: String,
}

/// The resident carrier: waits for invitations on the socket and keeps one session
/// with the proxy. With `Carry::Tun` it also holds the TUN and steers into it.
pub async fn daemon(features: Features, carry: Carry) -> Result<(), String> {
    let tunnel = match carry {
        Carry::Tailscale => None,
        Carry::Tun => {
            let pf = Arc::new(os::Steering::start()?);
            let mut config = tun::Configuration::default();
            config.address(ADDRESS).destination(PEER.parse::<std::net::Ipv4Addr>().unwrap()).netmask((255, 255, 255, 252)).up();
            let device = tun::create_as_async(&config).map_err(|e| format!("tun: {e}"))?;
            let name = tun::AbstractDevice::tun_name(&*device).map_err(|e| format!("tun: {e}"))?;
            os::tun_ready(&name)?;
            Some(Tunnel { pf, tun: Arc::new(tokio::sync::Mutex::new(device.into_framed())), name })
        }
    };

    if tunnel.is_none() {
        // Until joined, and whenever the proxy is out of reach, the host resolves names
        // itself: tailscaled needs that to come up (its control server is a name).
        unpoint_dns(true);
    }
    let _ = fs::remove_file(SOCKET);
    let listener = UnixListener::bind(SOCKET).map_err(|e| format!("{SOCKET}: {e}"))?;
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o600)).map_err(|e| format!("{SOCKET}: {e}"))?;
    match &tunnel {
        Some(t) => eprintln!("kuroko-client: {} ready, waiting for an invitation on {SOCKET}", t.name),
        None => eprintln!("kuroko-client: carried by Tailscale, waiting for an invitation on {SOCKET}"),
    }
    for feature in features.iter() {
        feature.start()?;
    }

    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut session: Option<JoinHandle<()>> = None;
    loop {
        tokio::select! {
            _ = stop.recv() => {
                if let Some(t) = &tunnel {
                    let _ = t.pf.set(None, None);
                }
                unpoint_dns(tunnel.is_none());
                features.iter().for_each(|feature| feature.stop());
                let _ = fs::remove_file(SOCKET);
                return Ok(());
            }
            accepted = listener.accept() => {
                let Ok((conn, _)) = accepted else { continue };
                let (read, mut write) = conn.into_split();
                let mut line = String::new();
                let _ = BufReader::new(read).read_line(&mut line).await;
                let reply = match line.parse::<Invitation>() {
                    Err(e) => format!("error {e}"),
                    Ok(invitation) => {
                        // A new invitation replaces whatever session there was.
                        if let Some(old) = session.take() {
                            old.abort();
                            let _ = old.await;
                        }
                        match start(invitation, &features, tunnel.as_ref()).await {
                            Ok((handle, joined)) => {
                                session = Some(handle);
                                // The CA follows on the next lines, for `join` to trust.
                                format!("ok joined as {}\n{}", joined.name, joined.ca_pem.trim_end())
                            }
                            Err(e) => format!("error {e}"),
                        }
                    }
                };
                let _ = write.write_all(format!("{reply}\n").as_bytes()).await;
            }
        }
    }
}

/// Joins with the invitation, then hands the connection to a session task.
async fn start(invitation: Invitation, features: &Features, tunnel: Option<&Tunnel>) -> Result<(JoinHandle<()>, Joined), String> {
    // shortcut: the proxy must be an IP, since name lookups are blocked until joined; resolve it first if names are wanted
    let proxy: SocketAddr = invitation.address.parse().map_err(|_| "the invitation's address must be an IP and port")?;
    if proxy.ip().is_loopback() {
        return Err("kuroko-client cannot be used on the proxy's own host: the proxy's traffic would loop back into it".into());
    }
    if let Some(t) = tunnel {
        t.pf.set(None, Some(proxy))?;
    }
    let me = Identity::generate();
    let (stream, joined) = match connect(&invitation.address, &invitation.proxy_id, &me, Hello::Join(&invitation.secret)).await {
        Ok(joined) => joined,
        Err(e) => {
            if let Some(t) = tunnel {
                t.pf.set(None, None)?;
            }
            return Err(e.to_string());
        }
    };
    if let Some(t) = tunnel {
        t.pf.set(Some(&t.name), Some(proxy))?;
    }
    let proxy_ip = proxy.ip().to_string();
    let carried = tunnel.map(|t| (t.pf.clone(), t.tun.clone()));
    after_connect(features, &joined, carried.is_none(), &proxy_ip);
    let features = features.clone();
    let handle = tokio::spawn(async move {
        let mut guard = match &carried {
            Some((_, tun)) => Some(tun.lock().await),
            None => None,
        };
        let mut stream = Some(stream);
        let mut wait = Duration::from_secs(1);
        loop {
            if let Some(live) = stream.take() {
                let lost = match guard.as_mut() {
                    Some(tun) => {
                        let (mut to_tun, mut from_tun) = (&mut **tun).split();
                        carry(live, &mut to_tun, &mut from_tun).await
                    }
                    None => {
                        let ip = proxy_ip.clone();
                        idle(live, KEEP_DNS, || {
                            if let Err(e) = os::point_dns_for_tailscale(&ip) {
                                eprintln!("kuroko-client: could not point name resolution at the proxy: {e}");
                            }
                        })
                        .await
                    }
                };
                eprintln!("kuroko-client: connection to the proxy lost: {lost}");
                unpoint_dns(carried.is_none());
                wait = Duration::from_secs(1);
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(RETRY_MAX);
            match connect(&invitation.address, &invitation.proxy_id, &me, Hello::Resume).await {
                Ok((live, joined)) => {
                    eprintln!("kuroko-client: reconnected");
                    after_connect(&features, &joined, carried.is_none(), &proxy_ip);
                    stream = Some(live);
                }
                Err(JoinError::Refused(reason)) => match &carried {
                    Some((pf, _)) => {
                        eprintln!("kuroko-client: the proxy refused: {reason}; blocking until invited again");
                        let _ = pf.set(None, None);
                        return;
                    }
                    None => {
                        eprintln!("kuroko-client: the proxy refused: {reason}; waiting for a new invitation");
                        return;
                    }
                },
                Err(e) => eprintln!("kuroko-client: reconnecting in {}s: {e}", wait.as_secs()),
            }
        }
    });
    Ok((handle, joined))
}

/// Without a TUN, name resolution goes back to the host's own while the proxy is out of reach.
fn unpoint_dns(tailscale: bool) {
    if tailscale && let Err(e) = os::unpoint_dns_for_tailscale() {
        eprintln!("kuroko-client: could not restore the host's name resolution: {e}");
    }
}

/// After each connection: the features get the environment, and without a TUN the
/// host's resolver is pointed at the proxy again (tailscaled may have reset it).
fn after_connect(features: &[Arc<dyn Feature>], joined: &Joined, tailscale: bool, proxy_ip: &str) {
    connected(features, joined);
    if tailscale && let Err(e) = os::point_dns_for_tailscale(proxy_ip) {
        eprintln!("kuroko-client: could not point name resolution at the proxy: {e}");
    }
}

/// A session that carries nothing: holds the connection so revocation is noticed
/// and the environment is refreshed on reconnect, and runs `keep` every `every` (the
/// resolver setting, which tailscaled's link takes with it when tailscaled restarts).
/// Ends when the proxy closes the connection.
pub async fn idle(stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin, every: Duration, mut keep: impl FnMut()) -> io::Error {
    let mut nothing_in = futures::stream::pending::<io::Result<Vec<u8>>>();
    let mut nothing_out = futures::sink::drain::<Vec<u8>>().sink_map_err(|e: std::convert::Infallible| match e {});
    let kept = async {
        let mut timer = tokio::time::interval(every);
        timer.tick().await; // the first tick is now; the connect just did this
        loop {
            timer.tick().await;
            keep();
        }
    };
    tokio::select! {
        lost = carry(stream, &mut nothing_out, &mut nothing_in) => lost,
        _ = kept => unreachable!("the timer never ends"),
    }
}

/// How often an idle session puts the resolver setting back.
const KEEP_DNS: Duration = Duration::from_secs(30);

/// Hands an invitation to the running carrier and reports what happened.
pub async fn join(invitation: Invitation, features: &[Arc<dyn Feature>]) -> Result<(), String> {
    let conn = UnixStream::connect(SOCKET).await.map_err(|e| format!("{SOCKET}: {e} (is kuroko-client set up, and are you root?)"))?;
    let (read, mut write) = conn.into_split();
    write.write_all(format!("{invitation}\n").as_bytes()).await.map_err(|e| e.to_string())?;
    let mut reply = String::new();
    tokio::io::AsyncReadExt::read_to_string(&mut BufReader::new(read), &mut reply).await.map_err(|e| e.to_string())?;
    let (status, ca_pem) = reply.split_once('\n').unwrap_or((&reply, ""));
    match status.trim().split_once(' ') {
        Some(("ok", message)) => {
            eprintln!("{message}");
            // Here, not in the daemon: macOS may ask the person at the terminal to approve.
            let name = message.trim_start_matches("joined as ").to_string();
            let joined = Joined { name, ca_pem: ca_pem.to_string(), env: Vec::new(), rejected_env: Vec::new() };
            features.iter().try_for_each(|feature| feature.joined_here(&joined))
        }
        Some(("error", reason)) => Err(reason.to_string()),
        _ => Err(format!("no answer from kuroko-client; see {}", service::LOG_HINT)),
    }
}

fn is_root() -> bool {
    Command::new("/usr/bin/id").arg("-u").output().is_ok_and(|o| o.stdout == b"0\n")
}

/// Asks on the terminal, not stdin: stdin carries the invitation.
fn confirm(question: &str) -> bool {
    let Ok(tty) = fs::File::options().read(true).write(true).open("/dev/tty") else { return false };
    let _ = write!(&tty, "{question} [y/N] ");
    let mut answer = String::new();
    let _ = io::BufReader::new(&tty).read_line(&mut answer);
    matches!(answer.trim(), "y" | "Y" | "yes")
}

/// `invitation` reads it when it is needed, after the checks and the confirmation.
pub async fn setup(yes: bool, carry: Carry, invitation: impl FnOnce() -> Result<Invitation, String>, features: &[Arc<dyn Feature>]) -> Result<(), String> {
    if !is_root() {
        return Err("setup needs root: run it with sudo".into());
    }
    match carry {
        Carry::Tun => eprintln!(
            "warning: kuroko-client sends every user's traffic on this host through the proxy, including your own.\n\
             Until kuroko-client has joined, after every reboot for example, the whole host cannot reach the network."
        ),
        Carry::Tailscale => eprintln!(
            "note: this host's traffic is carried by the Tailscale exit node running the proxy, not by kuroko-client.\n\
             Run `tailscale up --exit-node=<the proxy's host> --accept-dns=false` first; kuroko-client only joins, sets the\n\
             host up and points its name resolution at the proxy. Nothing blocks traffic while Tailscale is down."
        ),
    }
    if !yes && !confirm("continue?") {
        return Err("cancelled; pass --yes to skip this question".into());
    }
    let invitation = invitation()?;

    service::remove();
    if carry == Carry::Tun {
        os::prepare()?;
    }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    fs::create_dir_all("/usr/local/libexec").map_err(|e| e.to_string())?;
    fs::copy(&me, BIN).map_err(|e| format!("{BIN}: {e}"))?;
    fs::set_permissions(BIN, fs::Permissions::from_mode(0o755)).map_err(|e| format!("{BIN}: {e}"))?;
    service::install(carry == Carry::Tailscale)?;

    for _ in 0..50 {
        if UnixStream::connect(SOCKET).await.is_ok() {
            return join(invitation, features).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Err(format!("kuroko-client did not start; see {}", service::LOG_HINT))
}

pub fn uninstall(features: &[Arc<dyn Feature>]) -> Result<(), String> {
    if !is_root() {
        return Err("uninstall needs root: run it with sudo".into());
    }
    service::remove();
    os::release()?;
    features.iter().for_each(|feature| feature.uninstall());
    for path in [BIN, SOCKET] {
        let _ = fs::remove_file(path);
    }
    eprintln!("removed kuroko-client; the host's traffic now goes out directly");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_idle_session_ends_when_the_proxy_closes() {
        let (ours, proxy) = tokio::io::duplex(1024);
        let ended = tokio::spawn(idle(ours, Duration::from_secs(3600), || {}));
        drop(proxy);
        let err = tokio::time::timeout(Duration::from_secs(2), ended).await.expect("did not end").unwrap();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    /// tailscaled recreates its link when it restarts, taking the resolver setting with
    /// it, while the session survives: the setting is put back on a timer, not only on connect.
    #[tokio::test]
    async fn an_idle_session_keeps_the_resolver_pointed() {
        let (ours, _proxy) = tokio::io::duplex(1024);
        let kept = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = kept.clone();
        let session = tokio::spawn(idle(ours, Duration::from_millis(10), move || {
            counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }));
        tokio::time::sleep(Duration::from_millis(100)).await;
        session.abort();
        assert!(kept.load(std::sync::atomic::Ordering::Relaxed) >= 2, "pointed again while idle");
    }
}
