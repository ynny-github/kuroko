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
use crate::core::join::{JoinError, Joined, Requested, connect, read_token, request};
use crate::core::steer::{ADDRESS, PEER};
use futures::{SinkExt, StreamExt};
use kuroko_shared::join::identity::Identity;
use kuroko_shared::join::{Hello, Invitation, Location};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub const BIN: &str = "/usr/local/libexec/kuroko-client";
/// Only root can open it, so only root can hand the carrier an invitation.
const SOCKET: &str = "/var/run/kuroko-client.sock";
/// The proxy this host joined and the name it has there, kept across reboots so the
/// carrier comes back by itself at start. Public information: no key, no secret.
pub const SAVED: &str = "/etc/kuroko/proxy.toml";
/// The resume token the proxy handed over last (ADR 0021): root's alone. It works
/// once, from this host's address, for 30 days; a new one replaces it on every connection.
pub const TOKEN: &str = "/etc/kuroko/token";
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

/// How the carrier gets in, the first time and after it is turned away.
#[derive(Clone, Debug, PartialEq)]
pub enum Entry {
    /// Once with the invitation, then with the key alone. Turned away later (revoked,
    /// replaced, expired): stop, and block until someone brings a new invitation.
    Invitation(Invitation),
    /// With the resume token on disk if there is one; else ask under this name, show
    /// the proxy's code, and wait for someone at the proxy to approve. Then the key
    /// alone. Turned away later: the same again, with a new key.
    Request { location: Location, name: String },
}

impl Entry {
    fn location(&self) -> Location {
        match self {
            Entry::Invitation(invitation) => invitation.location(),
            Entry::Request { location, .. } => location.clone(),
        }
    }
}

/// What the session is doing, for the daemon's log and for whoever asks at the socket.
#[derive(Clone, Debug, PartialEq)]
pub enum Status {
    Connecting,
    /// Parked at the proxy; the person reads this code here and approves there.
    Pending(String),
    Joined { name: String, ca_pem: String },
    /// Not in now, trying again by itself.
    Retrying(String),
    /// Not in, and done trying: the invitation did not work.
    Failed(String),
}

/// The saved form of `Entry::Request`.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
struct Saved {
    proxy: String,
    name: String,
}

impl Saved {
    fn parse(text: &str) -> Result<Entry, String> {
        let saved: Saved = toml::from_str(text).map_err(|e| e.to_string())?;
        let location: Location = saved.proxy.parse()?;
        kuroko_shared::join::check_name(&saved.name).map_err(|e| e.to_string())?;
        Ok(Entry::Request { location, name: saved.name })
    }

    fn render(location: &Location, name: &str) -> String {
        let saved = Saved { proxy: location.to_string(), name: name.to_string() };
        format!("# Written by kuroko-client: the proxy this host asks to join, and the name it asks for.\n{}", toml::to_string(&saved).expect("two strings"))
    }
}

/// The saved request, if there is one. A file others can write is refused: it could
/// point the host at a proxy of theirs.
pub fn saved() -> Result<Option<Entry>, String> {
    use std::os::unix::fs::MetadataExt;
    let meta = match fs::metadata(SAVED) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{SAVED}: {e}")),
    };
    crate::core::os::root_only(SAVED, meta.uid(), meta.mode())?;
    Saved::parse(&fs::read_to_string(SAVED).map_err(|e| format!("{SAVED}: {e}"))?).map(Some).map_err(|e| format!("{SAVED}: {e}"))
}

fn save(location: &Location, name: &str) -> Result<(), String> {
    fs::create_dir_all("/etc/kuroko").map_err(|e| format!("/etc/kuroko: {e}"))?;
    fs::write(SAVED, Saved::render(location, name)).map_err(|e| format!("{SAVED}: {e}"))
}

/// What `Carry::Tun` holds while the daemon runs.
struct Tunnel {
    pf: Arc<os::Steering>,
    tun: Arc<tokio::sync::Mutex<TunFramed>>,
    name: String,
}

/// The one session with the proxy, and what it is doing.
struct Session {
    entry: Entry,
    task: JoinHandle<()>,
    status: watch::Receiver<Status>,
}

/// The resident carrier: keeps one session with the proxy, started from the saved
/// request at boot or from what comes in on the socket. With `Carry::Tun` it also
/// holds the TUN and steers into it.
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

    // After a reboot, nobody has to come here: the carrier comes back with its token,
    // or asks and the person approves at the proxy.
    let mut session: Option<Session> = match saved() {
        Ok(Some(entry)) => start(entry, &features, tunnel.as_ref()).ok(),
        Ok(None) => None,
        Err(e) => {
            eprintln!("kuroko-client: {e}; not asking the proxy by itself");
            None
        }
    };

    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|e| e.to_string())?;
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
                let wanted = match line.trim() {
                    "request" => saved().and_then(|found| found.ok_or_else(|| format!("nothing is saved in {SAVED}; run kuroko-client request <client> <location> first"))),
                    text => text.parse::<Invitation>().map(Entry::Invitation),
                };
                match wanted {
                    Err(e) => {
                        let _ = write.write_all(format!("error {e}\n").as_bytes()).await;
                    }
                    Ok(entry) => {
                        // A new invitation, or a changed request, replaces whatever session there was;
                        // the same request still under way is followed, not started again.
                        let same = session.as_ref().is_some_and(|s| s.entry == entry && !s.task.is_finished());
                        if !same || matches!(entry, Entry::Invitation(_)) {
                            if let Some(old) = session.take() {
                                old.task.abort();
                                let _ = old.task.await;
                            }
                            session = match start(entry, &features, tunnel.as_ref()) {
                                Ok(started) => Some(started),
                                Err(e) => {
                                    let _ = write.write_all(format!("error {e}\n").as_bytes()).await;
                                    continue;
                                }
                            };
                        }
                        match &session {
                            Some(s) => {
                                let mut status = s.status.clone();
                                tokio::spawn(async move { follow(&mut status, &mut write).await });
                            }
                            None => {
                                let _ = write.write_all(b"error could not start a session; see the log\n").await;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Reports a session's progress on the socket, as lines, until it is in or has given up.
async fn follow(status: &mut watch::Receiver<Status>, write: &mut tokio::net::unix::OwnedWriteHalf) {
    loop {
        // Copied out, so the lock on the status is not held across the write.
        let (line, done) = match &*status.borrow_and_update() {
            Status::Connecting => (None, false),
            Status::Pending(code) => (Some(format!("pending {code}\n")), false),
            Status::Retrying(reason) => (Some(format!("note {reason}\n")), false),
            // The CA follows on the next lines, for `join` to trust.
            Status::Joined { name, ca_pem } => (Some(format!("ok joined as {name}\n{}\n", ca_pem.trim_end())), true),
            Status::Failed(reason) => (Some(format!("error {reason}\n")), true),
        };
        if let Some(line) = line
            && write.write_all(line.as_bytes()).await.is_err()
        {
            return;
        }
        if done {
            return;
        }
        if status.changed().await.is_err() {
            let _ = write.write_all(b"error the session ended\n").await;
            return;
        }
    }
}

/// Checks the proxy's address, lets the carrier reach it, and starts the session.
fn start(entry: Entry, features: &Features, tunnel: Option<&Tunnel>) -> Result<Session, String> {
    // shortcut: the proxy must be an IP, since name lookups are blocked until joined; resolve it first if names are wanted
    let proxy: SocketAddr = entry.location().address.parse().map_err(|_| "the proxy's address must be an IP and port".to_string())?;
    if proxy.ip().is_loopback() {
        return Err("kuroko-client cannot be used on the proxy's own host: the proxy's traffic would loop back into it".into());
    }
    if let Some(t) = tunnel {
        t.pf.set(None, Some(proxy))?;
    }
    let (sender, status) = watch::channel(Status::Connecting);
    let carried = tunnel.map(|t| (t.pf.clone(), t.tun.clone(), t.name.clone()));
    let task = tokio::spawn(session(entry.clone(), features.clone(), carried, proxy, sender));
    Ok(Session { entry, task, status })
}

/// Gets in, carries until the connection is lost, gets back in; for as long as the
/// entry allows.
async fn session(entry: Entry, features: Features, carried: Option<(Arc<os::Steering>, Arc<tokio::sync::Mutex<TunFramed>>, String)>, proxy: SocketAddr, status: watch::Sender<Status>) {
    let tailscale = carried.is_none();
    let proxy_ip = proxy.ip().to_string();
    let location = entry.location();
    let mut guard = match &carried {
        Some((_, tun, _)) => Some(tun.lock().await),
        None => None,
    };
    let mut me = Identity::generate();
    let mut member = false;
    let mut wait = Duration::from_secs(1);
    let keep = Some(Path::new(TOKEN));
    loop {
        let got = match (&entry, member) {
            (_, true) => connect(&location.address, &location.proxy_id, &me, Hello::Resume, keep).await,
            (Entry::Invitation(invitation), false) => connect(&location.address, &location.proxy_id, &me, Hello::Join(&invitation.secret), keep).await,
            // A token from before the reboot brings the new key back without anyone's help.
            (Entry::Request { .. }, false) if read_token(Path::new(TOKEN)).is_some() => {
                let token = read_token(Path::new(TOKEN)).unwrap_or_default();
                match connect(&location.address, &location.proxy_id, &me, Hello::Token(&token), keep).await {
                    Err(JoinError::Refused(reason)) => {
                        // Dead for good (expired, revoked, or copied and used): ask instead, right away.
                        eprintln!("kuroko-client: the proxy refused the resume token: {reason}; asking for approval instead");
                        let _ = status.send(Status::Retrying(format!("the resume token was refused: {reason}")));
                        if fs::remove_file(TOKEN).is_ok() {
                            continue;
                        }
                        Err(JoinError::Refused(reason)) // the file stays: wait before trying again
                    }
                    other => other,
                }
            }
            (Entry::Request { name, .. }, false) => match request(&location.address, &location.proxy_id, &me, name, keep).await {
                Ok(Requested::In(stream, joined)) => Ok((stream, joined)),
                Ok(Requested::Pending(waiting)) => {
                    eprintln!("kuroko-client: asked to join as {name}; on the proxy's host, run: kuroko approve <config.toml> {}", waiting.code);
                    let _ = status.send(Status::Pending(waiting.code.clone()));
                    wait = Duration::from_secs(1);
                    waiting.decided().await
                }
                Err(e) => Err(e),
            },
        };
        match got {
            Ok((stream, joined)) => {
                if let Some((pf, _, tun)) = &carried
                    && let Err(e) = pf.set(Some(tun), Some(proxy))
                {
                    eprintln!("kuroko-client: could not steer into the TUN: {e}");
                }
                eprintln!("kuroko-client: {} as {}", if member { "reconnected" } else { "joined" }, joined.name);
                // So the carrier comes back by itself after a reboot, however it got in this time.
                if let Err(e) = save(&location, &joined.name) {
                    eprintln!("kuroko-client: {e}");
                }
                member = true;
                wait = Duration::from_secs(1);
                let _ = status.send(Status::Joined { name: joined.name.clone(), ca_pem: joined.ca_pem.clone() });
                after_connect(&features, &joined, tailscale, &proxy_ip);
                let lost = match guard.as_mut() {
                    Some(tun) => {
                        let (mut to_tun, mut from_tun) = (&mut **tun).split();
                        carry(stream, &mut to_tun, &mut from_tun).await
                    }
                    None => {
                        let ip = proxy_ip.clone();
                        idle(stream, KEEP_DNS, || {
                            if let Err(e) = os::point_dns_for_tailscale(&ip) {
                                eprintln!("kuroko-client: could not point name resolution at the proxy: {e}");
                            }
                        })
                        .await
                    }
                };
                eprintln!("kuroko-client: connection to the proxy lost: {lost}");
                unpoint_dns(tailscale);
                let _ = status.send(Status::Retrying(format!("connection lost: {lost}")));
            }
            Err(JoinError::Refused(reason)) => match &entry {
                Entry::Invitation(_) => {
                    if let Some((pf, _, _)) = &carried {
                        eprintln!("kuroko-client: the proxy refused: {reason}; blocking until invited again");
                        let _ = pf.set(None, None);
                    } else {
                        eprintln!("kuroko-client: the proxy refused: {reason}; waiting for a new invitation");
                    }
                    let _ = status.send(Status::Failed(reason));
                    return;
                }
                Entry::Request { .. } => {
                    // Not a member (any more): ask again, as a new key, the way a reboot would.
                    if member {
                        if let Some((pf, _, _)) = &carried {
                            let _ = pf.set(None, Some(proxy));
                        }
                        me = Identity::generate();
                        member = false;
                    }
                    eprintln!("kuroko-client: the proxy refused: {reason}; asking again in {}s", wait.as_secs());
                    let _ = status.send(Status::Retrying(format!("the proxy refused: {reason}")));
                }
            },
            // The first try with an invitation is the person's: they see the error and decide.
            Err(e) if !member && matches!(entry, Entry::Invitation(_)) => {
                if let Some((pf, _, _)) = &carried {
                    let _ = pf.set(None, None);
                }
                let _ = status.send(Status::Failed(e.to_string()));
                return;
            }
            Err(e) => {
                eprintln!("kuroko-client: trying again in {}s: {e}", wait.as_secs());
                let _ = status.send(Status::Retrying(e.to_string()));
            }
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(RETRY_MAX);
    }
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
    ask(&invitation.to_string(), features).await
}

/// Has the running carrier ask the proxy to let this host in, as saved by `setup` or
/// `request <client> <location>`, shows the code to approve, and waits for the decision.
pub async fn request_entry(entry: Option<(String, Location)>, features: &[Arc<dyn Feature>]) -> Result<(), String> {
    if !is_root() {
        return Err("request needs root: run it with sudo".into());
    }
    if let Some((name, location)) = entry {
        kuroko_shared::join::check_name(&name).map_err(|e| e.to_string())?;
        save(&location, &name)?;
    }
    ask("request", features).await
}

/// One line to the carrier, then its report: notes and codes while it tries, and the outcome.
async fn ask(line: &str, features: &[Arc<dyn Feature>]) -> Result<(), String> {
    let conn = UnixStream::connect(SOCKET).await.map_err(|e| format!("{SOCKET}: {e} (is kuroko-client set up, and are you root?)"))?;
    let (read, mut write) = conn.into_split();
    write.write_all(format!("{line}\n").as_bytes()).await.map_err(|e| e.to_string())?;
    let mut lines = BufReader::new(read).lines();
    loop {
        let Some(line) = lines.next_line().await.map_err(|e| e.to_string())? else {
            return Err(format!("no answer from kuroko-client; see {}", service::LOG_HINT));
        };
        match line.trim().split_once(' ') {
            Some(("pending", code)) => {
                eprintln!("waiting for approval. On the proxy's host, run:\n\n  kuroko approve <config.toml> {code}\n");
            }
            Some(("note", text)) => eprintln!("kuroko-client: {text}"),
            Some(("ok", message)) => {
                eprintln!("{message}");
                let mut ca_pem = String::new();
                while let Some(line) = lines.next_line().await.map_err(|e| e.to_string())? {
                    ca_pem.push_str(&line);
                    ca_pem.push('\n');
                }
                // Here, not in the daemon: macOS may ask the person at the terminal to approve.
                let name = message.trim_start_matches("joined as ").to_string();
                let joined = Joined { name, ca_pem, env: Vec::new(), rejected_env: Vec::new(), token: String::new() };
                return features.iter().try_for_each(|feature| feature.joined_here(&joined));
            }
            Some(("error", reason)) => return Err(reason.to_string()),
            _ => return Err(format!("unexpected answer from kuroko-client: {line}")),
        }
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

/// `entry` reads it when it is needed, after the checks and the confirmation.
pub async fn setup(yes: bool, carry: Carry, entry: impl FnOnce() -> Result<Entry, String>, features: &[Arc<dyn Feature>]) -> Result<(), String> {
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
    let entry = entry()?;

    service::remove();
    if carry == Carry::Tun {
        os::prepare()?;
    }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    fs::create_dir_all("/usr/local/libexec").map_err(|e| e.to_string())?;
    fs::copy(&me, BIN).map_err(|e| format!("{BIN}: {e}"))?;
    fs::set_permissions(BIN, fs::Permissions::from_mode(0o755)).map_err(|e| format!("{BIN}: {e}"))?;
    // A fresh start: no token from an earlier membership of this host. With a request,
    // the saving is done before the carrier starts, so it asks by itself.
    let _ = fs::remove_file(TOKEN);
    match &entry {
        Entry::Request { location, name } => save(location, name)?,
        Entry::Invitation(_) => {
            let _ = fs::remove_file(SAVED);
        }
    }
    service::install(carry == Carry::Tailscale)?;

    for _ in 0..50 {
        if UnixStream::connect(SOCKET).await.is_ok() {
            return match entry {
                Entry::Invitation(invitation) => join(invitation, features).await,
                Entry::Request { .. } => ask("request", features).await,
            };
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
    for path in [BIN, SOCKET, SAVED, TOKEN] {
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

    #[test]
    fn the_saved_request_round_trips_and_bad_ones_are_refused() {
        let location: Location = "kuroko://192.168.64.1:7000/ABCD-EFGH".parse().unwrap();
        let text = Saved::render(&location, "agent-vm");
        assert!(text.starts_with("# Written by kuroko-client"), "{text}");
        assert_eq!(Saved::parse(&text).unwrap(), Entry::Request { location, name: "agent-vm".into() });
        for bad in ["", "proxy = \"kuroko://a/b\"", "proxy = \"kuroko://a/b#secret\"\nname = \"x\"", "proxy = \"kuroko://a/b\"\nname = \"../x\"", "proxy = \"kuroko://a/b\"\nname = \"x\"\nsecret = \"s\""] {
            assert!(Saved::parse(bad).is_err(), "{bad:?}");
        }
    }

    /// A follower sees each code and note as it comes, then the outcome with the CA.
    #[tokio::test]
    async fn a_follower_gets_the_codes_then_the_outcome() {
        let (sender, mut status) = watch::channel(Status::Connecting);
        let path = std::env::temp_dir().join(format!("kuroko-follow-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let client = UnixStream::connect(&path).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let (_, mut write) = server.into_split();
        let following = tokio::spawn(async move { follow(&mut status, &mut write).await });
        // A watch keeps only the latest value; the real changes are seconds apart.
        for status in [
            Status::Pending("ABCD-EFGH".into()),
            Status::Retrying("not approved in time".into()),
            Status::Pending("IJKL-MNOP".into()),
            Status::Joined { name: "agent-vm".into(), ca_pem: "-----CA-----\n".into() },
        ] {
            tokio::time::sleep(Duration::from_millis(20)).await;
            sender.send(status).unwrap();
        }
        following.await.unwrap();
        let mut got = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut BufReader::new(client), &mut got).await.unwrap();
        assert_eq!(got, "pending ABCD-EFGH\nnote not approved in time\npending IJKL-MNOP\nok joined as agent-vm\n-----CA-----\n");
        let _ = fs::remove_file(&path);
    }
}
