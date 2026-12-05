//! macOS: launchd starts the carrier at boot; it holds the TUN, waits for
//! invitations on a root-only socket, and keeps one session with the proxy.

use crate::core::carrier::carry;
use crate::core::feature::{Feature, Features, connected};
use crate::core::join::{JoinError, Joined, connect};
use crate::core::os::{launchctl, run};
use crate::core::steer::Steer;
use crate::core::steer::macos::{ADDRESS, ADDRESS6, ANCHOR, PEER, Pf, pfctl, point_dns_at_proxy, release_pf, restore_dns};
use futures::StreamExt;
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

const LABEL: &str = "kuroko.tun";
const PLIST: &str = "/Library/LaunchDaemons/kuroko.tun.plist";
pub const BIN: &str = "/usr/local/libexec/kuroko-tun";
/// Only root can open it, so only root can hand the carrier an invitation.
const SOCKET: &str = "/var/run/kuroko-tun.sock";
const LOG: &str = "/var/log/kuroko-tun.log";
const RETRY_MAX: Duration = Duration::from_secs(30);

type TunFramed = tokio_util::codec::Framed<tun::AsyncDevice, tun::TunPacketCodec>;

/// The resident carrier: holds the TUN, waits for invitations on the socket, and
/// keeps one session with the proxy.
pub async fn daemon(steer: Steer, features: Features) -> Result<(), String> {
    let pf = Arc::new(Pf::start(steer.clone())?);
    let mut config = tun::Configuration::default();
    config.address(ADDRESS).destination(PEER.parse::<std::net::Ipv4Addr>().unwrap()).netmask((255, 255, 255, 252)).up();
    let device = tun::create_as_async(&config).map_err(|e| format!("tun: {e}"))?;
    let tun_name = tun::AbstractDevice::tun_name(&*device).map_err(|e| format!("tun: {e}"))?;
    run("/sbin/ifconfig", &[&tun_name, "inet6", ADDRESS6, "prefixlen", "64"])?;
    let tun = Arc::new(tokio::sync::Mutex::new(device.into_framed()));

    let _ = fs::remove_file(SOCKET);
    let listener = UnixListener::bind(SOCKET).map_err(|e| format!("{SOCKET}: {e}"))?;
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o600)).map_err(|e| format!("{SOCKET}: {e}"))?;
    eprintln!("kuroko-tun: {tun_name} ready, waiting for an invitation on {SOCKET}");
    for feature in features.iter() {
        feature.start(&steer)?;
    }

    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut session: Option<JoinHandle<()>> = None;
    loop {
        tokio::select! {
            _ = stop.recv() => {
                let _ = pf.set(None, None);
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
                        match start(invitation, &steer, &features, pf.clone(), tun.clone(), tun_name.clone()).await {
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
async fn start(
    invitation: Invitation,
    steer: &Steer,
    features: &Features,
    pf: Arc<Pf>,
    tun: Arc<tokio::sync::Mutex<TunFramed>>,
    tun_name: String,
) -> Result<(JoinHandle<()>, Joined), String> {
    let proxy = match steer {
        // shortcut: --all needs the proxy as an IP, since name lookups are blocked until joined; resolve it first if names are wanted
        Steer::All => {
            let address: SocketAddr = invitation.address.parse().map_err(|_| "with --all the invitation's address must be an IP and port")?;
            if address.ip().is_loopback() {
                return Err("--all cannot be used on the proxy's own host: the proxy's traffic would loop back into it".into());
            }
            Some(address)
        }
        Steer::User(_) => None,
    };
    pf.set(None, proxy)?;
    let me = Identity::generate();
    let (stream, joined) = match connect(&invitation.address, &invitation.proxy_id, &me, Hello::Join(&invitation.secret)).await {
        Ok(joined) => joined,
        Err(e) => {
            pf.set(None, None)?;
            return Err(e.to_string());
        }
    };
    pf.set(Some(&tun_name), proxy)?;
    connected(features, steer, &joined);
    let (steer, features) = (steer.clone(), features.clone());
    let handle = tokio::spawn(async move {
        let mut guard = tun.lock().await;
        let (mut to_tun, mut from_tun) = (&mut *guard).split();
        let mut stream = Some(stream);
        let mut wait = Duration::from_secs(1);
        loop {
            if let Some(live) = stream.take() {
                let lost = carry(live, &mut to_tun, &mut from_tun).await;
                eprintln!("kuroko-tun: connection to the proxy lost: {lost}");
                wait = Duration::from_secs(1);
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(RETRY_MAX);
            match connect(&invitation.address, &invitation.proxy_id, &me, Hello::Resume).await {
                Ok((live, joined)) => {
                    eprintln!("kuroko-tun: reconnected");
                    connected(&features, &steer, &joined);
                    stream = Some(live);
                }
                Err(JoinError::Refused(reason)) => {
                    eprintln!("kuroko-tun: the proxy refused: {reason}; blocking until invited again");
                    let _ = pf.set(None, None);
                    return;
                }
                Err(e) => eprintln!("kuroko-tun: reconnecting in {}s: {e}", wait.as_secs()),
            }
        }
    });
    Ok((handle, joined))
}

/// Hands an invitation to the running carrier and reports what happened.
pub async fn join(invitation: Invitation, features: &[Arc<dyn Feature>]) -> Result<(), String> {
    let conn = UnixStream::connect(SOCKET).await.map_err(|e| format!("{SOCKET}: {e} (is kuroko-tun set up, and are you root?)"))?;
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
        _ => Err("no answer from kuroko-tun; see /var/log/kuroko-tun.log".into()),
    }
}

fn is_root() -> bool {
    Command::new("/usr/bin/id").arg("-u").output().is_ok_and(|o| o.stdout == b"0\n")
}

fn plist(steer: &Steer) -> String {
    let steer_args = match steer {
        Steer::User(name) => format!("<string>--user</string><string>{name}</string>"),
        Steer::All => "<string>--all</string>".into(),
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array><string>{BIN}</string><string>daemon</string>{steer_args}</array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>{LOG}</string>
</dict>
</plist>
"#
    )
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
pub async fn setup(steer: Steer, yes: bool, invitation: impl FnOnce() -> Result<Invitation, String>, features: &[Arc<dyn Feature>]) -> Result<(), String> {
    if !is_root() {
        return Err("setup needs root: run it with sudo".into());
    }
    match &steer {
        Steer::User(name) => {
            let exists = Command::new("/usr/bin/id").args(["-u", name]).output().is_ok_and(|o| o.status.success());
            if !exists || name == "root" {
                return Err(format!("{name}: no such user, or one that must not be steered"));
            }
        }
        Steer::All => {
            eprintln!(
                "warning: --all sends every user's traffic on this host through the proxy, including your own.\n\
                 Until kuroko-tun has joined, after every reboot for example, the whole host cannot reach the network."
            );
            if !yes && !confirm("continue?") {
                return Err("cancelled; pass --yes to skip this question".into());
            }
        }
    }
    let invitation = invitation()?;

    let _ = launchctl(&["bootout", &format!("system/{LABEL}")]);
    match steer {
        // Name lookups go out from a shared system service, so only --all can steer them (ADR 0005).
        Steer::All => point_dns_at_proxy()?,
        Steer::User(_) => restore_dns()?,
    }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    fs::create_dir_all("/usr/local/libexec").map_err(|e| e.to_string())?;
    fs::copy(&me, BIN).map_err(|e| format!("{BIN}: {e}"))?;
    fs::set_permissions(BIN, fs::Permissions::from_mode(0o755)).map_err(|e| format!("{BIN}: {e}"))?;
    fs::write(PLIST, plist(&steer)).map_err(|e| format!("{PLIST}: {e}"))?;
    fs::set_permissions(PLIST, fs::Permissions::from_mode(0o644)).map_err(|e| format!("{PLIST}: {e}"))?;
    launchctl(&["bootstrap", "system", PLIST])?;

    for _ in 0..50 {
        if UnixStream::connect(SOCKET).await.is_ok() {
            return join(invitation, features).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Err(format!("kuroko-tun did not start; see {LOG}"))
}

pub fn uninstall(features: &[Arc<dyn Feature>]) -> Result<(), String> {
    if !is_root() {
        return Err("uninstall needs root: run it with sudo".into());
    }
    let _ = launchctl(&["bootout", &format!("system/{LABEL}")]);
    pfctl(&["-a", ANCHOR, "-F", "all"], None)?;
    release_pf();
    restore_dns()?;
    features.iter().for_each(|feature| feature.uninstall());
    for path in [PLIST, BIN, SOCKET] {
        let _ = fs::remove_file(path);
    }
    eprintln!("removed kuroko-tun; the steered traffic now goes out directly");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_runs_the_installed_binary_as_a_daemon() {
        let p = plist(&Steer::User("agent".into()));
        assert!(p.contains("<string>/usr/local/libexec/kuroko-tun</string><string>daemon</string><string>--user</string><string>agent</string>"));
        assert!(plist(&Steer::All).contains("<string>daemon</string><string>--all</string>"));
    }
}
