//! macOS: launchd starts the carrier at boot, and pf steers traffic into its TUN.
//! The pf rules live in the `com.apple/kuroko` anchor; /etc/pf.conf is left alone.

use crate::{Steer, carry};
use futures::StreamExt;
use kuroko_shared::join::identity::Identity;
use kuroko_shared::join::{Hello, Invitation};
use kuroko_tun::join::{JoinError, Joined, connect};
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinHandle;

const LABEL: &str = "kuroko.tun";
const PLIST: &str = "/Library/LaunchDaemons/kuroko.tun.plist";
const BIN: &str = "/usr/local/libexec/kuroko-tun";
/// Only root can open it, so only root can hand the carrier an invitation.
const SOCKET: &str = "/var/run/kuroko-tun.sock";
const PF_TOKEN: &str = "/var/run/kuroko-tun.pf-token";
const LOG: &str = "/var/log/kuroko-tun.log";
const ANCHOR: &str = "com.apple/kuroko";
/// The steered user's ssh-agent: each connection is carried to the proxy's (ADR 0009).
const AGENT_DIR: &str = "/var/run/kuroko";
const AGENT_SOCKET: &str = "/var/run/kuroko/ssh-agent.sock";
/// Makes the steered users' ssh reach hosts by name through the proxy (ADR 0009).
const SSH_CONFIG: &str = "/etc/ssh/ssh_config.d/kuroko.conf";

// A private point-to-point pair for the interface.
const ADDRESS: (u8, u8, u8, u8) = (10, 209, 0, 1);
const PEER: &str = "10.209.0.2";
// IPv6 packets reach the TUN only once it has an IPv6 address of its own (tested on 26.5).
const ADDRESS6: &str = "fd00:209::1";
/// Where --all points the host's name resolution: it is routed into the TUN, where the proxy answers.
const RESOLVER: &str = PEER;
const SAVED_DNS: &str = "/var/db/kuroko-tun.dns";
/// The proxy's CA as last trusted, to tell whether it changed and to untrust it later.
const TRUSTED_CA: &str = "/var/db/kuroko-tun-ca.pem";
const SYSTEM_KEYCHAIN: &str = "/Library/Keychains/System.keychain";
/// The steered user's environment from the proxy (ADR 0008), as scripts the shells read.
const ENV_SH: &str = "/etc/kuroko/env.sh";
const ENV_FISH: &str = "/etc/kuroko/env.fish";
/// Whose environment it is and which names it set, to undo it later.
const ENV_STATE: &str = "/etc/kuroko/state";
/// Startup files that load env.sh: every zsh reads the first, bash's login shells the second.
const SHELL_STARTUP: [&str; 2] = ["/etc/zshenv", "/etc/bashrc"];
/// fish has no single file every user reads; with --all this one is.
const FISH_SYSTEM: &str = "/usr/local/share/fish/vendor_conf.d/kuroko.fish";
/// The proxy's CA for tools told by a variable, so they need no keychain approval.
const CA_FILE: &str = "/etc/kuroko/ca.pem";
const HOOK_BEGIN: &str = "# kuroko-tun: begin";
const HOOK_END: &str = "# kuroko-tun: end";
const RETRY_MAX: Duration = Duration::from_secs(30);

/// The pf rules for one state of the carrier. Steered traffic is blocked unless
/// the carrier has joined (`tun` is set), so nothing leaks while it is down.
pub fn rules(steer: &Steer, tun: Option<&str>, proxy: Option<SocketAddr>) -> String {
    let who = match steer {
        Steer::User(name) => format!(" user {name}"),
        Steer::All => String::new(),
    };
    // Replies to connections that came in are outbound packets; a state made here
    // lets them through untouched. Ingress is not steered (see ADR 0004).
    let mut rules = format!("pass in quick proto {{ tcp udp }} from any to any{who} keep state\n");
    if let Steer::All = steer {
        // Traffic that never leaves the local network, and that the proxy cannot carry.
        rules += "pass out quick inet proto udp from any port 68 to any port 67\n";
        rules += "pass out quick inet from any to { 224.0.0.0/4, 255.255.255.255, 169.254.0.0/16 }\n";
        rules += "pass out quick inet6 from any to ff00::/8\n";
        // ping could carry data out past the proxy; pf cannot tell users apart for ICMP, so only --all stops it (ADR 0010).
        rules += "block return out quick inet proto icmp icmp-type echoreq\n";
        rules += "block return out quick inet6 proto icmp6 icmp6-type echoreq\n";
    }
    if let (Steer::All, Some(proxy)) = (steer, proxy) {
        // With --all the carrier's own connection to the proxy is steered traffic too.
        rules += &format!("pass out quick proto tcp from any to {} port {}\n", proxy.ip(), proxy.port());
    }
    // A link-local peer is tied to its own interface: macOS drops a reply that comes
    // back through the TUN (tested on 26.5), so it cannot be carried and is refused.
    rules += &format!("block return-icmp6 out quick inet6 proto {{ tcp udp }} from any to fe80::/10{who}\n");
    if let Some(tun) = tun {
        rules += &format!("pass out quick route-to ({tun} {PEER}) inet proto {{ tcp udp }} from any to ! 127.0.0.0/8{who}\n");
        rules += &format!("pass out quick route-to {tun} inet6 proto {{ tcp udp }} from any to ! ::1{who}\n");
    }
    // shortcut: no IPv4 block form fails a local connect at once (tested on macOS 26.5), so blocked IPv4 times out; answer from the TUN if that wait matters
    rules += &format!("block return out quick inet proto {{ tcp udp }} from any to ! 127.0.0.0/8{who}\n");
    rules += &format!("block return-icmp6 out quick inet6 proto {{ tcp udp }} from any to ! ::1{who}\n");
    rules
}

fn pfctl(args: &[&str], input: Option<&str>) -> Result<String, String> {
    let mut child = Command::new("/sbin/pfctl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("pfctl: {e}"))?;
    child.stdin.take().expect("piped").write_all(input.unwrap_or("").as_bytes()).map_err(|e| format!("pfctl: {e}"))?;
    let out = child.wait_with_output().map_err(|e| format!("pfctl: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(format!("pfctl {}: {}", args.join(" "), text.trim()));
    }
    Ok(text)
}

struct Pf {
    steer: Steer,
    lock: Mutex<()>,
}

impl Pf {
    /// Makes sure our anchor is evaluated, enables pf, and blocks steered traffic.
    fn start(steer: Steer) -> Result<Pf, String> {
        let has_anchor = |rules: &str| rules.contains("anchor \"com.apple/*\"");
        if !has_anchor(&pfctl(&["-s", "rules"], None)?) {
            pfctl(&["-f", "/etc/pf.conf"], None)?;
            if !has_anchor(&pfctl(&["-s", "rules"], None)?) {
                return Err("pf's main rules do not evaluate the com.apple anchors; /etc/pf.conf may be modified".into());
            }
        }
        release_pf();
        let enabled = pfctl(&["-E"], None)?;
        if let Some(token) = enabled.lines().find_map(|line| line.strip_prefix("Token : ")) {
            fs::write(PF_TOKEN, token.trim()).map_err(|e| format!("{PF_TOKEN}: {e}"))?;
        }
        let pf = Pf { steer, lock: Mutex::new(()) };
        pf.set(None, None)?;
        Ok(pf)
    }

    fn set(&self, tun: Option<&str>, proxy: Option<SocketAddr>) -> Result<(), String> {
        let _held = self.lock.lock().unwrap();
        pfctl(&["-a", ANCHOR, "-f", "-"], Some(&rules(&self.steer, tun, proxy))).map(|_| ())
    }
}

/// Drops the pf reference a previous run took, so pf goes back to how it was.
fn release_pf() {
    if let Ok(token) = fs::read_to_string(PF_TOKEN) {
        let _ = pfctl(&["-X", token.trim()], None);
        let _ = fs::remove_file(PF_TOKEN);
    }
}

type TunFramed = tokio_util::codec::Framed<tun::AsyncDevice, tun::TunPacketCodec>;

/// The resident carrier: holds the TUN, waits for invitations on the socket, and
/// keeps one session with the proxy.
pub async fn daemon(steer: Steer) -> Result<(), String> {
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
    serve_agent(&steer)?;
    fs::write(SSH_CONFIG, ssh_config(&steer)).map_err(|e| format!("{SSH_CONFIG}: {e}"))?;

    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut session: Option<JoinHandle<()>> = None;
    loop {
        tokio::select! {
            _ = stop.recv() => {
                let _ = pf.set(None, None);
                let _ = fs::remove_dir_all(AGENT_DIR);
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
                        match start(invitation, &steer, pf.clone(), tun.clone(), tun_name.clone()).await {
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
    apply_env(steer, &joined);
    let steer = steer.clone();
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
                    apply_env(&steer, &joined);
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
pub async fn join(invitation: Invitation) -> Result<(), String> {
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
            trust_ca(ca_pem)
        }
        Some(("error", reason)) => Err(reason.to_string()),
        _ => Err("no answer from kuroko-tun; see /var/log/kuroko-tun.log".into()),
    }
}

/// Makes the system trust the proxy's CA, replacing one trusted before.
fn trust_ca(pem: &str) -> Result<(), String> {
    let pem = format!("{}\n", pem.trim());
    if pem.trim().is_empty() || fs::read_to_string(TRUSTED_CA).is_ok_and(|trusted| trusted == pem) {
        return Ok(());
    }
    untrust_ca();
    // Recorded as trusted only once that has worked, so a failed attempt is retried on the next join.
    let pending = format!("{TRUSTED_CA}.pending");
    fs::write(&pending, &pem).map_err(|e| format!("{pending}: {e}"))?;
    let trusted = run("/usr/bin/security", &["add-trusted-cert", "-d", "-r", "trustRoot", "-k", SYSTEM_KEYCHAIN, &pending]);
    if let Err(e) = trusted {
        let _ = fs::remove_file(&pending);
        return Err(format!(
            "trusting the proxy's CA failed: {e}\nmacOS asks for approval on screen: run this from a terminal in the desktop session"
        ));
    }
    fs::rename(&pending, TRUSTED_CA).map_err(|e| format!("{TRUSTED_CA}: {e}"))?;
    eprintln!("trusted the proxy's CA ({})", kuroko_shared::http::CA_NAME);
    Ok(())
}

/// Removes every kuroko CA from the system keychain, with its trust setting.
fn untrust_ca() {
    if std::path::Path::new(TRUSTED_CA).exists() {
        let _ = run("/usr/bin/security", &["remove-trusted-cert", "-d", TRUSTED_CA]);
        let _ = fs::remove_file(TRUSTED_CA);
    }
    let listed = run("/usr/bin/security", &["find-certificate", "-a", "-c", kuroko_shared::http::CA_NAME, "-Z", SYSTEM_KEYCHAIN]);
    for hash in listed.unwrap_or_default().lines().filter_map(|l| l.strip_prefix("SHA-1 hash: ")) {
        let _ = run("/usr/bin/security", &["delete-certificate", "-Z", hash.trim(), SYSTEM_KEYCHAIN]);
    }
}

/// ssh has no host name on the wire, so the proxy could only see an address; going
/// through `ssh-connect` names the host. A direct connection is refused by the proxy.
fn ssh_config(steer: &Steer) -> String {
    let who = match steer {
        Steer::User(name) => format!("localuser {name}"),
        Steer::All => "all".to_string(),
    };
    format!("# Written by kuroko-tun.\nMatch {who}\n  ProxyCommand {BIN} ssh-connect %h %p\n")
}

/// Opens the ssh-agent socket for the steered users and carries each connection
/// through the TUN to the proxy, which answers with this client's keys.
fn serve_agent(steer: &Steer) -> Result<(), String> {
    let _ = fs::remove_dir_all(AGENT_DIR);
    fs::create_dir_all(AGENT_DIR).map_err(|e| format!("{AGENT_DIR}: {e}"))?;
    let listener = UnixListener::bind(AGENT_SOCKET).map_err(|e| format!("{AGENT_SOCKET}: {e}"))?;
    let mode = match steer {
        Steer::User(name) => {
            let id = |flag| run("/usr/bin/id", &[flag, name]).ok().and_then(|id| id.trim().parse::<u32>().ok());
            std::os::unix::fs::chown(AGENT_SOCKET, id("-u"), id("-g")).map_err(|e| format!("{AGENT_SOCKET}: {e}"))?;
            0o600
        }
        Steer::All => 0o666,
    };
    fs::set_permissions(AGENT_SOCKET, fs::Permissions::from_mode(mode)).map_err(|e| format!("{AGENT_SOCKET}: {e}"))?;
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                // Until joined nothing answers through the TUN: give up rather than hang ssh.
                let connect = tokio::net::TcpStream::connect(kuroko_shared::ssh::AGENT_ADDR);
                if let Ok(Ok(mut proxy)) = tokio::time::timeout(Duration::from_secs(5), connect).await {
                    let _ = tokio::io::copy_bidirectional(&mut conn, &mut proxy).await;
                }
            });
        }
    });
    Ok(())
}

/// Replaces the steered user's environment with the proxy's list: in shells,
/// through a line in their startup files, and in apps the user starts, through launchd.
fn apply_env(steer: &Steer, joined: &Joined) {
    for reason in &joined.rejected_env {
        eprintln!("kuroko-tun: ignored an environment variable from the proxy: {reason}");
    }
    let mut vars = joined.env.clone();
    vars.push(("NODE_EXTRA_CA_CERTS".to_string(), CA_FILE.to_string()));
    vars.push(("SSH_AUTH_SOCK".to_string(), AGENT_SOCKET.to_string()));
    let old = EnvState::parse(&fs::read_to_string(ENV_STATE).unwrap_or_default());
    let removed: Vec<String> = old.names.iter().filter(|old| !vars.iter().any(|(name, _)| name == *old)).cloned().collect();
    let user = match steer {
        Steer::User(name) => match run("/usr/bin/id", &["-u", name]) {
            Ok(uid) => Some((name.clone(), uid.trim().to_string())),
            Err(e) => return eprintln!("kuroko-tun: {e}"),
        },
        Steer::All => None,
    };
    let state = EnvState { user: user.as_ref().map(|(name, _)| name.clone()), launchd: gui_uid(steer), names: vars.iter().map(|(n, _)| n.clone()).collect() };
    // Each file is replaced whole, so a shell never reads half of one.
    let replace = |path: &str, text: &str| fs::write(format!("{path}.new"), text).and_then(|_| fs::rename(format!("{path}.new"), path));
    let written = fs::create_dir_all("/etc/kuroko")
        .and_then(|_| replace(CA_FILE, &joined.ca_pem))
        .and_then(|_| replace(ENV_SH, &kuroko_tun::shell::posix_script(&vars, &removed, ENV_SH)))
        .and_then(|_| replace(ENV_FISH, &kuroko_tun::shell::fish_script(&vars, &removed, ENV_FISH)))
        .and_then(|_| replace(ENV_STATE, &state.to_string()));
    if let Err(e) = written {
        return eprintln!("kuroko-tun: /etc/kuroko: {e}");
    }
    let _ = fs::remove_file("/etc/kuroko/env"); // the single file of earlier versions
    let uid = user.as_ref().map(|(_, uid)| uid.as_str());
    for startup in SHELL_STARTUP {
        let text = fs::read_to_string(startup).unwrap_or_default();
        let loaded = format!("{}{}", without_hook(&text), loader(uid));
        if loaded != text
            && let Err(e) = fs::write(startup, loaded)
        {
            eprintln!("kuroko-tun: {startup}: {e}");
        }
    }
    let fish = format!("test -r {ENV_FISH}; and source {ENV_FISH}\n");
    let fished = match &user {
        Some((name, _)) => as_user(name, FISH_USER_WRITE, &fish),
        None => fs::create_dir_all(std::path::Path::new(FISH_SYSTEM).parent().unwrap()).and_then(|_| fs::write(FISH_SYSTEM, &fish)).map_err(|e| e.to_string()),
    };
    if let Err(e) = fished {
        eprintln!("kuroko-tun: fish: {e}");
    }
    if let Some(old_uid) = &old.launchd {
        let kept = |name: &&String| state.launchd.as_ref() == Some(old_uid) && state.names.contains(name);
        unset_gui_env(old_uid, old.names.iter().filter(|name| !kept(name)));
    }
    // Only apps started after this see them, as with any launchd variable.
    if let Some(uid) = &state.launchd {
        for (name, value) in &vars {
            let _ = launchctl(&["asuser", uid, "/bin/launchctl", "setenv", name, value]);
        }
    }
}

/// Removes what `apply_env` added.
fn remove_env() {
    let state = EnvState::parse(&fs::read_to_string(ENV_STATE).unwrap_or_default());
    if let Some(uid) = &state.launchd {
        unset_gui_env(uid, state.names.iter());
    }
    for startup in SHELL_STARTUP {
        let text = fs::read_to_string(startup).unwrap_or_default();
        let rest = without_hook(&text);
        if rest != text {
            let _ = if rest.trim().is_empty() { fs::remove_file(startup) } else { fs::write(startup, rest) };
        }
    }
    let _ = match &state.user {
        Some(name) => as_user(name, FISH_USER_REMOVE, ""),
        None => fs::remove_file(FISH_SYSTEM).map_err(|e| e.to_string()),
    };
    let _ = fs::remove_dir_all("/etc/kuroko");
}

/// Writes stdin to the user's fish conf.d, as that user so a link planted in the
/// home cannot make root write elsewhere. Users without fish get nothing.
const FISH_USER_WRITE: &str = r#"[ -d "$HOME/.config/fish" ] || exit 0; mkdir -p "$HOME/.config/fish/conf.d" && cat > "$HOME/.config/fish/conf.d/kuroko.fish""#;
const FISH_USER_REMOVE: &str = r#"rm -f "$HOME/.config/fish/conf.d/kuroko.fish""#;

fn as_user(name: &str, script: &str, input: &str) -> Result<(), String> {
    let mut child = Command::new("/usr/bin/sudo")
        .args(["-u", name, "-H", "/bin/sh", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    child.stdin.take().unwrap().write_all(input.as_bytes()).map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

fn unset_gui_env<'a>(uid: &str, names: impl Iterator<Item = &'a String>) {
    for name in names {
        let _ = launchctl(&["asuser", uid, "/bin/launchctl", "unsetenv", name]);
    }
}

/// The user whose apps get the variables: the steered one, or with --all whoever is at the screen.
fn gui_uid(steer: &Steer) -> Option<String> {
    let uid = match steer {
        Steer::User(name) => run("/usr/bin/id", &["-u", name]),
        Steer::All => run("/usr/bin/stat", &["-f", "%u", "/dev/console"]),
    };
    uid.ok().map(|uid| uid.trim().to_string()).filter(|uid| !uid.is_empty() && uid != "0")
}

/// What was applied, kept in ENV_STATE.
#[derive(Debug, Default, PartialEq)]
struct EnvState {
    user: Option<String>,
    launchd: Option<String>,
    names: Vec<String>,
}

impl EnvState {
    fn parse(text: &str) -> EnvState {
        let mut state = EnvState::default();
        for line in text.lines() {
            match line.split_once(' ') {
                Some(("user", name)) => state.user = Some(name.to_string()),
                Some(("launchd", uid)) => state.launchd = Some(uid.to_string()),
                Some(("names", names)) => state.names = names.split_whitespace().map(str::to_string).collect(),
                _ => {}
            }
        }
        state
    }
}

impl std::fmt::Display for EnvState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(user) = &self.user {
            writeln!(f, "user {user}")?;
        }
        if let Some(uid) = &self.launchd {
            writeln!(f, "launchd {uid}")?;
        }
        writeln!(f, "names {}", self.names.join(" "))
    }
}

/// The lines a startup file gets: with --user only that uid loads env.sh.
/// zsh and bash both set UID themselves, so no command runs for other users.
fn loader(uid: Option<&str>) -> String {
    let only = uid.map(|uid| format!("[ \"${{UID-}}\" = {uid} ] && ")).unwrap_or_default();
    format!("{HOOK_BEGIN}\n{only}[ -r {ENV_SH} ] && . {ENV_SH}\n{HOOK_END}\n")
}

fn without_hook(text: &str) -> String {
    let mut inside = false;
    let mut kept = String::new();
    for line in text.split_inclusive('\n') {
        match line.trim_end() {
            HOOK_BEGIN => inside = true,
            HOOK_END => inside = false,
            _ if !inside => kept.push_str(line),
            _ => {}
        }
    }
    kept
}

fn is_root() -> bool {
    Command::new("/usr/bin/id").arg("-u").output().is_ok_and(|o| o.stdout == b"0\n")
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program).args(args).output().map_err(|e| format!("{program}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{program} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn launchctl(args: &[&str]) -> Result<(), String> {
    run("/bin/launchctl", args).map(|_| ())
}

/// The enabled network services, as `networksetup` names them.
fn network_services() -> Result<Vec<String>, String> {
    let listed = run("/usr/sbin/networksetup", &["-listallnetworkservices"])?;
    // The first line is a notice; a leading '*' marks a disabled service.
    Ok(listed.lines().skip(1).filter(|l| !l.starts_with('*') && !l.is_empty()).map(str::to_string).collect())
}

/// --all: sends the host's name resolution to the proxy. The previous servers are
/// saved once, so a second setup does not save our own setting as the original.
/// The setting overrides what DHCP hands out, and stays across reboots until uninstall.
fn point_dns_at_proxy() -> Result<(), String> {
    let services = network_services()?;
    if !std::path::Path::new(SAVED_DNS).exists() {
        let mut saved = String::new();
        for service in &services {
            let current = run("/usr/sbin/networksetup", &["-getdnsservers", service])?;
            let servers: Vec<&str> = current.split_whitespace().filter(|s| s.parse::<std::net::IpAddr>().is_ok()).collect();
            saved += &format!("{service}\t{}\n", if servers.is_empty() { "Empty".to_string() } else { servers.join(" ") });
        }
        fs::write(SAVED_DNS, saved).map_err(|e| format!("{SAVED_DNS}: {e}"))?;
    }
    for service in &services {
        run("/usr/sbin/networksetup", &["-setdnsservers", service, RESOLVER])?;
    }
    Ok(())
}

fn restore_dns() -> Result<(), String> {
    let Ok(saved) = fs::read_to_string(SAVED_DNS) else { return Ok(()) };
    for line in saved.lines() {
        let Some((service, servers)) = line.split_once('\t') else { continue };
        let mut args = vec!["-setdnsservers", service];
        args.extend(servers.split_whitespace());
        run("/usr/sbin/networksetup", &args)?;
    }
    fs::remove_file(SAVED_DNS).map_err(|e| format!("{SAVED_DNS}: {e}"))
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

pub async fn setup(steer: Steer, yes: bool) -> Result<(), String> {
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
    let invitation = crate::read_invitation()?;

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
            return join(invitation).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Err(format!("kuroko-tun did not start; see {LOG}"))
}

pub fn uninstall() -> Result<(), String> {
    if !is_root() {
        return Err("uninstall needs root: run it with sudo".into());
    }
    let _ = launchctl(&["bootout", &format!("system/{LABEL}")]);
    pfctl(&["-a", ANCHOR, "-F", "all"], None)?;
    release_pf();
    restore_dns()?;
    remove_env();
    untrust_ca();
    let _ = fs::remove_dir_all(AGENT_DIR);
    for path in [PLIST, BIN, SOCKET, SSH_CONFIG] {
        let _ = fs::remove_file(path);
    }
    eprintln!("removed kuroko-tun; the steered traffic now goes out directly");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_joined_blocks_only_the_steered_user() {
        let r = rules(&Steer::User("agent".into()), None, None);
        assert!(!r.contains("route-to"));
        assert!(r.contains("block return out quick inet proto { tcp udp } from any to ! 127.0.0.0/8 user agent"));
        assert!(r.contains("block return-icmp6 out quick inet6 proto { tcp udp } from any to ! ::1 user agent"));
    }

    #[test]
    fn replies_to_incoming_connections_get_a_state_first() {
        for steer in [Steer::User("agent".into()), Steer::All] {
            let r = rules(&steer, Some("utun4"), None);
            assert!(r.starts_with("pass in quick proto { tcp udp } from any to any"), "{r}");
            assert!(r.lines().next().unwrap().ends_with("keep state"));
        }
        assert!(!rules(&Steer::User("agent".into()), None, None).contains("port 67"), "--user leaves DHCP to root anyway");
    }

    #[test]
    fn joined_routes_before_blocking() {
        let r = rules(&Steer::User("agent".into()), Some("utun4"), None);
        let route = r.find("route-to (utun4 10.209.0.2)").unwrap();
        assert!(route < r.find("block return out").unwrap(), "pf takes the first quick match, so routing must come first");
        let route6 = r.find("route-to utun4 inet6").unwrap();
        assert!(r.find("to fe80::/10").unwrap() < route6, "link-local is refused before IPv6 is routed");
        assert!(route6 < r.find("block return-icmp6 out quick inet6 proto { tcp udp } from any to ! ::1").unwrap());
        assert!(!r.contains("pass out quick inet proto tcp from any to"), "--user needs no hole for the proxy");
    }

    #[test]
    fn all_lets_the_carrier_reach_the_proxy_and_steers_everyone() {
        let proxy: SocketAddr = "192.168.64.1:7000".parse().unwrap();
        let r = rules(&Steer::All, Some("utun4"), Some(proxy));
        assert!(r.contains("pass out quick proto tcp from any to 192.168.64.1 port 7000\n"));
        assert!(r.contains("pass out quick inet6 from any to ff00::/8"), "IPv6 multicast must not be steered");
        assert!(r.contains("port 68 to any port 67"), "DHCP must not be steered");
        assert!(r.contains("224.0.0.0/4"), "multicast must not be steered");
        assert!(r.find("port 67").unwrap() < r.find("route-to").unwrap());
        assert!(!r.contains(" user "));
        assert!(r.contains("block return out quick inet proto icmp icmp-type echoreq"));
        assert!(!rules(&Steer::User("agent".into()), None, None).contains("icmp-type"), "--user cannot stop ICMP");
    }

    #[test]
    fn the_loader_is_added_once_and_removed_cleanly() {
        let mine = "export EDITOR=vi\n";
        let loaded = format!("{mine}{}", loader(Some("502")));
        assert!(loaded.contains(r#"[ "${UID-}" = 502 ] && [ -r /etc/kuroko/env.sh ] && . /etc/kuroko/env.sh"#));
        assert_eq!(without_hook(&loaded), mine);
        assert_eq!(format!("{}{}", without_hook(&loaded), loader(Some("502"))), loaded, "applying again changes nothing");
        assert!(loader(None).contains("\n[ -r /etc/kuroko/env.sh ] && . /etc/kuroko/env.sh\n"));
    }

    #[cfg(unix)]
    #[test]
    fn the_loader_only_loads_for_its_uid() {
        let me = std::process::Command::new("/usr/bin/id").arg("-u").output().unwrap();
        let me = String::from_utf8(me.stdout).unwrap().trim().to_string();
        for shell in ["/bin/zsh", "/bin/bash"] {
            for (uid, expected) in [(me.as_str(), "loaded"), ("99999", "skipped")] {
                let line = loader(Some(uid)).lines().nth(1).unwrap().replace(ENV_SH, "/dev/null");
                let out = std::process::Command::new(shell).arg("-c").arg(format!("{line} && echo loaded || echo skipped")).output().unwrap();
                assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), expected, "{shell} {uid}");
            }
        }
    }

    #[test]
    fn env_state_round_trips() {
        let state = EnvState { user: Some("agent".into()), launchd: Some("502".into()), names: vec!["A".into(), "B".into()] };
        assert_eq!(EnvState::parse(&state.to_string()), state);
        let all = EnvState { names: vec!["A".into()], ..Default::default() };
        assert_eq!(EnvState::parse(&all.to_string()), all);
        assert_eq!(EnvState::parse(""), EnvState::default());
    }

    #[test]
    fn ssh_goes_through_the_proxy_only_for_the_steered_users() {
        assert_eq!(ssh_config(&Steer::User("agent".into())), "# Written by kuroko-tun.\nMatch localuser agent\n  ProxyCommand /usr/local/libexec/kuroko-tun ssh-connect %h %p\n");
        assert!(ssh_config(&Steer::All).contains("Match all\n"));
    }

    #[test]
    fn the_agent_address_is_the_tun_peer() {
        assert_eq!(kuroko_shared::ssh::AGENT_ADDR.ip().to_string(), PEER, "the proxy's agent must be reached through the TUN");
        assert_eq!(kuroko_shared::ssh::CONNECT_ADDR.ip().to_string(), PEER, "so must its ssh connections");
    }

    #[test]
    fn plist_runs_the_installed_binary_as_a_daemon() {
        let p = plist(&Steer::User("agent".into()));
        assert!(p.contains("<string>/usr/local/libexec/kuroko-tun</string><string>daemon</string><string>--user</string><string>agent</string>"));
        assert!(plist(&Steer::All).contains("<string>daemon</string><string>--all</string>"));
    }
}
