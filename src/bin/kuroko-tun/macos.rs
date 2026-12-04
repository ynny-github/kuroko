//! macOS: launchd starts the carrier at boot, and pf steers traffic into its TUN.
//! The pf rules live in the `com.apple/kuroko` anchor; /etc/pf.conf is left alone.

use crate::{Steer, carry};
use futures::StreamExt;
use kuroko::identity::Identity;
use kuroko::join::{Hello, Invitation, JoinError, Joined, connect};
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
/// The steered user's environment from the proxy (ADR 0008), read by zsh through a hook.
const ENV_FILE: &str = "/etc/kuroko/env";
/// The proxy's CA for tools told by a variable, so they need no keychain approval.
const CA_FILE: &str = "/etc/kuroko/ca.pem";
const ZSHENV: &str = "/etc/zshenv";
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

    let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut session: Option<JoinHandle<()>> = None;
    loop {
        tokio::select! {
            _ = stop.recv() => {
                let _ = pf.set(None, None);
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
    eprintln!("trusted the proxy's CA ({})", kuroko::http::CA_NAME);
    Ok(())
}

/// Removes every kuroko CA from the system keychain, with its trust setting.
fn untrust_ca() {
    if std::path::Path::new(TRUSTED_CA).exists() {
        let _ = run("/usr/bin/security", &["remove-trusted-cert", "-d", TRUSTED_CA]);
        let _ = fs::remove_file(TRUSTED_CA);
    }
    let listed = run("/usr/bin/security", &["find-certificate", "-a", "-c", kuroko::http::CA_NAME, "-Z", SYSTEM_KEYCHAIN]);
    for hash in listed.unwrap_or_default().lines().filter_map(|l| l.strip_prefix("SHA-1 hash: ")) {
        let _ = run("/usr/bin/security", &["delete-certificate", "-Z", hash.trim(), SYSTEM_KEYCHAIN]);
    }
}

/// Replaces the steered user's environment with the proxy's list, for shells
/// (through the zshenv hook) and for apps the user starts (through launchd).
fn apply_env(steer: &Steer, joined: &Joined) {
    for reason in &joined.rejected_env {
        eprintln!("kuroko-tun: ignored an environment variable from the proxy: {reason}");
    }
    let mut vars = joined.env.clone();
    vars.push(("NODE_EXTRA_CA_CERTS".to_string(), CA_FILE.to_string()));
    let uid = gui_uid(steer);
    let (old_uid, old_names) = read_env_file();
    let text = env_file(uid.as_deref(), &vars);
    let written = fs::create_dir_all("/etc/kuroko")
        .and_then(|_| fs::write(CA_FILE, &joined.ca_pem))
        .and_then(|_| fs::write(format!("{ENV_FILE}.new"), &text))
        .and_then(|_| fs::rename(format!("{ENV_FILE}.new"), ENV_FILE));
    if let Err(e) = written {
        return eprintln!("kuroko-tun: {ENV_FILE}: {e}");
    }
    let zshenv = fs::read_to_string(ZSHENV).unwrap_or_default();
    let hooked = format!("{}{}", without_hook(&zshenv), hook(steer));
    if hooked != zshenv
        && let Err(e) = fs::write(ZSHENV, hooked)
    {
        eprintln!("kuroko-tun: {ZSHENV}: {e}");
    }
    if let Some(old_uid) = &old_uid {
        let kept = |name: &&String| uid.as_ref() == Some(old_uid) && vars.iter().any(|(n, _)| n == *name);
        unset_gui_env(old_uid, old_names.iter().filter(|name| !kept(name)));
    }
    // Only apps started after this see them, as with any launchd variable.
    if let Some(uid) = &uid {
        for (name, value) in &vars {
            let _ = launchctl(&["asuser", uid, "/bin/launchctl", "setenv", name, value]);
        }
    }
}

/// Removes what `apply_env` added.
fn remove_env() {
    let (uid, names) = read_env_file();
    if let Some(uid) = uid {
        unset_gui_env(&uid, names.iter());
    }
    let zshenv = fs::read_to_string(ZSHENV).unwrap_or_default();
    let rest = without_hook(&zshenv);
    if rest != zshenv {
        let _ = if rest.trim().is_empty() { fs::remove_file(ZSHENV) } else { fs::write(ZSHENV, rest) };
    }
    let _ = fs::remove_dir_all("/etc/kuroko");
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

/// The file the hook sources. Its first line records whose launchd got the variables.
fn env_file(uid: Option<&str>, vars: &[(String, String)]) -> String {
    format!("# kuroko-tun launchd uid {}\n{}", uid.unwrap_or("-"), kuroko::env::shell(vars))
}

/// The launchd uid and the variable names in the current file.
fn read_env_file() -> (Option<String>, Vec<String>) {
    parse_env_file(&fs::read_to_string(ENV_FILE).unwrap_or_default())
}

fn parse_env_file(text: &str) -> (Option<String>, Vec<String>) {
    let uid = text.lines().next().and_then(|l| l.strip_prefix("# kuroko-tun launchd uid ")).filter(|uid| *uid != "-");
    let names = text.lines().filter_map(|l| l.strip_prefix("export ")?.split_once('=').map(|(name, _)| name.to_string()));
    (uid.map(str::to_string), names.collect())
}

fn hook(steer: &Steer) -> String {
    let only = match steer {
        Steer::User(name) => format!("[ \"$(/usr/bin/id -un)\" = {name} ] && "),
        Steer::All => String::new(),
    };
    format!("{HOOK_BEGIN}\nif {only}[ -r {ENV_FILE} ]; then . {ENV_FILE}; fi\n{HOOK_END}\n")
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
    }

    #[test]
    fn the_zshenv_hook_is_added_once_and_removed_cleanly() {
        let mine = "export EDITOR=vi\n";
        let hooked = format!("{mine}{}", hook(&Steer::User("agent".into())));
        assert!(hooked.contains(r#"if [ "$(/usr/bin/id -un)" = agent ] && [ -r /etc/kuroko/env ]; then . /etc/kuroko/env; fi"#));
        assert_eq!(without_hook(&hooked), mine);
        assert_eq!(format!("{}{}", without_hook(&hooked), hook(&Steer::User("agent".into()))), hooked, "applying again changes nothing");
        assert!(hook(&Steer::All).contains("if [ -r /etc/kuroko/env ]"));
    }

    #[test]
    fn the_env_file_remembers_its_launchd_user_and_names() {
        let vars = vec![("CLAUDE_CODE_OAUTH_TOKEN".to_string(), "dummy".to_string()), ("A".to_string(), "x=y".to_string())];
        assert_eq!(parse_env_file(&env_file(Some("501"), &vars)), (Some("501".into()), vec!["CLAUDE_CODE_OAUTH_TOKEN".into(), "A".into()]));
        assert_eq!(parse_env_file(&env_file(None, &[])), (None, vec![]));
        assert_eq!(parse_env_file(""), (None, vec![]));
    }

    #[test]
    fn plist_runs_the_installed_binary_as_a_daemon() {
        let p = plist(&Steer::User("agent".into()));
        assert!(p.contains("<string>/usr/local/libexec/kuroko-tun</string><string>daemon</string><string>--user</string><string>agent</string>"));
        assert!(plist(&Steer::All).contains("<string>daemon</string><string>--all</string>"));
    }
}
