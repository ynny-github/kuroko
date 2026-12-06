//! The client side. `setup` installs a resident carrier (run by the OS at boot)
//! and steers the chosen traffic into it; the carrier creates a TUN, joins the
//! proxy with a one-time invitation, and carries the TUN's packets there. Its
//! key exists only in memory: after the carrier restarts, invite it again.
//!
//!   kuroko invite kuroko.toml agent-mac | sudo kuroko-client setup --user agent
//!   kuroko invite kuroko.toml agent-mac | sudo kuroko-client join     (after a reboot)

use kuroko_shared::join::Invitation;
use kuroko_client::core::daemon;
use kuroko_client::core::feature::Feature;
use kuroko_client::core::steer::parse_steer;
use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;
use std::sync::Arc;

const USAGE: &str = "usage:
  sudo kuroko-client setup (--user <name> | --all [--yes])  install, then join with the invitation on stdin
  sudo kuroko-client join                                   join again, e.g. after a reboot, with the invitation on stdin
  sudo kuroko-client uninstall                              remove everything setup installed
  kuroko-client daemon (--user <name> | --all)              started by the OS; not for direct use
  kuroko-client ssh-connect <host> <port>                   run by ssh (ProxyCommand); not for direct use

--user <name> sends only that OS user's traffic through the proxy.
--all sends the whole host's traffic through it, your own included.
Until the carrier has joined, that traffic is blocked rather than let out directly.";

/// Never from the command line: other users can read a process's arguments.
pub fn read_invitation() -> Result<Invitation, String> {
    if io::stdin().is_terminal() {
        eprint!("paste the invitation: ");
        let _ = io::stderr().flush();
    }
    let mut line = String::new();
    io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
    line.parse()
}

/// The composition root (ADR 0011): every feature the daemon and its commands call on.
fn features() -> Arc<Vec<Arc<dyn Feature>>> {
    use kuroko_client::features::{env, http, ssh};
    // http writes the CA's file before env loads the variables that point at it.
    Arc::new(vec![Arc::new(http::Http), Arc::new(ssh::unix::Ssh), Arc::new(env::unix::Env)])
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let steer = |rest: &[&str]| parse_steer(rest).map_err(|e| format!("{e}\n\n{USAGE}"));
    match args.split_first() {
        Some((&"setup", rest)) => {
            let (steer, yes) = steer(rest)?;
            daemon::setup(steer, yes, read_invitation, &features()).await
        }
        Some((&"join", [])) => daemon::join(read_invitation()?, &features()).await,
        Some((&"uninstall", [])) => daemon::uninstall(&features()),
        Some((&"daemon", rest)) => daemon::daemon(steer(rest)?.0, features()).await,
        Some((&"ssh-connect", [host, port])) => {
            kuroko_client::features::ssh::connect::run(host, port.parse().map_err(|_| USAGE.to_string())?).await
        }
        _ => Err(USAGE.into()),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
