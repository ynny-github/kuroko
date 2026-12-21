//! The client side. `setup` installs a resident carrier (run by the OS at boot)
//! and steers the whole host's traffic into it; the carrier creates a TUN, joins the
//! proxy, and carries the TUN's packets there. Its key exists only in memory; what it
//! keeps on disk is a one-time resume token from the proxy, so after a reboot it comes
//! back by itself (ADR 0021). The first time, and when the token is refused, it gets
//! in with a one-time invitation or by asking and being approved at the proxy.
//!
//!   kuroko invite kuroko.toml agent-vm 192.168.64.1:7000 | sudo kuroko-client setup
//!   sudo kuroko-client setup agent-vm $(kuroko address kuroko.toml 192.168.64.1:7000)
//!   kuroko approve kuroko.toml <the code the client shows>

use kuroko_shared::join::{Invitation, Location};
use kuroko_client::core::daemon::{self, Entry};
use kuroko_client::core::feature::Feature;
use kuroko_client::features::env::hook::Hooks;
use serde::Deserialize;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;
use std::sync::Arc;

const USAGE: &str = "usage:
  sudo kuroko-client setup [--yes]                      install, then join with the invitation on stdin
  sudo kuroko-client setup [--yes] <client> <location>  install, then ask the proxy at <location> to let this host in as <client>;
                                                        approve with `kuroko approve` on the proxy's host, now and after every reboot
  sudo kuroko-client setup --tailscale ...              either of the above, on a host whose traffic a Tailscale exit node running the proxy carries; no TUN here
  sudo kuroko-client join                               join again with an invitation on stdin, e.g. after the resume token was refused
  sudo kuroko-client request [<client> <location>]      show the code to approve and wait; with arguments, change what this host asks for
  sudo kuroko-client uninstall                          remove everything setup installed
  kuroko-client daemon [--tailscale]                    started by the OS; not for direct use
  kuroko-client ssh-connect <host> <port>               run by ssh (ProxyCommand); not for direct use

<location> is what `kuroko address` prints: kuroko://<address>/<proxy id>. It holds no secret.
Once joined, the carrier keeps a one-time resume token in /etc/kuroko/token and comes back by itself
after a reboot, for 30 days of being off at most. The key itself is never written to disk.
The whole host's traffic goes through the proxy, your own included. Until the
carrier has joined, it is blocked rather than let out directly. To confine an
agent on a machine you use yourself, run it in a VM and set up kuroko-client there.
With --tailscale, Tailscale carries the traffic and nothing is blocked while it is down (ADR 0019).";

/// What earlier versions took; they now only explain what changed (ADR 0016).
const GONE: &str = "--user and --all are gone: kuroko-client always steers the whole host (ADR 0016).
If this host was set up with --user, run `uninstall` with the version that set it up first.";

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

/// The name and location given on the command line: both public, so that is fine.
fn requested(name: &str, location: &str) -> Result<Entry, String> {
    kuroko_shared::join::check_name(name).map_err(|e| e.to_string())?;
    let location: Location = location.parse()?;
    Ok(Entry::Request { location, name: name.to_string() })
}

/// The client's own settings: what may change at any time.
const CONFIG: &str = "/etc/kuroko/client.toml";

#[derive(Deserialize, Default, Debug)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    hooks: Hooks,
}

fn parse_config(text: &str) -> Result<Config, String> {
    toml::from_str(text).map_err(|e| format!("{CONFIG}: {e}"))
}

/// Hooks run as root, so whoever can write the file could run anything as root.
fn trusted(uid: u32, mode: u32) -> Result<(), String> {
    kuroko_client::core::os::root_only(CONFIG, uid, mode).map_err(|e| format!("{e}; its hooks are not run"))
}

/// Read each time, so editing the file needs no restart (a restart would need a new invitation).
fn hooks() -> Result<Hooks, String> {
    use std::os::unix::fs::MetadataExt;
    let meta = match fs::metadata(CONFIG) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Hooks::default()),
        Err(e) => return Err(format!("{CONFIG}: {e}")),
    };
    trusted(meta.uid(), meta.mode())?;
    Ok(parse_config(&fs::read_to_string(CONFIG).map_err(|e| format!("{CONFIG}: {e}"))?)?.hooks)
}

/// The composition root (ADR 0011): every feature the daemon and its commands call on.
fn features() -> Arc<Vec<Arc<dyn Feature>>> {
    use kuroko_client::features::{env, http, ssh};
    // http writes the CA's file before env loads the variables that point at it.
    Arc::new(vec![Arc::new(http::Http), Arc::new(ssh::unix::Ssh), Arc::new(env::unix::Env { hooks })])
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args.iter().any(|arg| matches!(*arg, "--user" | "--all")) {
        return Err(format!("{GONE}\n\n{USAGE}"));
    }
    let carry = |flags: &[&str]| if flags.contains(&"--tailscale") { daemon::Carry::Tailscale } else { daemon::Carry::Tun };
    match args.split_first() {
        Some((&"setup", rest)) => {
            let (flags, positional): (Vec<&str>, Vec<&str>) = rest.iter().partition(|arg| arg.starts_with("--"));
            if !flags.iter().all(|f| matches!(*f, "--yes" | "--tailscale")) {
                return Err(USAGE.into());
            }
            let (yes, carry) = (flags.contains(&"--yes"), carry(&flags));
            match positional[..] {
                [] => daemon::setup(yes, carry, || read_invitation().map(Entry::Invitation), &features()).await,
                [name, location] => {
                    let entry = requested(name, location)?;
                    daemon::setup(yes, carry, move || Ok(entry), &features()).await
                }
                _ => Err(USAGE.into()),
            }
        }
        Some((&"join", [])) => daemon::join(read_invitation()?, &features()).await,
        Some((&"request", [])) => daemon::request_entry(None, &features()).await,
        Some((&"request", [name, location])) => {
            let Entry::Request { location, name } = requested(name, location)? else { unreachable!() };
            daemon::request_entry(Some((name, location)), &features()).await
        }
        Some((&"uninstall", [])) => {
            daemon::uninstall(&features())?;
            if fs::exists(CONFIG).unwrap_or(false) {
                eprintln!("kept {CONFIG}");
            }
            Ok(())
        }
        Some((&"daemon", flags)) if flags.iter().all(|f| *f == "--tailscale") => daemon::daemon(features(), carry(flags)).await,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_reads_the_hook_and_rejects_unknown_keys() {
        assert_eq!(parse_config("[hooks]\nenv_changed = \"/x\"\n").unwrap().hooks.env_changed.as_deref(), Some("/x"));
        assert_eq!(parse_config("").unwrap().hooks.env_changed, None);
        assert!(parse_config("[hooks]\nenv_change = \"/x\"\n").is_err());
        assert!(parse_config("[hooks").is_err());
    }

    #[test]
    fn a_request_needs_a_valid_name_and_a_location_without_a_secret() {
        let entry = requested("agent-vm", "kuroko://192.168.64.1:7000/ABCD").unwrap();
        assert_eq!(entry, Entry::Request { location: "kuroko://192.168.64.1:7000/ABCD".parse().unwrap(), name: "agent-vm".into() });
        assert!(requested("../x", "kuroko://192.168.64.1:7000/ABCD").is_err());
        assert!(requested("agent-vm", "kuroko://192.168.64.1:7000/ABCD#SECRET").is_err(), "an invitation is not a location");
    }

    #[test]
    fn only_a_root_owned_file_others_cannot_write_is_trusted() {
        assert!(trusted(0, 0o100644).is_ok());
        assert!(trusted(501, 0o100644).is_err());
        assert!(trusted(0, 0o100664).is_err());
        assert!(trusted(0, 0o100646).is_err());
    }
}
