//! macOS: a socket only the steered users can use, carried to the proxy's agent,
//! and ssh's config making their ssh go through `ssh-connect`.

use crate::core::daemon::macos::BIN;
use crate::core::feature::Feature;
use crate::core::os::run;
use crate::core::steer::Steer;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;
use tokio::net::UnixListener;

/// The steered user's ssh-agent: each connection is carried to the proxy's (ADR 0009).
const AGENT_DIR: &str = "/var/run/kuroko";
const AGENT_SOCKET: &str = "/var/run/kuroko/ssh-agent.sock";
/// Makes the steered users' ssh reach hosts by name through the proxy (ADR 0009).
const SSH_CONFIG: &str = "/etc/ssh/ssh_config.d/kuroko.conf";

pub struct Ssh;

impl Feature for Ssh {
    fn start(&self, steer: &Steer) -> Result<(), String> {
        serve_agent(steer)?;
        fs::write(SSH_CONFIG, ssh_config(steer)).map_err(|e| format!("{SSH_CONFIG}: {e}"))
    }

    fn env(&self) -> Vec<(String, String)> {
        vec![("SSH_AUTH_SOCK".to_string(), AGENT_SOCKET.to_string())]
    }

    fn stop(&self) {
        let _ = fs::remove_dir_all(AGENT_DIR);
    }

    fn uninstall(&self) {
        let _ = fs::remove_dir_all(AGENT_DIR);
        let _ = fs::remove_file(SSH_CONFIG);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::steer::macos::PEER;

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
}
