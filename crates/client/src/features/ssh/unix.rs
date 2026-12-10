//! A socket the host's users can use, carried to the proxy's agent, and ssh's
//! config making their ssh go through `ssh-connect`.

use crate::core::daemon::BIN;
use crate::core::feature::Feature;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;
use tokio::net::UnixListener;

/// The host's ssh-agent: each connection is carried to the proxy's (ADR 0009).
const AGENT_DIR: &str = "/var/run/kuroko";
const AGENT_SOCKET: &str = "/var/run/kuroko/ssh-agent.sock";
/// Makes the host's ssh reach hosts by name through the proxy (ADR 0009).
const SSH_CONFIG: &str = "/etc/ssh/ssh_config.d/kuroko.conf";

pub struct Ssh;

impl Feature for Ssh {
    fn start(&self) -> Result<(), String> {
        serve_agent()?;
        fs::write(SSH_CONFIG, ssh_config()).map_err(|e| format!("{SSH_CONFIG}: {e}"))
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
fn ssh_config() -> String {
    format!("# Written by kuroko-client.\nMatch all\n  ProxyCommand {BIN} ssh-connect %h %p\n")
}

/// Opens the ssh-agent socket for the host's users and carries each connection
/// through the TUN to the proxy, which answers with this client's keys.
fn serve_agent() -> Result<(), String> {
    let _ = fs::remove_dir_all(AGENT_DIR);
    fs::create_dir_all(AGENT_DIR).map_err(|e| format!("{AGENT_DIR}: {e}"))?;
    let listener = UnixListener::bind(AGENT_SOCKET).map_err(|e| format!("{AGENT_SOCKET}: {e}"))?;
    // The whole host is the client, so every user may ask (ADR 0016).
    fs::set_permissions(AGENT_SOCKET, fs::Permissions::from_mode(0o666)).map_err(|e| format!("{AGENT_SOCKET}: {e}"))?;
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
    use crate::core::steer::PEER;

    #[test]
    fn every_users_ssh_goes_through_the_proxy() {
        assert_eq!(ssh_config(), "# Written by kuroko-client.\nMatch all\n  ProxyCommand /usr/local/libexec/kuroko-client ssh-connect %h %p\n");
    }
    #[test]
    fn the_agent_address_is_the_tun_peer() {
        assert_eq!(kuroko_shared::ssh::AGENT_ADDR.ip().to_string(), PEER, "the proxy's agent must be reached through the TUN");
        assert_eq!(kuroko_shared::ssh::CONNECT_ADDR.ip().to_string(), PEER, "so must its ssh connections");
    }
}
