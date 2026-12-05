//! What the proxy and its clients both speak: identities and TLS between them,
//! joining, the environment lists the proxy hands out, and names both rely on.

pub mod env;
pub mod identity;
pub mod join;
pub mod sshconnect;
pub mod tls;

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// The proxy's CA is made with this name; clients look it up by it when removing it.
pub const CA_NAME: &str = "kuroko proxy CA";

/// Where a client reaches the proxy's ssh-agent: the far end of its TUN, which only it can route to (ADR 0009).
pub const SSH_AGENT_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 209, 0, 2)), 6022);

/// Where a client's ssh asks the proxy to connect it to a host by name (ADR 0009).
pub const SSH_CONNECT_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 209, 0, 2)), 6023);

/// Names become file names, so only a safe set of characters is allowed.
pub fn check_name(name: &str) -> io::Result<()> {
    let safe = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if name.is_empty() || name.len() > 64 || name.starts_with('.') || !name.chars().all(safe) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid client name: {name:?}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_could_escape_the_folder_are_refused() {
        for bad in ["", "../x", "a/b", ".hidden", "a b", &"x".repeat(65)] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
        for good in ["agent-mac", "vm_1", "host.local"] {
            assert!(check_name(good).is_ok(), "{good:?}");
        }
    }
}
