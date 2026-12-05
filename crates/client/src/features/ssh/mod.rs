//! SSH on the client (ADR 0009): `kuroko-tun ssh-connect`, which ssh runs to reach
//! a host by name, and on macOS the agent socket and ssh's config.

pub mod connect;
#[cfg(target_os = "macos")]
pub mod macos;
