//! SSH on the client (ADR 0009): `kuroko-tun ssh-connect`, which ssh runs to reach
//! a host by name, the agent socket, and ssh's config.

pub mod connect;
#[cfg(unix)]
pub mod unix;
