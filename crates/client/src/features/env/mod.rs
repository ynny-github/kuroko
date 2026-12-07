//! The environment the proxy hands out (ADR 0008), loaded by the steered users'
//! shells, and on macOS their apps.

pub mod hook;
pub mod shell;
#[cfg(unix)]
pub mod unix;
