//! The environment the proxy hands out (ADR 0008), loaded by the steered users'
//! shells, and by programs started without one (ADR 0013).

pub mod hook;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
pub mod shell;
#[cfg(unix)]
pub mod unix;
