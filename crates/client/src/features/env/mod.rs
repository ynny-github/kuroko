//! The environment the proxy hands out (ADR 0008), loaded by the steered users'
//! shells and apps.

#[cfg(target_os = "macos")]
pub mod macos;
pub mod shell;
