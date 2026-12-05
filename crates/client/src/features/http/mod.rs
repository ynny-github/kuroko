//! HTTP insertion on the client: trusting the proxy's CA (ADR 0007), and telling
//! tools that do not read the keychain where it is (ADR 0008).

#[cfg(target_os = "macos")]
pub mod macos;
