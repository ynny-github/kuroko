//! How the host's traffic is made to go to the proxy (`macos`, `linux`).

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;

// A private point-to-point pair for the TUN, the same on every OS.
pub const ADDRESS: (u8, u8, u8, u8) = (10, 209, 0, 1);
pub const PEER: &str = "10.209.0.2";
pub const ADDRESS6: &str = "fd00:209::1";
