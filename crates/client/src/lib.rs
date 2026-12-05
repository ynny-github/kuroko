//! The client's parts that do not depend on its platform: joining the proxy and
//! turning the proxy's environment list into shell scripts.

pub mod join;
pub mod shell;
pub mod sshconnect;
pub mod tls;
