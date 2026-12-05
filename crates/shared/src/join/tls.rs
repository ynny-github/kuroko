//! TLS between a client and the proxy: TLS 1.3, both sides proving a key, no
//! certificate authority. How each side judges the other's key lives with that side.

use rustls::SupportedProtocolVersion;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use std::sync::Arc;

/// Both sides use the same cryptography.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// Only TLS 1.3 is spoken.
pub const VERSIONS: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
