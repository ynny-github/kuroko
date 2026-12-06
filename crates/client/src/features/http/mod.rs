//! HTTP insertion on the client: trusting the proxy's CA (ADR 0007), and telling
//! tools that do not read the system's trust store where it is (ADR 0008).

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "linux")]
use linux as os;
#[cfg(target_os = "macos")]
use macos as os;

use crate::core::feature::Feature;
use crate::core::join::Joined;
use crate::core::steer::Steer;
use std::fs;

/// The proxy's CA for tools told by a variable.
const CA_FILE: &str = "/etc/kuroko/ca.pem";

pub struct Http;

impl Feature for Http {
    fn env(&self) -> Vec<(String, String)> {
        vec![("NODE_EXTRA_CA_CERTS".to_string(), CA_FILE.to_string())]
    }

    fn connected(&self, _: &Steer, joined: &Joined, _: &[(String, String)]) {
        if let Err(e) = fs::create_dir_all("/etc/kuroko").and_then(|_| fs::write(CA_FILE, &joined.ca_pem)) {
            eprintln!("kuroko-client: {CA_FILE}: {e}");
        }
    }

    fn joined_here(&self, joined: &Joined) -> Result<(), String> {
        os::trust_ca(&joined.ca_pem)
    }

    fn uninstall(&self) {
        os::untrust_ca();
        let _ = fs::remove_file(CA_FILE);
        let _ = fs::remove_dir("/etc/kuroko");
    }
}

