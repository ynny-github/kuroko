//! Linux (Debian, Ubuntu): the system's trust store takes the proxy's CA from
//! /usr/local/share/ca-certificates. No approval is asked.

use crate::core::os::run;
use std::fs;

const TRUSTED_CA: &str = "/usr/local/share/ca-certificates/kuroko-proxy-ca.crt";

pub fn trust_ca(pem: &str) -> Result<(), String> {
    let pem = format!("{}\n", pem.trim());
    if pem.trim().is_empty() || fs::read_to_string(TRUSTED_CA).is_ok_and(|trusted| trusted == pem) {
        return Ok(());
    }
    fs::write(TRUSTED_CA, &pem).map_err(|e| format!("{TRUSTED_CA}: {e}"))?;
    run("/usr/sbin/update-ca-certificates", &[])?;
    eprintln!("trusted the proxy's CA ({})", kuroko_shared::http::CA_NAME);
    Ok(())
}

pub fn untrust_ca() {
    if fs::remove_file(TRUSTED_CA).is_ok() {
        let _ = run("/usr/sbin/update-ca-certificates", &["--fresh"]);
    }
}
