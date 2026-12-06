//! macOS: the System keychain trusts the proxy's CA. macOS asks the person at the
//! terminal to approve, so this runs in `join`, not in the daemon.

use crate::core::os::run;
use std::fs;

/// The proxy's CA as last trusted, to tell whether it changed and to untrust it later.
const TRUSTED_CA: &str = "/var/db/kuroko-client-ca.pem";
const SYSTEM_KEYCHAIN: &str = "/Library/Keychains/System.keychain";
/// Makes the system trust the proxy's CA, replacing one trusted before.
pub fn trust_ca(pem: &str) -> Result<(), String> {
    let pem = format!("{}\n", pem.trim());
    if pem.trim().is_empty() || fs::read_to_string(TRUSTED_CA).is_ok_and(|trusted| trusted == pem) {
        return Ok(());
    }
    untrust_ca();
    // Recorded as trusted only once that has worked, so a failed attempt is retried on the next join.
    let pending = format!("{TRUSTED_CA}.pending");
    fs::write(&pending, &pem).map_err(|e| format!("{pending}: {e}"))?;
    let trusted = run("/usr/bin/security", &["add-trusted-cert", "-d", "-r", "trustRoot", "-k", SYSTEM_KEYCHAIN, &pending]);
    if let Err(e) = trusted {
        let _ = fs::remove_file(&pending);
        return Err(format!(
            "trusting the proxy's CA failed: {e}\nmacOS asks for approval on screen: run this from a terminal in the desktop session"
        ));
    }
    fs::rename(&pending, TRUSTED_CA).map_err(|e| format!("{TRUSTED_CA}: {e}"))?;
    eprintln!("trusted the proxy's CA ({})", kuroko_shared::http::CA_NAME);
    Ok(())
}

/// Removes every kuroko CA from the system keychain, with its trust setting.
pub fn untrust_ca() {
    if std::path::Path::new(TRUSTED_CA).exists() {
        let _ = run("/usr/bin/security", &["remove-trusted-cert", "-d", TRUSTED_CA]);
        let _ = fs::remove_file(TRUSTED_CA);
    }
    let listed = run("/usr/bin/security", &["find-certificate", "-a", "-c", kuroko_shared::http::CA_NAME, "-Z", SYSTEM_KEYCHAIN]);
    for hash in listed.unwrap_or_default().lines().filter_map(|l| l.strip_prefix("SHA-1 hash: ")) {
        let _ = run("/usr/bin/security", &["delete-certificate", "-Z", hash.trim(), SYSTEM_KEYCHAIN]);
    }
}
