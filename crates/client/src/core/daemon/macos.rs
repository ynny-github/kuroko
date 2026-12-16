//! macOS: launchd starts the carrier at boot and keeps it running.

use super::BIN;
use crate::core::os::launchctl;
use std::fs;
use std::os::unix::fs::PermissionsExt;

const LABEL: &str = "kuroko.client";
const PLIST: &str = "/Library/LaunchDaemons/kuroko.client.plist";
const LOG: &str = "/var/log/kuroko-client.log";
pub const LOG_HINT: &str = LOG;

/// `tailscale`: the carrier makes no TUN; a Tailscale exit node carries the traffic (ADR 0019).
pub fn install(tailscale: bool) -> Result<(), String> {
    fs::write(PLIST, plist(tailscale)).map_err(|e| format!("{PLIST}: {e}"))?;
    fs::set_permissions(PLIST, fs::Permissions::from_mode(0o644)).map_err(|e| format!("{PLIST}: {e}"))?;
    launchctl(&["bootstrap", "system", PLIST])
}

/// Stops the carrier and forgets it; nothing to do if it was not installed.
pub fn remove() {
    let _ = launchctl(&["bootout", &format!("system/{LABEL}")]);
    let _ = fs::remove_file(PLIST);
}

fn plist(tailscale: bool) -> String {
    let flag = if tailscale { "<string>--tailscale</string>" } else { "" };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array><string>{BIN}</string><string>daemon</string>{flag}</array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>{LOG}</string>
</dict>
</plist>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_runs_the_installed_binary_as_a_daemon() {
        assert!(plist(false).contains("<array><string>/usr/local/libexec/kuroko-client</string><string>daemon</string></array>"));
    }

    #[test]
    fn the_plist_passes_the_carry_mode() {
        assert!(plist(true).contains("<string>daemon</string><string>--tailscale</string></array>"));
        assert!(!plist(false).contains("--tailscale"));
    }
}
