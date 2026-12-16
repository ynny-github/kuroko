//! Linux: systemd starts the carrier at boot and keeps it running.

use super::BIN;
use crate::core::os::run;
use std::fs;

const UNIT: &str = "kuroko-client.service";
const UNIT_FILE: &str = "/etc/systemd/system/kuroko-client.service";
pub const LOG_HINT: &str = "journalctl -u kuroko-client";

/// `tailscale`: the carrier makes no TUN; a Tailscale exit node carries the traffic (ADR 0019).
pub fn install(tailscale: bool) -> Result<(), String> {
    fs::write(UNIT_FILE, unit(tailscale)).map_err(|e| format!("{UNIT_FILE}: {e}"))?;
    run("/usr/bin/systemctl", &["daemon-reload"])?;
    run("/usr/bin/systemctl", &["enable", "--now", UNIT]).map(|_| ())
}

/// Stops the carrier and forgets it; nothing to do if it was not installed.
pub fn remove() {
    let _ = run("/usr/bin/systemctl", &["disable", "--now", UNIT]);
    if fs::remove_file(UNIT_FILE).is_ok() {
        let _ = run("/usr/bin/systemctl", &["daemon-reload"]);
    }
}

fn unit(tailscale: bool) -> String {
    let flag = if tailscale { " --tailscale" } else { "" };
    format!(
        "[Unit]\n\
         Description=kuroko-client: carries steered traffic to the kuroko proxy\n\
         # Up before the network is, so steered traffic is blocked rather than let out (ADR 0004).\n\
         Before=network-pre.target\n\
         Wants=network-pre.target\n\n\
         [Service]\n\
         ExecStart={BIN} daemon{flag}\n\
         Restart=always\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unit_runs_the_installed_binary_as_a_daemon() {
        let u = unit(false);
        assert!(u.contains("ExecStart=/usr/local/libexec/kuroko-client daemon\n"));
        assert!(u.contains("Before=network-pre.target"));
    }

    #[test]
    fn the_unit_passes_the_carry_mode() {
        assert!(unit(true).contains("ExecStart=/usr/local/libexec/kuroko-client daemon --tailscale\n"));
    }
}
