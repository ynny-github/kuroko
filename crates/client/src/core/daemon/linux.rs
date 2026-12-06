//! Linux: systemd starts the carrier at boot and keeps it running.

use super::BIN;
use crate::core::os::run;
use crate::core::steer::Steer;
use std::fs;

const UNIT: &str = "kuroko-client.service";
const UNIT_FILE: &str = "/etc/systemd/system/kuroko-client.service";
pub const LOG_HINT: &str = "journalctl -u kuroko-client";

pub fn install(steer: &Steer) -> Result<(), String> {
    fs::write(UNIT_FILE, unit(steer)).map_err(|e| format!("{UNIT_FILE}: {e}"))?;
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

fn unit(steer: &Steer) -> String {
    let steer_args = match steer {
        Steer::User(name) => format!("--user {name}"),
        Steer::All => "--all".into(),
    };
    format!(
        "[Unit]\n\
         Description=kuroko-client: carries steered traffic to the kuroko proxy\n\
         # Up before the network is, so steered traffic is blocked rather than let out (ADR 0004).\n\
         Before=network-pre.target\n\
         Wants=network-pre.target\n\n\
         [Service]\n\
         ExecStart={BIN} daemon {steer_args}\n\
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
        let u = unit(&Steer::User("agent".into()));
        assert!(u.contains("ExecStart=/usr/local/libexec/kuroko-client daemon --user agent"));
        assert!(unit(&Steer::All).contains("daemon --all"));
        assert!(u.contains("Before=network-pre.target"));
    }
}
