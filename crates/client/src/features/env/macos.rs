//! macOS: launchd hands the variables to the apps the user starts.

use super::shell;
use crate::core::os::{launchctl, run};
use crate::core::steer::Steer;
use std::fs;
use std::os::unix::fs::PermissionsExt;

/// Run at each login by the agent, since launchd forgets `setenv` at logout.
const ENV_LAUNCHD: &str = "/etc/kuroko/env.launchd.sh";
const AGENT: &str = "/Library/LaunchAgents/kuroko.client.env.plist";
const AGENT_LABEL: &str = "kuroko.client.env";

/// The user whose apps get the variables now: the steered one, or with --all whoever is at the screen.
pub fn target(steer: &Steer) -> Option<String> {
    let uid = match steer {
        Steer::User(name) => run("/usr/bin/id", &["-u", name]),
        Steer::All => run("/usr/bin/stat", &["-f", "%u", "/dev/console"]),
    };
    uid.ok().map(|uid| uid.trim().to_string()).filter(|uid| !uid.is_empty() && uid != "0")
}

/// Only apps started after this see them, as with any launchd variable.
pub fn set_running(uid: &str, vars: &[(String, String)], removed: &[String]) {
    unset_running(uid, removed);
    for (name, value) in vars {
        let _ = launchctl(&["asuser", uid, "/bin/launchctl", "setenv", name, value]);
    }
}

pub fn unset_running(uid: &str, names: &[String]) {
    for name in names {
        let _ = launchctl(&["asuser", uid, "/bin/launchctl", "unsetenv", name]);
    }
}

/// Sets the variables again at each login: of the steered user, or with --all of everyone.
pub fn persist(user: Option<(&str, &str)>, vars: &[(String, String)]) {
    let written = fs::write(ENV_LAUNCHD, shell::launchd_script(user.map(|(_, uid)| uid), vars))
        .and_then(|_| fs::write(AGENT, agent_plist()))
        .and_then(|_| fs::set_permissions(AGENT, fs::Permissions::from_mode(0o644)));
    if let Err(e) = written {
        eprintln!("kuroko-client: {AGENT}: {e}");
    }
}

pub fn unpersist(_: Option<&str>) {
    for file in [AGENT, ENV_LAUNCHD] {
        let _ = fs::remove_file(file);
    }
}

/// Not bootstrapped: launchd loads it at the next login, and `set_running` covers this one.
fn agent_plist() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{AGENT_LABEL}</string>
  <key>ProgramArguments</key>
  <array><string>/bin/sh</string><string>{ENV_LAUNCHD}</string></array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_agent_runs_the_login_script_at_each_login() {
        let p = agent_plist();
        assert!(p.contains("<string>kuroko.client.env</string>"));
        assert!(p.contains("<array><string>/bin/sh</string><string>/etc/kuroko/env.launchd.sh</string></array>"));
        assert!(p.contains("<key>RunAtLoad</key><true/>"));
    }
}
