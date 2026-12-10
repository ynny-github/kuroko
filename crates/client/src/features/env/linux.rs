//! Linux: systemd hands the variables to the user's services, and through them to
//! the desktop's apps.

use super::shell;
use crate::core::os::run;
use std::fs;
use std::path::Path;

/// Read by systemd when a user's manager starts, at login or boot.
const ENVD: &str = "/etc/environment.d/kuroko.conf";

fn has_systemd() -> bool {
    Path::new("/run/systemd/system").exists()
}

/// Whose running managers get the variables: everyone's.
pub fn target() -> Option<String> {
    has_systemd().then(|| "all".into())
}

/// Has the running managers read environment.d again, which `persist` wrote first. Only
/// services started after this see the variables, as with any systemd variable.
/// Not `set-environment`: its `unset-environment` cannot take away what a manager read
/// from environment.d when it started, so a removed variable would stay.
pub fn set_running(_: &str, _: &[(String, String)], _: &[String]) {
    reload();
}

pub fn unset_running(_: &str, _: &[String]) {
    reload();
}

/// As each user, through their own bus; root has no say in a user's manager otherwise.
fn reload() {
    for uid in running_uids(Path::new("/run/user")) {
        let user = format!("#{uid}");
        let runtime = format!("XDG_RUNTIME_DIR=/run/user/{uid}");
        if let Err(e) = run("/usr/bin/sudo", &["-u", &user, "/usr/bin/env", &runtime, "/usr/bin/systemctl", "--user", "daemon-reload"]) {
            eprintln!("kuroko-client: {e}");
        }
    }
}

/// The uids under `run_user` whose manager is running (its bus exists).
fn running_uids(run_user: &Path) -> Vec<String> {
    let running = |uid: &str| uid.bytes().all(|b| b.is_ascii_digit()) && run_user.join(uid).join("bus").exists();
    let mut uids: Vec<String> = fs::read_dir(run_user)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|uid| running(uid))
        .collect();
    uids.sort();
    uids
}

/// Writes what every user's manager reads when it starts.
pub fn persist(vars: &[(String, String)]) {
    if !has_systemd() {
        return;
    }
    let text = shell::environment_d(vars);
    // Replaced whole, so a manager starting now never reads half of it.
    let written = fs::create_dir_all("/etc/environment.d")
        .and_then(|_| fs::write(format!("{ENVD}.new"), &text))
        .and_then(|_| fs::rename(format!("{ENVD}.new"), ENVD));
    if let Err(e) = written {
        eprintln!("kuroko-client: environment.d: {e}");
    }
}

pub fn unpersist() {
    let _ = fs::remove_file(ENVD);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_users_whose_manager_runs_are_told() {
        let dir = std::env::temp_dir().join(format!("kuroko-runuser-{}", std::process::id()));
        for (uid, bus) in [("1000", true), ("1001", false), ("gdm", true)] {
            std::fs::create_dir_all(dir.join(uid)).unwrap();
            if bus {
                std::fs::write(dir.join(uid).join("bus"), "").unwrap();
            }
        }
        assert_eq!(running_uids(&dir), ["1000"], "not logged in, or not a uid: nothing to tell");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
