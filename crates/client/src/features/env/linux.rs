//! Linux: systemd hands the variables to the user's services, and through them to
//! the desktop's apps.

use super::shell;
use super::unix::as_user;
use crate::core::os::run;
use crate::core::steer::Steer;
use std::fs;
use std::path::Path;

/// Read by systemd when a user's manager starts, at login or boot.
const ENVD_ALL: &str = "/etc/environment.d/kuroko.conf";
const ENVD_USER_WRITE: &str = r#"mkdir -p "$HOME/.config/environment.d" && cat > "$HOME/.config/environment.d/kuroko.conf""#;
const ENVD_USER_REMOVE: &str = r#"rm -f "$HOME/.config/environment.d/kuroko.conf""#;

fn has_systemd() -> bool {
    Path::new("/run/systemd/system").exists()
}

/// Whose running managers get the variables: the steered user's uid, or "all" with --all.
pub fn target(steer: &Steer) -> Option<String> {
    if !has_systemd() {
        return None;
    }
    match steer {
        Steer::User(name) => run("/usr/bin/id", &["-u", name]).ok().map(|uid| uid.trim().to_string()),
        Steer::All => Some("all".into()),
    }
}

/// Has the running managers read environment.d again, which `persist` wrote first. Only
/// services started after this see the variables, as with any systemd variable.
/// Not `set-environment`: its `unset-environment` cannot take away what a manager read
/// from environment.d when it started, so a removed variable would stay.
pub fn set_running(target: &str, _: &[(String, String)], _: &[String]) {
    reload(target);
}

pub fn unset_running(target: &str, _: &[String]) {
    reload(target);
}

/// As each user, through their own bus; root has no say in a user's manager otherwise.
fn reload(target: &str) {
    for uid in running_uids(Path::new("/run/user"), target) {
        let user = format!("#{uid}");
        let runtime = format!("XDG_RUNTIME_DIR=/run/user/{uid}");
        if let Err(e) = run("/usr/bin/sudo", &["-u", &user, "/usr/bin/env", &runtime, "/usr/bin/systemctl", "--user", "daemon-reload"]) {
            eprintln!("kuroko-client: {e}");
        }
    }
}

/// The uids under `run_user` whose manager is running (its bus exists), of `target`.
fn running_uids(run_user: &Path, target: &str) -> Vec<String> {
    let running = |uid: &str| uid.bytes().all(|b| b.is_ascii_digit()) && run_user.join(uid).join("bus").exists();
    if target != "all" {
        return if running(target) { vec![target.to_string()] } else { Vec::new() };
    }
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

/// Writes what the steered user's manager, or with --all every manager, reads when it starts.
pub fn persist(user: Option<(&str, &str)>, vars: &[(String, String)]) {
    if !has_systemd() {
        return;
    }
    let text = shell::environment_d(vars);
    let written = match user {
        Some((name, _)) => as_user(name, ENVD_USER_WRITE, &text),
        // Replaced whole, so a manager starting now never reads half of it.
        None => fs::create_dir_all("/etc/environment.d")
            .and_then(|_| fs::write(format!("{ENVD_ALL}.new"), &text))
            .and_then(|_| fs::rename(format!("{ENVD_ALL}.new"), ENVD_ALL))
            .map_err(|e| e.to_string()),
    };
    if let Err(e) = written {
        eprintln!("kuroko-client: environment.d: {e}");
    }
}

pub fn unpersist(user: Option<&str>) {
    let _ = match user {
        Some(name) => as_user(name, ENVD_USER_REMOVE, ""),
        None => fs::remove_file(ENVD_ALL).map_err(|e| e.to_string()),
    };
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
        assert_eq!(running_uids(&dir, "all"), ["1000"]);
        assert_eq!(running_uids(&dir, "1000"), ["1000"]);
        assert!(running_uids(&dir, "1001").is_empty(), "not logged in: nothing to tell, and no error");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
