//! The environment as scripts for zsh, bash and fish, a line in the shells' startup
//! files to load them, and the OS's own environment for programs started without a
//! shell (ADR 0013): launchd on macOS, systemd on Linux.

use super::{hook, shell};
use crate::core::feature::Feature;
use crate::core::join::Joined;
#[cfg(target_os = "linux")]
use super::linux as os;
#[cfg(target_os = "macos")]
use super::macos as os;
use crate::core::os::run;
use crate::core::steer::Steer;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

/// The steered user's environment from the proxy (ADR 0008), as scripts the shells read.
const ENV_SH: &str = "/etc/kuroko/env.sh";
const ENV_FISH: &str = "/etc/kuroko/env.fish";
/// Whose environment it is and which names it set, to undo it later.
const ENV_STATE: &str = "/etc/kuroko/state";
/// Startup files that load env.sh: every zsh reads the first, bash's login shells the second.
#[cfg(target_os = "macos")]
const SHELL_STARTUP: &[&str] = &["/etc/zshenv", "/etc/bashrc"];
/// Debian and Ubuntu: zsh's, interactive bash's, and login shells'.
#[cfg(target_os = "linux")]
const SHELL_STARTUP: &[&str] = &["/etc/zsh/zshenv", "/etc/bash.bashrc", "/etc/profile"];
/// fish has no single file every user reads; with --all this one is.
#[cfg(target_os = "macos")]
const FISH_SYSTEM: &str = "/usr/local/share/fish/vendor_conf.d/kuroko.fish";
#[cfg(target_os = "linux")]
const FISH_SYSTEM: &str = "/etc/fish/conf.d/kuroko.fish";
const HOOK_BEGIN: &str = "# kuroko-client: begin";
const HOOK_END: &str = "# kuroko-client: end";

pub struct Env {
    /// Reads the hooks from the client's config, each time they may run.
    pub hooks: fn() -> Result<hook::Hooks, String>,
}

impl Feature for Env {
    fn connected(&self, steer: &Steer, _: &Joined, env: &[(String, String)]) {
        apply_env(steer, env, self.hooks);
    }

    fn uninstall(&self) {
        remove_env();
    }
}

/// Replaces the steered user's environment with the proxy's list: in shells,
/// through a line in their startup files, and in the OS's environment.
fn apply_env(steer: &Steer, vars: &[(String, String)], hooks: fn() -> Result<hook::Hooks, String>) {
    let old = EnvState::parse(&fs::read_to_string(ENV_STATE).unwrap_or_default());
    let removed: Vec<String> = old.vars.iter().map(|(name, _)| name).filter(|old| !vars.iter().any(|(name, _)| name == *old)).cloned().collect();
    let user = match steer {
        Steer::User(name) => match run("/usr/bin/id", &["-u", name]) {
            Ok(uid) => Some((name.clone(), uid.trim().to_string())),
            Err(e) => return eprintln!("kuroko-client: {e}"),
        },
        Steer::All => None,
    };
    let state = EnvState { user: user.as_ref().map(|(name, _)| name.clone()), target: os::target(steer), vars: vars.to_vec() };
    let changed = changed_since(&old, &state);
    // Each file is replaced whole, so a shell never reads half of one.
    let replace = |path: &str, text: &str| fs::write(format!("{path}.new"), text).and_then(|_| fs::rename(format!("{path}.new"), path));
    let written = fs::create_dir_all("/etc/kuroko")
        .and_then(|_| replace(ENV_SH, &shell::posix_script(vars, &removed, ENV_SH)))
        .and_then(|_| replace(ENV_FISH, &shell::fish_script(vars, &removed, ENV_FISH)))
        .and_then(|_| replace(ENV_STATE, &state.to_string()));
    if let Err(e) = written {
        return eprintln!("kuroko-client: /etc/kuroko: {e}");
    }
    let _ = fs::remove_file("/etc/kuroko/env"); // the single file of earlier versions
    let uid = user.as_ref().map(|(_, uid)| uid.as_str());
    for startup in SHELL_STARTUP {
        // A shell that is not installed has no folder for its startup file.
        if !std::path::Path::new(startup).parent().is_some_and(|dir| dir.exists()) {
            continue;
        }
        let text = fs::read_to_string(startup).unwrap_or_default();
        let loaded = format!("{}{}", without_hook(&text), loader(uid));
        if loaded != text
            && let Err(e) = fs::write(startup, loaded)
        {
            eprintln!("kuroko-client: {startup}: {e}");
        }
    }
    let fish = format!("test -r {ENV_FISH}; and source {ENV_FISH}\n");
    let fished = match &user {
        Some((name, _)) => as_user(name, FISH_USER_WRITE, &fish),
        None => fs::create_dir_all(std::path::Path::new(FISH_SYSTEM).parent().unwrap()).and_then(|_| fs::write(FISH_SYSTEM, &fish)).map_err(|e| e.to_string()),
    };
    if let Err(e) = fished {
        eprintln!("kuroko-client: fish: {e}");
    }
    // Steered elsewhere now: take the variables back from whoever had them.
    if old.user != state.user || old.target != state.target {
        os::unpersist(old.user.as_deref());
        if let Some(old_target) = &old.target {
            os::unset_running(old_target, &old.vars.iter().map(|(name, _)| name.clone()).collect::<Vec<_>>());
        }
    }
    // First, since on Linux the running managers read what this writes.
    os::persist(user.as_ref().map(|(name, uid)| (name.as_str(), uid.as_str())), vars);
    if let Some(target) = &state.target {
        os::set_running(target, vars, &removed);
    }
    if changed.is_empty() {
        return;
    }
    eprintln!("kuroko-client: the environment changed: {}", changed.join(" "));
    match hooks() {
        Ok(hook::Hooks { env_changed: Some(command) }) => {
            let user = state.user;
            // Not waited for: a hook that hangs must not hold up the connection.
            std::thread::spawn(move || {
                if let Err(e) = hook::run(&command, user.as_deref(), &changed) {
                    eprintln!("kuroko-client: env_changed hook: {e}");
                }
            });
        }
        Ok(_) => {}
        Err(e) => eprintln!("kuroko-client: {e}"),
    }
}

/// The names a hook should hear about: when steered elsewhere, all of them, since the
/// new user's services have none yet and the old user's still have them.
fn changed_since(old: &EnvState, new: &EnvState) -> Vec<String> {
    if old.user == new.user && old.target == new.target {
        return hook::changed(&old.vars, &new.vars);
    }
    let gone = old.vars.iter().filter(|(name, _)| !new.vars.iter().any(|(n, _)| n == name));
    new.vars.iter().chain(gone).map(|(name, _)| name.clone()).collect()
}

/// Removes what `apply_env` added.
fn remove_env() {
    let state = EnvState::parse(&fs::read_to_string(ENV_STATE).unwrap_or_default());
    os::unpersist(state.user.as_deref());
    if let Some(target) = &state.target {
        os::unset_running(target, &state.vars.iter().map(|(name, _)| name.clone()).collect::<Vec<_>>());
    }
    for startup in SHELL_STARTUP {
        let text = fs::read_to_string(startup).unwrap_or_default();
        let rest = without_hook(&text);
        if rest != text {
            let _ = if rest.trim().is_empty() { fs::remove_file(startup) } else { fs::write(startup, rest) };
        }
    }
    let _ = match &state.user {
        Some(name) => as_user(name, FISH_USER_REMOVE, ""),
        None => fs::remove_file(FISH_SYSTEM).map_err(|e| e.to_string()),
    };
    for file in [ENV_SH, ENV_FISH, ENV_STATE] {
        let _ = fs::remove_file(file);
    }
    // Other features keep files here too; the folder goes once they have removed theirs.
    let _ = fs::remove_dir("/etc/kuroko");
}

/// Writes stdin to the user's fish conf.d, as that user so a link planted in the
/// home cannot make root write elsewhere. Users without fish get nothing.
const FISH_USER_WRITE: &str = r#"[ -d "$HOME/.config/fish" ] || exit 0; mkdir -p "$HOME/.config/fish/conf.d" && cat > "$HOME/.config/fish/conf.d/kuroko.fish""#;
const FISH_USER_REMOVE: &str = r#"rm -f "$HOME/.config/fish/conf.d/kuroko.fish""#;

pub(super) fn as_user(name: &str, script: &str, input: &str) -> Result<(), String> {
    let mut child = Command::new("/usr/bin/sudo")
        .args(["-u", name, "-H", "/bin/sh", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    child.stdin.take().unwrap().write_all(input.as_bytes()).map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

/// What was applied, kept in ENV_STATE.
#[derive(Debug, Default, PartialEq)]
struct EnvState {
    user: Option<String>,
    /// Whose running session has the variables (see `os::target`).
    target: Option<String>,
    vars: Vec<(String, String)>,
}

impl EnvState {
    fn parse(text: &str) -> EnvState {
        let mut state = EnvState::default();
        for line in text.lines() {
            match line.split_once(' ') {
                Some(("user", name)) => state.user = Some(name.to_string()),
                Some(("target" | "launchd", target)) => state.target = Some(target.to_string()),
                Some(("var", var)) => state.vars.extend(var.split_once('=').map(|(n, v)| (n.to_string(), v.to_string()))),
                // Earlier versions kept no values; NUL is never a real one (ADR 0008), so each counts as changed.
                Some(("names", names)) => state.vars = names.split_whitespace().map(|n| (n.to_string(), "\0".to_string())).collect(),
                _ => {}
            }
        }
        state
    }
}

impl std::fmt::Display for EnvState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(user) = &self.user {
            writeln!(f, "user {user}")?;
        }
        if let Some(target) = &self.target {
            writeln!(f, "target {target}")?;
        }
        self.vars.iter().try_for_each(|(name, value)| writeln!(f, "var {name}={value}"))
    }
}

/// The lines a startup file gets: with --user only that uid loads env.sh.
fn loader(uid: Option<&str>) -> String {
    // zsh and bash set UID themselves, so no command runs for other users; dash does not, and asks id.
    let only = uid.map(|uid| format!("[ \"${{UID:-$(id -u)}}\" = {uid} ] && ")).unwrap_or_default();
    format!("{HOOK_BEGIN}\n{only}[ -r {ENV_SH} ] && . {ENV_SH}\n{HOOK_END}\n")
}

fn without_hook(text: &str) -> String {
    let mut inside = false;
    let mut kept = String::new();
    for line in text.split_inclusive('\n') {
        match line.trim_end() {
            HOOK_BEGIN => inside = true,
            HOOK_END => inside = false,
            _ if !inside => kept.push_str(line),
            _ => {}
        }
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_loader_is_added_once_and_removed_cleanly() {
        let mine = "export EDITOR=vi\n";
        let loaded = format!("{mine}{}", loader(Some("502")));
        assert!(loaded.contains(r#"[ "${UID:-$(id -u)}" = 502 ] && [ -r /etc/kuroko/env.sh ] && . /etc/kuroko/env.sh"#));
        assert_eq!(without_hook(&loaded), mine);
        assert_eq!(format!("{}{}", without_hook(&loaded), loader(Some("502"))), loaded, "applying again changes nothing");
        assert!(loader(None).contains("\n[ -r /etc/kuroko/env.sh ] && . /etc/kuroko/env.sh\n"));
    }
    #[test]
    fn the_loader_only_loads_for_its_uid() {
        let me = std::process::Command::new("/usr/bin/id").arg("-u").output().unwrap();
        let me = String::from_utf8(me.stdout).unwrap().trim().to_string();
        for shell in ["/bin/zsh", "/bin/bash", "/bin/sh"] {
            if !std::path::Path::new(shell).exists() {
                continue; // zsh is not on every Linux
            }
            for (uid, expected) in [(me.as_str(), "loaded"), ("99999", "skipped")] {
                let line = loader(Some(uid)).lines().nth(1).unwrap().replace(ENV_SH, "/dev/null");
                let out = std::process::Command::new(shell).arg("-c").arg(format!("{line} && echo loaded || echo skipped")).output().unwrap();
                assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), expected, "{shell} {uid}");
            }
        }
    }
    #[test]
    fn steering_elsewhere_changes_every_name() {
        let vars = vec![("A".to_string(), "1".to_string())];
        let old = EnvState { user: Some("a".into()), target: Some("501".into()), vars: vars.clone() };
        let same = EnvState { user: Some("a".into()), target: Some("501".into()), vars: vec![("A".into(), "1".into()), ("B".into(), "2".into())] };
        assert_eq!(changed_since(&old, &same), ["B"]);
        let moved = EnvState { user: Some("b".into()), target: Some("502".into()), vars: vec![("B".into(), "2".into())] };
        assert_eq!(changed_since(&old, &moved), ["B", "A"], "the new user's services need a restart too");
    }

    #[test]
    fn state_round_trips_and_reads_the_old_format() {
        let state = EnvState { user: Some("agent".into()), target: Some("502".into()), vars: vec![("A".into(), "x y=z".into())] };
        assert_eq!(EnvState::parse(&state.to_string()), state);
        assert_eq!(EnvState::parse(""), EnvState::default());
        let old = EnvState::parse("user agent\nlaunchd 502\nnames A B\n");
        assert_eq!(old.target.as_deref(), Some("502"));
        assert_eq!(old.vars.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["A", "B"]);
        assert_eq!(hook::changed(&old.vars, &[("A".into(), "".into())]), ["A", "B"], "old names count as changed, even against an empty value");
    }
}
