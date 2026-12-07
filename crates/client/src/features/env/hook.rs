//! What to run when the steered users' environment changes (ADR 0013).

use serde::Deserialize;
use std::process::Command;

/// The `[hooks]` section of the client's config.
#[derive(Deserialize, Default, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Hooks {
    /// Run by `/bin/sh -c` as root when a variable changes.
    pub env_changed: Option<String>,
}

/// Runs `command` with the changed names and the steered user, and waits for it. Not with
/// the proxy's values: a root shell obeys some variables (`SHELLOPTS`, `PS4`), which would
/// hand the proxy root on the host (ADR 0013). The values are in env.sh for the hook to read.
pub fn run(command: &str, user: Option<&str>, changed: &[String]) -> Result<(), String> {
    let out = Command::new("/bin/sh")
        .args(["-c", command])
        .env("KUROKO_CHANGED", changed.join(" "))
        .env("KUROKO_USER", user.unwrap_or_default())
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("{}: {}", out.status, String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

/// Names whose value differs, new names, then names that are gone.
pub fn changed(old: &[(String, String)], new: &[(String, String)]) -> Vec<String> {
    let value = |vars: &[(String, String)], name: &str| vars.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone());
    let differ = new.iter().filter(|(name, v)| value(old, name).as_ref() != Some(v)).map(|(name, _)| name.clone());
    let gone = old.iter().filter(|(name, _)| value(new, name).is_none()).map(|(name, _)| name.clone());
    differ.chain(gone).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_names_new_and_removed_but_not_kept() {
        let v = |pairs: &[(&str, &str)]| pairs.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect::<Vec<_>>();
        assert_eq!(changed(&v(&[("A", "1"), ("B", "2"), ("C", "3")]), &v(&[("A", "1"), ("B", "9"), ("D", "4")])), ["B", "D", "C"]);
        assert!(changed(&v(&[("A", "1")]), &v(&[("A", "1")])).is_empty(), "reconnecting with the same values changes nothing");
        assert_eq!(changed(&[], &v(&[("A", "1")])), ["A"], "the first join counts as a change");
    }

    #[test]
    fn the_hook_sees_the_changes_and_the_user_but_not_the_proxys_values() {
        let out = std::env::temp_dir().join(format!("kuroko-hook-{}", std::process::id()));
        let command = format!(r#"printf '%s|%s|%s' "$KUROKO_CHANGED" "$KUROKO_USER" "${{A-unset}}" > {}"#, out.display());
        run(&command, Some("agent"), &["A".into(), "GONE".into()]).unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "A GONE|agent|unset");
        run(&command, None, &[]).unwrap();
        assert!(std::fs::read_to_string(&out).unwrap().starts_with("||"), "--all passes an empty KUROKO_USER");
        std::fs::remove_file(&out).unwrap();
    }

    #[test]
    fn a_failing_hook_reports_its_status_and_stderr() {
        let e = run("echo broken >&2; exit 3", None, &[]).unwrap_err();
        assert!(e.contains('3') && e.contains("broken"), "{e}");
    }
}
