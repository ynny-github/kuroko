//! The proxy's environment list as scripts the steered users' shells read (ADR 0008),
//! and as what systemd and launchd read at login (ADR 0013).

/// A script for zsh and bash that sets `vars`, unsets `removed`, and in an
/// interactive shell re-reads itself (at `path`) before each prompt, so open
/// shells follow later changes. Values are single-quoted, so nothing in them is run.
pub fn posix_script(vars: &[(String, String)], removed: &[String], path: &str) -> String {
    let mut script = String::new();
    for name in removed {
        script += &format!("unset {name}\n");
    }
    for (name, value) in vars {
        script += &format!("export {name}={}\n", quote(value));
    }
    script += &format!(
        r#"case $- in *i*)
  _kuroko_env() {{ [ -r {path} ] && . {path}; }}
  if [ -n "${{ZSH_VERSION-}}" ]; then
    # Only zsh reads the array, and other shells must not even parse it (dash refuses the whole file).
    eval 'precmd_functions=(${{precmd_functions:#_kuroko_env}} _kuroko_env)'
  else
    case ";${{PROMPT_COMMAND-}};" in *";_kuroko_env;"*) ;; *) PROMPT_COMMAND="_kuroko_env${{PROMPT_COMMAND:+;$PROMPT_COMMAND}}" ;; esac
  fi
esac
"#
    );
    script
}

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// A script that hands `vars` to launchd for the apps of whoever logs in, or with `uid` only of that user.
pub fn launchd_script(uid: Option<&str>, vars: &[(String, String)]) -> String {
    let mut script = uid.map(|uid| format!("[ \"$(id -u)\" = {uid} ] || exit 0\n")).unwrap_or_default();
    for (name, value) in vars {
        script += &format!("/bin/launchctl setenv {name} {}\n", quote(value));
    }
    script
}

/// An environment.d file. Inside double quotes the reader unescapes `\ " ` $`, then
/// expands `$NAME`, where `$$` stands for one `$`.
pub fn environment_d(vars: &[(String, String)]) -> String {
    let mut text = String::new();
    for (name, value) in vars {
        let escaped = value.replace('\\', r"\\").replace('"', r#"\""#).replace('`', r"\`").replace('$', "$$");
        text += &format!("{name}=\"{escaped}\"\n");
    }
    text
}

/// The same for fish.
pub fn fish_script(vars: &[(String, String)], removed: &[String], path: &str) -> String {
    let mut script = String::new();
    for name in removed {
        script += &format!("set -e {name}\n");
    }
    for (name, value) in vars {
        script += &format!("set -gx {name} '{}'\n", value.replace('\\', r"\\").replace('\'', r"\'"));
    }
    script += &format!("if status is-interactive\n  function _kuroko_env --on-event fish_prompt\n    test -r {path}; and source {path}\n  end\nend\n");
    script
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRICKY: &str = "it's $(touch /tmp/kuroko-pwned) `x` \\ \\' end";

    /// Runs `script` in `shell` and returns what it prints.
    #[cfg(unix)]
    fn run(shell: &str, args: &[&str], script: &str) -> Option<String> {
        let out = std::process::Command::new(shell).args(args).arg(script).output().ok()?;
        Some(String::from_utf8(out.stdout).unwrap())
    }

    #[cfg(unix)]
    #[test]
    fn posix_script_sets_unsets_and_hooks_in_zsh_and_bash() {
        let dir = std::env::temp_dir().join(format!("kuroko-env-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("env.sh");
        let path = path.to_str().unwrap();
        let vars = vec![("A".to_string(), TRICKY.to_string())];
        std::fs::write(path, posix_script(&vars, &["GONE".to_string()], path)).unwrap();
        let check = format!(". {path}; printf '%s|%s' \"$A\" \"${{GONE-unset}}\"");
        for shell in ["/bin/zsh", "/bin/bash", "/bin/sh"] {
            let Some(out) = run(shell, &["-c"], &format!("GONE=1; {check}")) else { continue };
            assert_eq!(out, format!("{TRICKY}|unset"), "{shell}");
        }
        // Interactive shells register the hook once, however often the file is read.
        let twice = format!(". {path}; . {path}");
        if let Some(out) = run("/bin/zsh", &["-f", "-i", "-c"], &format!("{twice}; print -r -- $precmd_functions")) {
            assert_eq!(out.trim(), "_kuroko_env");
        }
        if let Some(out) = run("/bin/bash", &["--norc", "-i", "-c"], &format!("PROMPT_COMMAND=other; {twice}; echo \"$PROMPT_COMMAND\"")) {
            assert_eq!(out.trim(), "_kuroko_env;other");
        }
        assert!(!std::path::Path::new("/tmp/kuroko-pwned").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn fish_script_sets_unsets_and_hooks() {
        let dir = std::env::temp_dir().join(format!("kuroko-envfish-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("env.fish");
        let path = path.to_str().unwrap();
        let vars = vec![("A".to_string(), TRICKY.to_string())];
        std::fs::write(path, fish_script(&vars, &["GONE".to_string()], path)).unwrap();
        let script = format!("set -gx GONE 1; source {path}; printf '%s|%s' \"$A\" (set -q GONE; and echo set; or echo unset)");
        let Some(out) = run("fish", &["--no-config", "-c"], &script) else { return }; // fish not installed
        assert_eq!(out, format!("{TRICKY}|unset"));
        assert!(!std::path::Path::new("/tmp/kuroko-pwned").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn launchd_script_quotes_values_and_checks_the_uid() {
        let script = launchd_script(Some("502"), &[("A".into(), TRICKY.into())]);
        assert!(script.starts_with("[ \"$(id -u)\" = 502 ] || exit 0\n"));
        // Replace launchctl with printf to see what it would get.
        let shown = script.replace("/bin/launchctl setenv", "printf '%s=%s'").replace("[ \"$(id -u)\" = 502 ] || exit 0\n", "");
        assert_eq!(run("/bin/sh", &["-c"], &shown).unwrap(), format!("A={TRICKY}"));
        assert!(!launchd_script(None, &[]).contains("id -u"));
    }

    #[test]
    fn environment_d_keeps_values_literal() {
        let text = environment_d(&[("A".into(), TRICKY.into()), ("B".into(), " lead \"q\" ${HOME} $HOME".into())]);
        // systemd's own reader, where it exists (Linux with systemd).
        let generator = "/usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator";
        if !std::path::Path::new(generator).exists() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("kuroko-envd-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("environment.d")).unwrap();
        std::fs::write(dir.join("environment.d/kuroko.conf"), &text).unwrap();
        let out = std::process::Command::new(generator).env_clear().env("XDG_CONFIG_HOME", &dir).output().unwrap();
        let out = String::from_utf8(out.stdout).unwrap();
        // The generator prints values double-quoted for a shell, with `\ " ` $` escaped.
        let value = |name: &str| {
            let line = out.lines().find_map(|l| l.strip_prefix(&format!("{name}=")))?;
            let quoted = line.strip_prefix('"')?.strip_suffix('"')?;
            let mut value = String::new();
            let mut chars = quoted.chars();
            while let Some(c) = chars.next() {
                value.push(if c == '\\' { chars.next()? } else { c });
            }
            Some(value)
        };
        assert_eq!(value("A").as_deref(), Some(TRICKY), "{out}");
        assert_eq!(value("B").as_deref(), Some(" lead \"q\" ${HOME} $HOME"), "{out}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
