//! The proxy's environment list as scripts the steered users' shells read (ADR 0008).

/// A script for zsh and bash that sets `vars`, unsets `removed`, and in an
/// interactive shell re-reads itself (at `path`) before each prompt, so open
/// shells follow later changes. Values are single-quoted, so nothing in them is run.
pub fn posix_script(vars: &[(String, String)], removed: &[String], path: &str) -> String {
    let mut script = String::new();
    for name in removed {
        script += &format!("unset {name}\n");
    }
    for (name, value) in vars {
        script += &format!("export {name}='{}'\n", value.replace('\'', r"'\''"));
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
}
