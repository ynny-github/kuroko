//! Environment variables the proxy hands a client for its tools (ADR 0008).
//! Both ends check them the same way: the proxy to catch a mistake at startup,
//! the client so a bad list cannot break its shells.

/// Names a list must not set. They would break shells or change what code runs;
/// the last two are set by the client itself. A guard against mistakes, not a boundary.
const DENIED: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "NODE_OPTIONS", "BASH_ENV", "ENV", "ZDOTDIR", "PYTHONPATH",
    "PYTHONSTARTUP", "PERL5OPT", "RUBYOPT", "JAVA_TOOL_OPTIONS", "NODE_EXTRA_CA_CERTS", "SSH_AUTH_SOCK",
];
const DENIED_PREFIXES: &[&str] = &["LD_", "DYLD_"];

pub fn check(name: &str, value: &str) -> Result<(), String> {
    let mut chars = name.chars();
    let well_formed = chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !well_formed {
        return Err(format!("{name:?} is not a variable name"));
    }
    if DENIED.contains(&name) || DENIED_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return Err(format!("{name} must not be set by the proxy"));
    }
    if value.contains(['\n', '\r', '\0']) {
        return Err(format!("{name}: the value has a line break or NUL"));
    }
    Ok(())
}

/// One `NAME=value` per line, as sent to the client.
pub fn encode(vars: &[(String, String)]) -> String {
    vars.iter().map(|(name, value)| format!("{name}={value}\n")).collect()
}

/// The variables that pass `check`, and why the others did not.
pub fn decode(text: &str) -> (Vec<(String, String)>, Vec<String>) {
    let (mut vars, mut rejected) = (Vec::new(), Vec::new());
    for line in text.lines().filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once('=').unwrap_or((line, ""));
        match check(name, value) {
            Ok(()) => vars.push((name.to_string(), value.to_string())),
            Err(e) => rejected.push(e),
        }
    }
    (vars, rejected)
}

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
    precmd_functions=(${{precmd_functions:#_kuroko_env}} _kuroko_env)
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

    #[test]
    fn names_and_values_are_checked() {
        assert!(check("CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-x").is_ok());
        assert!(check("AZURE_OPENAI_ENDPOINT", "https://a.example/x?y=1").is_ok(), "URLs and any suffix are fine");
        assert!(check("_X1", "").is_ok());
        for bad in ["", "1X", "A-B", "A B", "A=B", "PATH", "DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "NODE_EXTRA_CA_CERTS"] {
            assert!(check(bad, "v").is_err(), "{bad:?}");
        }
        for bad in ["a\nexport X=1", "a\r", "a\0"] {
            assert!(check("A", bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn decode_keeps_the_good_and_reports_the_bad() {
        let vars = vec![("A".to_string(), "x=y".to_string()), ("B".to_string(), String::new())];
        assert_eq!(decode(&encode(&vars)), (vars, vec![]));
        let (vars, rejected) = decode("A=1\nPATH=/tmp\nbad name=2\n");
        assert_eq!(vars, vec![("A".to_string(), "1".to_string())]);
        assert_eq!(rejected.len(), 2);
    }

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
