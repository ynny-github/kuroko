//! Environment variables the proxy hands a client for its tools (ADR 0008).
//! Both ends check them the same way: the proxy to catch a mistake at startup,
//! the client so a bad list cannot break its shells.

/// Names a list must not set. They would break shells or change what code runs;
/// the last is set by the client itself. A guard against mistakes, not a boundary.
const DENIED: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "NODE_OPTIONS", "BASH_ENV", "ENV", "ZDOTDIR", "PYTHONPATH",
    "PYTHONSTARTUP", "PERL5OPT", "RUBYOPT", "JAVA_TOOL_OPTIONS", "NODE_EXTRA_CA_CERTS",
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

/// `export` lines for a POSIX shell. Values are single-quoted, so nothing in them is run.
pub fn shell(vars: &[(String, String)]) -> String {
    vars.iter().map(|(name, value)| format!("export {name}='{}'\n", value.replace('\'', r"'\''"))).collect()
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

    #[cfg(unix)]
    #[test]
    fn shell_lines_keep_values_literal() {
        let vars = vec![("A".to_string(), "it's $(touch /tmp/kuroko-pwned) `x`".to_string())];
        let script = format!("{}printf %s \"$A\"", shell(&vars));
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(script).output().unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), vars[0].1);
    }
}
