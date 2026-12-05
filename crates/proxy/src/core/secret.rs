//! Where a secret comes from: a command's output or a file, read at startup.

use serde::Deserialize;

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum SecretSource {
    /// Run this command and use its output.
    Command(Vec<String>),
    /// Use this file's contents.
    File(std::path::PathBuf),
}

impl SecretSource {
    /// The secret as text, without the trailing newline a command or file usually has.
    pub fn read(&self) -> Result<String, String> {
        let text = match self {
            SecretSource::File(path) => std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?,
            SecretSource::Command(argv) => {
                let (program, args) = argv.split_first().ok_or("secret command is empty")?;
                let output = std::process::Command::new(program).args(args).output().map_err(|e| format!("{program}: {e}"))?;
                if !output.status.success() {
                    return Err(format!("{program}: {}", String::from_utf8_lossy(&output.stderr).trim()));
                }
                String::from_utf8(output.stdout).map_err(|_| format!("{program}: output is not text"))?
            }
        };
        Ok(text.trim_end_matches(['\r', '\n']).to_string())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn secrets_lose_their_trailing_newline() {
        assert_eq!(SecretSource::Command(vec!["printf".into(), "tok\\n".into()]).read().unwrap(), "tok");
        assert!(SecretSource::Command(vec!["false".into()]).read().is_err());
        assert!(SecretSource::File("/nonexistent/kuroko".into()).read().is_err());
    }
}
