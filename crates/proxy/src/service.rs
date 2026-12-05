//! Registers `kuroko serve` with the OS's per-user service manager, so the proxy
//! starts at login and runs as the user whose logins (Claude Code's, ssh-agent's) it uses.

use std::path::Path;

const LABEL: &str = "kuroko.serve";

pub fn install(config: &Path) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let config = config.canonicalize().map_err(|e| format!("{}: {e}", config.display()))?;
    // `claude` and secret commands are found where the installing shell finds them.
    let path = std::env::var("PATH").unwrap_or_default();
    platform::install(&exe, &config, &path)
}

pub fn uninstall() -> Result<(), String> {
    platform::uninstall()
}

#[cfg(target_os = "macos")]
mod platform {
    use super::LABEL;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn home() -> Result<PathBuf, String> {
        std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| "HOME is not set".to_string())
    }

    fn plist_path() -> Result<PathBuf, String> {
        Ok(home()?.join(format!("Library/LaunchAgents/{LABEL}.plist")))
    }

    fn uid() -> Result<String, String> {
        let out = Command::new("/usr/bin/id").arg("-u").output().map_err(|e| e.to_string())?;
        let uid = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if uid == "0" {
            return Err("run this without sudo, as the user whose logins the proxy should use".into());
        }
        Ok(uid)
    }

    fn launchctl(args: &[&str]) -> Result<(), String> {
        let out = Command::new("/bin/launchctl").args(args).output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("launchctl {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
        }
        Ok(())
    }

    fn xml(text: &str) -> String {
        text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
    }

    // shortcut: SSH_AUTH_SOCK comes from the login session's launchd, so an agent set only in a shell profile (1Password, etc.) is not seen; add it to the plist if that is needed
    pub(super) fn plist(exe: &Path, config: &Path, path: &str, log: &Path) -> String {
        let [exe, config, dir, path, log] =
            [exe, config, config.parent().unwrap_or(Path::new("/")), Path::new(path), log].map(|p| xml(&p.to_string_lossy()));
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array><string>{exe}</string><string>serve</string><string>{config}</string><string>--log</string><string>{log}</string></array>
  <key>WorkingDirectory</key><string>{dir}</string>
  <key>EnvironmentVariables</key>
  <dict><key>PATH</key><string>{path}</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
"#
        )
    }

    pub fn install(exe: &Path, config: &Path, path: &str) -> Result<(), String> {
        let uid = uid()?;
        let plist_path = plist_path()?;
        let log = home()?.join("Library/Logs/kuroko.log");
        let _ = launchctl(&["bootout", &format!("gui/{uid}/{LABEL}")]);
        fs::create_dir_all(plist_path.parent().unwrap()).map_err(|e| e.to_string())?;
        fs::write(&plist_path, plist(exe, config, path, &log)).map_err(|e| format!("{}: {e}", plist_path.display()))?;
        launchctl(&["bootstrap", &format!("gui/{uid}"), &plist_path.to_string_lossy()])?;
        eprintln!("kuroko serve {} now runs at login; log: {}", config.display(), log.display());
        Ok(())
    }

    pub fn uninstall() -> Result<(), String> {
        let uid = uid()?;
        let _ = launchctl(&["bootout", &format!("gui/{uid}/{LABEL}")]);
        let plist_path = plist_path()?;
        match fs::remove_file(&plist_path) {
            Ok(()) => eprintln!("kuroko serve no longer runs at login"),
            Err(_) => eprintln!("kuroko serve was not installed"),
        }
        Ok(())
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    use std::path::Path;

    // shortcut: only macOS's launchd so far; add a systemd user unit and a Windows service when those hosts run the proxy
    pub fn install(_: &Path, _: &Path, _: &str) -> Result<(), String> {
        Err("install is only implemented for macOS so far; run kuroko serve under your service manager".into())
    }

    pub fn uninstall() -> Result<(), String> {
        install(Path::new(""), Path::new(""), "")
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::path::Path;

    #[test]
    fn plist_runs_serve_with_the_config_and_the_installing_path() {
        let p = super::platform::plist(
            Path::new("/opt/k&k/kuroko"),
            Path::new("/Users/me/kuroko/kuroko.toml"),
            "/opt/bin:/usr/bin",
            Path::new("/Users/me/Library/Logs/kuroko.log"),
        );
        assert!(p.contains("<array><string>/opt/k&amp;k/kuroko</string><string>serve</string><string>/Users/me/kuroko/kuroko.toml</string><string>--log</string><string>/Users/me/Library/Logs/kuroko.log</string></array>"));
        assert!(p.contains("<key>WorkingDirectory</key><string>/Users/me/kuroko</string>"));
        assert!(p.contains("<key>PATH</key><string>/opt/bin:/usr/bin</string>"));
    }
}
