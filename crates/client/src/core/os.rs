//! Running the OS's own tools, and what root-owned files must look like.

use std::process::Command;

/// Whether a file the daemon acts on (it runs as root) can be trusted: owned by
/// root, and writable by nobody else.
pub fn root_only(path: &str, uid: u32, mode: u32) -> Result<(), String> {
    if uid != 0 {
        return Err(format!("{path} is not owned by root"));
    }
    if mode & 0o022 != 0 {
        return Err(format!("{path} can be written by others than root"));
    }
    Ok(())
}

pub fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(program).args(args).output().map_err(|e| format!("{program}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{program} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "macos")]
pub fn launchctl(args: &[&str]) -> Result<(), String> {
    run("/bin/launchctl", args).map(|_| ())
}
