//! The proxy's log when it runs as a service: stderr goes to a file that is
//! rotated by size, so it never grows without bound.

use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

const CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// `[log]`: how `kuroko serve --log` rotates its file.
#[derive(serde::Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Log {
    /// A file is rotated once it passes this many megabytes.
    #[serde(default = "log_max_mb")]
    pub max_mb: u64,
    /// Rotated files kept besides the one being written; older ones are deleted.
    #[serde(default = "log_keep")]
    pub keep: usize,
}

impl Default for Log {
    fn default() -> Self {
        Log { max_mb: log_max_mb(), keep: log_keep() }
    }
}

fn log_max_mb() -> u64 {
    10
}

fn log_keep() -> usize {
    2
}

unsafe extern "C" {
    fn dup2(from: i32, to: i32) -> i32;
}

/// From now on everything written to stderr, by any part of the proxy, goes to `path`.
pub fn redirect_stderr(path: &Path) -> io::Result<()> {
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    // SAFETY: both are open descriptors; dup2 only replaces descriptor 2.
    if unsafe { dup2(file.as_raw_fd(), 2) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn generation(path: &Path, n: usize) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{n}"));
    name.into()
}

/// If `path` has passed `limit` bytes, moves it and each of the `keep` older files
/// one generation on (`path.1`, `path.2`, ...), dropping what falls past `keep`.
fn shift(path: &Path, limit: u64, keep: usize) -> io::Result<bool> {
    if fs::metadata(path).map_or(true, |m| m.len() < limit) {
        return Ok(false);
    }
    if keep == 0 {
        fs::remove_file(path)?;
        return Ok(true);
    }
    for n in (1..keep).rev() {
        let older = generation(path, n);
        if older.exists() {
            fs::rename(&older, generation(path, n + 1))?;
        }
    }
    fs::rename(path, generation(path, 1))?;
    Ok(true)
}

/// Checks the size now and then, and starts a new file when it is too big.
pub async fn keep_rotating(path: PathBuf, max_mb: u64, keep: usize) {
    let limit = max_mb.max(1).saturating_mul(1024 * 1024);
    loop {
        tokio::time::sleep(CHECK_INTERVAL).await;
        match shift(&path, limit, keep) {
            Ok(true) => {
                if let Err(e) = redirect_stderr(&path) {
                    // Still writing to the renamed file: nothing is lost, only not rotated.
                    eprintln!("kuroko: could not start a new log file: {e}");
                }
            }
            Ok(false) => {}
            Err(e) => eprintln!("kuroko: could not rotate the log: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_keeps_a_fixed_number_of_generations() {
        let dir = std::env::temp_dir().join(format!("kuroko-logfile-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("kuroko.log");
        let read = |p: PathBuf| fs::read_to_string(p).unwrap_or_default();

        fs::write(&log, "small").unwrap();
        assert!(!shift(&log, 10, 2).unwrap(), "under the limit nothing moves");
        assert!(!shift(&dir.join("missing.log"), 10, 2).unwrap());
        for content in ["first-big", "second-big", "third-big"] {
            fs::write(&log, content).unwrap();
            assert!(shift(&log, 5, 2).unwrap());
        }
        assert!(!log.exists(), "a new file is started by whoever writes next");
        assert_eq!(read(generation(&log, 1)), "third-big");
        assert_eq!(read(generation(&log, 2)), "second-big");
        assert!(!generation(&log, 3).exists(), "the oldest is dropped");

        fs::write(&log, "big-again").unwrap();
        assert!(shift(&log, 5, 0).unwrap());
        assert!(!log.exists() && read(generation(&log, 1)) == "third-big", "keep = 0 keeps no old file");
        fs::remove_dir_all(&dir).unwrap();
    }
}
