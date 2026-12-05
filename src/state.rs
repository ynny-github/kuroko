//! What the proxy keeps between runs, as plain files in one private folder:
//! its key, outstanding invitations, and the clients that have joined.

use crate::identity::Identity;
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const INVITATION_TTL: u64 = 5 * 60;
pub const CLIENT_TTL: u64 = 24 * 60 * 60;

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub struct State {
    dir: PathBuf,
}

impl State {
    /// Refuses a folder other users can reach: it holds the proxy's key.
    pub fn open(dir: &Path) -> io::Result<Self> {
        if !dir.exists() {
            fs::create_dir_all(dir)?;
            restrict(dir, 0o700)?;
        }
        check_private(dir)?;
        for sub in ["invitations", "clients"] {
            fs::create_dir_all(dir.join(sub))?;
        }
        Ok(State { dir: dir.to_path_buf() })
    }

    pub fn proxy_identity(&self) -> io::Result<Identity> {
        let path = self.dir.join("proxy.key");
        match fs::read_to_string(&path) {
            Ok(pem) => Identity::from_pem(&pem).map_err(|e| io::Error::other(format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let me = Identity::generate();
                write_private(&path, me.pem())?;
                Ok(me)
            }
            Err(e) => Err(e),
        }
    }

    /// The CA clients trust for hosts with `http` rules, as (certificate PEM, key PEM).
    /// Kept across runs: clients trust this exact certificate.
    /// Host keys the proxy learned for its ssh-agent, in known_hosts form (ADR 0009).
    pub fn ssh_host_keys(&self) -> PathBuf {
        self.dir.join("ssh_host_keys")
    }

    pub fn proxy_ca(&self) -> io::Result<(String, String)> {
        let (cert, key) = (self.dir.join("ca.pem"), self.dir.join("ca.key"));
        match (fs::read_to_string(&cert), fs::read_to_string(&key)) {
            (Ok(cert), Ok(key)) => Ok((cert, key)),
            (Err(e), _) | (_, Err(e)) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => {
                let (cert_pem, key_pem) = crate::http::Ca::generate();
                write_private(&key, &key_pem)?;
                write_private(&cert, &cert_pem)?;
                Ok((cert_pem, key_pem))
            }
        }
    }

    /// Returns the secret; only its hash is stored.
    pub fn invite(&self, name: &str, now: u64) -> io::Result<String> {
        check_name(name)?;
        let secret = BASE32_NOPAD.encode(&rand::random::<[u8; 16]>());
        let path = self.dir.join("invitations").join(hash(&secret));
        write_private(&path, &format!("{name}\n{}\n", now + INVITATION_TTL))?;
        Ok(secret)
    }

    /// The name an invitation was issued for, if it is valid. Using it, even
    /// expired, removes it, so a secret works at most once.
    pub fn redeem(&self, secret: &str, now: u64) -> Option<String> {
        let path = self.dir.join("invitations").join(hash(secret.trim()));
        let claimed = path.with_extension(format!("used-{}", rand::random::<u64>()));
        // Of two connections racing with one secret, only one rename succeeds.
        fs::rename(&path, &claimed).ok()?;
        let text = fs::read_to_string(&claimed);
        let _ = fs::remove_file(&claimed);
        let text = text.ok()?;
        let mut lines = text.lines();
        let (name, expires) = (lines.next()?, lines.next()?.parse::<u64>().ok()?);
        (now < expires && check_name(name).is_ok()).then(|| name.to_string())
    }

    /// Joins `id` as `name`, replacing whoever held that name before.
    pub fn record(&self, name: &str, id: &str, now: u64) -> io::Result<()> {
        check_name(name)?;
        let path = self.client_path(name);
        write_private(&path, &format!("{id}\n"))?;
        fs::File::options().write(true).open(&path)?.set_modified(at(now))
    }

    pub fn lookup(&self, id: &str, now: u64) -> Option<String> {
        let names = fs::read_dir(self.dir.join("clients")).ok()?;
        names
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| check_name(name).is_ok())
            .find(|name| self.current(name, now).as_deref() == Some(id))
    }

    /// Whether `name` is still joined as `id`; if so, marks it as seen now.
    pub fn still_valid(&self, name: &str, id: &str, now: u64) -> bool {
        if self.current(name, now).as_deref() != Some(id) {
            return false;
        }
        // Opening without create: a record revoked meanwhile is not brought back.
        let file = fs::File::options().write(true).open(self.client_path(name));
        file.and_then(|f| f.set_modified(at(now))).is_ok()
    }

    pub fn revoke(&self, name: &str) -> io::Result<bool> {
        check_name(name)?;
        match fs::remove_file(self.client_path(name)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The id joined as `name`, unless it has not been seen for CLIENT_TTL.
    fn current(&self, name: &str, now: u64) -> Option<String> {
        let path = self.client_path(name);
        let seen = fs::metadata(&path).ok()?.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_secs();
        if now >= seen + CLIENT_TTL {
            return None;
        }
        Some(fs::read_to_string(path).ok()?.trim().to_string())
    }

    fn client_path(&self, name: &str) -> PathBuf {
        self.dir.join("clients").join(name)
    }
}

fn at(unix: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(unix)
}

fn hash(secret: &str) -> String {
    HEXLOWER.encode(&Sha256::digest(secret.as_bytes()))
}

/// Names become file names, so only a safe set of characters is allowed.
pub fn check_name(name: &str) -> io::Result<()> {
    let safe = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if name.is_empty() || name.len() > 64 || name.starts_with('.') || !name.chars().all(safe) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid client name: {name:?}")));
    }
    Ok(())
}

/// Written whole under a temporary name, then moved into place.
fn write_private(path: &Path, contents: &str) -> io::Result<()> {
    let temp = path.with_extension(format!("tmp-{}", rand::random::<u64>()));
    let mut options = fs::File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    io::Write::write_all(&mut options.open(&temp)?, contents.as_bytes())?;
    fs::rename(&temp, path)
}

#[cfg(unix)]
fn restrict(dir: &Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(mode))
}

#[cfg(unix)]
fn check_private(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if fs::metadata(dir)?.permissions().mode() & 0o077 != 0 {
        let message = format!("{}: other users can access it; run chmod 700 on it", dir.display());
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, message));
    }
    Ok(())
}

// shortcut: no access check off unix, add one (ACLs) before supporting Windows proxies
#[cfg(not(unix))]
fn restrict(_: &Path, _: u32) -> io::Result<()> {
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn temp_state() -> (State, PathBuf) {
        let dir = std::env::temp_dir().join(format!("kuroko-state-{}-{}", std::process::id(), rand::random::<u64>()));
        (State::open(&dir).unwrap(), dir)
    }

    #[test]
    fn invitation_works_once_and_only_in_time() {
        let (state, dir) = temp_state();
        let secret = state.invite("agent-mac", 1000).unwrap();
        assert_eq!(state.redeem(&secret, 1001), Some("agent-mac".into()));
        assert_eq!(state.redeem(&secret, 1002), None);

        let late = state.invite("agent-mac", 1000).unwrap();
        assert_eq!(state.redeem(&late, 1000 + INVITATION_TTL), None);
        assert_eq!(state.redeem(&late, 1001), None, "an expired attempt still uses it up");
        assert_eq!(state.redeem("made-up", 1001), None);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn records_expire_after_a_day_unseen_and_seeing_refreshes() {
        let (state, dir) = temp_state();
        state.record("a", "ID-1", 1000).unwrap();
        assert_eq!(state.lookup("ID-1", 1000 + CLIENT_TTL - 1), Some("a".into()));
        assert_eq!(state.lookup("ID-1", 1000 + CLIENT_TTL), None);
        assert!(state.still_valid("a", "ID-1", 1000 + CLIENT_TTL - 1));
        assert_eq!(state.lookup("ID-1", 1000 + CLIENT_TTL + 5), Some("a".into()));
        assert!(!state.still_valid("a", "ID-2", 1000));
        assert_eq!(state.lookup("ID-2", 1000), None);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn joining_again_replaces_and_revoke_removes() {
        let (state, dir) = temp_state();
        state.record("a", "OLD", 1000).unwrap();
        state.record("a", "NEW", 1000).unwrap();
        assert!(!state.still_valid("a", "OLD", 1000));
        assert!(state.still_valid("a", "NEW", 1000));
        assert!(state.revoke("a").unwrap());
        assert!(!state.revoke("a").unwrap());
        assert!(!state.still_valid("a", "NEW", 1000));
        assert!(!state.still_valid("a", "NEW", 1000), "seeing must not bring a revoked record back");
        assert_eq!(state.lookup("NEW", 1000), None);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn names_that_could_escape_the_folder_are_refused() {
        for bad in ["", "../x", "a/b", ".hidden", "a b", &"x".repeat(65)] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
        for good in ["agent-mac", "vm_1", "host.local"] {
            assert!(check_name(good).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn proxy_ca_is_created_once_then_kept() {
        let (state, dir) = temp_state();
        let first = state.proxy_ca().unwrap();
        assert!(first.0.starts_with("-----BEGIN CERTIFICATE-----"));
        assert_eq!(state.proxy_ca().unwrap(), first);
        crate::http::Ca::new(&first.0, &first.1).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn proxy_key_is_created_once_then_kept() {
        let (state, dir) = temp_state();
        let first = state.proxy_identity().unwrap().id;
        assert_eq!(state.proxy_identity().unwrap().id, first);
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_others_can_read_is_refused() {
        let (_, dir) = temp_state();
        restrict(&dir, 0o755).unwrap();
        assert!(State::open(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
