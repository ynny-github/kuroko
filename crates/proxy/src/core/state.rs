//! What the proxy keeps between runs, as plain files in one private folder:
//! its key, outstanding invitations, requests waiting for approval, and the
//! clients that have joined.

use kuroko_shared::join::check_name;
use kuroko_shared::join::identity::Identity;
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const INVITATION_TTL: u64 = 5 * 60;
/// How long a request waits for someone to approve it before the proxy gives up on it.
pub const REQUEST_TTL: u64 = 10 * 60;
pub const CLIENT_TTL: u64 = 24 * 60 * 60;

/// A client asking to be let in, waiting for someone at the proxy to approve it.
#[derive(Debug, PartialEq, Clone)]
pub struct Request {
    pub name: String,
    pub id: String,
    /// The address it connected from.
    pub from: String,
    pub expires: u64,
}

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
        for sub in ["invitations", "requests", "clients"] {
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

    /// The private files named, readable only by the proxy's user; made together by
    /// `create` the first time, as (name, contents), and read back after that.
    pub fn private_files(&self, names: &[&str], create: impl FnOnce() -> Vec<String>) -> io::Result<Vec<String>> {
        let paths: Vec<PathBuf> = names.iter().map(|name| self.dir.join(name)).collect();
        let read: Vec<io::Result<String>> = paths.iter().map(fs::read_to_string).collect();
        if read.iter().all(Result::is_ok) {
            return read.into_iter().collect();
        }
        if let Some(Err(e)) = read.into_iter().find(|r| r.as_ref().is_err_and(|e| e.kind() != io::ErrorKind::NotFound)) {
            return Err(e);
        }
        let contents = create();
        for (path, text) in paths.iter().zip(&contents) {
            write_private(path, text)?;
        }
        Ok(contents)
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

    /// Parks a request to join as `name` and returns its approval code; only the
    /// code's hash is stored, so the list of requests cannot be used to approve one.
    pub fn request(&self, name: &str, id: &str, from: &str, now: u64) -> io::Result<String> {
        check_name(name)?;
        let code = new_code();
        let path = self.dir.join("requests").join(hash(&normalize_code(&code)));
        write_private(&path, &format!("{name}\n{id}\n{from}\n{}\n", now + REQUEST_TTL))?;
        Ok(code)
    }

    /// The requests still waiting, oldest first.
    pub fn requests(&self, now: u64) -> Vec<Request> {
        let Ok(entries) = fs::read_dir(self.dir.join("requests")) else { return Vec::new() };
        let mut found: Vec<Request> = entries
            .filter_map(|entry| parse_request(&fs::read_to_string(entry.ok()?.path()).ok()?))
            .filter(|request| now < request.expires)
            .collect();
        found.sort_by_key(|request| request.expires);
        found
    }

    /// Lets the request with this code in: its client is joined under the name it asked
    /// for, as if invited. Returns that name. A code works at most once.
    pub fn approve(&self, code: &str, now: u64) -> io::Result<Option<String>> {
        let path = self.dir.join("requests").join(hash(&normalize_code(code)));
        let claimed = path.with_extension(format!("approving-{}", rand::random::<u64>()));
        // Of two approvals racing with one code, only one rename succeeds.
        if fs::rename(&path, &claimed).is_err() {
            return Ok(None);
        }
        let text = fs::read_to_string(&claimed);
        let _ = fs::remove_file(&claimed);
        let Some(request) = text.ok().as_deref().and_then(parse_request) else { return Ok(None) };
        if now >= request.expires {
            return Ok(None);
        }
        self.record(&request.name, &request.id, now)?;
        Ok(Some(request.name))
    }

    /// The request's connection ended, so nothing is waiting for an approval any more.
    pub fn forget_request(&self, code: &str) {
        let _ = fs::remove_file(self.dir.join("requests").join(hash(&normalize_code(code))));
    }

    /// No connection survives a restart of the proxy, so no request does either.
    pub fn clear_requests(&self) -> io::Result<()> {
        for entry in fs::read_dir(self.dir.join("requests"))? {
            fs::remove_file(entry?.path())?;
        }
        Ok(())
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

/// An approval code: 80 bits of randomness, shown as four groups of four base32
/// characters, for a person to read off the client and type at the proxy.
fn new_code() -> String {
    let text = BASE32_NOPAD.encode(&rand::random::<[u8; 10]>());
    let groups: Vec<&str> = text.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect();
    groups.join("-")
}

/// Codes compare without their separators or case, so a code typed by hand still matches.
fn normalize_code(code: &str) -> String {
    code.chars().filter(|c| *c != '-' && !c.is_whitespace()).collect::<String>().to_ascii_uppercase()
}

fn parse_request(text: &str) -> Option<Request> {
    let mut lines = text.lines();
    let (name, id, from, expires) = (lines.next()?, lines.next()?, lines.next()?, lines.next()?.parse::<u64>().ok()?);
    check_name(name).ok()?;
    Some(Request { name: name.into(), id: id.into(), from: from.into(), expires })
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
    fn a_request_is_approved_once_by_its_code_and_then_the_client_is_joined() {
        let (state, dir) = temp_state();
        let code = state.request("agent-vm", "ID-1", "192.168.64.5:50000", 1000).unwrap();
        assert_eq!(code.len(), 19, "four groups of four: {code}");
        let waiting = state.requests(1000);
        assert_eq!(waiting.len(), 1);
        assert_eq!((waiting[0].name.as_str(), waiting[0].id.as_str(), waiting[0].from.as_str()), ("agent-vm", "ID-1", "192.168.64.5:50000"));
        assert_eq!(waiting[0].expires, 1000 + REQUEST_TTL);
        assert!(!state.still_valid("agent-vm", "ID-1", 1001), "not joined until approved");

        let typed = code.to_ascii_lowercase().replace('-', " ");
        assert_eq!(state.approve(&typed, 1001).unwrap(), Some("agent-vm".into()));
        assert!(state.still_valid("agent-vm", "ID-1", 1001));
        assert_eq!(state.approve(&code, 1002).unwrap(), None, "a code works once");
        assert!(state.requests(1002).is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn requests_expire_are_forgotten_and_do_not_survive_a_restart() {
        let (state, dir) = temp_state();
        let late = state.request("a", "ID-1", "x", 1000).unwrap();
        assert!(state.requests(1000 + REQUEST_TTL).is_empty(), "expired ones are not listed");
        assert_eq!(state.approve(&late, 1000 + REQUEST_TTL).unwrap(), None);
        assert!(!state.still_valid("a", "ID-1", 1000 + REQUEST_TTL));
        assert_eq!(state.approve("MADE-UP00-CODE-HERE", 1000).unwrap(), None);

        let gone = state.request("b", "ID-2", "x", 1000).unwrap();
        state.forget_request(&gone);
        assert_eq!(state.approve(&gone, 1001).unwrap(), None, "its connection ended");

        state.request("c", "ID-3", "x", 1000).unwrap();
        state.clear_requests().unwrap();
        assert!(state.requests(1000).is_empty());
        assert!(State::open(&dir).is_ok());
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
    fn private_files_are_made_once_then_kept() {
        let (state, dir) = temp_state();
        let made = || vec!["key".to_string(), "cert".to_string()];
        assert_eq!(state.private_files(&["a.key", "a.pem"], made).unwrap(), made());
        let again = state.private_files(&["a.key", "a.pem"], || panic!("must not be made again")).unwrap();
        assert_eq!(again, made());
        let mode = fs::metadata(dir.join("a.key")).unwrap().permissions();
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777, 0o600);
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
