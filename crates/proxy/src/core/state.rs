//! What the proxy keeps between runs, as plain files in one private folder:
//! its key, outstanding invitations, requests waiting for approval, and the
//! clients that have joined, each with the resume tokens it holds.

use kuroko_shared::join::check_name;
use kuroko_shared::join::identity::Identity;
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const INVITATION_TTL: u64 = 5 * 60;
/// How long a request waits for someone to approve it before the proxy gives up on it.
pub const REQUEST_TTL: u64 = 10 * 60;
/// How long a key stays a member without being seen.
pub const CLIENT_TTL: u64 = 24 * 60 * 60;
/// How long a resume token works; a client off for longer is approved or invited again.
pub const TOKEN_TTL: u64 = 30 * 24 * 60 * 60;
/// How many used tokens a record remembers, to tell a reused one from a made-up one.
const USED_KEPT: usize = 8;

/// Where a client's resume token is accepted from (ADR 0021).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Only from the address it joined from.
    Ip(IpAddr),
    /// From anywhere: for clients whose address changes.
    Any,
}

impl Source {
    /// Pinned to `ip` unless the person asked for `any`.
    pub fn pinned(ip: IpAddr, any: bool) -> Self {
        if any { Source::Any } else { Source::Ip(ip) }
    }

    fn allows(self, ip: IpAddr) -> bool {
        match self {
            Source::Any => true,
            Source::Ip(pinned) => pinned == ip,
        }
    }
}

/// What a resume token did when presented.
#[derive(Debug, PartialEq)]
pub enum TokenOutcome {
    /// The client named is a member again, under the new key.
    Accepted(String),
    /// A token that was used before came back: copied. The client named is revoked.
    Reused(String),
    /// Unknown, expired, or from another address; nothing changes.
    Refused,
}

/// One joined client: `clients/<name>`.
#[derive(Debug, PartialEq, Clone)]
struct Record {
    id: String,
    source: Source,
    /// Tokens that still work, as (hash, expires), oldest first. Normally one; two
    /// between handing a new one over and the client confirming it saved it.
    tokens: Vec<(String, u64)>,
    /// Hashes of tokens that worked once, newest last.
    used: Vec<String>,
}

impl Record {
    fn new(id: &str, source: Source) -> Self {
        Record { id: id.into(), source, tokens: Vec::new(), used: Vec::new() }
    }

    fn parse(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        let first = lines.next()?.trim();
        // The first format held the id alone.
        let Some(id) = first.strip_prefix("id ") else {
            return (!first.is_empty()).then(|| Record::new(first, Source::Any));
        };
        let mut record = Record::new(id.trim(), Source::Any);
        for line in lines {
            match line.trim().split_once(' ') {
                Some(("source", "any")) => record.source = Source::Any,
                Some(("source", ip)) => record.source = Source::Ip(ip.parse().ok()?),
                Some(("token", rest)) => {
                    let (hash, expires) = rest.split_once(' ')?;
                    record.tokens.push((hash.into(), expires.parse().ok()?));
                }
                Some(("used", hash)) => record.used.push(hash.into()),
                _ => return None,
            }
        }
        Some(record)
    }

    fn render(&self) -> String {
        let mut text = format!("id {}\n", self.id);
        match self.source {
            Source::Any => text.push_str("source any\n"),
            Source::Ip(ip) => text.push_str(&format!("source {ip}\n")),
        }
        for (hash, expires) in &self.tokens {
            text.push_str(&format!("token {hash} {expires}\n"));
        }
        for hash in &self.used {
            text.push_str(&format!("used {hash}\n"));
        }
        text
    }

    /// Every valid token but `kept` has worked once; remember them as used.
    fn retire_all_but(&mut self, kept: Option<&str>) {
        let (kept, gone): (Vec<_>, Vec<_>) = self.tokens.drain(..).partition(|(hash, _)| Some(hash.as_str()) == kept);
        self.tokens = kept;
        self.used.extend(gone.into_iter().map(|(hash, _)| hash));
        if self.used.len() > USED_KEPT {
            self.used.drain(..self.used.len() - USED_KEPT);
        }
    }
}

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

    /// Returns the secret; only its hash is stored. `any_source`: the client's resume
    /// token will work from any address, not only the one it joins from.
    pub fn invite(&self, name: &str, any_source: bool, now: u64) -> io::Result<String> {
        check_name(name)?;
        let secret = BASE32_NOPAD.encode(&rand::random::<[u8; 16]>());
        let path = self.dir.join("invitations").join(hash(&secret));
        let source = if any_source { "any" } else { "pinned" };
        write_private(&path, &format!("{name}\n{}\n{source}\n", now + INVITATION_TTL))?;
        Ok(secret)
    }

    /// The name an invitation was issued for, and whether its token is for any
    /// source, if it is valid. Using it, even expired, removes it, so a secret works
    /// at most once.
    pub fn redeem(&self, secret: &str, now: u64) -> Option<(String, bool)> {
        let path = self.dir.join("invitations").join(hash(secret.trim()));
        let claimed = path.with_extension(format!("used-{}", rand::random::<u64>()));
        // Of two connections racing with one secret, only one rename succeeds.
        fs::rename(&path, &claimed).ok()?;
        let text = fs::read_to_string(&claimed);
        let _ = fs::remove_file(&claimed);
        let text = text.ok()?;
        let mut lines = text.lines();
        let (name, expires) = (lines.next()?, lines.next()?.parse::<u64>().ok()?);
        let any_source = lines.next() == Some("any");
        (now < expires && check_name(name).is_ok()).then(|| (name.to_string(), any_source))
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
    /// for, as if invited, with its token pinned to the address it asked from unless
    /// `any_source`. Returns that name. A code works at most once.
    pub fn approve(&self, code: &str, any_source: bool, now: u64) -> io::Result<Option<String>> {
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
        let from: IpAddr = request.from.parse::<std::net::SocketAddr>().map(|a| a.ip()).map_err(|e| io::Error::other(format!("{}: {e}", request.from)))?;
        self.record(&request.name, &request.id, Source::pinned(from, any_source), now)?;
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

    /// Joins `id` as `name`, replacing whoever held that name before, with no token yet.
    pub fn record(&self, name: &str, id: &str, source: Source, now: u64) -> io::Result<()> {
        check_name(name)?;
        self.save_record(name, &Record::new(id, source), now)
    }

    /// Hands `name` a new resume token, valid for TOKEN_TTL, and returns it. The
    /// ones it holds stay valid until `token_saved`, in case this one is never saved.
    pub fn issue_token(&self, name: &str, now: u64) -> io::Result<String> {
        let mut record = self.load_record(name).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{name} is not joined")))?;
        let token = BASE32_NOPAD.encode(&rand::random::<[u8; 16]>());
        // At most the one presented and the one before it wait for a confirmation.
        if record.tokens.len() >= 2 {
            let newest = record.tokens.last().map(|(hash, _)| hash.clone());
            record.retire_all_but(newest.as_deref());
        }
        record.tokens.push((hash(&token), now + TOKEN_TTL));
        self.save_record(name, &record, now)?;
        Ok(token)
    }

    /// The client has the newest token on disk: every older one has done its work.
    pub fn token_saved(&self, name: &str, now: u64) -> io::Result<()> {
        let Some(mut record) = self.load_record(name) else { return Ok(()) };
        let newest = record.tokens.last().map(|(hash, _)| hash.clone());
        record.retire_all_but(newest.as_deref());
        self.save_record(name, &record, now)
    }

    /// A new key presents a token. A valid one, in time and from the pinned address,
    /// moves its client to that key and leaves only itself valid. A used one revokes
    /// the client: it was copied, and whoever holds the copy must not stay a member.
    pub fn redeem_token(&self, token: &str, from: IpAddr, id: &str, now: u64) -> io::Result<TokenOutcome> {
        let wanted = hash(token.trim());
        for name in self.client_names() {
            let Some(mut record) = self.load_record(&name) else { continue };
            if record.used.contains(&wanted) {
                self.revoke(&name)?;
                return Ok(TokenOutcome::Reused(name));
            }
            let Some(&(_, expires)) = record.tokens.iter().find(|(hash, _)| *hash == wanted) else { continue };
            if now >= expires || !record.source.allows(from) {
                return Ok(TokenOutcome::Refused);
            }
            record.id = id.into();
            record.retire_all_but(Some(&wanted));
            self.save_record(&name, &record, now)?;
            return Ok(TokenOutcome::Accepted(name));
        }
        Ok(TokenOutcome::Refused)
    }

    pub fn lookup(&self, id: &str, now: u64) -> Option<String> {
        self.client_names().into_iter().find(|name| self.current(name, now).as_deref() == Some(id))
    }

    fn client_names(&self) -> Vec<String> {
        let Ok(names) = fs::read_dir(self.dir.join("clients")) else { return Vec::new() };
        names.filter_map(|entry| entry.ok()?.file_name().into_string().ok()).filter(|name| check_name(name).is_ok()).collect()
    }

    fn load_record(&self, name: &str) -> Option<Record> {
        Record::parse(&fs::read_to_string(self.client_path(name)).ok()?)
    }

    fn save_record(&self, name: &str, record: &Record, now: u64) -> io::Result<()> {
        let path = self.client_path(name);
        write_private(&path, &record.render())?;
        fs::File::options().write(true).open(&path)?.set_modified(at(now))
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

    /// The id joined as `name`, unless it has not been seen for CLIENT_TTL. A record
    /// unseen for longer keeps its file: its token may still bring the client back.
    fn current(&self, name: &str, now: u64) -> Option<String> {
        let seen = fs::metadata(self.client_path(name)).ok()?.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_secs();
        if now >= seen + CLIENT_TTL {
            return None;
        }
        Some(self.load_record(name)?.id)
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
        let secret = state.invite("agent-mac", false, 1000).unwrap();
        assert_eq!(state.redeem(&secret, 1001), Some(("agent-mac".into(), false)));
        assert_eq!(state.redeem(&secret, 1002), None);
        let roaming = state.invite("laptop", true, 1000).unwrap();
        assert_eq!(state.redeem(&roaming, 1001), Some(("laptop".into(), true)));

        let late = state.invite("agent-mac", false, 1000).unwrap();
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
        assert_eq!(state.approve(&typed, false, 1001).unwrap(), Some("agent-vm".into()));
        assert!(state.still_valid("agent-vm", "ID-1", 1001));
        assert_eq!(state.load_record("agent-vm").unwrap().source, Source::Ip("192.168.64.5".parse().unwrap()), "pinned to where it asked from");
        assert_eq!(state.approve(&code, false, 1002).unwrap(), None, "a code works once");
        assert!(state.requests(1002).is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn requests_expire_are_forgotten_and_do_not_survive_a_restart() {
        let (state, dir) = temp_state();
        let late = state.request("a", "ID-1", "10.0.0.1:1", 1000).unwrap();
        assert!(state.requests(1000 + REQUEST_TTL).is_empty(), "expired ones are not listed");
        assert_eq!(state.approve(&late, false, 1000 + REQUEST_TTL).unwrap(), None);
        assert!(!state.still_valid("a", "ID-1", 1000 + REQUEST_TTL));
        assert_eq!(state.approve("MADE-UP00-CODE-HERE", false, 1000).unwrap(), None);

        let gone = state.request("b", "ID-2", "10.0.0.1:2", 1000).unwrap();
        state.forget_request(&gone);
        assert_eq!(state.approve(&gone, false, 1001).unwrap(), None, "its connection ended");

        state.request("c", "ID-3", "10.0.0.1:3", 1000).unwrap();
        state.clear_requests().unwrap();
        assert!(state.requests(1000).is_empty());
        assert!(State::open(&dir).is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn records_expire_after_a_day_unseen_and_seeing_refreshes() {
        let (state, dir) = temp_state();
        state.record("a", "ID-1", Source::Any, 1000).unwrap();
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
        state.record("a", "OLD", Source::Any, 1000).unwrap();
        state.record("a", "NEW", Source::Any, 1000).unwrap();
        assert!(!state.still_valid("a", "OLD", 1000));
        assert!(state.still_valid("a", "NEW", 1000));
        assert!(state.revoke("a").unwrap());
        assert!(!state.revoke("a").unwrap());
        assert!(!state.still_valid("a", "NEW", 1000));
        assert!(!state.still_valid("a", "NEW", 1000), "seeing must not bring a revoked record back");
        assert_eq!(state.lookup("NEW", 1000), None);
        fs::remove_dir_all(dir).unwrap();
    }

    const HERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 64, 5));
    const ELSEWHERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9));

    #[test]
    fn a_token_brings_a_new_key_back_once_and_is_then_rotated() {
        let (state, dir) = temp_state();
        state.record("vm", "KEY-1", Source::Ip(HERE), 1000).unwrap();
        let t1 = state.issue_token("vm", 1000).unwrap();
        state.token_saved("vm", 1000).unwrap();
        assert_eq!(state.lookup("KEY-2", 1001), None, "the token has not been presented yet");

        // After a reboot, with a new key, long after the key would have expired.
        let later = 1000 + CLIENT_TTL + 100;
        assert_eq!(state.redeem_token(&t1, HERE, "KEY-2", later).unwrap(), TokenOutcome::Accepted("vm".into()));
        assert_eq!(state.lookup("KEY-2", later), Some("vm".into()));
        assert!(!state.still_valid("vm", "KEY-1", later), "the old key is gone");
        let t2 = state.issue_token("vm", later).unwrap();
        state.token_saved("vm", later).unwrap();

        assert_eq!(state.redeem_token(&t1, HERE, "KEY-3", later + 1).unwrap(), TokenOutcome::Reused("vm".into()), "a copy of the old token");
        assert_eq!(state.lookup("KEY-2", later + 1), None, "the client is revoked");
        assert_eq!(state.redeem_token(&t2, HERE, "KEY-3", later + 2).unwrap(), TokenOutcome::Refused, "revoked, so its tokens are gone too");
        assert_eq!(state.redeem_token("MADE-UP", HERE, "KEY-3", later + 2).unwrap(), TokenOutcome::Refused);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_token_is_refused_from_elsewhere_and_after_thirty_days() {
        let (state, dir) = temp_state();
        state.record("vm", "KEY-1", Source::Ip(HERE), 1000).unwrap();
        let pinned = state.issue_token("vm", 1000).unwrap();
        state.token_saved("vm", 1000).unwrap();
        assert_eq!(state.redeem_token(&pinned, ELSEWHERE, "KEY-2", 1001).unwrap(), TokenOutcome::Refused);
        assert_eq!(state.redeem_token(&pinned, HERE, "KEY-2", 1000 + TOKEN_TTL).unwrap(), TokenOutcome::Refused, "expired");
        assert_eq!(state.redeem_token(&pinned, HERE, "KEY-2", 1000 + TOKEN_TTL - 1).unwrap(), TokenOutcome::Accepted("vm".into()), "still in time, still valid: a refusal did not use it up");

        state.record("laptop", "KEY-9", Source::Any, 1000).unwrap();
        let roaming = state.issue_token("laptop", 1000).unwrap();
        state.token_saved("laptop", 1000).unwrap();
        assert_eq!(state.redeem_token(&roaming, ELSEWHERE, "KEY-10", 1001).unwrap(), TokenOutcome::Accepted("laptop".into()));
        fs::remove_dir_all(dir).unwrap();
    }

    /// The client may crash between receiving a token and saving it: the one it holds
    /// keeps working until it confirms, and only then is it a reuse to present it.
    #[test]
    fn the_previous_token_works_until_the_new_one_is_confirmed_saved() {
        let (state, dir) = temp_state();
        state.record("vm", "KEY-1", Source::Any, 1000).unwrap();
        let t1 = state.issue_token("vm", 1000).unwrap();
        state.token_saved("vm", 1000).unwrap();
        assert_eq!(state.redeem_token(&t1, HERE, "KEY-2", 2000).unwrap(), TokenOutcome::Accepted("vm".into()));
        let t2 = state.issue_token("vm", 2000).unwrap();
        // No token_saved: the client died before writing t2.
        assert_eq!(state.redeem_token(&t1, HERE, "KEY-3", 3000).unwrap(), TokenOutcome::Accepted("vm".into()), "t1 is still good");
        let t3 = state.issue_token("vm", 3000).unwrap();
        state.token_saved("vm", 3000).unwrap();
        assert_eq!(state.redeem_token(&t2, HERE, "KEY-4", 4000).unwrap(), TokenOutcome::Reused("vm".into()), "t2 was superseded");
        assert_eq!(state.redeem_token(&t3, HERE, "KEY-4", 4001).unwrap(), TokenOutcome::Refused, "revoked with the rest");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn records_in_the_first_format_still_read_and_render_in_the_new_one() {
        let old = Record::parse("SOME-ID\n").unwrap();
        assert_eq!(old, Record { id: "SOME-ID".into(), source: Source::Any, tokens: vec![], used: vec![] });
        let mut record = Record::new("ID", Source::Ip(HERE));
        record.tokens.push(("h1".into(), 5));
        record.used.push("h0".into());
        let text = record.render();
        assert_eq!(text, "id ID\nsource 192.168.64.5\ntoken h1 5\nused h0\n");
        assert_eq!(Record::parse(&text).unwrap(), record);
        assert!(Record::parse("id X\nbogus line\n").is_none());
        assert!(Record::parse("").is_none());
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
