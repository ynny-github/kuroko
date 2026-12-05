use serde::Deserialize;
use std::net::IpAddr;

/// The proxy's settings: where it listens, its log, and the rules. Every client
/// gets the same rules; rules per client are left until they are needed.
#[derive(Default, Debug)]
pub struct Config {
    /// Where `kuroko serve` accepts clients. Defaults to 127.0.0.1:7000.
    pub listen: Option<String>,
    pub log: Log,
    /// Everything else at the top level of the file.
    pub policy: Policy,
}

impl std::str::FromStr for Config {
    type Err = String;
    fn from_str(text: &str) -> Result<Config, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Own {
            listen: Option<String>,
            #[serde(default)]
            log: Log,
        }
        let mut rules: toml::Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
        let own: toml::Table = ["listen", "log"].iter().filter_map(|key| Some((key.to_string(), rules.remove(*key)?))).collect();
        let own: Own = own.try_into().map_err(|e: toml::de::Error| e.to_string())?;
        let policy: Policy = rules.try_into().map_err(|e: toml::de::Error| e.to_string())?;
        Ok(Config { listen: own.listen, log: own.log, policy })
    }
}

/// How `kuroko serve --log` rotates its file.
#[derive(Deserialize, Debug, PartialEq)]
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

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Where the client may reach (ADR 0010).
    #[serde(default)]
    pub network: Network,
    #[serde(default)]
    pub http: Vec<Http>,
    /// Keys the client may have the proxy sign SSH logins with (ADR 0009).
    #[serde(default)]
    pub ssh_agent: Vec<SshKey>,
    /// For clients whose DNS never reaches the router: take the host name from the
    /// first bytes of a connection (TLS, HTTP) instead of refusing a bare IP.
    #[serde(default)]
    pub sniff: bool,
    /// Claude Code uses the subscription login of the user running the proxy (ADR 0008).
    #[serde(rename = "claude-code")]
    pub claude_code: Option<ClaudeCode>,
    /// gh and git use the proxy user's GitHub login.
    pub github: Option<GitHub>,
}

/// The `github` app.
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GitHub {
    /// Where the token comes from; by default the proxy user's `gh` login.
    #[serde(default = "gh_token")]
    pub token: SecretSource,
}

fn gh_token() -> SecretSource {
    SecretSource::Command(vec!["gh".into(), "auth".into(), "token".into()])
}

/// The `claude-code` app. It has no settings yet: the login is the proxy user's.
#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClaudeCode {}

/// A private key the proxy signs SSH logins with for the client. Where it can log
/// in is wherever it is registered, so it should be the client's own key.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct SshKey {
    pub key: SecretSource,
}

/// A destination whose HTTPS requests get a header carrying a secret.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Http {
    pub host: String,
    pub header: String,
    /// The header's value, with `{secret}` where the secret goes.
    pub value: String,
    pub secret: SecretSource,
}

/// Where a secret comes from. Read once at startup.
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum SecretSource {
    /// Run this command and use its output.
    Command(Vec<String>),
    /// Use this file's contents.
    File(std::path::PathBuf),
    /// The proxy user's Claude Code login, read when each request is sent; set by the `claude-code` app.
    #[serde(skip)]
    ClaudeCodeLogin,
    /// A value already read, set by an app that derives it from its own secret.
    #[serde(skip)]
    Value(Hidden),
}

/// A secret that `{:?}` does not show.
#[derive(Clone, PartialEq)]
pub struct Hidden(pub String);

impl std::fmt::Debug for Hidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<hidden>")
    }
}

impl SecretSource {
    /// The secret as text, without the trailing newline a command or file usually has.
    pub fn read(&self) -> Result<String, String> {
        let text = match self {
            SecretSource::File(path) => std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?,
            SecretSource::Command(argv) => {
                let (program, args) = argv.split_first().ok_or("secret command is empty")?;
                let output = std::process::Command::new(program)
                    .args(args)
                    .output()
                    .map_err(|e| format!("{program}: {e}"))?;
                if !output.status.success() {
                    return Err(format!("{program}: {}", String::from_utf8_lossy(&output.stderr).trim()));
                }
                String::from_utf8(output.stdout).map_err(|_| format!("{program}: output is not text"))?
            }
            SecretSource::ClaudeCodeLogin => return Err("the Claude Code login is read per request".into()),
            SecretSource::Value(Hidden(value)) => value.clone(),
        };
        Ok(text.trim_end_matches(['\r', '\n']).to_string())
    }
}

/// Where clients may reach: the most specific entry that covers a destination
/// decides, `deny` winning a tie, and `default` decides for names no entry covers (ADR 0010).
#[derive(Deserialize, Default, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Network {
    #[serde(default)]
    pub default: Fallback,
    #[serde(default)]
    pub allow: Vec<Entry>,
    #[serde(default)]
    pub deny: Vec<Entry>,
}

#[derive(Deserialize, Default, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Fallback {
    #[default]
    Allow,
    Deny,
}

/// One entry: `name`, `*.name`, an address or range, each with an optional `:port`
/// (`[range]:port` for IPv6).
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(try_from = "String")]
pub struct Entry {
    text: String,
    pattern: Pattern,
    port: Option<u16>,
}

#[derive(Clone, Debug, PartialEq)]
enum Pattern {
    Name(String),
    Range(Cidr),
}

impl TryFrom<String> for Entry {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        let bad = || format!("invalid network entry: {text:?}");
        let port = |p: &str| p.parse::<u16>().map_err(|_| bad());
        let (pattern, port) = if let Some(rest) = text.strip_prefix('[') {
            let (range, after) = rest.split_once(']').ok_or_else(bad)?;
            let port = match after {
                "" => None,
                _ => Some(port(after.strip_prefix(':').ok_or_else(bad)?)?),
            };
            (Pattern::Range(Cidr::try_from(range.to_string())?), port)
        } else if let Ok(range) = Cidr::try_from(text.clone()) {
            (Pattern::Range(range), None)
        } else {
            let (host, port) = match text.rsplit_once(':') {
                Some((host, p)) => (host, Some(port(p)?)),
                None => (text.as_str(), None),
            };
            match Cidr::try_from(host.to_string()) {
                Ok(range) => (Pattern::Range(range), port),
                Err(_) => {
                    let name = normalize(host);
                    let labels = name.strip_prefix("*.").unwrap_or(&name);
                    let ok = !labels.is_empty() && labels.split('.').all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
                    if !ok {
                        return Err(bad());
                    }
                    (Pattern::Name(name), port)
                }
            }
        };
        Ok(Entry { text, pattern, port })
    }
}

impl Entry {
    /// Higher is more specific: an exact name over a wildcard, more labels over
    /// fewer, a narrower range over a wider one, and a port over none.
    fn rank(&self) -> (u8, u32, bool) {
        let (kind, size) = match &self.pattern {
            Pattern::Name(name) => match name.strip_prefix("*.") {
                Some(suffix) => (1, suffix.split('.').count() as u32),
                None => (2, name.split('.').count() as u32),
            },
            Pattern::Range(range) => (0, range.len as u32),
        };
        (kind, size, self.port.is_some())
    }

    fn port_matches(&self, port: u16) -> bool {
        self.port.is_none_or(|p| p == port)
    }
}

/// What the network rules say about one destination, and which entry said it.
#[derive(Debug, PartialEq)]
pub struct Verdict {
    pub allowed: bool,
    pub by: String,
}

/// The most specific of the covering entries decides; on a tie, deny.
fn judge<'a>(covering: impl Iterator<Item = (&'a Entry, bool)>, fallback: Verdict) -> Verdict {
    covering
        .max_by_key(|(entry, allow)| (entry.rank(), !allow))
        .map(|(entry, allow)| Verdict { allowed: allow, by: format!("{} {:?}", if allow { "allow" } else { "deny" }, entry.text) })
        .unwrap_or(fallback)
}

#[derive(Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(try_from = "String")]
pub struct Cidr {
    addr: IpAddr,
    len: u8,
}

impl TryFrom<String> for Cidr {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let (addr, len) = s.split_once('/').map_or((s.as_str(), None), |(a, l)| (a, Some(l)));
        let addr: IpAddr = addr.parse().map_err(|_| format!("invalid IP address: {s}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let len = len.map_or(Some(max), |l| l.parse().ok().filter(|l| *l <= max));
        let len = len.ok_or_else(|| format!("invalid prefix length: {s}"))?;
        Ok(Cidr { addr, len })
    }
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - self.len as u32).unwrap_or(0);
                u32::from(ip) & mask == u32::from(net) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - self.len as u32).unwrap_or(0);
                u128::from(ip) & mask == u128::from(net) & mask
            }
            _ => false,
        }
    }
}

/// DNS names compare case-insensitively and without the trailing root dot.
pub fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// `*.example.com` matches subdomains only, not `example.com` itself.
fn matches(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (normalize(pattern), normalize(name));
    match pattern.strip_prefix("*.") {
        Some(suffix) => name
            .strip_suffix(suffix)
            .is_some_and(|rest| rest.ends_with('.')),
        None => name == pattern,
    }
}

impl Policy {
    /// Every entry, with whether it allows, including the 443 that each host with
    /// an `http` rule implicitly allows.
    fn entries(&self) -> impl Iterator<Item = (Entry, bool)> + '_ {
        let implicit = self.http.iter().filter_map(|rule| Entry::try_from(format!("{}:443", rule.host)).ok()).map(|e| (e, true));
        let allow = self.network.allow.iter().map(|e| (e.clone(), true));
        let deny = self.network.deny.iter().map(|e| (e.clone(), false));
        allow.chain(deny).chain(implicit)
    }

    /// Whether a name may be reached on this port.
    pub fn decide_name(&self, name: &str, port: u16) -> Verdict {
        let entries: Vec<_> = self.entries().collect();
        let covering = entries.iter().filter(|(e, _)| e.port_matches(port) && matches!(&e.pattern, Pattern::Name(p) if matches(p, name)));
        let allowed = self.network.default == Fallback::Allow;
        judge(covering.map(|(e, a)| (e, *a)), Verdict { allowed, by: format!("default {}", if allowed { "allow" } else { "deny" }) })
    }

    /// Whether a name may be reached on some port: DNS is asked before the port is known.
    pub fn name_reachable(&self, name: &str) -> bool {
        let ports = self.entries().filter_map(|(e, _)| e.port);
        // 0 stands for every port no entry names.
        std::iter::once(0).chain(ports).any(|port| self.decide_name(name, port).allowed)
    }

    /// Whether an address may be reached on this port. Only an allowing range lets
    /// one through, whatever `default` says: otherwise a denied name could be
    /// reached by its address.
    pub fn decide_ip(&self, ip: IpAddr, port: u16) -> Verdict {
        let entries: Vec<_> = self.entries().collect();
        let covering = entries.iter().filter(|(e, _)| e.port_matches(port) && matches!(&e.pattern, Pattern::Range(r) if r.contains(ip)));
        judge(covering.map(|(e, a)| (e, *a)), Verdict { allowed: false, by: "no allow range covers the address".into() })
    }

    /// Index into `http` of the first rule covering this host.
    pub fn http_rule(&self, name: &str) -> Option<usize> {
        self.http.iter().position(|rule| matches(&rule.host, name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn policy(toml: &str) -> Policy {
        toml::from_str(toml).unwrap()
    }

    #[test]
    fn ssh_agent_keys() {
        let p = policy("[[ssh_agent]]\nkey.file = \"/keys/id_ed25519\"");
        assert_eq!(p.ssh_agent[0].key, SecretSource::File("/keys/id_ed25519".into()));
        assert!(toml::from_str::<Policy>("[[ssh_agent]]\nkey.file = \"/k\"\nhosts = [\"x\"]").is_err(), "hosts are gone");
    }

    fn network(rules: &str) -> Policy {
        policy(&format!("[network]\n{rules}"))
    }

    #[test]
    fn entries_parse_names_ranges_and_ports() {
        for good in ["github.com", "*.github.com", "github.com:22", "10.0.0.0/8", "10.0.0.0/8:5432", "1.2.3.4:22", "2001:db8::/32", "[2001:db8::/32]:22", "::1"] {
            assert!(Entry::try_from(good.to_string()).is_ok(), "{good:?}");
        }
        for bad in ["", "*.", "a..b", "a b", "github.com:x", "github.com:70000", "[2001:db8::/32]x", "*.*.a", "a*.b"] {
            assert!(Entry::try_from(bad.to_string()).is_err(), "{bad:?}");
        }
        assert!(toml::from_str::<Policy>("[network]\ndefault = \"maybe\"").is_err());
        for gone in ["dns.deny = [\"x\"]", "ssh = [\"x\"]", "[[allow_ip]]\ncidr = \"1.2.3.4\""] {
            assert!(toml::from_str::<Policy>(gone).is_err(), "{gone:?} is replaced by [network]");
        }
    }

    #[test]
    fn the_most_specific_entry_decides_and_deny_wins_a_tie() {
        let p = network("default = \"deny\"\nallow = [\"*.github.com\", \"api.example.com\"]\ndeny = [\"gist.github.com\", \"*.example.com\"]");
        assert!(p.decide_name("api.github.com", 443).allowed);
        assert!(!p.decide_name("gist.github.com", 443).allowed, "an exact name beats a wildcard");
        assert!(p.decide_name("API.example.com.", 443).allowed, "and works the other way round");
        assert!(!p.decide_name("www.example.com", 443).allowed);
        assert!(!p.decide_name("github.com", 443).allowed, "a wildcard covers subdomains only");
        assert_eq!(p.decide_name("unlisted.example.org", 443), Verdict { allowed: false, by: "default deny".into() });
        assert_eq!(p.decide_name("gist.github.com", 443).by, "deny \"gist.github.com\"");

        let p = network("allow = [\"*.a.example.com\"]\ndeny = [\"*.example.com\", \"x.example.com\"]");
        assert!(p.decide_name("b.a.example.com", 443).allowed, "more labels beat fewer");
        assert!(!p.decide_name("b.example.com", 443).allowed);
        assert!(p.decide_name("example.org", 443).allowed, "default allow");

        let p = network("allow = [\"x.example.com\"]\ndeny = [\"x.example.com\"]");
        assert!(!p.decide_name("x.example.com", 443).allowed, "deny wins a tie");
    }

    #[test]
    fn ports_narrow_an_entry_and_count_as_more_specific() {
        let p = network("default = \"deny\"\nallow = [\"github.com:22\", \"example.com\"]\ndeny = [\"example.com:25\"]");
        assert!(p.decide_name("github.com", 22).allowed);
        assert!(!p.decide_name("github.com", 443).allowed);
        assert!(p.decide_name("example.com", 8080).allowed, "no port means every port");
        assert!(!p.decide_name("example.com", 25).allowed, "a port beats none");
    }

    #[test]
    fn dns_answers_a_name_that_some_port_allows() {
        let p = network("default = \"deny\"\nallow = [\"github.com:22\"]\ndeny = [\"*.tracker.example\"]");
        assert!(p.name_reachable("github.com"), "allowed on 22 only, still answered");
        assert!(!p.name_reachable("example.com"));
        let p = network("deny = [\"*.tracker.example\"]");
        assert!(!p.name_reachable("a.tracker.example"));
        assert!(p.name_reachable("example.com"));
    }

    #[test]
    fn addresses_need_an_allow_range_whatever_the_default() {
        let p = network("allow = [\"192.168.1.0/24:5432\", \"10.0.0.7\"]\ndeny = [\"192.168.1.66\"]");
        assert!(p.decide_ip(Ipv4Addr::new(192, 168, 1, 10).into(), 5432).allowed);
        assert!(!p.decide_ip(Ipv4Addr::new(192, 168, 1, 10).into(), 22).allowed);
        assert!(!p.decide_ip(Ipv4Addr::new(192, 168, 1, 66).into(), 5432).allowed, "a narrower range beats a wider one");
        assert!(p.decide_ip(Ipv4Addr::new(10, 0, 0, 7).into(), 22).allowed);
        assert!(!p.decide_ip(Ipv4Addr::new(1, 1, 1, 1).into(), 443).allowed, "default allow is for names only");
        assert_eq!(p.decide_name("10.0.0.7", 22).by, "default allow", "a range never covers a name");
    }

    #[test]
    fn hosts_with_http_rules_are_allowed_on_443() {
        let p = policy("[network]\ndefault = \"deny\"\n[[http]]\nhost = \"api.example.com\"\nheader = \"A\"\nvalue = \"{secret}\"\nsecret.file = \"/k\"");
        assert!(p.decide_name("api.example.com", 443).allowed);
        assert!(!p.decide_name("api.example.com", 80).allowed);
        let p = policy("[network]\ndeny = [\"api.example.com\"]\n[[http]]\nhost = \"api.example.com\"\nheader = \"A\"\nvalue = \"{secret}\"\nsecret.file = \"/k\"");
        assert!(!p.decide_name("api.example.com", 80).allowed, "an exact deny stops it");
    }

    #[test]
    fn http_rules_parse_and_match() {
        let p = policy(
            r#"
            [[http]]
            host = "api.github.com"
            header = "Authorization"
            value = "Bearer {secret}"
            secret.command = ["op", "read", "op://dev/github/token"]
            [[http]]
            host = "*.example.com"
            header = "X-Api-Key"
            value = "{secret}"
            secret.file = "/keys/example"
            "#,
        );
        assert_eq!(p.http_rule("API.github.com"), Some(0));
        assert_eq!(p.http_rule("a.example.com"), Some(1));
        assert_eq!(p.http_rule("example.com"), None);
        assert_eq!(p.http[1].secret, SecretSource::File("/keys/example".into()));
        assert!(toml::from_str::<Policy>("[[http]]\nhost = \"a\"\nheader = \"b\"\nvalue = \"c\"").is_err(), "a secret is required");
    }

    #[cfg(unix)]
    #[test]
    fn secrets_lose_their_trailing_newline() {
        let source = SecretSource::Command(vec!["printf".into(), "tok\\n".into()]);
        assert_eq!(source.read().unwrap(), "tok");
        assert!(SecretSource::Command(vec!["false".into()]).read().is_err());
        assert!(SecretSource::File("/nonexistent/kuroko".into()).read().is_err());
    }

    #[test]
    fn cidr_edges() {
        let all = Cidr::try_from("0.0.0.0/0".to_string()).unwrap();
        assert!(all.contains(Ipv4Addr::new(8, 8, 8, 8).into()));
        assert!(Cidr::try_from("1.2.3.4/33".to_string()).is_err());
        let v6 = Cidr::try_from("2001:db8::/32".to_string()).unwrap();
        assert!(v6.contains("2001:db8:1::5".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));
        assert!(!v6.contains("1.2.3.4".parse().unwrap()), "families never match each other");
        assert!(Cidr::try_from("::1".to_string()).unwrap().contains("::1".parse().unwrap()));
        assert!(Cidr::try_from("::/0".to_string()).unwrap().contains("2001::1".parse().unwrap()));
        assert!(Cidr::try_from("::1/129".to_string()).is_err());
        assert!(Cidr::try_from("nope".to_string()).is_err());
    }

    #[test]
    fn claude_code_app_is_a_table_without_settings() {
        assert_eq!(policy("[claude-code]").claude_code, Some(ClaudeCode {}));
        assert_eq!(Policy::default().claude_code, None);
        assert!(toml::from_str::<Policy>("[claude-code]\nauth = \"x\"").is_err());
        assert!(toml::from_str::<Policy>("[[http]]\nhost = \"a\"\nheader = \"b\"\nvalue = \"c\"\nsecret = \"claudecodelogin\"").is_err(), "not settable by hand");
    }

    #[test]
    fn github_app_defaults_to_the_gh_login() {
        assert_eq!(policy("[github]").github, Some(GitHub { token: gh_token() }));
        let p = policy("[github]\ntoken.file = \"/keys/gh\"");
        assert_eq!(p.github.unwrap().token, SecretSource::File("/keys/gh".into()));
        assert!(toml::from_str::<Policy>("[github]\nhost = \"x\"").is_err());
        assert_eq!(format!("{:?}", SecretSource::Value(Hidden("tok".into()))), "Value(<hidden>)");
    }

    #[test]
    fn config_rejects_unknown_keys() {
        assert!("typo = 1".parse::<Config>().is_err());
        assert!("[client.a]\nsniff = true".parse::<Config>().is_err(), "rules are no longer per client");
        let c: Config = "listen = \"127.0.0.1:1\"\nsniff = true\n[network]\ndeny = [\"x\"]".parse().unwrap();
        assert_eq!(c.listen.as_deref(), Some("127.0.0.1:1"));
        assert!(c.policy.sniff && !c.policy.decide_name("x", 443).allowed);
        assert_eq!(c.log, Log { max_mb: 10, keep: 2 });
        let c: Config = "[log]\nkeep = 0".parse().unwrap();
        assert_eq!(c.log, Log { max_mb: 10, keep: 0 });
        assert!("[log]\nsize = 1".parse::<Config>().is_err());
    }
}
