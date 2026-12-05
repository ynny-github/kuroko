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
    #[serde(default)]
    pub dns: Dns,
    #[serde(default)]
    pub allow_ip: Vec<AllowIp>,
    #[serde(default)]
    pub http: Vec<Http>,
    /// Keys the client may have the proxy sign SSH logins with (ADR 0009).
    #[serde(default)]
    pub ssh_agent: Vec<SshKey>,
    /// Where the client's ssh may connect, by name: `host` or `host:port`, with
    /// `*.` wildcards. Port 22 unless given (ADR 0009).
    #[serde(default)]
    pub ssh: Vec<String>,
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

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    #[serde(default)]
    pub deny: Vec<String>,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct AllowIp {
    pub cidr: Cidr,
    pub port: Option<u16>,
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
    pub fn host_denied(&self, name: &str) -> bool {
        self.dns.deny.iter().any(|pattern| matches(pattern, name))
    }

    /// Index into `http` of the first rule covering this host.
    pub fn http_rule(&self, name: &str) -> Option<usize> {
        self.http.iter().position(|rule| matches(&rule.host, name))
    }

    /// Whether the client's ssh may connect to this host and port.
    pub fn ssh_allowed(&self, name: &str, port: u16) -> bool {
        self.ssh.iter().any(|entry| {
            let (pattern, allowed_port) = match entry.rsplit_once(':') {
                Some((host, p)) => (host, p.parse().ok()),
                None => (entry.as_str(), Some(22)),
            };
            allowed_port == Some(port) && matches(pattern, name)
        })
    }

    pub fn ip_allowed(&self, ip: IpAddr, port: u16) -> bool {
        self.allow_ip
            .iter()
            .any(|rule| rule.cidr.contains(ip) && rule.port.is_none_or(|p| p == port))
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
    fn deny_exact_and_wildcard() {
        let p = policy(r#"dns.deny = ["Evil.example.com", "*.tracker.example"]"#);
        assert!(p.host_denied("evil.example.com"));
        assert!(p.host_denied("EVIL.example.com."));
        assert!(!p.host_denied("example.com"));
        assert!(!p.host_denied("notevil.example.com"));
        assert!(p.host_denied("a.tracker.example"));
        assert!(p.host_denied("a.b.tracker.example"));
        assert!(!p.host_denied("tracker.example"));
        assert!(!p.host_denied("mytracker.example"));
    }

    #[test]
    fn empty_policy_denies_no_host_and_allows_no_ip() {
        let p = Policy::default();
        assert!(!p.host_denied("example.com"));
        assert!(!p.ip_allowed(Ipv4Addr::new(1, 1, 1, 1).into(), 443));
    }

    #[test]
    fn allow_ip_cidr_and_port() {
        let p = policy(
            r#"
            [[allow_ip]]
            cidr = "192.168.1.0/24"
            port = 5432
            [[allow_ip]]
            cidr = "10.0.0.7"
            "#,
        );
        assert!(p.ip_allowed(Ipv4Addr::new(192, 168, 1, 10).into(), 5432));
        assert!(!p.ip_allowed(Ipv4Addr::new(192, 168, 1, 10).into(), 22));
        assert!(!p.ip_allowed(Ipv4Addr::new(192, 168, 2, 10).into(), 5432));
        assert!(p.ip_allowed(Ipv4Addr::new(10, 0, 0, 7).into(), 22));
        assert!(!p.ip_allowed(Ipv4Addr::new(10, 0, 0, 8).into(), 22));
    }

    #[test]
    fn ssh_agent_keys_and_ssh_destinations() {
        let p = policy("ssh = [\"github.com\", \"*.example.com\", \"git.example.org:2222\"]\n[[ssh_agent]]\nkey.file = \"/keys/id_ed25519\"");
        assert_eq!(p.ssh_agent[0].key, SecretSource::File("/keys/id_ed25519".into()));
        assert!(p.ssh_allowed("GitHub.com", 22));
        assert!(!p.ssh_allowed("github.com", 2222));
        assert!(p.ssh_allowed("a.example.com", 22));
        assert!(!p.ssh_allowed("example.com", 22), "a wildcard covers subdomains only");
        assert!(p.ssh_allowed("git.example.org", 2222));
        assert!(!p.ssh_allowed("git.example.org", 22));
        assert!(!Policy::default().ssh_allowed("github.com", 22));
        assert!(toml::from_str::<Policy>("[[ssh_agent]]\nkey.file = \"/k\"\nhosts = [\"x\"]").is_err(), "hosts are gone");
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
        let c: Config = "listen = \"127.0.0.1:1\"\nsniff = true\n[dns]\ndeny = [\"x\"]".parse().unwrap();
        assert_eq!(c.listen.as_deref(), Some("127.0.0.1:1"));
        assert!(c.policy.sniff && c.policy.host_denied("x"));
        assert_eq!(c.log, Log { max_mb: 10, keep: 2 });
        let c: Config = "[log]\nkeep = 0".parse().unwrap();
        assert_eq!(c.log, Log { max_mb: 10, keep: 0 });
        assert!("[log]\nsize = 1".parse::<Config>().is_err());
    }
}
