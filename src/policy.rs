use serde::Deserialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;

#[derive(Deserialize, Default, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where `kuroko serve` accepts clients. Defaults to 127.0.0.1:7000.
    pub listen: Option<String>,
    #[serde(default)]
    pub client: HashMap<String, Policy>,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub dns: Dns,
    #[serde(default)]
    pub allow_ip: Vec<AllowIp>,
    #[serde(default)]
    pub ssh: Vec<Ssh>,
    /// For clients whose DNS never reaches the router: take the host name from the
    /// first bytes of a connection (TLS, HTTP) instead of refusing a bare IP.
    #[serde(default)]
    pub sniff: bool,
    /// The key shown to clients on SSH connections the router terminates.
    /// Unset means a fresh one per run.
    pub ssh_host_key: Option<KeySource>,
}

/// A destination whose SSH logins the router performs itself with its ssh-agent.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Ssh {
    pub host: String,
    #[serde(default = "ssh_port")]
    pub port: u16,
    #[serde(default)]
    pub key: KeySource,
    /// Addresses that mean this host when a client connects by bare IP. SSH carries
    /// no host name to read, so this is how such a connection is recognised.
    /// Empty means whatever `host` resolves to at that moment.
    #[serde(default)]
    pub ip: Vec<Cidr>,
}

/// Where the router gets the private key it logs in with.
#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum KeySource {
    /// Ask the ssh-agent at `SSH_AUTH_SOCK` to sign; the key never enters the router.
    #[default]
    Agent,
    /// Run this command once at startup and read the key from its output.
    Command(Vec<String>),
    /// Read the key from this file once at startup.
    File(std::path::PathBuf),
}

fn ssh_port() -> u16 {
    22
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
    addr: Ipv4Addr,
    len: u8,
}

impl TryFrom<String> for Cidr {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let (addr, len) = s.split_once('/').unwrap_or((&s, "32"));
        let addr = addr.parse().map_err(|_| format!("invalid IPv4 address: {s}"))?;
        let len = len.parse().ok().filter(|l| *l <= 32);
        let len = len.ok_or_else(|| format!("invalid prefix length: {s}"))?;
        Ok(Cidr { addr, len })
    }
}

impl Cidr {
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::MAX.checked_shl(32 - self.len as u32).unwrap_or(0);
        u32::from(ip) & mask == u32::from(self.addr) & mask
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

    /// Index into `ssh` of the first rule covering this destination.
    pub fn ssh_rule(&self, name: &str, port: u16) -> Option<usize> {
        self.ssh.iter().position(|rule| rule.port == port && matches(&rule.host, name))
    }

    pub fn ip_allowed(&self, ip: Ipv4Addr, port: u16) -> bool {
        self.allow_ip
            .iter()
            .any(|rule| rule.cidr.contains(ip) && rule.port.is_none_or(|p| p == port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(!p.ip_allowed(Ipv4Addr::new(1, 1, 1, 1), 443));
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
        assert!(p.ip_allowed(Ipv4Addr::new(192, 168, 1, 10), 5432));
        assert!(!p.ip_allowed(Ipv4Addr::new(192, 168, 1, 10), 22));
        assert!(!p.ip_allowed(Ipv4Addr::new(192, 168, 2, 10), 5432));
        assert!(p.ip_allowed(Ipv4Addr::new(10, 0, 0, 7), 22));
        assert!(!p.ip_allowed(Ipv4Addr::new(10, 0, 0, 8), 22));
    }

    #[test]
    fn ssh_rule_matches_host_and_port() {
        let p = policy(
            r#"
            [[ssh]]
            host = "github.com"
            [[ssh]]
            host = "*.internal.example"
            port = 2222
            "#,
        );
        assert_eq!(p.ssh_rule("GitHub.com", 22), Some(0));
        assert_eq!(p.ssh_rule("github.com", 443), None);
        assert_eq!(p.ssh_rule("gitlab.com", 22), None);
        assert_eq!(p.ssh_rule("a.internal.example", 2222), Some(1));
        assert_eq!(p.ssh_rule("a.internal.example", 22), None);
        assert_eq!(Policy::default().ssh_rule("github.com", 22), None);
    }

    #[test]
    fn ssh_key_sources() {
        let p = policy(
            r#"
            [[ssh]]
            host = "a"
            [[ssh]]
            host = "b"
            key = "agent"
            [[ssh]]
            host = "c"
            key.command = ["op", "read", "op://dev/key"]
            [[ssh]]
            host = "d"
            key.file = "/keys/id_ed25519"
            "#,
        );
        assert_eq!(p.ssh[0].key, KeySource::Agent);
        assert_eq!(p.ssh[1].key, KeySource::Agent);
        assert_eq!(p.ssh[2].key, KeySource::Command(vec!["op".into(), "read".into(), "op://dev/key".into()]));
        assert_eq!(p.ssh[3].key, KeySource::File("/keys/id_ed25519".into()));
        assert!(toml::from_str::<Policy>("[[ssh]]\nhost = \"a\"\nkey = \"typo\"").is_err());
        assert_eq!(p.ssh_host_key, None);
        assert!(!p.sniff && p.ssh[0].ip.is_empty());
        let p = policy("sniff = true\n[[ssh]]\nhost = \"github.com\"\nip = [\"140.82.112.0/20\"]");
        assert!(p.sniff && p.ssh[0].ip[0].contains(Ipv4Addr::new(140, 82, 121, 4)));
        let p = policy("ssh_host_key.file = \"/keys/host\"");
        assert_eq!(p.ssh_host_key, Some(KeySource::File("/keys/host".into())));
    }

    #[test]
    fn cidr_edges() {
        let all = Cidr::try_from("0.0.0.0/0".to_string()).unwrap();
        assert!(all.contains(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(Cidr::try_from("1.2.3.4/33".to_string()).is_err());
        assert!(Cidr::try_from("nope".to_string()).is_err());
    }

    #[test]
    fn config_rejects_unknown_keys() {
        assert!(toml::from_str::<Config>("[client.a]\ntypo = 1").is_err());
        let c: Config = toml::from_str("[client.a]\n[client.b.dns]\ndeny = [\"x\"]").unwrap();
        assert_eq!(c.client.len(), 2);
    }
}
