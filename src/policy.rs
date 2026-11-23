use serde::Deserialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;

#[derive(Deserialize, Default, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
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

impl Policy {
    /// `*.example.com` matches subdomains only, not `example.com` itself.
    pub fn host_denied(&self, name: &str) -> bool {
        let name = normalize(name);
        self.dns.deny.iter().any(|pattern| {
            let pattern = normalize(pattern);
            match pattern.strip_prefix("*.") {
                Some(suffix) => name
                    .strip_suffix(suffix)
                    .is_some_and(|rest| rest.ends_with('.')),
                None => name == pattern,
            }
        })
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
