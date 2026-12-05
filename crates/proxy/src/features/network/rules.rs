//! Where clients may reach (ADR 0010): `allow` and `deny` entries of names, `*.`
//! wildcards and address ranges, each with an optional port; the most specific
//! covering entry decides, `deny` winning a tie; `default` decides for names no
//! entry covers. Addresses need an allowing range whatever the default.

use crate::core::names::{matches, normalize};
use serde::Deserialize;
use std::net::IpAddr;

/// Where clients may reach: the most specific entry that covers a destination
/// decides, `deny` winning a tie, and `default` decides for names no entry covers (ADR 0010).
#[derive(Deserialize, Default, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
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
    /// Set on the 443 implicitly allowed for an inserted host: its port does not make
    /// it more specific, so a `deny` of the bare name still stops it.
    implicit: bool,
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
        Ok(Entry { text, pattern, port, implicit: false })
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
        (kind, size, self.port.is_some() && !self.implicit)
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

/// The rules, with the 443 each inserted host is implicitly allowed.
pub struct Rules {
    config: Config,
    implicit: Vec<Entry>,
}

impl Rules {
    pub fn new(config: Config, inserted_hosts: &[String]) -> Result<Rules, String> {
        let implicit = inserted_hosts
            .iter()
            .map(|host| Entry::try_from(format!("{host}:443")).map(|entry| Entry { implicit: true, ..entry }))
            .collect::<Result<_, _>>()?;
        Ok(Rules { config, implicit })
    }

    /// Every entry, with whether it allows.
    fn entries(&self) -> impl Iterator<Item = (&Entry, bool)> {
        let allow = self.config.allow.iter().map(|e| (e, true));
        let deny = self.config.deny.iter().map(|e| (e, false));
        allow.chain(deny).chain(self.implicit.iter().map(|e| (e, true)))
    }

    /// Whether a name may be reached on this port.
    pub fn decide_name(&self, name: &str, port: u16) -> Verdict {
        let covering = self.entries().filter(|(e, _)| e.port_matches(port) && matches!(&e.pattern, Pattern::Name(p) if matches(p, name)));
        let allowed = self.config.default == Fallback::Allow;
        judge(covering, Verdict { allowed, by: format!("default {}", if allowed { "allow" } else { "deny" }) })
    }

    /// Whether a name may be reached on some port: DNS is asked before the port is known.
    pub fn name_reachable(&self, name: &str) -> bool {
        let ports: Vec<u16> = self.entries().filter_map(|(e, _)| e.port).collect();
        // 0 stands for every port no entry names.
        std::iter::once(0).chain(ports).any(|port| self.decide_name(name, port).allowed)
    }

    /// Whether an address may be reached on this port. Only an allowing range lets
    /// one through, whatever `default` says: otherwise a denied name could be
    /// reached by its address.
    pub fn decide_ip(&self, ip: IpAddr, port: u16) -> Verdict {
        let covering = self.entries().filter(|(e, _)| e.port_matches(port) && matches!(&e.pattern, Pattern::Range(r) if r.contains(ip)));
        judge(covering, Verdict { allowed: false, by: "no allow range covers the address".into() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn network(rules: &str) -> Rules {
        let config: Config = toml::from_str(rules).unwrap();
        Rules::new(config, &[]).unwrap()
    }

    #[test]
    fn entries_parse_names_ranges_and_ports() {
        for good in ["github.com", "*.github.com", "github.com:22", "10.0.0.0/8", "10.0.0.0/8:5432", "1.2.3.4:22", "2001:db8::/32", "[2001:db8::/32]:22", "::1"] {
            assert!(Entry::try_from(good.to_string()).is_ok(), "{good:?}");
        }
        for bad in ["", "*.", "a..b", "a b", "github.com:x", "github.com:70000", "[2001:db8::/32]x", "*.*.a", "a*.b"] {
            assert!(Entry::try_from(bad.to_string()).is_err(), "{bad:?}");
        }
        assert!(toml::from_str::<Config>("default = \"maybe\"").is_err());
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
    fn inserted_hosts_are_allowed_on_443_unless_denied_by_name() {
        let config: Config = toml::from_str("default = \"deny\"").unwrap();
        let rules = Rules::new(config, &["api.example.com".into()]).unwrap();
        assert!(rules.decide_name("api.example.com", 443).allowed);
        assert!(!rules.decide_name("api.example.com", 80).allowed);
        let config: Config = toml::from_str("deny = [\"api.example.com\"]").unwrap();
        let rules = Rules::new(config, &["api.example.com".into()]).unwrap();
        assert!(!rules.decide_name("api.example.com", 443).allowed, "an exact deny stops it");
    }
}
