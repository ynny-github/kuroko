//! Where clients may reach (ADR 0010): the rules, the stand-in addresses DNS hands
//! out, and host names read from traffic. Plugged into the router as `Destinations`.

pub mod dns;
pub mod fakeip;
pub mod rules;
pub mod sniff;

use crate::core::names::normalize;
use crate::core::router::{Destinations, DnsAnswer, Target};
use fakeip::FakeIpPool;
use rules::Rules;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

/// The rules every client shares, and whether bare addresses are read for host names.
pub struct Network {
    rules: Rules,
    /// For clients whose DNS never reaches the proxy: take the host name from the
    /// first bytes of a connection (TLS, HTTP) instead of refusing a bare address.
    sniff: bool,
}

impl Network {
    pub fn new(config: rules::Config, sniff: bool, inserted_hosts: &[String]) -> Result<Arc<Network>, String> {
        Ok(Arc::new(Network { rules: Rules::new(config, inserted_hosts)?, sniff }))
    }

    /// The rules for one client, with its own stand-in addresses.
    pub fn for_client(self: &Arc<Self>) -> Box<dyn Destinations> {
        Box::new(ForClient { network: self.clone(), pool: Mutex::default() })
    }
}

struct ForClient {
    network: Arc<Network>,
    pool: Mutex<FakeIpPool>,
}

impl ForClient {
    fn by_name(&self, name: &str, port: u16) -> Result<Target, String> {
        let verdict = self.network.rules.decide_name(name, port);
        match verdict.allowed {
            true => Ok(Target::Host(normalize(name), port)),
            false => Err(verdict.by),
        }
    }

    fn by_ip(&self, ip: IpAddr, port: u16) -> Result<Target, String> {
        let verdict = self.network.rules.decide_ip(ip, port);
        match verdict.allowed {
            true => Ok(Target::Ip(ip, port)),
            false => Err(verdict.by),
        }
    }
}

impl Destinations for ForClient {
    fn target(&self, dst: SocketAddr) -> Result<Target, String> {
        let (ip, port) = (dst.ip(), dst.port());
        if fakeip::is_fake(ip) {
            let name = self.pool.lock().unwrap().name_of(ip).ok_or("address was not handed out by dns")?.to_string();
            return self.by_name(&name, port);
        }
        self.by_ip(ip, port)
    }

    fn named(&self, host: &str, port: u16) -> Result<Target, String> {
        // HTTP Host headers and URLs bracket IPv6 literals.
        if let Ok(ip) = host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
            return self.by_ip(ip, port);
        }
        // Resolvers also read forms like "2130706433" or "0x7f.1" as addresses, which
        // would slip a literal IP past the check above as if it were a name.
        let last = host.trim_end_matches('.').rsplit('.').next().unwrap_or("");
        let numeric = last.bytes().all(|b| b.is_ascii_digit()) || last.to_ascii_lowercase().starts_with("0x");
        if last.is_empty() || numeric {
            return Err("host is not a valid name".into());
        }
        self.by_name(host, port)
    }

    fn resolved(&self, addr: SocketAddr) -> bool {
        !is_internal(addr.ip()) || self.network.rules.decide_ip(addr.ip(), addr.port()).allowed
    }

    fn reads_names(&self, dst: SocketAddr) -> bool {
        self.network.sniff && !fakeip::is_fake(dst.ip())
    }

    fn name_in(&self, first: &[u8]) -> Result<Option<String>, &'static str> {
        match sniff::host(first) {
            sniff::Sniff::Host(name) => Ok(Some(name)),
            sniff::Sniff::NeedMore => Ok(None),
            sniff::Sniff::Unknown => Err("no host name in the first bytes"),
        }
    }

    fn answer_dns(&self, query: &[u8]) -> Option<DnsAnswer> {
        let answer = dns::answer(query, &self.network.rules, &mut self.pool.lock().unwrap())?;
        Some(DnsAnswer { bytes: answer.bytes, name: answer.name, denied: answer.denied })
    }
}

/// Addresses a public host name has no business resolving to. Without this check a
/// name the client controls could point the proxy at its own loopback or LAN.
pub fn is_internal(ip: IpAddr) -> bool {
    fakeip::is_fake(ip)
        || match ip {
            IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast(),
            IpAddr::V6(ip) => {
                ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_unicast_link_local()
                    || ip.is_unique_local()
                    // An IPv4 address written as IPv6 must not slip past the checks above.
                    || ip.to_ipv4_mapped().is_some()
            }
        }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn client(rules: &str) -> (Box<dyn Destinations>, Arc<Network>) {
        let network = Network::new(toml::from_str(rules).unwrap(), false, &[]).unwrap();
        (network.for_client(), network)
    }

    fn sock(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// A stand-in address for `name`, handed out as DNS would.
    fn stand_in(dests: &dyn Destinations, name: &str, v6: bool) -> IpAddr {
        use simple_dns::{CLASS, Name, Packet, Question, TYPE};
        let mut query = Packet::new_query(7);
        let qtype = if v6 { TYPE::AAAA } else { TYPE::A };
        query.questions.push(Question::new(Name::new_unchecked(name), qtype.into(), CLASS::IN.into(), false));
        let reply = dests.answer_dns(&query.build_bytes_vec().unwrap()).unwrap();
        let reply = Packet::parse(&reply.bytes).unwrap();
        match &reply.answers[0].rdata {
            simple_dns::rdata::RData::A(a) => Ipv4Addr::from(a.address).into(),
            simple_dns::rdata::RData::AAAA(a) => std::net::Ipv6Addr::from(a.address).into(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn stand_in_addresses_map_back_to_their_host() {
        let (dests, _) = client("");
        let ip = stand_in(&*dests, "example.com", false);
        assert_eq!(dests.target(SocketAddr::from((ip, 443))), Ok(Target::Host("example.com".into(), 443)));
        let ip = stand_in(&*dests, "example.com", true);
        assert_eq!(dests.target(SocketAddr::from((ip, 443))), Ok(Target::Host("example.com".into(), 443)));
        assert!(dests.target(sock("198.18.0.9:443")).is_err(), "never handed out");
    }

    #[test]
    fn a_host_denied_after_dns_is_still_denied() {
        let (dests, _) = client("deny = [\"*.evil.example\"]\nallow = [\"*.evil.example:22\"]");
        let ip = stand_in(&*dests, "a.evil.example", false);
        assert!(dests.target(SocketAddr::from((ip, 443))).is_err());
        assert!(dests.target(SocketAddr::from((ip, 22))).is_ok());
    }

    #[test]
    fn addresses_need_an_allow_range() {
        let (dests, _) = client("allow = [\"192.168.1.10:5432\", \"2001:db8::/32\"]");
        assert_eq!(dests.target(sock("192.168.1.10:5432")), Ok(Target::Ip(Ipv4Addr::new(192, 168, 1, 10).into(), 5432)));
        assert!(dests.target(sock("192.168.1.10:22")).is_err());
        assert!(dests.target(sock("1.1.1.1:443")).is_err());
        assert!(dests.target(sock("[2001:db8::1]:443")).is_ok());
        assert!(dests.target(sock("[2001:4860::1]:443")).is_err());
    }

    #[test]
    fn named_destinations() {
        let (dests, _) = client("deny = [\"evil.example\"]\nallow = [\"192.168.1.10:5432\", \"2001:db8::/32\"]");
        assert_eq!(dests.named("Example.com.", 443), Ok(Target::Host("example.com".into(), 443)));
        assert!(dests.named("evil.example", 443).is_err());
        // A literal address needs an allow range even when it arrives where a name is expected.
        assert_eq!(dests.named("192.168.1.10", 5432), Ok(Target::Ip(Ipv4Addr::new(192, 168, 1, 10).into(), 5432)));
        assert!(dests.named("192.168.1.10", 22).is_err());
        assert!(dests.named("::1", 443).is_err());
        assert_eq!(dests.named("[2001:db8::1]", 443), Ok(Target::Ip("2001:db8::1".parse().unwrap(), 443)));
        for sneaky in ["2130706433", "0x7f.1", "0x7f000001", "127.1", "1.1.1.1.", "017700000001", "", "."] {
            assert!(dests.named(sneaky, 443).is_err(), "{sneaky}");
        }
    }

    #[test]
    fn internal_addresses_a_name_resolves_to_need_an_allow_range() {
        let (dests, _) = client("allow = [\"127.0.0.1\"]");
        assert!(dests.resolved(sock("127.0.0.1:8080")));
        assert!(!dests.resolved(sock("[::1]:8080")));
        assert!(dests.resolved(sock("1.1.1.1:443")));
    }

    #[test]
    fn bare_addresses_are_read_for_names_only_with_sniff() {
        let (dests, _) = client("");
        assert!(!dests.reads_names(sock("1.1.1.1:443")));
        let network = Network::new(toml::from_str("").unwrap(), true, &[]).unwrap();
        let dests = network.for_client();
        assert!(dests.reads_names(sock("1.1.1.1:443")));
        assert!(!dests.reads_names(sock("198.18.0.1:443")), "a stand-in address is decided by its name");
    }

    #[test]
    fn internal_addresses() {
        for ip in ["127.0.0.1", "10.1.2.3", "192.168.0.1", "172.16.0.1", "169.254.169.254", "0.0.0.0", "198.18.0.1"] {
            assert!(is_internal(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["::1", "::", "fe80::1", "fd00::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:8.8.8.8", "2001:2::1"] {
            assert!(is_internal(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "140.82.112.3", "172.32.0.1", "2001:4860:4860::8888", "2606:4700::1"] {
            assert!(!is_internal(ip.parse().unwrap()), "{ip}");
        }
    }
}
