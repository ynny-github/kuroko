use crate::policy::normalize;
use std::collections::HashMap;
use std::net::Ipv4Addr;

// 198.18.0.0/15 is reserved for benchmarking (RFC 2544), so it never collides with a real destination.
const BASE: u32 = u32::from_be_bytes([198, 18, 0, 0]);
const SIZE: u32 = 1 << 17;

pub fn is_fake(ip: Ipv4Addr) -> bool {
    u32::from(ip).wrapping_sub(BASE) < SIZE
}

/// Hands out one stand-in address per host name, so a later connection to that
/// address tells the router which name the client meant.
pub struct FakeIpPool {
    by_name: HashMap<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, String>,
    next: u32,
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self {
            by_name: HashMap::new(),
            by_ip: HashMap::new(),
            next: 1,
        }
    }
}

impl FakeIpPool {
    pub fn assign(&mut self, name: &str) -> Ipv4Addr {
        let name = normalize(name);
        if let Some(ip) = self.by_name.get(&name) {
            return *ip;
        }
        let ip = Ipv4Addr::from(BASE + self.next);
        // shortcut: after ~131k names the oldest addresses are reused, upgrade to LRU if a client ever resolves that many
        self.next = if self.next + 1 < SIZE { self.next + 1 } else { 1 };
        if let Some(old) = self.by_ip.insert(ip, name.clone()) {
            self.by_name.remove(&old);
        }
        self.by_name.insert(name, ip);
        ip
    }

    pub fn name_of(&self, ip: Ipv4Addr) -> Option<&str> {
        self.by_ip.get(&ip).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range() {
        assert!(is_fake(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_fake(Ipv4Addr::new(198, 19, 255, 255)));
        assert!(!is_fake(Ipv4Addr::new(198, 20, 0, 0)));
        assert!(!is_fake(Ipv4Addr::new(198, 17, 255, 255)));
        assert!(!is_fake(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn same_name_same_address_and_reverse_lookup() {
        let mut pool = FakeIpPool::default();
        let a = pool.assign("Example.com.");
        let b = pool.assign("other.example");
        assert!(is_fake(a) && is_fake(b));
        assert_ne!(a, b);
        assert_eq!(pool.assign("example.com"), a);
        assert_eq!(pool.name_of(a), Some("example.com"));
        assert_eq!(pool.name_of(b), Some("other.example"));
        assert_eq!(pool.name_of(Ipv4Addr::new(198, 18, 200, 200)), None);
    }

    #[test]
    fn wraps_and_evicts() {
        let mut pool = FakeIpPool::default();
        let first = pool.assign("first");
        pool.next = SIZE - 1;
        let last = pool.assign("last");
        assert_eq!(last, Ipv4Addr::new(198, 19, 255, 255));
        let reused = pool.assign("newcomer");
        assert_eq!(reused, first);
        assert_eq!(pool.name_of(first), Some("newcomer"));
        assert_ne!(pool.assign("first"), first);
    }
}
