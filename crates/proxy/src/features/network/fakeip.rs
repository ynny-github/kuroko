use crate::core::policy::normalize;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// 198.18.0.0/15 is reserved for benchmarking (RFC 2544), so it never collides with a real destination.
const BASE4: u32 = u32::from_be_bytes([198, 18, 0, 0]);
// 2001:2::/48 is IPv6's benchmarking range (RFC 5180); its low bits carry the same slot.
const BASE6: u128 = 0x2001_0002_0000 << 80;
const SIZE: u32 = 1 << 17;

pub fn is_fake(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => u32::from(ip).wrapping_sub(BASE4) < SIZE,
        IpAddr::V6(ip) => u128::from(ip) >> 80 == BASE6 >> 80,
    }
}

fn slot(ip: IpAddr) -> Option<u32> {
    match ip {
        _ if !is_fake(ip) => None,
        IpAddr::V4(ip) => Some(u32::from(ip) - BASE4),
        IpAddr::V6(ip) => u32::try_from(u128::from(ip) - BASE6).ok(),
    }
}

/// Hands out one stand-in address per host name, in both families, so a later
/// connection to that address tells the router which name the client meant.
pub struct FakeIpPool {
    by_name: HashMap<String, u32>,
    by_slot: HashMap<u32, String>,
    next: u32,
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self {
            by_name: HashMap::new(),
            by_slot: HashMap::new(),
            next: 1,
        }
    }
}

impl FakeIpPool {
    fn slot_for(&mut self, name: &str) -> u32 {
        let name = normalize(name);
        if let Some(slot) = self.by_name.get(&name) {
            return *slot;
        }
        let slot = self.next;
        // shortcut: after ~131k names the oldest addresses are reused, upgrade to LRU if a client ever resolves that many
        self.next = if self.next + 1 < SIZE { self.next + 1 } else { 1 };
        if let Some(old) = self.by_slot.insert(slot, name.clone()) {
            self.by_name.remove(&old);
        }
        self.by_name.insert(name, slot);
        slot
    }

    pub fn assign(&mut self, name: &str) -> Ipv4Addr {
        Ipv4Addr::from(BASE4 + self.slot_for(name))
    }

    pub fn assign_v6(&mut self, name: &str) -> Ipv6Addr {
        Ipv6Addr::from(BASE6 + u128::from(self.slot_for(name)))
    }

    pub fn name_of(&self, ip: IpAddr) -> Option<&str> {
        self.by_slot.get(&slot(ip)?).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range() {
        for fake in ["198.18.0.1", "198.19.255.255", "2001:2::1", "2001:2:0:ffff::"] {
            assert!(is_fake(fake.parse().unwrap()), "{fake}");
        }
        for real in ["198.20.0.0", "198.17.255.255", "8.8.8.8", "2001:3::1", "2001:db8::1", "::1"] {
            assert!(!is_fake(real.parse().unwrap()), "{real}");
        }
    }

    #[test]
    fn same_name_same_address_in_both_families() {
        let mut pool = FakeIpPool::default();
        let a = pool.assign("Example.com.");
        let b = pool.assign("other.example");
        assert_ne!(a, b);
        assert_eq!(pool.assign("example.com"), a);
        assert_eq!(pool.name_of(a.into()), Some("example.com"));
        assert_eq!(pool.name_of(b.into()), Some("other.example"));
        let a6 = pool.assign_v6("example.com");
        assert_eq!(a6, "2001:2::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(pool.name_of(a6.into()), Some("example.com"));
        assert_eq!(pool.name_of("198.18.200.200".parse().unwrap()), None);
        assert_eq!(pool.name_of("2001:2:0:ffff::1".parse().unwrap()), None, "outside the slots");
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
        assert_eq!(pool.name_of(first.into()), Some("newcomer"));
        assert_ne!(pool.assign("first"), first);
    }
}
