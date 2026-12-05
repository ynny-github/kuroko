use crate::features::network::fakeip::FakeIpPool;
use crate::core::policy::Policy;
use simple_dns::rdata::{A, AAAA, RData};
use simple_dns::{CLASS, Packet, PacketFlag, QCLASS, QTYPE, RCODE, ResourceRecord, TYPE};

pub struct Answer {
    pub bytes: Vec<u8>,
    pub name: String,
    pub denied: bool,
}

/// Answers a query without asking anyone: A and AAAA records get a stand-in address,
/// denied names get NXDOMAIN, everything else gets an empty answer.
/// Returns None for input that is not a usable query.
pub fn answer(query: &[u8], policy: &Policy, pool: &mut FakeIpPool) -> Option<Answer> {
    let query = Packet::parse(query).ok()?;
    if query.has_flags(PacketFlag::RESPONSE) {
        return None;
    }
    let question = query.questions.first()?.clone();
    let name = question.qname.to_string();
    let denied = !policy.name_reachable(&name);

    let mut reply = Packet::new_reply(query.id());
    reply.set_flags(PacketFlag::RECURSION_DESIRED | PacketFlag::RECURSION_AVAILABLE);
    if denied {
        *reply.rcode_mut() = RCODE::NameError;
    } else if question.qclass == QCLASS::CLASS(CLASS::IN) {
        let data = match question.qtype {
            QTYPE::TYPE(TYPE::A) => Some(RData::A(A { address: pool.assign(&name).into() })),
            QTYPE::TYPE(TYPE::AAAA) => Some(RData::AAAA(AAAA { address: pool.assign_v6(&name).into() })),
            _ => None,
        };
        // TTL 1: the pool is not persisted, so a cached address must not outlive a router restart.
        if let Some(data) = data {
            reply.answers.push(ResourceRecord::new(question.qname.clone(), CLASS::IN, 1, data));
        }
    }
    reply.questions.push(question);
    let bytes = reply.build_bytes_vec().ok()?;
    Some(Answer { bytes, name, denied })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::network::fakeip::is_fake;
    use simple_dns::{Name, Question};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn query(name: &str, qtype: TYPE) -> Vec<u8> {
        let mut packet = Packet::new_query(7);
        let name = Name::new_unchecked(name);
        packet.questions.push(Question::new(name, qtype.into(), CLASS::IN.into(), false));
        packet.build_bytes_vec().unwrap()
    }

    fn deny(names: &[&str]) -> Policy {
        let names: Vec<String> = names.iter().map(|n| format!("{n:?}")).collect();
        toml::from_str(&format!("[network]\ndeny = [{}]", names.join(", "))).unwrap()
    }

    #[test]
    fn a_query_gets_stand_in_address() {
        let mut pool = FakeIpPool::default();
        let out = answer(&query("example.com", TYPE::A), &Policy::default(), &mut pool).unwrap();
        assert!(!out.denied);
        assert_eq!(out.name, "example.com");
        let reply = Packet::parse(&out.bytes).unwrap();
        assert_eq!(reply.id(), 7);
        assert!(reply.has_flags(PacketFlag::RESPONSE));
        assert_eq!(reply.rcode(), RCODE::NoError);
        let RData::A(a) = &reply.answers[0].rdata else { panic!("not an A record") };
        let ip = Ipv4Addr::from(a.address);
        assert!(is_fake(ip.into()));
        assert_eq!(pool.name_of(ip.into()), Some("example.com"));
    }

    #[test]
    fn denied_name_gets_nxdomain_and_no_address() {
        let mut pool = FakeIpPool::default();
        let policy = deny(&["*.evil.example"]);
        let out = answer(&query("a.evil.example", TYPE::A), &policy, &mut pool).unwrap();
        assert!(out.denied);
        let reply = Packet::parse(&out.bytes).unwrap();
        assert_eq!(reply.rcode(), RCODE::NameError);
        assert!(reply.answers.is_empty());
        assert_eq!(pool.name_of(Ipv4Addr::new(198, 18, 0, 1).into()), None);
    }

    #[test]
    fn aaaa_query_gets_stand_in_address_for_the_same_name() {
        let mut pool = FakeIpPool::default();
        let out = answer(&query("example.com", TYPE::AAAA), &Policy::default(), &mut pool).unwrap();
        let reply = Packet::parse(&out.bytes).unwrap();
        let RData::AAAA(a) = &reply.answers[0].rdata else { panic!("not an AAAA record") };
        let ip = Ipv6Addr::from(a.address);
        assert!(is_fake(ip.into()));
        assert_eq!(pool.name_of(ip.into()), Some("example.com"));
        let v4 = pool.assign("example.com");
        assert_eq!(pool.name_of(v4.into()), Some("example.com"));
    }

    #[test]
    fn other_record_types_get_an_empty_answer() {
        let mut pool = FakeIpPool::default();
        let out = answer(&query("example.com", TYPE::MX), &Policy::default(), &mut pool).unwrap();
        let reply = Packet::parse(&out.bytes).unwrap();
        assert_eq!(reply.rcode(), RCODE::NoError);
        assert!(reply.answers.is_empty());
    }

    #[test]
    fn garbage_and_responses_are_ignored() {
        let mut pool = FakeIpPool::default();
        assert!(answer(b"\x00\x01", &Policy::default(), &mut pool).is_none());
        let mut response = query("example.com", TYPE::A);
        response[2] |= 0x80;
        assert!(answer(&response, &Policy::default(), &mut pool).is_none());
    }
}
