//! Keys that the proxy and its clients prove themselves with. An id is the hash
//! of a public key, so it can be shown and pasted freely.

use data_encoding::BASE32_NOPAD;
use rcgen::{CertificateParams, KeyPair, PublicKeyData};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::ParsedCertificate;
use sha2::{Digest, Sha256};

pub struct Identity {
    pub cert: CertificateDer<'static>,
    pub id: String,
    key_der: Vec<u8>,
    key_pem: String,
}

impl Identity {
    pub fn generate() -> Self {
        Self::from_key(KeyPair::generate().expect("key generation"))
    }

    pub fn from_pem(pem: &str) -> Result<Self, String> {
        KeyPair::from_pem(pem).map(Self::from_key).map_err(|e| e.to_string())
    }

    fn from_key(key: KeyPair) -> Self {
        // The name is never checked: peers are matched by id, not by name.
        let params = CertificateParams::new(vec!["kuroko".to_string()]).expect("valid name");
        let cert = params.self_signed(&key).expect("self-signed certificate");
        Identity {
            cert: cert.der().clone(),
            id: id_of(&key.subject_public_key_info()),
            key_der: key.serialize_der(),
            key_pem: key.serialize_pem(),
        }
    }

    pub fn key(&self) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(self.key_der.clone()).into()
    }

    pub fn pem(&self) -> &str {
        &self.key_pem
    }
}

/// SHA-256 of a DER SubjectPublicKeyInfo, as base32 in groups of four.
pub fn id_of(spki: &[u8]) -> String {
    let text = BASE32_NOPAD.encode(&Sha256::digest(spki));
    let groups: Vec<&str> = text.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect();
    groups.join("-")
}

/// The id of the key a peer proved it holds during the handshake.
pub fn peer_id(cert: &CertificateDer<'_>) -> Result<String, rustls::Error> {
    Ok(id_of(ParsedCertificate::try_from(cert)?.subject_public_key_info().as_ref()))
}

/// Ids compare without their separators or case, so a pasted id still matches.
pub fn normalize(id: &str) -> String {
    let kept = id.chars().filter(|c| *c != '-' && !c.is_whitespace());
    kept.collect::<String>().to_ascii_uppercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_seen_by_a_peer_matches_our_own() {
        let me = Identity::generate();
        assert_eq!(peer_id(&me.cert).unwrap(), me.id);
        assert_eq!(normalize(&me.id).len(), 52);
        assert_ne!(Identity::generate().id, me.id);
    }

    #[test]
    fn pem_round_trip_keeps_the_id() {
        let me = Identity::generate();
        assert_eq!(Identity::from_pem(me.pem()).unwrap().id, me.id);
        assert!(Identity::from_pem("not a key").is_err());
    }

    #[test]
    fn normalize_ignores_separators_case_and_spaces() {
        assert_eq!(normalize(" abcd-EFGH\n"), "ABCDEFGH");
    }
}
