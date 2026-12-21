//! The client's side of TLS with the proxy: it accepts only the proxy whose id it was given.

use kuroko_shared::join::identity::{Identity, normalize, peer_id};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use std::sync::Arc;

/// The name the client asks for; the proxy is recognised by its key, not by this.
pub fn server_name() -> ServerName<'static> {
    ServerName::try_from("kuroko").expect("valid name")
}

#[derive(Debug)]
struct PinnedProxy {
    id: String,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedProxy {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if normalize(&peer_id(end_entity)?) == self.id {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::General("the proxy's key does not match the id it was given".into()))
        }
    }

    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(m, c, d, &self.algorithms)
    }

    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(m, c, d, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

pub fn client_config(me: &Identity, proxy_id: &str) -> Result<ClientConfig, Error> {
    let provider = kuroko_shared::join::tls::provider();
    let verifier = PinnedProxy { id: normalize(proxy_id), algorithms: provider.signature_verification_algorithms };
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(kuroko_shared::join::tls::VERSIONS)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(vec![me.cert.clone()], me.key())
}
