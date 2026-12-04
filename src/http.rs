//! Opens TLS for hosts with an `http` rule, sets the rule's header (carrying a
//! secret) on each request, and re-sends the request to the real host over TLS
//! that is verified against the proxy host's own trust store.

use crate::policy::{Http, SecretSource};
use hyper::body::Incoming;
use hyper::header::{HOST, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PublicKeyData};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use time::{Duration, OffsetDateTime};

/// Clients look the CA up by this name when removing it.
pub const CA_NAME: &str = "kuroko proxy CA";

/// The proxy's certificate authority, which clients trust so the proxy can stand
/// in for the hosts that have an `http` rule.
pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    leaf_key: KeyPair,
    pub pem: String,
    configs: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl Ca {
    /// A new CA, as (certificate PEM, key PEM).
    pub fn generate() -> (String, String) {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, CA_NAME);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        let now = OffsetDateTime::now_utc();
        (params.not_before, params.not_after) = (now - Duration::days(1), now + Duration::days(3650));
        let key = KeyPair::generate().expect("key generation");
        let cert = params.self_signed(&key).expect("self-signed CA");
        (cert.pem(), key.serialize_pem())
    }

    pub fn new(cert_pem: &str, key_pem: &str) -> Result<Ca, String> {
        let key = KeyPair::from_pem(key_pem).map_err(|e| format!("CA key: {e}"))?;
        // A key that does not match would sign certificates no client accepts.
        let der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|e| format!("CA certificate: {e}"))?;
        let parsed = rustls::server::ParsedCertificate::try_from(&der).map_err(|e| format!("CA certificate: {e}"))?;
        if parsed.subject_public_key_info().as_ref() != key.subject_public_key_info().as_slice() {
            return Err("CA certificate and key do not match".into());
        }
        let issuer = Issuer::from_ca_cert_pem(cert_pem, key).map_err(|e| format!("CA certificate: {e}"))?;
        let leaf_key = KeyPair::generate().map_err(|e| e.to_string())?;
        Ok(Ca { issuer, leaf_key, pem: cert_pem.to_string(), configs: Mutex::default() })
    }

    /// A TLS server configuration presenting a certificate for `host`, made once per host.
    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>, String> {
        if let Some(config) = self.configs.lock().unwrap().get(host) {
            return Ok(config.clone());
        }
        let mut params = CertificateParams::new(vec![host.to_string()]).map_err(|e| e.to_string())?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        // macOS refuses server certificates valid for more than 825 days.
        let now = OffsetDateTime::now_utc();
        (params.not_before, params.not_after) = (now - Duration::days(1), now + Duration::days(30));
        let cert = params.signed_by(&self.leaf_key, &self.issuer).map_err(|e| e.to_string())?;
        let key = PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der());
        let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key.into())
            .map_err(|e| e.to_string())?;
        // HTTP/2 is not handled; offering only HTTP/1.1 makes clients fall back to it.
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        self.configs.lock().unwrap().insert(host.to_string(), config.clone());
        Ok(config)
    }
}

/// Upstream TLS trusts what the proxy host trusts.
pub fn upstream_config() -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        return Err("no trusted root certificates found on this host".into());
    }
    upstream_config_with(roots)
}

pub fn upstream_config_with(roots: RootCertStore) -> Result<Arc<ClientConfig>, String> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// A header's value: fixed at startup, or looked up for each request.
#[derive(Clone)]
pub enum Value {
    Fixed(HeaderValue),
    ClaudeCode(Arc<crate::claude::Login>),
}

impl Value {
    pub fn get(&self) -> Option<HeaderValue> {
        match self {
            Value::Fixed(value) => Some(value.clone()),
            Value::ClaudeCode(login) => login.header(),
        }
    }
}

/// Everything one client needs to insert secrets: loaded once at startup.
pub struct Inserter {
    pub ca: Arc<Ca>,
    pub upstream: Arc<ClientConfig>,
    /// The header to set, per `http` rule.
    pub headers: Vec<(HeaderName, Value)>,
}

impl Inserter {
    pub fn new(rules: &[Http], ca: Arc<Ca>, upstream: Arc<ClientConfig>) -> Result<Inserter, String> {
        let mut headers = Vec::new();
        for rule in rules {
            let fail = |what: &str| format!("http rule for {}: {what}", rule.host);
            let name = HeaderName::from_bytes(rule.header.as_bytes()).map_err(|_| fail("invalid header name"))?;
            if !rule.value.contains("{secret}") {
                return Err(fail("value must contain {secret}"));
            }
            if rule.secret == SecretSource::ClaudeCodeLogin {
                headers.push((name, Value::ClaudeCode(crate::claude::login().map_err(|e| fail(&e))?)));
                continue;
            }
            let secret = rule.secret.read().map_err(|e| fail(&e))?;
            // Line breaks in a secret would otherwise start a new header: refuse rather than send.
            let value = HeaderValue::from_str(&rule.value.replace("{secret}", &secret))
                .map_err(|_| fail("the secret has characters a header cannot carry"))?;
            let mut value = value;
            value.set_sensitive(true);
            headers.push((name, Value::Fixed(value)));
        }
        Ok(Inserter { ca, upstream, headers })
    }
}

/// What happened to one request, for the log.
pub type Report = Box<dyn Fn(&str, &str) + Send + Sync>;

/// Serves the client's HTTPS connection to `host`, relaying each request to the
/// upstream connection with `header` set. `upstream` is already TLS to the real host.
pub async fn relay<C, U>(client: C, upstream: U, host: &str, port: u16, header: (HeaderName, Value), report: Report)
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let Ok((sender, conn)) = hyper::client::conn::http1::handshake(TokioIo::new(upstream)).await else {
        return report("error", "upstream http handshake failed");
    };
    tokio::spawn(conn);
    let sender = Arc::new(tokio::sync::Mutex::new(sender));
    // The Host header is set too: on a shared front end a different Host could route
    // the request, secret and all, to a site the rule does not name.
    let host = if port == 443 { host.to_string() } else { format!("{host}:{port}") };
    let Ok(host) = HeaderValue::from_str(&host) else { return };
    let report = Arc::new(report);
    let service = service_fn(move |mut request: Request<Incoming>| {
        let (sender, header, host, report) = (sender.clone(), header.clone(), host.clone(), report.clone());
        async move {
            let what = format!("{} {}", request.method(), request.uri().path());
            match header.1.get() {
                Some(value) => {
                    request.headers_mut().insert(header.0, value);
                    report("insert", &what);
                }
                // The client's own value goes on; it holds only a dummy, so the request just fails.
                None => report("error", &format!("{what}: no current secret to insert")),
            }
            request.headers_mut().insert(HOST, host);
            let mut sender = sender.lock().await;
            sender.ready().await?;
            sender.send_request(request).await.map(|response: Response<Incoming>| response)
        }
    });
    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(client), service).await;
}

pub fn server_name(host: &str) -> Result<ServerName<'static>, String> {
    ServerName::try_from(host.to_string()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::SecretSource;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn client_trusting(ca_pem: &str) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap()).unwrap();
        upstream_config_with(roots).unwrap()
    }

    /// A client that trusts the CA sends a request with a dummy token and a foreign
    /// Host; the upstream must see the rule's header and the real host instead.
    #[tokio::test]
    async fn relay_sets_the_header_and_the_host() {
        let (cert, key) = Ca::generate();
        let ca = Ca::new(&cert, &key).unwrap();
        let (client_io, proxy_front) = tokio::io::duplex(1 << 16);
        let (proxy_back, upstream_io) = tokio::io::duplex(1 << 16);

        tokio::spawn(async move {
            let echo = service_fn(|request: Request<Incoming>| async move {
                let get = |name| request.headers().get(name).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                let seen = format!("auth=[{}] host=[{}] path=[{}]", get("authorization"), get("host"), request.uri());
                Ok::<_, std::convert::Infallible>(Response::new(seen))
            });
            let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(upstream_io), echo).await;
        });
        let front = ca.server_config("api.example.com").unwrap();
        tokio::spawn(async move {
            let tls = tokio_rustls::TlsAcceptor::from(front).accept(proxy_front).await.unwrap();
            let header = (HeaderName::from_static("authorization"), Value::Fixed(HeaderValue::from_static("Bearer real")));
            relay(tls, proxy_back, "api.example.com", 443, header, Box::new(|_, _| {})).await;
        });

        let connector = tokio_rustls::TlsConnector::from(client_trusting(&ca.pem));
        let mut tls = connector.connect(server_name("api.example.com").unwrap(), client_io).await.unwrap();
        tls.write_all(b"GET /x?q=1 HTTP/1.1\r\nHost: evil.example\r\nAuthorization: Bearer dummy\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut response = String::new();
        tls.read_to_string(&mut response).await.unwrap();
        assert!(response.contains("auth=[Bearer real] host=[api.example.com] path=[/x?q=1]"), "{response}");
        assert!(!response.contains("dummy"));
    }

    #[tokio::test]
    async fn a_client_trusting_another_ca_refuses_the_leaf() {
        let ours = Ca::new(&Ca::generate().0, &Ca::generate().1);
        assert!(ours.is_err(), "a CA certificate with someone else's key must not load");
        let (cert, key) = Ca::generate();
        let ca = Ca::new(&cert, &key).unwrap();
        let other = Ca::generate().0;
        let (client_io, proxy_front) = tokio::io::duplex(1 << 16);
        let front = ca.server_config("api.example.com").unwrap();
        tokio::spawn(async move { tokio_rustls::TlsAcceptor::from(front).accept(proxy_front).await });
        let connector = tokio_rustls::TlsConnector::from(client_trusting(&other));
        assert!(connector.connect(server_name("api.example.com").unwrap(), client_io).await.is_err());
    }

    fn rule(value: &str, secret: &str) -> Http {
        Http {
            host: "api.example.com".into(),
            header: "Authorization".into(),
            value: value.into(),
            secret: SecretSource::Command(vec!["printf".into(), secret.into()]),
        }
    }

    #[cfg(unix)]
    #[test]
    fn rules_are_checked_at_startup() {
        let (cert, key) = Ca::generate();
        let ca = Arc::new(Ca::new(&cert, &key).unwrap());
        let up = || upstream_config_with(RootCertStore::empty()).unwrap();
        let ok = Inserter::new(&[rule("Bearer {secret}", "tok\\n")], ca.clone(), up()).unwrap();
        let value = ok.headers[0].1.get().unwrap();
        assert_eq!(value, "Bearer tok");
        assert!(value.is_sensitive());
        assert!(Inserter::new(&[rule("Bearer tok", "x")], ca.clone(), up()).is_err(), "value without {{secret}}");
        assert!(Inserter::new(&[rule("{secret}", "a\\nX-Evil: 1")], ca.clone(), up()).is_err(), "a line break would start a header");
        let mut bad = rule("{secret}", "x");
        bad.header = "Bad Header".into();
        assert!(Inserter::new(&[bad], ca, up()).is_err());
    }
}
