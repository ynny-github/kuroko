//! Inserting secrets into HTTPS requests (ADR 0007): the proxy's CA, the rules the
//! config file writes, and the interceptor that opens a client's HTTPS with a
//! certificate from the CA, sets each rule's header, and goes on over verified HTTPS.

use crate::core::insert::{Rule, Secret};
use crate::core::names::matches;
use crate::core::router::{CONNECT_TIMEOUT, Client, Conn, Interceptor, Stream, Task};
use crate::core::secret::SecretSource;
use crate::core::state::State;
use serde::Deserialize;
use std::io;
use tokio::io::AsyncReadExt;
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

use kuroko_shared::http::CA_NAME;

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

/// A rule as the config file writes it: `{secret}` in `value` is replaced by the secret.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub host: String,
    pub header: String,
    pub value: String,
    pub secret: SecretSource,
    /// A variable clients get holding a dummy, for tools that need a key to send.
    pub dummy: Option<String>,
    /// For tools that check the key's form: the dummy starts with this.
    pub dummy_prefix: Option<String>,
}

impl RuleConfig {
    /// Reads the secret now: one that cannot be read stops the proxy at startup.
    /// The secret comes back too, so the caller can make sure no client gets it.
    pub fn rule(&self) -> Result<(Rule, String), String> {
        if !self.value.contains("{secret}") {
            return Err(format!("http rule for {}: value must contain {{secret}}", self.host));
        }
        let secret = self.secret.read().map_err(|e| format!("http rule for {}: {e}", self.host))?;
        Ok((Rule::fixed(&self.host, &self.header, &self.value.replace("{secret}", &secret))?, secret))
    }

    /// The dummy variable: the value is made here, so a real key cannot be written into it.
    pub fn dummy(&self) -> Result<Option<(String, String)>, String> {
        match (&self.dummy, &self.dummy_prefix) {
            (None, None) => Ok(None),
            (None, Some(_)) => Err(format!("http rule for {}: dummy_prefix needs dummy", self.host)),
            (Some(name), prefix) => Ok(Some((name.clone(), format!("{}kuroko-dummy", prefix.as_deref().unwrap_or(""))))),
        }
    }
}

/// The proxy's CA, made on first use and kept in the state folder, and its certificate (PEM).
pub fn load_ca(state: &State) -> io::Result<(Arc<Ca>, String)> {
    let files = state.private_files(&["ca.key", "ca.pem"], || {
        let (cert, key) = Ca::generate();
        vec![key, cert]
    })?;
    let ca = Ca::new(&files[1], &files[0]).map_err(io::Error::other)?;
    Ok((Arc::new(ca), files[1].clone()))
}

/// Takes connections to hosts with a rule and inserts the rule's header.
pub struct Inserter {
    ca: Arc<Ca>,
    upstream: Arc<ClientConfig>,
    rules: Vec<Rule>,
}

impl Inserter {
    pub fn new(rules: Vec<Rule>, ca: Arc<Ca>, upstream: Arc<ClientConfig>) -> Inserter {
        Inserter { ca, upstream, rules }
    }
}

impl Interceptor for Inserter {
    fn covers(&self, host: &str) -> bool {
        self.rules.iter().any(|rule| matches(&rule.host, host))
    }

    fn serve(&self, stream: Stream, conn: Conn, client: Arc<Client>) -> Task {
        let rule = self.rules.iter().find(|rule| matches(&rule.host, &conn.host)).cloned();
        let (ca, upstream) = (self.ca.clone(), self.upstream.clone());
        Box::pin(async move {
            if let Some(rule) = rule {
                intercept(ca, upstream, rule, stream, conn, client).await
            }
        })
    }
}

/// HTTPS to the real host, verified against the proxy host's trust store.
async fn upstream_tls(
    client: &Client,
    upstream: Arc<ClientConfig>,
    name: &str,
    port: u16,
) -> io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let connect = async {
        let addrs = client.resolve(&crate::core::router::Target::Host(name.to_string(), port)).await?;
        let tcp = tokio::net::TcpStream::connect(&addrs[..]).await?;
        let server = server_name(name).map_err(io::Error::other)?;
        tokio_rustls::TlsConnector::from(upstream).connect(server, tcp).await
    };
    tokio::time::timeout(CONNECT_TIMEOUT, connect).await.unwrap_or_else(|_| Err(io::Error::other("connect timed out")))
}

/// The HTTPS port a request goes on to. HTTP's default port means HTTPS's default
/// port; any other port is taken to serve HTTPS itself.
fn upstream_port(tls: bool, port: u16) -> u16 {
    if !tls && port == 80 { 443 } else { port }
}

/// HTTPS from the client is opened with a certificate from the proxy's CA; plain
/// HTTP is taken as is. Either way the request goes on over verified HTTPS, so the
/// secret only ever travels encrypted.
async fn intercept(ca: Arc<Ca>, upstream: Arc<ClientConfig>, rule: Rule, mut stream: Stream, conn: Conn, client: Arc<Client>) {
    let Conn { src, dst, host: name, port } = conn;
    let mut first = [0u8; 1];
    if !matches!(tokio::time::timeout(CONNECT_TIMEOUT, stream.read_exact(&mut first)).await, Ok(Ok(_))) {
        return client.log("http", src, &dst, Some(&name), "deny", "sent nothing");
    }
    // Hand the byte read back in front of the rest of the stream.
    let (rest, write) = tokio::io::split(stream);
    let stream = tokio::io::join(std::io::Cursor::new(first.to_vec()).chain(rest), write);
    // A TLS connection opens with a handshake record, type 0x16; HTTP opens with a method name.
    let tls = first[0] == 0x16;
    let port = upstream_port(tls, port);
    let proto = if tls { "https" } else { "http" };

    let header = (rule.header.clone(), rule.value.clone());
    let (logger, host, log_dst) = (client.clone(), name.clone(), dst.clone());
    let report: Report = Box::new(move |action, reason| logger.log(proto, src, &log_dst, Some(&host), action, reason));
    if !tls {
        return match upstream_tls(&client, upstream, &name, port).await {
            Ok(up) => relay(stream, up, &name, port, header, report).await,
            Err(e) => client.log(proto, src, &dst, Some(&name), "error", &format!("upstream: {e}")),
        };
    }
    let accepted = async {
        let config = ca.server_config(&name).map_err(io::Error::other)?;
        tokio_rustls::TlsAcceptor::from(config).accept(stream).await
    };
    let opened = match tokio::time::timeout(CONNECT_TIMEOUT, accepted).await {
        Ok(Ok(opened)) => opened,
        _ => return client.log(proto, src, &dst, Some(&name), "deny", "the client does not trust the proxy's CA"),
    };
    match upstream_tls(&client, upstream, &name, port).await {
        Ok(up) => relay(opened, up, &name, port, header, report).await,
        Err(e) => client.log(proto, src, &dst, Some(&name), "error", &format!("upstream: {e}")),
    }
}

/// What happened to one request, for the log.
pub type Report = Box<dyn Fn(&str, &str) + Send + Sync>;

/// Serves the client's HTTPS connection to `host`, relaying each request to the
/// upstream connection with `header` set. `upstream` is already TLS to the real host.
pub async fn relay<C, U>(client: C, upstream: U, host: &str, port: u16, header: (HeaderName, Arc<dyn Secret>), report: Report)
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
            match header.1.value() {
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
            let rule = Rule::fixed("api.example.com", "authorization", "Bearer real").unwrap();
            let header = (rule.header, rule.value);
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

    fn rule(value: &str, secret: &str) -> RuleConfig {
        RuleConfig {
            host: "api.example.com".into(),
            header: "Authorization".into(),
            value: value.into(),
            secret: SecretSource::Command(vec!["printf".into(), secret.into()]),
            dummy: None,
            dummy_prefix: None,
        }
    }

    #[cfg(unix)]
    #[test]
    fn rules_are_checked_at_startup() {
        let (ok, secret) = rule("Bearer {secret}", "tok\\n").rule().unwrap();
        assert_eq!(ok.value.value().unwrap(), "Bearer tok");
        assert_eq!(secret, "tok");
        assert!(rule("Bearer tok", "x").rule().is_err(), "value without {{secret}}");
        assert!(rule("{secret}", "a\\nX-Evil: 1").rule().is_err(), "a line break would start a header");
        let mut bad = rule("{secret}", "x");
        bad.header = "Bad Header".into();
        assert!(bad.rule().is_err());
    }

    #[test]
    fn the_dummy_is_made_by_kuroko() {
        let mut r = rule("{secret}", "x");
        assert_eq!(r.dummy(), Ok(None));
        r.dummy_prefix = Some("sk-".into());
        assert!(r.dummy().is_err(), "a prefix without a variable is a mistake");
        r.dummy = Some("OPENAI_API_KEY".into());
        assert_eq!(r.dummy(), Ok(Some(("OPENAI_API_KEY".into(), "sk-kuroko-dummy".into()))));
        r.dummy_prefix = None;
        assert_eq!(r.dummy().unwrap().unwrap().1, "kuroko-dummy");
    }

    #[test]
    fn plain_http_goes_on_to_the_matching_https_port() {
        assert_eq!(upstream_port(false, 80), 443);
        assert_eq!(upstream_port(false, 8443), 8443);
        assert_eq!(upstream_port(false, 8080), 8080);
        assert_eq!(upstream_port(true, 443), 443);
        assert_eq!(upstream_port(true, 80), 80, "TLS keeps the port it came to");
    }
}
