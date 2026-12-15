//! Inserting secrets into HTTPS requests (ADR 0007): the proxy's CA, the rules the
//! config file writes, and the interceptor that opens a client's HTTPS with a
//! certificate from the CA, sets each rule's header, and goes on over verified HTTPS.
//! A TLS client that refuses the CA is remembered and passed through from then on (ADR 0014).

use crate::core::insert::{Rule, Secret};
use crate::core::names::matches;
use crate::core::router::{CONNECT_TIMEOUT, Client, Conn, Interceptor, Stream, Target, Task};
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
use rustls::server::{Acceptor, ClientHello};
use rustls::{AlertDescription, ClientConfig, RootCertStore, ServerConfig};
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, Mutex};
use time::{Duration, OffsetDateTime};

use kuroko_shared::http::CA_NAME;

/// The proxy's certificate authority, which clients trust so the proxy can stand
/// in for the hosts that have an `http` rule.
pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    leaf_key: KeyPair,
    pub pem: String,
    /// Each host's configuration, with when it was made.
    configs: Mutex<HashMap<String, (OffsetDateTime, Arc<ServerConfig>)>>,
}

/// How long a host's certificate is used before a new one is made: well inside its
/// 30 days, so a proxy left running never presents an expired one (issue #4).
const REMADE_AFTER: Duration = Duration::days(1);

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

    /// A TLS server configuration presenting a certificate for `host`, made again each day.
    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>, String> {
        self.server_config_at(host, OffsetDateTime::now_utc())
    }

    fn server_config_at(&self, host: &str, now: OffsetDateTime) -> Result<Arc<ServerConfig>, String> {
        if let Some((made, config)) = self.configs.lock().unwrap().get(host)
            && (*made..*made + REMADE_AFTER).contains(&now)
        {
            return Ok(config.clone());
        }
        let mut params = CertificateParams::new(vec![host.to_string()]).map_err(|e| e.to_string())?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        // macOS refuses server certificates valid for more than 825 days.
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
        let mut configs = self.configs.lock().unwrap();
        // Ones past their day are never used again; a host that does come back gets a new one.
        configs.retain(|_, (made, _)| (*made..*made + REMADE_AFTER).contains(&now));
        configs.insert(host.to_string(), (now, config.clone()));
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

/// Refusals: (client, host, ClientHello fingerprint) that refused the proxy's CA.
/// Kept in memory only; a restart forgets them.
type Refusals = Arc<Mutex<HashSet<(String, String, u64)>>>;

/// Takes connections to hosts with a rule and inserts the rule's header.
pub struct Inserter {
    ca: Arc<Ca>,
    upstream: Arc<ClientConfig>,
    rules: Vec<Rule>,
    refusals: Refusals,
}

impl Inserter {
    pub fn new(rules: Vec<Rule>, ca: Arc<Ca>, upstream: Arc<ClientConfig>) -> Inserter {
        Inserter { ca, upstream, rules, refusals: Refusals::default() }
    }
}

impl Interceptor for Inserter {
    fn covers(&self, host: &str) -> bool {
        self.rules.iter().any(|rule| matches(&rule.host, host))
    }

    fn serve(&self, stream: Stream, conn: Conn, client: Arc<Client>) -> Task {
        let rule = self.rules.iter().find(|rule| matches(&rule.host, &conn.host)).cloned();
        let (ca, upstream, refusals) = (self.ca.clone(), self.upstream.clone(), self.refusals.clone());
        Box::pin(async move {
            if let Some(rule) = rule {
                intercept(ca, upstream, refusals, rule, stream, conn, client).await
            }
        })
    }
}

/// HTTPS to the real host, verified against the proxy host's trust store. Also
/// returns the upstream proxy it went through, if any.
async fn upstream_tls(
    client: &Client,
    upstream: Arc<ClientConfig>,
    name: &str,
    port: u16,
) -> io::Result<(tokio_rustls::client::TlsStream<tokio::net::TcpStream>, Option<String>)> {
    let connect = async {
        let (tcp, via) = client.connect(&Target::Host(name.to_string(), port)).await?;
        let server = server_name(name).map_err(io::Error::other)?;
        Ok((tokio_rustls::TlsConnector::from(upstream).connect(server, tcp).await?, via))
    };
    tokio::time::timeout(CONNECT_TIMEOUT, connect).await.unwrap_or_else(|_| Err(io::Error::other("connect timed out")))
}

/// The connection the request goes on over: HTTPS to the real host, or plain HTTP to
/// the address the rule names instead. That address comes from the proxy's own
/// configuration, so the internal-address check does not apply.
async fn open_upstream(client: &Client, config: Arc<ClientConfig>, rule: &Rule, name: &str, port: u16) -> io::Result<(Stream, Option<String>)> {
    let Some(address) = &rule.upstream else {
        return upstream_tls(client, config, name, port).await.map(|(tls, via)| (Box::new(tls) as Stream, via));
    };
    let connect = tokio::net::TcpStream::connect(address);
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, connect).await.unwrap_or_else(|_| Err(io::Error::other("connect timed out")))?;
    Ok((Box::new(tcp), None))
}

/// The HTTPS port a request goes on to. HTTP's default port means HTTPS's default
/// port; any other port is taken to serve HTTPS itself.
fn upstream_port(tls: bool, port: u16) -> u16 {
    if !tls && port == 80 { 443 } else { port }
}

/// HTTPS from the client is opened with a certificate from the proxy's CA; plain
/// HTTP is taken as is. Either way the request goes on over verified HTTPS, so the
/// secret only ever travels encrypted, unless the rule names a plain HTTP upstream.
async fn intercept(
    ca: Arc<Ca>,
    upstream: Arc<ClientConfig>,
    refusals: Refusals,
    rule: Rule,
    mut stream: Stream,
    conn: Conn,
    client: Arc<Client>,
) {
    let Conn { src, dst, host: name, port } = conn;
    let mut first = [0u8; 1];
    if !matches!(tokio::time::timeout(CONNECT_TIMEOUT, stream.read_exact(&mut first)).await, Ok(Ok(_))) {
        return client.log("http", src, &dst, Some(&name), "deny", "sent nothing");
    }
    // A TLS connection opens with a handshake record, type 0x16; HTTP opens with a method name.
    let tls = first[0] == 0x16;
    let mut read = first.to_vec();
    let mut refusal = None;
    if tls {
        let print = match tokio::time::timeout(CONNECT_TIMEOUT, read_hello(&mut stream, &mut read)).await {
            Ok(Ok(print)) => print,
            Ok(Err(reason)) => return client.log("https", src, &dst, Some(&name), "deny", reason),
            Err(_) => return client.log("https", src, &dst, Some(&name), "deny", "no TLS handshake in time"),
        };
        refusal = Some((client.name().to_string(), name.clone(), print));
    }
    // Hand the bytes read back in front of the rest of the stream.
    let (rest, write) = tokio::io::split(stream);
    let stream = tokio::io::join(std::io::Cursor::new(read).chain(rest), write);
    if let Some(key) = &refusal
        && refusals.lock().unwrap().contains(key)
    {
        // No secret is inserted, so the client sees the real host's certificate.
        client.log("https", src, &dst, Some(&name), "pass", &format!("client {:016x} refused the proxy's CA before", key.2));
        return client.relay(Box::new(stream), src, dst, Target::Host(name, port)).await;
    }
    let port = upstream_port(tls, port);
    let proto = if tls { "https" } else { "http" };

    let header = (rule.header.clone(), rule.value.clone());
    let report = |via: Option<String>| -> Report {
        let (logger, host, log_dst) = (client.clone(), name.clone(), dst.clone());
        Box::new(move |action, reason| {
            let mut entry = logger.entry(proto, src, &log_dst, Some(&host), action, reason);
            if let Some(via) = &via {
                entry["via"] = via.as_str().into();
            }
            eprintln!("{entry}");
        })
    };
    if !tls {
        return match open_upstream(&client, upstream, &rule, &name, port).await {
            Ok((up, via)) => relay(stream, up, &name, port, header, report(via)).await,
            Err(e) => client.log(proto, src, &dst, Some(&name), "error", &format!("upstream: {e}")),
        };
    }
    let accepted = async {
        let config = ca.server_config(&name).map_err(io::Error::other)?;
        tokio_rustls::TlsAcceptor::from(config).accept(stream).await
    };
    let opened = match tokio::time::timeout(CONNECT_TIMEOUT, accepted).await {
        Ok(Ok(opened)) => opened,
        Ok(Err(e)) if refused(&e) => {
            let key = refusal.expect("TLS has a fingerprint");
            let reason = format!("client {:016x} refused the proxy's CA; passing it through from now on", key.2);
            refusals.lock().unwrap().insert(key);
            return client.log(proto, src, &dst, Some(&name), "deny", &reason);
        }
        _ => return client.log(proto, src, &dst, Some(&name), "deny", "TLS handshake with the client failed"),
    };
    match open_upstream(&client, upstream, &rule, &name, port).await {
        Ok((up, via)) => relay(opened, up, &name, port, header, report(via)).await,
        Err(e) => client.log(proto, src, &dst, Some(&name), "error", &format!("upstream: {e}")),
    }
}

/// Reads until the ClientHello is complete, keeping every byte in `read`, and
/// returns its fingerprint.
async fn read_hello(stream: &mut Stream, read: &mut Vec<u8>) -> Result<u64, &'static str> {
    let mut acceptor = Acceptor::default();
    let mut fed = 0;
    loop {
        while fed < read.len() {
            fed += acceptor.read_tls(&mut &read[fed..]).map_err(|_| "ClientHello too large")?;
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => return Ok(fingerprint(&accepted.client_hello())),
            Ok(None) => {}
            Err(_) => return Err("not a TLS handshake"),
        }
        let mut chunk = [0u8; 4096];
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return Err("closed during the TLS handshake"),
            Ok(n) => read.extend_from_slice(&chunk[..n]),
        }
    }
}

/// Tells TLS stacks apart: the same program sends the same lists every time, and
/// a container's TLS library sends different ones from the host's.
fn fingerprint(hello: &ClientHello) -> u64 {
    let mut hasher = DefaultHasher::new();
    without_grease(hello.cipher_suites().iter().map(|&v| u16::from(v))).hash(&mut hasher);
    without_grease(hello.signature_schemes().iter().map(|&v| u16::from(v))).hash(&mut hasher);
    without_grease(hello.named_groups().unwrap_or_default().iter().map(|&v| u16::from(v))).hash(&mut hasher);
    hello.alpn().map(|alpn| alpn.collect::<Vec<_>>()).hash(&mut hasher);
    hasher.finish()
}

/// GREASE values (RFC 8701) are picked at random on each connection, so they are left out.
fn without_grease(values: impl Iterator<Item = u16>) -> Vec<u16> {
    values.filter(|v| !(v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff)).collect()
}

/// Whether the client's side of a failed handshake says it does not trust the certificate.
/// A close without an alert counts too: some TLS libraries just hang up.
fn refused(e: &io::Error) -> bool {
    match e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()) {
        Some(rustls::Error::AlertReceived(alert)) => matches!(
            alert,
            AlertDescription::UnknownCA
                | AlertDescription::BadCertificate
                | AlertDescription::CertificateUnknown
                | AlertDescription::UnsupportedCertificate
                | AlertDescription::AccessDenied
        ),
        Some(_) => false,
        None => matches!(e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe),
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

    /// A host's certificate is reused for a day, then made again before it can expire;
    /// a clock that goes back makes a new one too, and ones past their day are dropped.
    #[test]
    fn a_hosts_certificate_is_made_again_each_day() {
        let (cert, key) = Ca::generate();
        let ca = Ca::new(&cert, &key).unwrap();
        let start = OffsetDateTime::now_utc();
        let first = ca.server_config_at("api.example.com", start).unwrap();
        assert!(Arc::ptr_eq(&first, &ca.server_config_at("api.example.com", start + Duration::hours(23)).unwrap()));
        let later = ca.server_config_at("api.example.com", start + Duration::days(29)).unwrap();
        assert!(!Arc::ptr_eq(&first, &later), "made again well before the 30 days run out");
        assert!(!Arc::ptr_eq(&later, &ca.server_config_at("api.example.com", start).unwrap()), "the clock went back");
        ca.server_config_at("a.example.com", start).unwrap();
        ca.server_config_at("b.example.com", start + Duration::days(2)).unwrap();
        assert_eq!(ca.configs.lock().unwrap().keys().collect::<Vec<_>>(), ["b.example.com"], "hosts not seen for a day are dropped");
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

    /// Rules that let everything through, loopback included.
    struct Open;

    impl crate::core::router::Destinations for Open {
        fn target(&self, dst: std::net::SocketAddr) -> Result<Target, String> {
            Ok(Target::Ip(dst.ip(), dst.port()))
        }
        fn named(&self, host: &str, port: u16) -> Result<Target, String> {
            Ok(Target::Host(host.to_string(), port))
        }
        fn resolved(&self, _: std::net::SocketAddr) -> bool {
            true
        }
        fn reads_names(&self, _: std::net::SocketAddr) -> bool {
            false
        }
        fn name_in(&self, _: &[u8]) -> Result<Option<String>, &'static str> {
            Err("not read")
        }
        fn answer_dns(&self, _: &[u8]) -> Option<crate::core::router::DnsAnswer> {
            None
        }
    }

    /// Sends one request through the inserter and returns what the real host saw,
    /// or None when the TLS handshake failed.
    async fn fetch(inserter: &Inserter, client: Arc<Client>, config: Arc<ClientConfig>, port: u16) -> Option<String> {
        let (client_io, proxy_front) = tokio::io::duplex(1 << 16);
        let conn = Conn { src: "10.0.0.1:1000".parse().unwrap(), dst: "localhost".into(), host: "localhost".into(), port };
        tokio::spawn(inserter.serve(Box::new(proxy_front), conn, client));
        let mut tls = tokio_rustls::TlsConnector::from(config).connect(server_name("localhost").unwrap(), client_io).await.ok()?;
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut response = String::new();
        let _ = tls.read_to_string(&mut response).await;
        Some(response)
    }

    /// A client that refuses the proxy's CA fails once, then reaches the real host
    /// untouched; a client with another fingerprint that trusts the CA still gets the header.
    #[tokio::test]
    async fn a_client_refusing_the_ca_is_passed_through_from_then_on() {
        // The real host's CA has another name, or clients would check the proxy's leaf against it.
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, "real host CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let real_key = KeyPair::generate().unwrap();
        let real = Ca::new(&params.self_signed(&real_key).unwrap().pem(), &real_key.serialize_pem()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let front = real.server_config("localhost").unwrap();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let front = front.clone();
                tokio::spawn(async move {
                    let Ok(tls) = tokio_rustls::TlsAcceptor::from(front).accept(tcp).await else { return };
                    let echo = service_fn(|request: Request<Incoming>| async move {
                        let auth = request.headers().get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
                        Ok::<_, std::convert::Infallible>(Response::new(format!("auth=[{auth}]")))
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tls), echo).await;
                });
            }
        });

        let (cert, key) = Ca::generate();
        let ca = Arc::new(Ca::new(&cert, &key).unwrap());
        let rule = Rule::fixed("localhost", "authorization", "Bearer real").unwrap();
        let inserter = Inserter::new(vec![rule], ca.clone(), client_trusting(&real.pem));
        let client = Client::new("c".into(), Box::new(Open), Arc::default());

        let refusing = client_trusting(&real.pem);
        assert_eq!(fetch(&inserter, client.clone(), refusing.clone(), port).await, None, "the first try fails");
        let passed = fetch(&inserter, client.clone(), refusing, port).await.expect("passed through");
        assert!(passed.contains("auth=[]"), "{passed}");

        let mut trusting = (*client_trusting(&ca.pem)).clone();
        trusting.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let trusting = Arc::new(trusting);
        let inserted = fetch(&inserter, client, trusting.clone(), port).await.expect("inserted");
        assert!(inserted.contains("auth=[Bearer real]"), "{inserted}");

        // Through an upstream, by name: port 1 would fail if the proxy connected directly.
        let upstream = Arc::new(crate::core::router::FixedUpstream(([127, 0, 0, 1], port).into(), Default::default()));
        let plugins = crate::core::router::Plugins { upstream: Some(upstream.clone()), ..Default::default() };
        let via = Client::new("c".into(), Box::new(Open), Arc::new(plugins));
        let inserted = fetch(&inserter, via, trusting, 1).await.expect("inserted through the upstream");
        assert!(inserted.contains("auth=[Bearer real]"), "{inserted}");
        assert_eq!(*upstream.1.lock().unwrap(), ["localhost:1"]);
    }

    /// A rule naming an upstream address sends the request there over plain HTTP,
    /// with the header inserted and the Host still the name the client used.
    #[tokio::test]
    async fn a_rule_with_an_upstream_goes_there_over_plain_http() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let echo = service_fn(|request: Request<Incoming>| async move {
                    let header = |name: &str| request.headers().get(name).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                    Ok::<_, std::convert::Infallible>(Response::new(format!("auth=[{}] host=[{}]", header("authorization"), header("host"))))
                });
                tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tcp), echo));
            }
        });
        let (cert, key) = Ca::generate();
        let ca = Arc::new(Ca::new(&cert, &key).unwrap());
        let mut rule = Rule::fixed("localhost", "authorization", "Bearer real").unwrap();
        rule.upstream = Some(address);
        let inserter = Inserter::new(vec![rule], ca.clone(), upstream_config().unwrap());
        let client = Client::new("c".into(), Box::new(Open), Arc::default());
        let seen = fetch(&inserter, client, client_trusting(&ca.pem), 443).await.expect("inserted");
        assert!(seen.contains("auth=[Bearer real] host=[localhost]"), "{seen}");
    }

    #[test]
    fn grease_is_left_out_of_the_fingerprint() {
        assert_eq!(without_grease([0x0a0a, 0x1301, 0xfafa, 0x1302, 0x0a1a].into_iter()), vec![0x1301, 0x1302, 0x0a1a]);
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
