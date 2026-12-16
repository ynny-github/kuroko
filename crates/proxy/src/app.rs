//! The composition root (ADR 0011): the config file's shape, and the one place that
//! knows core and every feature, plugging the features into core's ports.

use crate::core::insert::Rule;
use crate::core::router::{Client, Plugins};
use crate::core::serve::Setup;
use crate::core::state::State;
use crate::features::{apps, dns, http, join, network, service, ssh, tun, upstream};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

/// The config file. Every client gets the same rules; rules per client are left
/// until they are needed.
#[derive(Deserialize, Default, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where `kuroko serve` accepts clients. Defaults to 127.0.0.1:7000.
    pub listen: Option<String>,
    #[serde(default)]
    pub log: service::logfile::Log,
    /// For clients whose DNS never reaches the proxy: read host names from traffic.
    #[serde(default)]
    pub sniff: bool,
    #[serde(default)]
    pub network: network::rules::Config,
    #[serde(default)]
    pub http: Vec<http::RuleConfig>,
    #[serde(default)]
    pub ssh_agent: Vec<ssh::KeyConfig>,
    /// Hosts reached through an upstream SOCKS5 proxy instead of directly.
    #[serde(default)]
    pub upstream: Vec<upstream::Config>,
    #[serde(rename = "claude-code")]
    pub claude_code: Option<apps::claude_code::Config>,
    pub github: Option<apps::github::Config>,
    pub executor: Option<apps::executor::Config>,
    /// Plain settings for tools no app covers, sent to clients as written. Never
    /// secrets: a dummy for a key belongs on its http rule.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// A TUN the host's routing fills, read as one client (ADR 0019).
    pub tun: Option<tun::Config>,
    /// Name resolution on a socket, answered as the TUN client (ADR 0019).
    pub dns: Option<dns::Config>,
}

impl std::str::FromStr for Config {
    type Err = String;
    fn from_str(text: &str) -> Result<Config, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }
}

/// What every client gets, with every secret loaded: one that cannot be read
/// stops the proxy here, at startup.
pub struct Rules {
    pub network: Arc<network::Network>,
    pub plugins: Arc<Plugins>,
    pub env: Vec<(String, String)>,
}

/// `ca` is needed only when there are rules that insert secrets.
pub fn rules(config: &Config, ca: Option<Arc<http::Ca>>) -> io::Result<Rules> {
    if config.dns.is_some() && config.tun.is_none() {
        return Err(io::Error::other("[dns] needs [tun]: its answers belong to the TUN's client"));
    }
    let mut found = Vec::new();
    if let Some(app) = &config.claude_code {
        found.push(apps::claude_code::app(app).map_err(io::Error::other)?);
    }
    if let Some(app) = &config.github {
        found.push(apps::github::app(app).map_err(io::Error::other)?);
    }
    if let Some(app) = &config.executor {
        found.push(apps::executor::app(app).map_err(io::Error::other)?);
    }
    let (mut inserted, mut secrets) = (Vec::<Rule>::new(), Vec::new());
    let mut env: Vec<(String, String)> = Vec::new();
    for http in &config.http {
        let (rule, secret) = http.rule().map_err(io::Error::other)?;
        inserted.push(rule);
        secrets.push(secret);
        env.extend(http.dummy().map_err(io::Error::other)?);
    }
    for app in found {
        inserted.extend(app.rules);
        env.extend(app.env);
    }
    for (name, value) in &config.env {
        // Catches a key pasted into the wrong place; a secret written by hand gets past it.
        if secrets.iter().any(|secret| !secret.is_empty() && value.contains(secret.as_str())) {
            return Err(io::Error::other(format!("env {name}: the value holds an http rule's secret")));
        }
        env.push((name.clone(), value.clone()));
    }
    for (i, (name, value)) in env.iter().enumerate() {
        kuroko_shared::env::check(name, value).map_err(io::Error::other)?;
        if env[..i].iter().any(|(other, _)| other == name) {
            return Err(io::Error::other(format!("{name} is set twice (apps, http dummies, [env])")));
        }
    }

    let hosts: Vec<String> = inserted.iter().map(|rule| rule.host.clone()).collect();
    let network = network::Network::new(config.network.clone(), config.sniff, &hosts).map_err(io::Error::other)?;
    let mut plugins = Plugins::default();
    plugins.endpoints.push(Arc::new(ssh::Agent::new(&config.ssh_agent).map_err(io::Error::other)?));
    plugins.endpoints.push(Arc::new(ssh::Connect));
    if !config.upstream.is_empty() {
        plugins.upstream = Some(Arc::new(upstream::Upstreams::new(&config.upstream).map_err(io::Error::other)?));
    }
    if !inserted.is_empty() {
        let ca = ca.ok_or_else(|| io::Error::other("http rules need the proxy's CA"))?;
        let upstream = http::upstream_config().map_err(io::Error::other)?;
        plugins.interceptors.push(Arc::new(http::Inserter::new(inserted, ca, upstream)));
    }
    Ok(Rules { network, plugins: Arc::new(plugins), env })
}

/// The long-running proxy, under the config's rules.
pub async fn serve(listener: TcpListener, state: State, config: Config) -> io::Result<()> {
    let me = state.proxy_identity()?;
    let acceptor = TlsAcceptor::from(Arc::new(join::tls::server_config(&me).map_err(io::Error::other)?));
    let (ca, ca_pem) = http::load_ca(&state)?;
    let rules = rules(&config, Some(ca))?;
    let network = rules.network;
    let mut inputs = Vec::new();
    if let Some(tun) = &config.tun {
        let client = Client::new(tun.client.clone(), network.for_client(), rules.plugins.clone());
        let device = tun::open(&tun.device)?;
        inputs.push(("tun", tokio::spawn(tun::carry(device, client.clone()))));
        if let Some(dns) = &config.dns {
            let socket = tokio::net::UdpSocket::bind(dns.listen).await.map_err(|e| io::Error::other(format!("{}: {e}", dns.listen)))?;
            inputs.push(("dns", tokio::spawn(dns::serve(socket, client, dns.clone()))));
        }
    }
    let setup = Setup {
        acceptor,
        id: me.id,
        ca_pem,
        env: rules.env,
        destinations: Box::new(move || network.for_client()),
        plugins: rules.plugins,
    };
    until_any_ends(crate::core::serve::serve(listener, state, setup), inputs).await
}

/// Serves until the listener fails or any input ends. An input that stops leaves
/// the proxy half-working, so its end is an error too, for the service manager to restart.
async fn until_any_ends(serving: impl Future<Output = io::Result<()>>, inputs: Vec<(&'static str, JoinHandle<io::Result<()>>)>) -> io::Result<()> {
    if inputs.is_empty() {
        return serving.await;
    }
    let ended = futures::future::select_all(inputs.into_iter().map(|(name, task)| Box::pin(async move { (name, task.await) })));
    tokio::select! {
        result = serving => result,
        ((name, result), _, _) = ended => Err(match result {
            Ok(Ok(())) => io::Error::other(format!("the {name} input ended")),
            Ok(Err(e)) => io::Error::other(format!("the {name} input failed: {e}")),
            Err(e) => io::Error::other(format!("the {name} input stopped: {e}")),
        }),
    }
}

/// One client's router under the config's rules, without a CA: for running a client
/// in the same process, as the examples do.
pub fn client(config: &Config, name: &str) -> io::Result<Arc<Client>> {
    let rules = rules(config, None)?;
    Ok(Client::new(name.to_string(), rules.network.for_client(), rules.plugins))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_config_file_has_one_set_of_rules() {
        assert!("typo = 1".parse::<Config>().is_err());
        assert!("[client.a]\nsniff = true".parse::<Config>().is_err(), "rules are no longer per client");
        for gone in ["dns.deny = [\"x\"]", "ssh = [\"x\"]", "[[allow_ip]]\ncidr = \"1.2.3.4\""] {
            assert!(gone.parse::<Config>().is_err(), "{gone:?} is replaced by [network]");
        }
        let c: Config = "listen = \"127.0.0.1:1\"\nsniff = true\n[network]\ndeny = [\"x\"]".parse().unwrap();
        assert_eq!(c.listen.as_deref(), Some("127.0.0.1:1"));
        assert!(c.sniff && !c.network.deny.is_empty());
        assert_eq!(c.log, service::logfile::Log { max_mb: 10, keep: 2 });
        let c: Config = "[log]\nkeep = 0".parse().unwrap();
        assert_eq!(c.log, service::logfile::Log { max_mb: 10, keep: 0 });
        assert!("[log]\nsize = 1".parse::<Config>().is_err());
        assert_eq!("[claude-code]".parse::<Config>().unwrap().claude_code, Some(Default::default()));
        assert!("[claude-code]\nauth = \"x\"".parse::<Config>().is_err());
        let c: Config = "[[upstream]]\nhosts = [\"*.internal.example\"]\nsocks5 = \"127.0.0.1:1080\"".parse().unwrap();
        assert_eq!(c.upstream[0].socks5, "127.0.0.1:1080".parse().unwrap());
        assert!("[[upstream]]\nhosts = [\"a.example\"]\nsocks5 = \"jump.example:1080\"".parse::<Config>().is_err(), "an IP and port");
    }

    #[test]
    fn tun_and_dns_sections_parse() {
        let c: Config = "[tun]\ndevice = \"kuroko0\"\nclient = \"tailnet\"\n[dns]\nlisten = \"100.64.0.1:53\"\npassthrough = [\"*.ts.net\"]".parse().unwrap();
        assert_eq!(c.tun.as_ref().unwrap().client, "tailnet");
        let dns = c.dns.unwrap();
        assert_eq!(dns.upstream, "100.100.100.100:53".parse().unwrap(), "the default upstream");
        assert!("[dns]\nlisten = \"100.64.0.1:53\"\nport = 53".parse::<Config>().is_err());
    }

    #[test]
    fn dns_needs_the_tun_client() {
        let config: Config = "[dns]\nlisten = \"127.0.0.1:0\"".parse().unwrap();
        let err = rules(&config, None).err().expect("refused");
        assert!(err.to_string().contains("[dns] needs [tun]"), "{err}");
    }

    /// An input that stops (the TUN gone, the DNS socket failed) must stop the proxy, so
    /// the service manager restarts it, rather than leave it running without that input.
    #[tokio::test]
    async fn the_proxy_ends_when_an_input_ends() {
        let input = tokio::spawn(async { Ok::<(), io::Error>(()) });
        let err = until_any_ends(std::future::pending(), vec![("tun", input)]).await.unwrap_err();
        assert!(err.to_string().contains("tun"), "{err}");
    }

    #[test]
    fn insertion_rules_need_a_ca_and_apps_must_not_share_variables() {
        let config: Config = "[[http]]\nhost = \"a.example\"\nheader = \"A\"\nvalue = \"{secret}\"\nsecret.command = [\"printf\", \"s\"]".parse().unwrap();
        assert!(rules(&config, None).is_err());
        let (cert, key) = http::Ca::generate();
        let ca = Arc::new(http::Ca::new(&cert, &key).unwrap());
        let made = rules(&config, Some(ca)).unwrap();
        assert_eq!(made.plugins.interceptors.len(), 1);
        assert_eq!(made.plugins.endpoints.len(), 2, "the ssh agent and named connections");
    }

    #[test]
    fn clients_get_http_dummies_and_plain_settings() {
        let http = "[[http]]\nhost = \"a.example\"\nheader = \"A\"\nvalue = \"{secret}\"\nsecret.command = [\"printf\", \"s3cret\"]\ndummy = \"A_KEY\"\ndummy_prefix = \"sk-\"\n";
        let (cert, key) = http::Ca::generate();
        let ca = Arc::new(http::Ca::new(&cert, &key).unwrap());
        let made = |text: &str| rules(&text.parse::<Config>().unwrap(), Some(ca.clone()));
        let env = made(&format!("{http}[env]\nA_URL = \"https://a.example/v1\"")).unwrap().env;
        assert_eq!(env, [("A_KEY".into(), "sk-kuroko-dummy".into()), ("A_URL".into(), "https://a.example/v1".into())]);
        assert!(made(&format!("{http}[env]\nA_KEY = \"x\"")).is_err(), "set twice");
        assert!(made(&format!("{http}[env]\nB = \"Bearer s3cret\"")).is_err(), "a secret must not reach clients");
        assert!(made("[env]\nPATH = \"/tmp\"").is_err(), "the shared check applies");
    }
}
