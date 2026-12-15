//! The `executor` app: the executor CLI and MCP clients use an Executor credential
//! that only the proxy holds: by default the sign-in of the user running the proxy
//! (whose grant can be limited to chosen apps, tools and an approval mode), or a
//! personal access token. A self-hosted Executor may be reached over plain HTTP on
//! the proxy's side while clients keep the HTTPS origin the CLI requires.

use super::App;
use crate::core::insert::{Rule, Secret};
use crate::core::secret::SecretSource;
use hyper::header::HeaderValue;
use serde::Deserialize;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// What clients hold as EXECUTOR_ACCESS_TOKEN; the CLI sends it unchecked and the proxy replaces it.
const DUMMY: &str = "kuroko-dummy";
/// The hosted Executor's origin, and the hosts its CLI and MCP clients send the token to.
const CLOUD: &str = "https://api.executor.sh";
const CLOUD_HOSTS: [&str; 2] = ["mcp.executor.sh", "api.executor.sh"];
/// The CLI renews its sign-in only when it is this close to expiring, so ask it then.
const MARGIN: Duration = Duration::from_secs(60);
const CHECK_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// A personal access token. Without it, the proxy user's `executor login` is used.
    pub token: Option<SecretSource>,
    /// The Executor's origin, given to clients as EXECUTOR_HOST. An `https://` origin,
    /// as the CLI requires; by default the hosted Executor.
    #[serde(default = "cloud")]
    pub host: String,
    /// The hosts whose `Authorization` carries the credential. Defaults for the hosted
    /// Executor; a self-hosted one must name its API and MCP hosts.
    pub hosts: Option<Vec<String>>,
    /// Where the proxy reaches a self-hosted Executor over plain HTTP, such as
    /// `http://localhost:4400`: requests to `hosts` go there, and the proxy's user signs
    /// in to it. Without it, the proxy reaches `host` itself over HTTPS.
    pub upstream: Option<String>,
}

fn cloud() -> String {
    CLOUD.to_string()
}

/// Every host gets the credential as a bearer. A token is read once at startup; a
/// sign-in is read now and kept fresh in the background.
pub fn app(config: &Config) -> Result<App, String> {
    if !config.host.strip_prefix("https://").is_some_and(|rest| !rest.is_empty() && !rest.contains('/')) {
        return Err(format!("executor host: {} is not an https:// origin such as {CLOUD}", config.host));
    }
    let hosts: Vec<String> = match &config.hosts {
        Some(hosts) if !hosts.is_empty() => hosts.clone(),
        Some(_) => return Err("executor hosts: the list is empty".to_string()),
        None if config.host == CLOUD => CLOUD_HOSTS.iter().map(|h| h.to_string()).collect(),
        None => return Err(format!("executor hosts: needed when host is not {CLOUD}")),
    };
    let address = config.upstream.as_deref().map(plain_address).transpose()?;
    let origin = config.upstream.as_deref().unwrap_or(&config.host);
    let mut rules: Vec<Rule> = match &config.token {
        Some(source) => {
            let token = source.read().map_err(|e| format!("executor token: {e}"))?;
            hosts
                .iter()
                .map(|host| Rule::fixed(host, "Authorization", &format!("Bearer {token}")))
                .collect::<Result<_, _>>()?
        }
        None => {
            let login = Arc::new(Login {
                origin: origin.to_string(),
                current: Mutex::new(read(origin)?),
            });
            tokio::spawn(keep_fresh(login.clone()));
            hosts.iter().map(|host| Rule::looked_up(host, "Authorization", login.clone())).collect::<Result<_, _>>()?
        }
    };
    for rule in &mut rules {
        rule.upstream = address.clone();
    }
    let env = vec![("EXECUTOR_ACCESS_TOKEN".to_string(), DUMMY.to_string()), ("EXECUTOR_HOST".to_string(), config.host.clone())];
    Ok(App { rules, env })
}

/// The `host:port` of an `http://` origin with no path; the CLI's own rule for such
/// an origin is loopback only, so a port is always written.
fn plain_address(upstream: &str) -> Result<String, String> {
    let fail = || format!("executor upstream: {upstream} is not an http:// origin with a port, such as http://localhost:4400");
    let address = upstream.strip_prefix("http://").filter(|rest| !rest.contains('/')).ok_or_else(fail)?;
    let (_, port) = address.rsplit_once(':').ok_or_else(fail)?;
    port.parse::<u16>().map_err(|_| fail())?;
    Ok(address.to_string())
}

/// The proxy user's sign-in, as the CLI's Git credential helper hands it out.
pub struct Login {
    /// The origin the sign-in is to: `upstream`, or else `host`.
    origin: String,
    current: Mutex<Session>,
}

#[derive(Clone, Debug, PartialEq)]
struct Session {
    token: String,
    /// Seconds since the epoch.
    expires_at: u64,
}

impl Secret for Login {
    fn value(&self) -> Option<HeaderValue> {
        let current = self.current.lock().unwrap();
        if now() >= current.expires_at {
            return None;
        }
        let mut value = HeaderValue::from_str(&format!("Bearer {}", current.token)).ok()?;
        value.set_sensitive(true);
        Some(value)
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Runs `executor` as the proxy's user; stdout, or stderr as the error.
fn executor(args: &[&str], stdin: &str) -> Result<String, String> {
    let mut child = Command::new("executor")
        .args(args)
        .env("EXECUTOR_NO_UPDATE_CHECK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("executor: {e}"))?;
    child.stdin.take().unwrap().write_all(stdin.as_bytes()).map_err(|e| format!("executor: {e}"))?;
    let output = child.wait_with_output().map_err(|e| format!("executor: {e}"))?;
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() || output.stdout.is_empty() {
        return Err(format!("executor {}: {}", args.join(" "), if stderr.is_empty() { "no output".to_string() } else { stderr }));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The sign-in to `origin`: the helper wants the organization in the Git path, so ask
/// `whoami` for it first. The helper renews the sign-in itself when it is due.
fn read(origin: &str) -> Result<Session, String> {
    let signed_out = |e: String| format!("{e}; run executor login --host {origin} as the proxy's user, limiting the grant to what clients may use");
    let organization = organization(&executor(&["whoami", "--host", origin], "").map_err(signed_out)?)?;
    session(&executor(&["apps", "credential", "get"], &helper_input(origin, &organization)).map_err(signed_out)?)
}

/// What Git would tell the helper about a remote at `origin`.
fn helper_input(origin: &str, organization: &str) -> String {
    let (protocol, host) = origin.split_once("://").unwrap_or(("https", origin));
    format!("protocol={protocol}\nhost={host}\npath=git/{organization}/kuroko\n")
}

fn organization(whoami: &str) -> Result<String, String> {
    #[derive(Deserialize)]
    struct Whoami {
        organization: String,
    }
    serde_json::from_str::<Whoami>(whoami)
        .map(|w| w.organization)
        .map_err(|_| "executor whoami: no organization in its output".to_string())
}

/// The helper's `password_expiry_utc` is already MARGIN before the real expiry.
fn session(credential: &str) -> Result<Session, String> {
    let field = |name: &str| credential.lines().find_map(|line| line.strip_prefix(name)).map(str::to_string);
    let token = field("password=")
        .filter(|t| !t.is_empty())
        .ok_or("executor apps credential get: no password in its output")?;
    let expiry = field("password_expiry_utc=")
        .and_then(|e| e.parse::<u64>().ok())
        .ok_or("executor apps credential get: no expiry in its output")?;
    Ok(Session {
        token,
        expires_at: expiry + MARGIN.as_secs(),
    })
}

async fn keep_fresh(login: Arc<Login>) {
    loop {
        tokio::time::sleep(CHECK_INTERVAL).await;
        if now() + MARGIN.as_secs() < login.current.lock().unwrap().expires_at {
            continue;
        }
        let origin = login.origin.clone();
        match tokio::task::spawn_blocking(move || read(&origin)).await {
            Ok(Ok(session)) => *login.current.lock().unwrap() = session,
            Ok(Err(e)) => eprintln!("kuroko: could not renew the executor sign-in: {e}"),
            Err(e) => eprintln!("kuroko: could not renew the executor sign-in: {e}"),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn made(toml: &str) -> Result<App, String> {
        app(&toml::from_str(&format!("token.command = [\"printf\", \"pat_real\"]\n{toml}")).unwrap())
    }

    #[test]
    fn the_hosted_executor_needs_only_the_token() {
        let app = made("").unwrap();
        assert_eq!(
            app.env,
            vec![("EXECUTOR_ACCESS_TOKEN".to_string(), DUMMY.to_string()), ("EXECUTOR_HOST".to_string(), CLOUD.to_string())]
        );
        let hosts: Vec<&str> = app.rules.iter().map(|r| r.host.as_str()).collect();
        assert_eq!(hosts, CLOUD_HOSTS);
        assert!(app.rules.iter().all(|r| r.header == "authorization" && r.value.value().unwrap() == "Bearer pat_real"));
    }

    #[test]
    fn a_self_hosted_executor_names_its_hosts() {
        let app = made("host = \"https://executor.example.com\"\nhosts = [\"executor.example.com\", \"mcp.executor.example.com\"]").unwrap();
        assert!(app.env.contains(&("EXECUTOR_HOST".to_string(), "https://executor.example.com".to_string())));
        assert_eq!(app.rules.len(), 2);
        assert_eq!(app.rules[1].host, "mcp.executor.example.com");
        assert!(made("host = \"https://executor.example.com\"").is_err(), "hosts is needed");
        assert!(made("hosts = []").is_err(), "an empty list inserts nothing");
    }

    #[test]
    fn the_host_is_an_https_origin() {
        assert!(made("host = \"http://executor.example.com\"\nhosts = [\"executor.example.com\"]").is_err());
        assert!(made("host = \"https://executor.example.com/\"\nhosts = [\"executor.example.com\"]").is_err());
        assert!(made("host = \"https://\"\nhosts = [\"executor.example.com\"]").is_err());
    }

    #[test]
    fn a_plain_upstream_is_where_the_requests_go() {
        let self_hosted = "host = \"https://executor.local\"\nhosts = [\"executor.local\"]\n";
        let app = made(&format!("{self_hosted}upstream = \"http://localhost:4400\"")).unwrap();
        assert_eq!(app.rules[0].upstream.as_deref(), Some("localhost:4400"));
        assert!(
            app.env.contains(&("EXECUTOR_HOST".to_string(), "https://executor.local".to_string())),
            "clients still see host"
        );
        assert_eq!(made(self_hosted).unwrap().rules[0].upstream, None);
        for bad in ["https://localhost:4400", "http://localhost", "http://localhost:4400/", "http://localhost:x"] {
            assert!(made(&format!("{self_hosted}upstream = \"{bad}\"")).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_token_is_optional_and_read_at_startup() {
        assert_eq!(toml::from_str::<Config>("").unwrap().token, None, "without a token the sign-in is used");
        assert!(toml::from_str::<Config>("org = \"x\"").is_err());
        assert!(app(&toml::from_str("token.command = [\"false\"]").unwrap()).is_err());
    }

    #[test]
    fn the_sign_in_comes_from_the_clis_credential_helper() {
        assert_eq!(organization(r#"{"host":"https://api.executor.sh","organization":"acme","access":"all"}"#).unwrap(), "acme");
        assert!(organization("Not signed in").is_err());
        assert_eq!(helper_input(CLOUD, "acme"), "protocol=https\nhost=api.executor.sh\npath=git/acme/kuroko\n");
        assert_eq!(helper_input("http://localhost:4400", "acme"), "protocol=http\nhost=localhost:4400\npath=git/acme/kuroko\n");
        let read = session("username=executor\npassword=tok_real\npassword_expiry_utc=1700000000\n\n").unwrap();
        assert_eq!(
            read,
            Session {
                token: "tok_real".into(),
                expires_at: 1700000060
            }
        );
        assert!(session("").is_err(), "the helper prints nothing when not signed in");
        assert!(session("username=executor\npassword=tok\n").is_err());
    }

    #[test]
    fn an_expired_sign_in_is_not_inserted() {
        let login = Login {
            origin: CLOUD.into(),
            current: Mutex::new(Session {
                token: "tok_real".into(),
                expires_at: now() + 3600,
            }),
        };
        let value = login.value().unwrap();
        assert_eq!(value, "Bearer tok_real");
        assert!(value.is_sensitive());
        login.current.lock().unwrap().expires_at = now();
        assert!(login.value().is_none());
    }
}
