//! The `executor` app: the executor CLI and MCP clients use an Executor credential
//! that only the proxy holds: by default the sign-in of the user running the proxy
//! (whose grant can be limited to chosen apps, tools and an approval mode), or a
//! personal access token.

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
}

fn cloud() -> String {
    CLOUD.to_string()
}

/// Every host gets the credential as a bearer. A token is read once at startup; a
/// sign-in is read now and kept fresh in the background.
pub fn app(config: &Config) -> Result<App, String> {
    let name = config.host.strip_prefix("https://").filter(|rest| !rest.is_empty() && !rest.contains('/'));
    let Some(name) = name else {
        return Err(format!("executor host: {} is not an https:// origin such as {CLOUD}", config.host));
    };
    let hosts: Vec<String> = match &config.hosts {
        Some(hosts) if !hosts.is_empty() => hosts.clone(),
        Some(_) => return Err("executor hosts: the list is empty".to_string()),
        None if config.host == CLOUD => CLOUD_HOSTS.iter().map(|h| h.to_string()).collect(),
        None => return Err(format!("executor hosts: needed when host is not {CLOUD}")),
    };
    let rules = match &config.token {
        Some(source) => {
            let token = source.read().map_err(|e| format!("executor token: {e}"))?;
            hosts
                .iter()
                .map(|host| Rule::fixed(host, "Authorization", &format!("Bearer {token}")))
                .collect::<Result<_, _>>()?
        }
        None => {
            let login = Arc::new(Login {
                host: config.host.clone(),
                name: name.to_string(),
                current: Mutex::new(read(&config.host, name)?),
            });
            tokio::spawn(keep_fresh(login.clone()));
            hosts.iter().map(|host| Rule::looked_up(host, "Authorization", login.clone())).collect::<Result<_, _>>()?
        }
    };
    let env = vec![("EXECUTOR_ACCESS_TOKEN".to_string(), DUMMY.to_string()), ("EXECUTOR_HOST".to_string(), config.host.clone())];
    Ok(App { rules, env })
}

/// The proxy user's sign-in, as the CLI's Git credential helper hands it out.
pub struct Login {
    host: String,
    name: String,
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

/// The sign-in for `host`: the helper wants the organization in the Git path, so ask
/// `whoami` for it first. The helper renews the sign-in itself when it is due.
fn read(host: &str, name: &str) -> Result<Session, String> {
    let signed_out = |e: String| format!("{e}; run executor login --host {host} as the proxy's user, limiting the grant to what clients may use");
    let organization = organization(&executor(&["whoami", "--host", host], "").map_err(signed_out)?)?;
    let input = format!("protocol=https\nhost={name}\npath=git/{organization}/kuroko\n");
    session(&executor(&["apps", "credential", "get"], &input).map_err(signed_out)?)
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
        let (host, name) = (login.host.clone(), login.name.clone());
        match tokio::task::spawn_blocking(move || read(&host, &name)).await {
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
    fn the_token_is_optional_and_read_at_startup() {
        assert_eq!(toml::from_str::<Config>("").unwrap().token, None, "without a token the sign-in is used");
        assert!(toml::from_str::<Config>("org = \"x\"").is_err());
        assert!(app(&toml::from_str("token.command = [\"false\"]").unwrap()).is_err());
    }

    #[test]
    fn the_sign_in_comes_from_the_clis_credential_helper() {
        assert_eq!(organization(r#"{"host":"https://api.executor.sh","organization":"acme","access":"all"}"#).unwrap(), "acme");
        assert!(organization("Not signed in").is_err());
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
            host: CLOUD.into(),
            name: "api.executor.sh".into(),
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
