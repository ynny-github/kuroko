//! The `claude-code` app (ADR 0008): requests to Anthropic carry the Claude Code
//! subscription login of the user running the proxy, and clients get only a dummy.

use super::App;
use crate::core::insert::{Rule, Secret};
use hyper::header::HeaderValue;
use serde::Deserialize;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The hosts whose `Authorization` carries the login.
const HOSTS: [&str; 2] = ["api.anthropic.com", "mcp-proxy.anthropic.com"];
/// What clients hold instead of the login's token.
const DUMMY: &str = "sk-ant-oat01-kuroko-dummy";
/// Claude Code refreshes a token only once it is this close to expiring.
const MARGIN_MS: u64 = 5 * 60 * 1000;
const CHECK_INTERVAL: Duration = Duration::from_secs(60);
const REFRESH_TIMEOUT: Duration = Duration::from_secs(120);

/// The app's settings. None yet: the login is the proxy user's.
#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {}

/// Requests to Anthropic carry the login; clients get a dummy and the login's scopes.
pub fn app(_: &Config) -> Result<App, String> {
    let login = login()?;
    let rules = HOSTS.iter().map(|host| Rule::looked_up(host, "Authorization", login.clone())).collect::<Result<_, _>>()?;
    Ok(App { rules, env: login.env() })
}

impl Secret for Login {
    fn value(&self) -> Option<HeaderValue> {
        self.header()
    }
}

#[derive(Deserialize)]
struct Stored {
    #[serde(rename = "claudeAiOauth")]
    oauth: Oauth,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct Oauth {
    access_token: String,
    /// Milliseconds since the epoch.
    expires_at: u64,
    #[serde(default)]
    scopes: Vec<String>,
    subscription_type: Option<String>,
    rate_limit_tier: Option<String>,
}

fn parse(json: &str) -> Result<Oauth, String> {
    serde_json::from_str::<Stored>(json).map(|s| s.oauth).map_err(|_| "no Claude Code subscription login found; run claude and /login as the proxy's user".to_string())
}

/// Where Claude Code keeps the login: the keychain on macOS, a file elsewhere.
// shortcut: assumes the default config directory; a CLAUDE_CONFIG_DIR login is stored under another name, read that if one is used
fn read() -> Result<Oauth, String> {
    let json = if cfg!(target_os = "macos") {
        let output = std::process::Command::new("/usr/bin/security")
            .args(["find-generic-password", "-s", "Claude Code-credentials", "-w"])
            .output()
            .map_err(|e| format!("security: {e}"))?;
        String::from_utf8_lossy(&output.stdout).into_owned()
    } else {
        let home = std::env::var("HOME").map_err(|_| "HOME is not set")?;
        std::fs::read_to_string(format!("{home}/.claude/.credentials.json")).unwrap_or_default()
    };
    parse(&json)
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

pub struct Login {
    current: Mutex<Oauth>,
}

static LOGIN: OnceLock<Result<Arc<Login>, String>> = OnceLock::new();

/// The proxy user's login, read once and then kept fresh in the background.
pub fn login() -> Result<Arc<Login>, String> {
    LOGIN
        .get_or_init(|| {
            let login = Arc::new(Login { current: Mutex::new(read()?) });
            tokio::spawn(keep_fresh(login.clone()));
            Ok(login)
        })
        .clone()
}

impl Login {
    /// The `Authorization` value, or None once the login has expired.
    pub fn header(&self) -> Option<HeaderValue> {
        let mut current = self.current.lock().unwrap();
        // Close to expiry Claude Code may have stored a new token: look again.
        if now_ms() + MARGIN_MS >= current.expires_at
            && let Ok(stored) = read()
        {
            *current = stored;
        }
        if now_ms() >= current.expires_at {
            return None;
        }
        let mut value = HeaderValue::from_str(&format!("Bearer {}", current.access_token)).ok()?;
        value.set_sensitive(true);
        Some(value)
    }

    /// What a client needs so its Claude Code sends the dummy and uses the login's
    /// features rather than limiting itself to inference.
    pub fn env(&self) -> Vec<(String, String)> {
        let current = self.current.lock().unwrap();
        let mut vars = vec![
            ("CLAUDE_CODE_OAUTH_TOKEN".to_string(), DUMMY.to_string()),
            ("CLAUDE_CODE_OAUTH_SCOPES".to_string(), current.scopes.join(" ")),
        ];
        let optional = [("CLAUDE_CODE_SUBSCRIPTION_TYPE", &current.subscription_type), ("CLAUDE_CODE_RATE_LIMIT_TIER", &current.rate_limit_tier)];
        vars.extend(optional.into_iter().filter_map(|(name, value)| Some((name.to_string(), value.clone()?))));
        vars
    }
}

/// Claude Code refreshes only when it uses the token; `claude mcp list` does that
/// without inference, so run it when the token is about to expire.
async fn keep_fresh(login: Arc<Login>) {
    loop {
        tokio::time::sleep(CHECK_INTERVAL).await;
        let expires_at = login.current.lock().unwrap().expires_at;
        if now_ms() + MARGIN_MS < expires_at {
            continue;
        }
        let mut claude = tokio::process::Command::new("claude");
        claude.args(["mcp", "list"]).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).kill_on_drop(true);
        let ran = tokio::time::timeout(REFRESH_TIMEOUT, async { claude.status().await }).await;
        let refreshed = tokio::task::spawn_blocking(read).await.ok().and_then(Result::ok).filter(|stored| stored.expires_at > expires_at);
        match (refreshed, ran) {
            (Some(stored), _) => *login.current.lock().unwrap() = stored,
            (None, Ok(Ok(_))) => eprintln!("kuroko: claude mcp list did not refresh the Claude Code login"),
            (None, Ok(Err(e))) => eprintln!("kuroko: could not run claude to refresh its login: {e}"),
            (None, Err(_)) => eprintln!("kuroko: claude mcp list timed out while refreshing its login"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STORED: &str = r#"{"claudeAiOauth":{"accessToken":"real","refreshToken":"r","expiresAt":4102444800000,
        "scopes":["user:inference","user:profile"],"subscriptionType":"max","rateLimitTier":"tier"}}"#;

    #[test]
    fn clients_get_the_dummy_and_the_logins_scopes() {
        let login = Login { current: Mutex::new(parse(STORED).unwrap()) };
        let env = login.env();
        assert!(env.iter().all(|(name, value)| kuroko_shared::env::check(name, value).is_ok()));
        assert!(env.iter().all(|(_, value)| !value.contains("real")), "the token never goes to the client");
        assert!(env.contains(&("CLAUDE_CODE_OAUTH_TOKEN".into(), DUMMY.into())));
        assert!(env.contains(&("CLAUDE_CODE_OAUTH_SCOPES".into(), "user:inference user:profile".into())));
        assert!(env.contains(&("CLAUDE_CODE_SUBSCRIPTION_TYPE".into(), "max".into())));
        assert_eq!(login.header().unwrap(), "Bearer real");
    }

    #[test]
    fn a_missing_login_is_reported() {
        assert!(parse("").is_err());
        assert!(parse(r#"{"other":{}}"#).is_err());
    }
}
