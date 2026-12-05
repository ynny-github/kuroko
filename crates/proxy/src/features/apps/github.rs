//! The `github` app: gh and git use the proxy user's GitHub login.

use super::App;
use crate::core::insert::Rule;
use crate::core::secret::SecretSource;
use serde::Deserialize;

/// What clients hold as GH_TOKEN, so gh acts as logged in and sends it for the proxy to replace.
const DUMMY: &str = "kuroko-dummy";

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where the token comes from; by default the proxy user's `gh` login.
    #[serde(default = "gh_token")]
    pub token: SecretSource,
}

fn gh_token() -> SecretSource {
    SecretSource::Command(vec!["gh".into(), "auth".into(), "token".into()])
}

/// The API and its upload and raw-file hosts take the token as a bearer, git over
/// HTTPS on github.com as Basic with GitHub's fixed user name. Read once at startup.
pub fn app(config: &Config) -> Result<App, String> {
    let token = config.token.read().map_err(|e| format!("github token: {e}"))?;
    let basic = data_encoding::BASE64.encode(format!("x-access-token:{token}").as_bytes());
    let mut rules = ["api.github.com", "uploads.github.com", "raw.githubusercontent.com"]
        .iter()
        .map(|host| Rule::fixed(host, "Authorization", &format!("Bearer {token}")))
        .collect::<Result<Vec<_>, _>>()?;
    rules.push(Rule::fixed("github.com", "Authorization", &format!("Basic {basic}"))?);
    Ok(App { rules, env: vec![("GH_TOKEN".to_string(), DUMMY.to_string())] })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn inserts_the_token_and_gives_clients_a_dummy() {
        let config: Config = toml::from_str("token.command = [\"printf\", \"gho_real\"]").unwrap();
        let app = app(&config).unwrap();
        assert_eq!(app.env, vec![("GH_TOKEN".to_string(), DUMMY.to_string())]);
        let header = |host: &str| app.rules.iter().find(|r| r.host == host).unwrap().value.value().unwrap();
        assert_eq!(header("api.github.com"), "Bearer gho_real");
        assert_eq!(header("raw.githubusercontent.com"), "Bearer gho_real");
        // "x-access-token:gho_real" in base64
        assert_eq!(header("github.com"), "Basic eC1hY2Nlc3MtdG9rZW46Z2hvX3JlYWw=");
        assert!(app.rules.iter().all(|r| r.host != "gist.github.com"));
        assert!(super::app(&toml::from_str("token.command = [\"false\"]").unwrap()).is_err());
        assert_eq!(toml::from_str::<Config>("").unwrap().token, gh_token());
        assert!(toml::from_str::<Config>("host = \"x\"").is_err());
    }
}
