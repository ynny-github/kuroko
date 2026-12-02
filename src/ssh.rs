//! Terminates a client's SSH connection and re-opens it upstream with keys from the
//! router's ssh-agent, so the client environment never holds a credential.

use crate::policy::KeySource;
use russh::keys::agent::client::AgentClient;
use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate, check_known_hosts, decode_secret_key};
use russh::server::{Auth, ChannelOpenHandle, Session};
use russh::{Channel, ChannelId, ChannelMsg, Pty, client, server};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

const LOGIN_TIMEOUT: Duration = Duration::from_secs(10);

/// The key the router shows to clients in place of the real server's. Without a
/// configured one it is fresh per run, so clients see it change on every restart.
pub fn host_key(source: Option<&KeySource>) -> Result<PrivateKey, String> {
    match source {
        None => Ok(PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("ed25519 key generation")),
        Some(source) => match load_key(source)? {
            Some(key) => Ok((*key).clone()),
            // An agent only signs logins; a server needs the key itself.
            None => Err("ssh_host_key must be a file or a command, not \"agent\"".into()),
        },
    }
}

/// Reads the login key for one rule. None means the ssh-agent signs instead.
pub fn load_key(source: &KeySource) -> Result<Option<Arc<PrivateKey>>, String> {
    let text = match source {
        KeySource::Agent => return Ok(None),
        KeySource::File(path) => std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?,
        KeySource::Command(argv) => {
            let (program, args) = argv.split_first().ok_or("ssh key command is empty")?;
            let output = std::process::Command::new(program)
                .args(args)
                .output()
                .map_err(|e| format!("{program}: {e}"))?;
            if !output.status.success() {
                return Err(format!("{program}: {}", String::from_utf8_lossy(&output.stderr).trim()));
            }
            String::from_utf8(output.stdout).map_err(|_| format!("{program}: output is not text"))?
        }
    };
    // No passphrase support: an encrypted key fails here, at startup.
    let key = decode_secret_key(&text, None).map_err(|e| format!("ssh key: {e}"))?;
    Ok(Some(Arc::new(key)))
}

struct Upstream {
    host: String,
    port: u16,
}

impl client::Handler for Upstream {
    type Error = russh::Error;

    /// The client can no longer check the real server's key, so the router must:
    /// only keys recorded in the router user's known_hosts are accepted.
    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                check_known_hosts(&self.host, self.port, key).unwrap_or(false)
            }
            PublicKeyOrCertificate::Certificate(_) => false,
        })
    }
}

async fn login(
    addrs: &[SocketAddr],
    host: &str,
    port: u16,
    user: &str,
    key: Option<Arc<PrivateKey>>,
) -> Result<client::Handle<Upstream>, String> {
    let handler = Upstream { host: host.to_string(), port };
    let mut upstream = client::connect(Arc::new(client::Config::default()), addrs, handler)
        .await
        .map_err(|e| format!("upstream ssh: {e}"))?;
    let rsa_hash = upstream.best_supported_rsa_hash().await.ok().flatten().flatten();
    if let Some(key) = key {
        let key = PrivateKeyWithHashAlg::new(key, rsa_hash);
        return match upstream.authenticate_publickey(user, key).await {
            Ok(result) if result.success() => Ok(upstream),
            _ => Err("upstream ssh: the configured key was not accepted".into()),
        };
    }
    let mut agent = AgentClient::connect_env().await.map_err(|e| format!("ssh-agent: {e}"))?;
    let identities = agent.request_identities().await.map_err(|e| format!("ssh-agent: {e}"))?;
    for identity in identities {
        let key = identity.public_key().into_owned();
        let hash = if key.algorithm().is_rsa() { rsa_hash } else { None };
        if let Ok(result) = upstream.authenticate_publickey_with(user, key, hash, &mut agent).await
            && result.success()
        {
            return Ok(upstream);
        }
    }
    Err("upstream ssh: no key in ssh-agent was accepted".into())
}

struct Client<F> {
    addrs: Vec<SocketAddr>,
    host: String,
    port: u16,
    key: Option<Arc<PrivateKey>>,
    upstream: Option<client::Handle<Upstream>>,
    report: F,
}

impl<F: Fn(&str, &str) + Send> Client<F> {
    /// Whatever the client offers is accepted: it is identified by the packet channel
    /// it arrived on, and the credential that matters is the router's own.
    async fn authenticate(&mut self, user: &str) -> Result<Auth, russh::Error> {
        let attempt = login(&self.addrs, &self.host, self.port, user, self.key.clone());
        let result = match tokio::time::timeout(LOGIN_TIMEOUT, attempt).await {
            Ok(result) => result,
            Err(_) => Err("upstream ssh: login timed out".into()),
        };
        match result {
            Ok(upstream) => {
                self.upstream = Some(upstream);
                (self.report)("allow", "");
                Ok(Auth::Accept)
            }
            Err(reason) => {
                (self.report)("error", &reason);
                Ok(Auth::reject())
            }
        }
    }
}

impl<F: Fn(&str, &str) + Send> server::Handler for Client<F> {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        self.authenticate(user).await
    }

    async fn auth_publickey(&mut self, user: &str, _: server::VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        self.authenticate(user).await
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        // Dropping `reply` rejects the channel. Other channel types (port forwarding,
        // X11) are never relayed: the trait's defaults reject them.
        if let Some(upstream) = &self.upstream
            && let Ok(upstream_channel) = upstream.channel_open_session().await
        {
            reply.accept().await;
            tokio::spawn(relay(channel, upstream_channel));
        }
        Ok(())
    }

    // The requests themselves reach `relay` as channel messages; these only send the
    // reply the client is waiting for.
    async fn exec_request(&mut self, channel: ChannelId, _: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn subsystem_request(&mut self, channel: ChannelId, _: &str, session: &mut Session) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn env_request(&mut self, channel: ChannelId, _: &str, _: &str, session: &mut Session) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }
}

/// Copies one session channel in both directions until either side closes it.
async fn relay(mut client: Channel<server::Msg>, mut upstream: Channel<client::Msg>) {
    loop {
        let sent = tokio::select! {
            msg = client.wait() => match msg {
                Some(ChannelMsg::Data { data }) => upstream.data_bytes(data).await,
                Some(ChannelMsg::Eof) => upstream.eof().await,
                Some(ChannelMsg::Exec { command, .. }) => upstream.exec(false, command).await,
                Some(ChannelMsg::RequestShell { .. }) => upstream.request_shell(false).await,
                Some(ChannelMsg::RequestSubsystem { name, .. }) => upstream.request_subsystem(false, name).await,
                Some(ChannelMsg::SetEnv { variable_name, variable_value, .. }) => {
                    upstream.set_env(false, variable_name, variable_value).await
                }
                Some(ChannelMsg::RequestPty { term, col_width, row_height, pix_width, pix_height, terminal_modes, .. }) => {
                    upstream.request_pty(false, &term, col_width, row_height, pix_width, pix_height, &terminal_modes).await
                }
                Some(ChannelMsg::WindowChange { col_width, row_height, pix_width, pix_height }) => {
                    upstream.window_change(col_width, row_height, pix_width, pix_height).await
                }
                Some(ChannelMsg::Close) | None => break,
                Some(_) => Ok(()), // agent forwarding, X11 and signals are not relayed
            },
            msg = upstream.wait() => match msg {
                Some(ChannelMsg::Data { data }) => client.data_bytes(data).await,
                Some(ChannelMsg::ExtendedData { data, ext }) => client.extended_data_bytes(ext, data).await,
                Some(ChannelMsg::Eof) => client.eof().await,
                Some(ChannelMsg::ExitStatus { exit_status }) => client.exit_status(exit_status).await,
                Some(ChannelMsg::Close) | None => break,
                Some(_) => Ok(()),
            },
        };
        if sent.is_err() {
            break;
        }
    }
    let _ = upstream.close().await;
    let _ = client.close().await;
}

/// Serves one client SSH connection, logging in to the first of `addrs` that answers,
/// as the user the client names.
/// `key` is the login key, or None to use the ssh-agent.
/// `report(action, reason)` is called once with the outcome of that login.
pub async fn proxy<S, F>(
    stream: S,
    host_key: PrivateKey,
    key: Option<Arc<PrivateKey>>,
    addrs: Vec<SocketAddr>,
    host: String,
    port: u16,
    report: F,
)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(&str, &str) + Send + 'static,
{
    let config = Arc::new(server::Config { keys: vec![host_key], ..Default::default() });
    let handler = Client { addrs, host, port, key, upstream: None, report };
    if let Ok(session) = server::run_stream(config, stream, handler).await {
        let _ = session.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::LineEnding;

    fn key_file(name: &str) -> (std::path::PathBuf, PrivateKey) {
        let key = host_key(None).unwrap();
        let path = std::env::temp_dir().join(format!("kuroko-test-{}-{name}", std::process::id()));
        std::fs::write(&path, key.to_openssh(LineEnding::LF).unwrap().as_bytes()).unwrap();
        (path, key)
    }

    #[test]
    fn host_key_comes_from_its_source() {
        let (path, key) = key_file("host");
        let loaded = host_key(Some(&KeySource::File(path.clone()))).unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
        std::fs::remove_file(path).unwrap();
        assert!(host_key(Some(&KeySource::Agent)).is_err());
        assert_ne!(host_key(None).unwrap().public_key(), host_key(None).unwrap().public_key());
    }

    #[test]
    fn agent_source_loads_nothing() {
        assert!(load_key(&KeySource::Agent).unwrap().is_none());
    }

    #[test]
    fn file_source_loads_the_key() {
        let (path, key) = key_file("file");
        let loaded = load_key(&KeySource::File(path.clone())).unwrap().unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn command_source_loads_the_key_from_stdout() {
        let (path, key) = key_file("command");
        let source = KeySource::Command(vec!["cat".into(), path.to_string_lossy().into_owned()]);
        assert_eq!(load_key(&source).unwrap().unwrap().public_key(), key.public_key());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn bad_sources_are_errors() {
        assert!(load_key(&KeySource::File("/nonexistent/kuroko-key".into())).is_err());
        assert!(load_key(&KeySource::Command(vec![])).is_err());
        assert!(load_key(&KeySource::Command(vec!["kuroko-no-such-program".into()])).is_err());
        let (path, _) = key_file("garbage");
        std::fs::write(&path, "not a key").unwrap();
        assert!(load_key(&KeySource::File(path.clone())).is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn failing_command_is_an_error() {
        assert!(load_key(&KeySource::Command(vec!["false".into()])).is_err());
    }
}
