//! The proxy's ssh-agent for a client (ADR 0009): it lists the client's keys and
//! signs SSH logins with them, but only inside a session the client's ssh has bound
//! to a host key of one of the key's hosts. Nothing else of the agent protocol is served.

use crate::policy::SshKey;
use russh::keys::signature::{Signer, Verifier};
use russh::keys::ssh_encoding::Encode;
use russh::keys::ssh_key::private::KeypairData;
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey, PublicKeyOrCertificate, decode_secret_key};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Where a client reaches its agent: the far end of its TUN, which only it can route to.
pub const ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 209, 0, 2)), 6022);

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;
const RSA_SHA2_256: u32 = 2;
const RSA_SHA2_512: u32 = 4;
/// What starts the data of an SSH public-key login (RFC 4252), after the session id.
const USERAUTH_REQUEST: u8 = 50;
const FRAME_LIMIT: usize = 256 * 1024;

pub struct Key {
    private: PrivateKey,
    blob: Vec<u8>,
    hosts: Vec<String>,
}

/// Loads every key at startup: one that cannot be read stops the proxy.
pub fn load(rules: &[SshKey]) -> Result<Vec<Key>, String> {
    rules
        .iter()
        .map(|rule| {
            let text = rule.key.read().map_err(|e| format!("ssh_agent key: {e}"))?;
            let private = decode_secret_key(&text, None).map_err(|e| format!("ssh_agent key: {e}"))?;
            if rule.hosts.is_empty() {
                return Err("ssh_agent key: hosts is empty".to_string());
            }
            let blob = private.public_key().key_data().encode_vec().map_err(|e| e.to_string())?;
            Ok(Key { private, blob, hosts: rule.hosts.clone() })
        })
        .collect()
}

/// The host keys known for a name.
pub type KnownHosts = dyn Fn(&str) -> Vec<PublicKey> + Send + Sync;

/// Where `pin_host_keys` keeps what it learned; set once the proxy starts.
static PINNED: OnceLock<PathBuf> = OnceLock::new();

/// The keys the proxy recorded for a name, and any in its user's known_hosts.
// shortcut: port 22 only; give hosts a port when a server listens elsewhere
pub fn known_hosts(name: &str) -> Vec<PublicKey> {
    let mut keys = russh::keys::known_hosts::known_host_keys(name, 22).unwrap_or_default();
    if let Some(file) = PINNED.get() {
        keys.extend(russh::keys::known_hosts::known_host_keys_path(name, 22, file).unwrap_or_default());
    }
    keys.into_iter().map(|(_, key)| key).collect()
}

/// The host key types an ssh may settle on; each is learned separately.
const HOST_KEY_TYPES: [(Algorithm, &str); 3] = [
    (Algorithm::Ed25519, "ssh-ed25519"),
    (Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 }, "ecdsa-sha2-nistp256"),
    (Algorithm::Rsa { hash: Some(HashAlg::Sha512) }, "ssh-rsa"),
];

/// Learns, once, the host keys of each name with none recorded in `file`: the
/// first key a host shows is trusted and kept, as a first `ssh` to it would be.
/// A key that later differs is not in the file, so it is refused until the line is removed.
pub async fn pin_host_keys(file: PathBuf, hosts: Vec<String>) {
    let _ = PINNED.set(file.clone());
    for host in hosts {
        let recorded = russh::keys::known_hosts::known_host_keys_path(&host, 22, &file).unwrap_or_default();
        for (algorithm, name) in HOST_KEY_TYPES {
            if recorded.iter().any(|(_, key)| key.algorithm().as_str() == name) {
                continue;
            }
            match fetch_host_key(&host, algorithm).await.and_then(|key| key.to_openssh().map_err(|e| e.to_string())) {
                Ok(line) => {
                    let appended = std::fs::OpenOptions::new().create(true).append(true).open(&file).and_then(|mut f| {
                        use std::io::Write;
                        writeln!(f, "{host} {line}")
                    });
                    match appended {
                        Ok(()) => eprintln!("kuroko: recorded the {name} host key of {host}"),
                        Err(e) => eprintln!("kuroko: {}: {e}", file.display()),
                    }
                }
                // A server need not have every key type.
                Err(e) => eprintln!("kuroko: no {name} host key from {host}: {e}"),
            }
        }
    }
}

/// Connects far enough to see the host key of the given type, then hangs up.
async fn fetch_host_key(host: &str, algorithm: Algorithm) -> Result<PublicKey, String> {
    struct Catch(Arc<Mutex<Option<PublicKey>>>);
    impl russh::client::Handler for Catch {
        type Error = russh::Error;
        async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
            if let PublicKeyOrCertificate::PublicKey { key, .. } = key {
                *self.0.lock().unwrap() = Some(key.clone());
            }
            Ok(false)
        }
    }
    let caught = Arc::new(Mutex::new(None));
    let config = russh::client::Config {
        preferred: russh::Preferred { key: vec![algorithm].into(), ..Default::default() },
        ..Default::default()
    };
    let connect = russh::client::connect(Arc::new(config), (host, 22), Catch(caught.clone()));
    let result = tokio::time::timeout(Duration::from_secs(10), connect).await;
    let key = caught.lock().unwrap().take();
    match (key, result) {
        (Some(key), _) => Ok(key),
        (None, Err(_)) => Err("timed out".into()),
        (None, Ok(Err(e))) => Err(e.to_string()),
        (None, Ok(Ok(_))) => Err("no host key".into()),
    }
}

/// The session the client's ssh has proven it is in, and the host it is with.
struct Bound {
    session_id: Vec<u8>,
    host: Option<String>,
}

/// Answers one client connection until it closes. `report(action, reason)` logs.
pub async fn serve<S>(mut stream: S, keys: &[Key], known: &KnownHosts, report: impl Fn(&str, &str))
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut bound: Option<Bound> = None;
    loop {
        let Ok(len) = stream.read_u32().await else { return };
        if len as usize > FRAME_LIMIT || len == 0 {
            return report("deny", "agent message too long");
        }
        let mut body = vec![0; len as usize];
        if stream.read_exact(&mut body).await.is_err() {
            return;
        }
        let reply = match body[0] {
            REQUEST_IDENTITIES => identities(keys),
            EXTENSION => match session_bind(&body[1..], keys, known) {
                Ok(b) => {
                    report("allow", &format!("session with {}", b.host.as_deref().unwrap_or("a host no key may log in to")));
                    bound = Some(b);
                    vec![SUCCESS]
                }
                Err(reason) => {
                    report("deny", reason);
                    vec![FAILURE]
                }
            },
            SIGN_REQUEST => match sign(&body[1..], keys, bound.as_ref()) {
                Ok(reply) => {
                    report("sign", &format!("login to {}", bound.as_ref().and_then(|b| b.host.as_deref()).unwrap_or("?")));
                    reply
                }
                Err(reason) => {
                    report("deny", reason);
                    vec![FAILURE]
                }
            },
            // Adding, removing and locking keys are not the client's to do.
            _ => vec![FAILURE],
        };
        let sent = async {
            stream.write_u32(reply.len() as u32).await?;
            stream.write_all(&reply).await?;
            stream.flush().await
        };
        if sent.await.is_err() {
            return;
        }
    }
}

fn identities(keys: &[Key]) -> Vec<u8> {
    let mut reply = vec![IDENTITIES_ANSWER];
    reply.extend((keys.len() as u32).to_be_bytes());
    for key in keys {
        put_string(&mut reply, &key.blob);
        put_string(&mut reply, format!("kuroko: {}", key.hosts.join(", ")).as_bytes());
    }
    reply
}

/// Checks `session-bind@openssh.com`: the host key signed the session id, and is
/// a known key of one of the keys' hosts.
fn session_bind(mut data: &[u8], keys: &[Key], known: &KnownHosts) -> Result<Bound, &'static str> {
    let name = take_string(&mut data).ok_or("bad extension")?;
    if name != b"session-bind@openssh.com" {
        return Err("unsupported extension");
    }
    let (host_key, session_id, signature) = (take_string(&mut data), take_string(&mut data), take_string(&mut data));
    let (Some(host_key), Some(session_id), Some(signature), Some(&forwarding)) = (host_key, session_id, signature, data.first()) else {
        return Err("bad session-bind");
    };
    if forwarding != 0 {
        return Err("refused to sign through a forwarded agent");
    }
    let host_key = PublicKey::from_bytes(host_key).map_err(|_| "bad host key in session-bind")?;
    let signature = russh::keys::ssh_key::Signature::try_from(signature).map_err(|_| "bad signature in session-bind")?;
    Verifier::verify(host_key.key_data(), session_id, &signature).map_err(|_| "the host key did not sign this session")?;
    let host = keys
        .iter()
        .flat_map(|key| key.hosts.iter())
        .find(|name| known(name).iter().any(|k| k.key_data() == host_key.key_data()))
        .cloned();
    Ok(Bound { session_id: session_id.to_vec(), host })
}

fn sign(mut data: &[u8], keys: &[Key], bound: Option<&Bound>) -> Result<Vec<u8>, &'static str> {
    let blob = take_string(&mut data).ok_or("bad sign request")?;
    let message = take_string(&mut data).ok_or("bad sign request")?;
    let flags = data.get(..4).map_or(0, |f| u32::from_be_bytes([f[0], f[1], f[2], f[3]]));
    let key = keys.iter().find(|key| key.blob == blob).ok_or("no such key")?;
    let bound = bound.ok_or("no session-bind: this ssh cannot say which host it logs in to")?;
    let host = bound.host.as_ref().ok_or("the session is with a host no key may log in to")?;
    if !key.hosts.contains(host) {
        return Err("this key may not log in to that host");
    }
    // Only a login inside the bound session: a signature over anything else could be used elsewhere.
    let mut rest = message;
    let in_session = take_string(&mut rest).is_some_and(|id| id == bound.session_id.as_slice());
    if !in_session || rest.first() != Some(&USERAUTH_REQUEST) {
        return Err("not a login in the bound session");
    }
    let signed = match key.private.key_data() {
        KeypairData::Rsa(rsa) => {
            let hash = if flags & RSA_SHA2_512 != 0 {
                Some(HashAlg::Sha512)
            } else if flags & RSA_SHA2_256 != 0 {
                Some(HashAlg::Sha256)
            } else {
                None
            };
            Signer::try_sign(&(rsa, hash), message)
        }
        _ => Signer::try_sign(&key.private, message),
    };
    let signature: russh::keys::ssh_key::Signature = signed.map_err(|_| "signing failed")?;
    let mut reply = vec![SIGN_RESPONSE];
    put_string(&mut reply, &signature.encode_vec().map_err(|_| "signing failed")?);
    Ok(reply)
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u32).to_be_bytes());
    out.extend(bytes);
}

fn take_string<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let bytes = data.get(4..4 + len)?;
    *data = &data[4 + len..];
    Some(bytes)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::policy::SecretSource;

    fn keygen(dir: &std::path::Path, name: &str) -> PrivateKey {
        let path = dir.join(name);
        let made = std::process::Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&path).status().unwrap();
        assert!(made.success());
        decode_secret_key(&std::fs::read_to_string(path).unwrap(), None).unwrap()
    }

    fn string(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, bytes);
        out
    }

    fn bind(host: &PrivateKey, session_id: &[u8], forwarding: u8) -> Vec<u8> {
        let signature: russh::keys::ssh_key::Signature = Signer::try_sign(host, session_id).unwrap();
        let mut msg = vec![EXTENSION];
        msg.extend(string(b"session-bind@openssh.com"));
        msg.extend(string(&host.public_key().key_data().encode_vec().unwrap()));
        msg.extend(string(session_id));
        msg.extend(string(&signature.encode_vec().unwrap()));
        msg.push(forwarding);
        msg
    }

    fn sign_request(blob: &[u8], session_id: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut login = string(session_id);
        login.push(USERAUTH_REQUEST);
        login.extend(string(b"git"));
        let mut msg = vec![SIGN_REQUEST];
        msg.extend(string(blob));
        msg.extend(string(&login));
        msg.extend(0u32.to_be_bytes());
        (msg, login)
    }

    #[tokio::test]
    async fn signs_only_logins_in_a_session_bound_to_an_allowed_host() {
        let dir = std::env::temp_dir().join(format!("kuroko-sshagent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (github, other_host) = (keygen(&dir, "github"), keygen(&dir, "other"));
        keygen(&dir, "user");
        let rule = SshKey { key: SecretSource::File(dir.join("user")), hosts: vec!["github.com".into()] };
        let keys = load(&[rule]).unwrap();
        let user_public = keys[0].private.public_key().clone();
        let github_public = github.public_key().clone();
        let known = move |name: &str| if name == "github.com" { vec![github_public.clone()] } else { vec![] };

        let (mut client, server) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move { serve(server, &keys, &known, |_, _| {}).await });
        let mut ask = async |msg: Vec<u8>| -> Vec<u8> {
            client.write_u32(msg.len() as u32).await.unwrap();
            client.write_all(&msg).await.unwrap();
            let len = client.read_u32().await.unwrap();
            let mut reply = vec![0; len as usize];
            client.read_exact(&mut reply).await.unwrap();
            reply
        };

        let listed = ask(vec![REQUEST_IDENTITIES]).await;
        assert_eq!(listed[0], IDENTITIES_ANSWER);
        assert_eq!(&listed[1..5], &1u32.to_be_bytes());
        let blob = user_public.key_data().encode_vec().unwrap();

        assert_eq!(ask(sign_request(&blob, b"session-1").0).await, vec![FAILURE], "no session-bind yet");
        assert_eq!(ask(bind(&github, b"session-1", 1)).await, vec![FAILURE], "forwarded agents are refused");
        assert_eq!(ask(vec![17]).await, vec![FAILURE], "adding keys is refused");

        assert_eq!(ask(bind(&github, b"session-1", 0)).await, vec![SUCCESS]);
        let (request, login) = sign_request(&blob, b"session-1");
        let reply = ask(request).await;
        assert_eq!(reply[0], SIGN_RESPONSE);
        let mut rest = &reply[1..];
        let signature = russh::keys::ssh_key::Signature::try_from(take_string(&mut rest).unwrap()).unwrap();
        assert!(Verifier::verify(user_public.key_data(), &login, &signature).is_ok());
        assert_eq!(ask(sign_request(&blob, b"session-2").0).await, vec![FAILURE], "another session's data");

        // A session with a host the key may not log in to is bound but never signed for.
        assert_eq!(ask(bind(&other_host, b"session-3", 0)).await, vec![SUCCESS]);
        assert_eq!(ask(sign_request(&blob, b"session-3").0).await, vec![FAILURE]);
        // A host key that did not sign the session id is refused.
        let mut forged = bind(&other_host, b"session-4", 0);
        let at = forged.len() - 2;
        forged[at] ^= 1;
        assert_eq!(ask(forged).await, vec![FAILURE]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
