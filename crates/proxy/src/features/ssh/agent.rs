//! The proxy's ssh-agent for a client (ADR 0009): it lists the client's keys and
//! signs SSH logins with them. Where a key can log in is wherever it is
//! registered; where the client's ssh can connect is the `ssh` list.

use crate::core::policy::SshKey;
use russh::keys::signature::Signer;
use russh::keys::ssh_encoding::Encode;
use russh::keys::ssh_key::private::KeypairData;
use russh::keys::{HashAlg, PrivateKey, decode_secret_key};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;
const RSA_SHA2_256: u32 = 2;
const RSA_SHA2_512: u32 = 4;
/// What follows the session id in the data of an SSH public-key login (RFC 4252).
const USERAUTH_REQUEST: u8 = 50;
const FRAME_LIMIT: usize = 256 * 1024;

pub struct Key {
    private: PrivateKey,
    blob: Vec<u8>,
}

/// Loads every key at startup: one that cannot be read stops the proxy.
pub fn load(rules: &[SshKey]) -> Result<Vec<Key>, String> {
    rules
        .iter()
        .map(|rule| {
            let text = rule.key.read().map_err(|e| format!("ssh_agent key: {e}"))?;
            let private = decode_secret_key(&text, None).map_err(|e| format!("ssh_agent key: {e}"))?;
            let blob = private.public_key().key_data().encode_vec().map_err(|e| e.to_string())?;
            Ok(Key { private, blob })
        })
        .collect()
}

/// Answers one client connection until it closes. `report(action, reason)` logs.
pub async fn serve<S>(mut stream: S, keys: &[Key], report: impl Fn(&str, &str))
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Set when ssh says this connection reaches us through a forwarded agent.
    let mut forwarded = false;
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
            EXTENSION => match session_bind_forwarding(&body[1..]) {
                Some(is_forwarding) => {
                    forwarded |= is_forwarding;
                    vec![SUCCESS]
                }
                None => vec![FAILURE],
            },
            SIGN_REQUEST => match sign(&body[1..], keys, forwarded) {
                Ok(reply) => {
                    report("sign", "login");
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
        put_string(&mut reply, b"kuroko");
    }
    reply
}

/// Reads `session-bind@openssh.com` only for its last field: whether the agent is
/// being used through forwarding. None for any other extension.
fn session_bind_forwarding(mut data: &[u8]) -> Option<bool> {
    if take_string(&mut data)? != b"session-bind@openssh.com" {
        return None;
    }
    for _ in 0..3 {
        take_string(&mut data)?; // host key, session id, signature
    }
    Some(*data.first()? != 0)
}

fn sign(mut data: &[u8], keys: &[Key], forwarded: bool) -> Result<Vec<u8>, &'static str> {
    if forwarded {
        return Err("refused to sign through a forwarded agent");
    }
    let blob = take_string(&mut data).ok_or("bad sign request")?;
    let message = take_string(&mut data).ok_or("bad sign request")?;
    let flags = data.get(..4).map_or(0, |f| u32::from_be_bytes([f[0], f[1], f[2], f[3]]));
    let key = keys.iter().find(|key| key.blob == blob).ok_or("no such key")?;
    // Only logins: a signature over other data (a commit, a file) is not the client's to get.
    let mut rest = message;
    if take_string(&mut rest).is_none() || rest.first() != Some(&USERAUTH_REQUEST) {
        return Err("not an SSH login");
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
    use crate::core::policy::SecretSource;
    use russh::keys::signature::Verifier;

    fn string(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, bytes);
        out
    }

    fn bind(forwarding: u8) -> Vec<u8> {
        let mut msg = vec![EXTENSION];
        for field in [&b"session-bind@openssh.com"[..], b"host key", b"session", b"signature"] {
            msg.extend(string(field));
        }
        msg.push(forwarding);
        msg
    }

    fn sign_request(blob: &[u8], data: &[u8]) -> Vec<u8> {
        let mut msg = vec![SIGN_REQUEST];
        msg.extend(string(blob));
        msg.extend(string(data));
        msg.extend(0u32.to_be_bytes());
        msg
    }

    #[tokio::test]
    async fn signs_logins_only_and_nothing_through_a_forwarded_agent() {
        let dir = std::env::temp_dir().join(format!("kuroko-sshagent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("user");
        let made = std::process::Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&path).status().unwrap();
        assert!(made.success());
        let keys = load(&[SshKey { key: SecretSource::File(path) }]).unwrap();
        let public = keys[0].private.public_key().clone();
        let blob = keys[0].blob.clone();

        let (mut client, server) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move { serve(server, &keys, |_, _| {}).await });
        let mut ask = async |msg: Vec<u8>| -> Vec<u8> {
            client.write_u32(msg.len() as u32).await.unwrap();
            client.write_all(&msg).await.unwrap();
            let len = client.read_u32().await.unwrap();
            let mut reply = vec![0; len as usize];
            client.read_exact(&mut reply).await.unwrap();
            reply
        };

        let listed = ask(vec![REQUEST_IDENTITIES]).await;
        assert_eq!((listed[0], &listed[1..5]), (IDENTITIES_ANSWER, &1u32.to_be_bytes()[..]));
        assert_eq!(ask(vec![17]).await, vec![FAILURE], "adding keys is refused");

        let mut login = string(b"session id");
        login.push(USERAUTH_REQUEST);
        login.extend(string(b"git"));
        assert_eq!(ask(bind(0)).await, vec![SUCCESS]);
        let reply = ask(sign_request(&blob, &login)).await;
        assert_eq!(reply[0], SIGN_RESPONSE);
        let mut rest = &reply[1..];
        let signature = russh::keys::ssh_key::Signature::try_from(take_string(&mut rest).unwrap()).unwrap();
        assert!(Verifier::verify(public.key_data(), &login, &signature).is_ok());

        assert_eq!(ask(sign_request(&blob, b"SSHSIG a commit")).await, vec![FAILURE], "not a login");
        assert_eq!(ask(sign_request(b"another key", &login)).await, vec![FAILURE]);
        assert_eq!(ask(bind(1)).await, vec![SUCCESS]);
        assert_eq!(ask(sign_request(&blob, &login)).await, vec![FAILURE], "forwarded");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
