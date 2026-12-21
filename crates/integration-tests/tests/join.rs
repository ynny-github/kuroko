//! The join exchange between the proxy and a client, over real TLS on the loopback interface.

use kuroko_shared::join::identity::Identity;
use kuroko_shared::join::Hello;
use kuroko_client::core::join::{JoinError, Joined, Requested, connect, read_token, request};
use kuroko::app::{Config, serve};
use kuroko::core::serve::{APPROVAL_CHECK, CHECK_INTERVAL, MAX_REQUESTS};
use kuroko::core::state::{State, unix_now};
use std::time::Duration;
use tokio::io::AsyncReadExt;

struct Proxy {
    address: String,
    id: String,
    state: State,
    dir: std::path::PathBuf,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn start() -> Proxy {
    let dir = std::env::temp_dir().join(format!("kuroko-join-{}-{}", std::process::id(), rand_suffix()));
    let state = State::open(&dir).unwrap();
    let id = state.proxy_identity().unwrap().id;
    let config: Config = "".parse().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(serve(listener, State::open(&dir).unwrap(), config));
    Proxy { address, id, state, dir }
}

/// Tests run in parallel; the clock alone gave two of them the same folder.
fn rand_suffix() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn refused(result: Result<impl Sized, JoinError>) -> String {
    match result {
        Err(JoinError::Refused(reason)) => reason,
        Err(JoinError::Io(e)) => panic!("expected a refusal, got an error: {e}"),
        Ok(_) => panic!("expected a refusal, got in"),
    }
}

#[tokio::test]
async fn invitation_joins_once_and_the_key_alone_reconnects() {
    let proxy = start().await;
    let secret = proxy.state.invite("a", false, unix_now()).unwrap();
    let me = Identity::generate();

    let (_, Joined { name, .. }) = connect(&proxy.address, &proxy.id, &me, Hello::Join(&secret), None).await.unwrap();
    assert_eq!(name, "a");

    let thief = Identity::generate();
    refused(connect(&proxy.address, &proxy.id, &thief, Hello::Join(&secret), None).await);
    refused(connect(&proxy.address, &proxy.id, &thief, Hello::Resume, None).await);

    let (_, Joined { name, .. }) = connect(&proxy.address, &proxy.id, &me, Hello::Resume, None).await.unwrap();
    assert_eq!(name, "a");
}

#[tokio::test]
async fn expired_and_made_up_invitations_are_refused() {
    let proxy = start().await;
    let me = Identity::generate();
    let old = proxy.state.invite("b", false, unix_now() - 3600).unwrap();
    refused(connect(&proxy.address, &proxy.id, &me, Hello::Join(&old), None).await);
    refused(connect(&proxy.address, &proxy.id, &me, Hello::Join("NOT-A-SECRET"), None).await);
    // Every client gets the same rules, so any name can be invited.
    let any = proxy.state.invite("any-name", false, unix_now()).unwrap();
    let (_, Joined { name, .. }) = connect(&proxy.address, &proxy.id, &me, Hello::Join(&any), None).await.unwrap();
    assert_eq!(name, "any-name");
}

#[tokio::test]
async fn a_proxy_with_another_key_is_not_trusted() {
    let proxy = start().await;
    let secret = proxy.state.invite("a", false, unix_now()).unwrap();
    let impostor_id = Identity::generate().id;
    let result = connect(&proxy.address, &impostor_id, &Identity::generate(), Hello::Join(&secret), None).await;
    assert!(matches!(result, Err(JoinError::Io(_))), "the secret must not be sent to an unverified proxy");
    // Not sent, so still unused.
    let (_, Joined { name, .. }) = connect(&proxy.address, &proxy.id, &Identity::generate(), Hello::Join(&secret), None).await.unwrap();
    assert_eq!(name, "a");
}

#[tokio::test]
async fn revoking_or_rejoining_cuts_the_old_key_off() {
    let proxy = start().await;
    let me = Identity::generate();
    let secret = proxy.state.invite("a", false, unix_now()).unwrap();
    let (mut live, _) = connect(&proxy.address, &proxy.id, &me, Hello::Join(&secret), None).await.unwrap();

    proxy.state.revoke("a").unwrap();
    let wait = CHECK_INTERVAL + Duration::from_secs(3);
    let read = tokio::time::timeout(wait, live.read(&mut [0u8; 64])).await;
    assert!(matches!(read, Ok(Ok(0)) | Ok(Err(_))), "the live connection must end");
    refused(connect(&proxy.address, &proxy.id, &me, Hello::Resume, None).await);

    let again = proxy.state.invite("a", false, unix_now()).unwrap();
    let newer = Identity::generate();
    connect(&proxy.address, &proxy.id, &newer, Hello::Join(&again), None).await.unwrap();
    refused(connect(&proxy.address, &proxy.id, &me, Hello::Resume, None).await);
}

/// Without an invitation, a client asks under a name and shows a code; approving that
/// code at the proxy lets that connection in, and the key is then a member like any other.
#[tokio::test]
async fn a_request_waits_for_approval_and_the_approved_key_is_a_member() {
    let proxy = start().await;
    let me = Identity::generate();
    let waiting = match request(&proxy.address, &proxy.id, &me, "agent-vm", None).await.unwrap() {
        Requested::Pending(waiting) => waiting,
        Requested::In(..) => panic!("nobody approved yet"),
    };
    let listed = proxy.state.requests(unix_now());
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].name.as_str(), listed[0].id.as_str()), ("agent-vm", me.id.as_str()));
    assert!(listed[0].from.starts_with("127.0.0.1:"), "{}", listed[0].from);
    refused(connect(&proxy.address, &proxy.id, &me, Hello::Resume, None).await);

    assert_eq!(proxy.state.approve(&waiting.code, false, unix_now()).unwrap(), Some("agent-vm".into()));
    let decided = tokio::time::timeout(APPROVAL_CHECK + Duration::from_secs(3), waiting.decided()).await.expect("let in after approval");
    let (_live, Joined { name, ca_pem, .. }) = decided.unwrap();
    assert_eq!(name, "agent-vm");
    assert!(ca_pem.contains("CERTIFICATE"), "the CA is handed over as after an invitation");
    assert!(proxy.state.requests(unix_now()).is_empty(), "nothing waits any more");

    let (_, Joined { name, .. }) = connect(&proxy.address, &proxy.id, &me, Hello::Resume, None).await.unwrap();
    assert_eq!(name, "agent-vm");
    // A member that asks again has nothing to wait for.
    assert!(matches!(request(&proxy.address, &proxy.id, &me, "agent-vm", None).await.unwrap(), Requested::In(..)));
    refused(connect(&proxy.address, &proxy.id, &Identity::generate(), Hello::Resume, None).await);
}

/// A request whose connection ends is forgotten, so its code approves nothing later.
#[tokio::test]
async fn a_request_whose_client_left_cannot_be_approved() {
    let proxy = start().await;
    let me = Identity::generate();
    let Requested::Pending(waiting) = request(&proxy.address, &proxy.id, &me, "gone", None).await.unwrap() else { panic!("pending") };
    let code = waiting.code.clone();
    drop(waiting);
    for _ in 0..50 {
        if proxy.state.requests(unix_now()).is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(proxy.state.requests(unix_now()).is_empty(), "the proxy noticed the client leaving");
    assert_eq!(proxy.state.approve(&code, false, unix_now()).unwrap(), None);
    refused(connect(&proxy.address, &proxy.id, &me, Hello::Resume, None).await);
}

/// Only so many requests wait at once; a place is given back when its request ends.
#[tokio::test]
async fn requests_beyond_the_limit_are_refused_until_a_place_frees_up() {
    let proxy = start().await;
    let mut held = Vec::new();
    for i in 0..MAX_REQUESTS {
        let Requested::Pending(waiting) = request(&proxy.address, &proxy.id, &Identity::generate(), &format!("flood-{i}"), None).await.unwrap() else { panic!("pending") };
        held.push(waiting);
    }
    let reason = refused(request(&proxy.address, &proxy.id, &Identity::generate(), "one-more", None).await);
    assert!(reason.contains("too many"), "{reason}");
    assert_eq!(proxy.state.requests(unix_now()).len(), MAX_REQUESTS);

    // Members are not affected by the flood.
    let secret = proxy.state.invite("member", false, unix_now()).unwrap();
    connect(&proxy.address, &proxy.id, &Identity::generate(), Hello::Join(&secret), None).await.unwrap();

    drop(held.pop());
    let mut admitted = None;
    for _ in 0..50 {
        if let Ok(Requested::Pending(waiting)) = request(&proxy.address, &proxy.id, &Identity::generate(), "one-more", None).await {
            admitted = Some(waiting);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(admitted.is_some(), "a place was given back");
    refused(request(&proxy.address, &proxy.id, &Identity::generate(), "../bad", None).await);
}

/// After a reboot the key is gone, but the token the proxy handed over brings a new key
/// back as the same client, and is replaced on the way. A copy of the old token, used
/// later, revokes the client rather than letting the copier in.
#[tokio::test]
async fn a_token_brings_a_new_key_back_and_a_copy_revokes_the_client() {
    let proxy = start().await;
    let kept = proxy.dir.join("token");
    let secret = proxy.state.invite("vm", false, unix_now()).unwrap();
    let before_reboot = Identity::generate();
    let (_, Joined { token: t1, .. }) = connect(&proxy.address, &proxy.id, &before_reboot, Hello::Join(&secret), Some(&kept)).await.unwrap();
    assert_eq!(read_token(&kept).as_deref(), Some(t1.as_str()), "kept on disk before the proxy was told");
    assert!(t1.len() >= 26, "{t1}");

    let after_reboot = Identity::generate();
    let (_, Joined { name, token: t2, .. }) = connect(&proxy.address, &proxy.id, &after_reboot, Hello::Token(&t1), Some(&kept)).await.unwrap();
    assert_eq!(name, "vm");
    assert_ne!(t2, t1, "rotated");
    assert_eq!(read_token(&kept).as_deref(), Some(t2.as_str()));
    refused(connect(&proxy.address, &proxy.id, &before_reboot, Hello::Resume, None).await);
    let (_, Joined { name, .. }) = connect(&proxy.address, &proxy.id, &after_reboot, Hello::Resume, None).await.unwrap();
    assert_eq!(name, "vm");

    let copier = Identity::generate();
    let reason = refused(connect(&proxy.address, &proxy.id, &copier, Hello::Token(&t1), None).await);
    assert!(reason.contains("revoked"), "{reason}");
    refused(connect(&proxy.address, &proxy.id, &after_reboot, Hello::Resume, None).await);
    refused(connect(&proxy.address, &proxy.id, &copier, Hello::Token(&t2), None).await);
    refused(connect(&proxy.address, &proxy.id, &copier, Hello::Token("MADE-UP"), None).await);
    assert!(proxy.state.requests(unix_now()).is_empty());
}

/// Every way in hands over a token, approval included.
#[tokio::test]
async fn an_approved_client_gets_a_token_too() {
    let proxy = start().await;
    let me = Identity::generate();
    let Requested::Pending(waiting) = request(&proxy.address, &proxy.id, &me, "vm", None).await.unwrap() else { panic!("pending") };
    proxy.state.approve(&waiting.code, false, unix_now()).unwrap();
    let (_, Joined { token, .. }) = tokio::time::timeout(APPROVAL_CHECK + Duration::from_secs(3), waiting.decided()).await.unwrap().unwrap();
    let rebooted = Identity::generate();
    let (_, Joined { name, .. }) = connect(&proxy.address, &proxy.id, &rebooted, Hello::Token(&token), None).await.unwrap();
    assert_eq!(name, "vm");
}
