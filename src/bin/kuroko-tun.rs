//! Creates a TUN interface, joins the proxy with a one-time invitation, and
//! carries the interface's packets to it. Its key exists only in memory: when
//! this process ends, the client has to be invited again.
//!
//!   kuroko invite kuroko.toml agent-mac | sudo kuroko-tun join

use futures::{Sink, SinkExt, Stream, StreamExt};
use kuroko::identity::Identity;
use kuroko::join::{Hello, Invitation, JoinError, connect};
use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;
use std::time::Duration;
use tokio_util::bytes::Bytes;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

const USAGE: &str = "usage: kuroko-tun join    (reads the invitation from stdin)";

// A private point-to-point pair for the interface; traffic is steered in by OS routing rules.
const ADDRESS: (u8, u8, u8, u8) = (10, 209, 0, 1);
const PEER: (u8, u8, u8, u8) = (10, 209, 0, 2);
const RETRY_MAX: Duration = Duration::from_secs(30);

/// Never from the command line: other users can read a process's arguments.
fn read_invitation() -> Result<Invitation, String> {
    if io::stdin().is_terminal() {
        eprint!("paste the invitation: ");
        let _ = io::stderr().flush();
    }
    let mut line = String::new();
    io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
    line.parse()
}

/// Moves packets both ways until the connection to the proxy ends.
async fn carry<S, T>(stream: S, to_tun: &mut T, from_tun: &mut (impl Stream<Item = io::Result<Vec<u8>>> + Unpin)) -> io::Error
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite,
    T: Sink<Vec<u8>, Error = io::Error> + Unpin,
{
    let codec = LengthDelimitedCodec::builder().max_frame_length(65535).new_codec();
    let (mut to_proxy, mut from_proxy) = Framed::new(stream, codec).split();
    let outbound = async {
        while let Some(packet) = from_tun.next().await {
            to_proxy.send(Bytes::from(packet?)).await?;
        }
        Ok::<_, io::Error>(())
    };
    let inbound = async {
        while let Some(packet) = from_proxy.next().await {
            to_tun.send(packet?.to_vec()).await?;
        }
        Ok::<_, io::Error>(())
    };
    let ended = tokio::select! {
        result = outbound => result,
        result = inbound => result,
    };
    ended.err().unwrap_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "closed"))
}

async fn run() -> Result<(), String> {
    if std::env::args().skip(1).collect::<Vec<_>>() != ["join"] {
        return Err(USAGE.into());
    }
    let invitation = read_invitation()?;
    let me = Identity::generate();

    let mut config = tun::Configuration::default();
    config.address(ADDRESS).destination(PEER).netmask((255, 255, 255, 252)).up();
    let device = tun::create_as_async(&config).map_err(|e| format!("tun: {e}"))?;
    let name = tun::AbstractDevice::tun_name(&*device).map_err(|e| format!("tun: {e}"))?;
    eprintln!("tun: {name}, gateway {}", std::net::Ipv4Addr::from(<[u8; 4]>::from(PEER)));
    let (mut to_tun, mut from_tun) = device.into_framed().split();

    let mut secret = Some(invitation.secret);
    let mut wait = Duration::from_secs(1);
    loop {
        let hello = secret.as_deref().map_or(Hello::Resume, Hello::Join);
        match connect(&invitation.address, &invitation.proxy_id, &me, hello).await {
            Ok((stream, client)) => {
                match secret.take() {
                    Some(_) => eprintln!("joined as {client}"),
                    None => eprintln!("reconnected as {client}"),
                }
                wait = Duration::from_secs(1);
                let lost = carry(stream, &mut to_tun, &mut from_tun).await;
                eprintln!("connection to the proxy lost: {lost}");
            }
            Err(JoinError::Refused(reason)) => return Err(format!("the proxy refused: {reason}")),
            // Before joining, an error is a wrong address or proxy id: retrying will not fix it.
            Err(e) if secret.is_some() => return Err(e.to_string()),
            Err(e) => eprintln!("reconnecting in {}s: {e}", wait.as_secs()),
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(RETRY_MAX);
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
