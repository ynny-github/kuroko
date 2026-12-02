//! Creates a TUN interface and carries its packets to a router that runs somewhere
//! else: as another user, or on another machine. This is the only part that needs
//! root, and it holds no policy and no keys.
//!
//!   sudo kuroko-tun -- sudo -u router kuroko config.toml
//!   sudo kuroko-tun -- sudo -u me ssh router-host kuroko config.toml
//!
//! The command's stdin and stdout carry IP packets, each prefixed with its length
//! (4 bytes, big-endian), which is what `kuroko` reads and writes by default.

use futures::{SinkExt, StreamExt};
use std::process::{ExitCode, Stdio};
use tokio_util::bytes::Bytes;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

const USAGE: &str = "usage: kuroko-tun -- <command that runs the router> [args...]";

// A private point-to-point pair for the interface; traffic is steered in by OS routing rules.
const ADDRESS: (u8, u8, u8, u8) = (10, 209, 0, 1);
const PEER: (u8, u8, u8, u8) = (10, 209, 0, 2);

async fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("--") {
        return Err(USAGE.into());
    }
    let program = args.next().ok_or(USAGE)?;

    let mut config = tun::Configuration::default();
    config.address(ADDRESS).destination(PEER).netmask((255, 255, 255, 252)).up();
    let device = tun::create_as_async(&config).map_err(|e| format!("tun: {e}"))?;
    let name = tun::AbstractDevice::tun_name(&*device).map_err(|e| format!("tun: {e}"))?;
    eprintln!("tun: {name}, gateway {}", std::net::Ipv4Addr::from(<[u8; 4]>::from(PEER)));

    let mut router = tokio::process::Command::new(&program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    let pipe = tokio::io::join(router.stdout.take().expect("piped"), router.stdin.take().expect("piped"));
    let codec = LengthDelimitedCodec::builder().max_frame_length(65535).new_codec();
    let (mut to_router, mut from_router) = Framed::new(pipe, codec).split();
    let (mut to_tun, mut from_tun) = device.into_framed().split();

    let outbound = async {
        while let Some(packet) = from_tun.next().await {
            to_router.send(Bytes::from(packet?)).await?;
        }
        Ok::<_, std::io::Error>(())
    };
    let inbound = async {
        while let Some(packet) = from_router.next().await {
            to_tun.send(packet?.to_vec()).await?;
        }
        Ok::<_, std::io::Error>(())
    };
    // Whichever side ends first ends the carrier; dropping `router` stops the command.
    let result = tokio::select! {
        result = outbound => result,
        result = inbound => result,
        status = router.wait() => status.and_then(|s| Err(std::io::Error::other(format!("router exited: {s}")))),
    };
    result.map_err(|e| e.to_string())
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
