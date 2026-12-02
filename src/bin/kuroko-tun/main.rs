//! The client side. `setup` installs a resident carrier (run by the OS at boot)
//! and steers the chosen traffic into it; the carrier creates a TUN, joins the
//! proxy with a one-time invitation, and carries the TUN's packets there. Its
//! key exists only in memory: after the carrier restarts, invite it again.
//!
//!   kuroko invite kuroko.toml agent-mac | sudo kuroko-tun setup --user agent
//!   kuroko invite kuroko.toml agent-mac | sudo kuroko-tun join     (after a reboot)

#[cfg(target_os = "macos")]
mod macos;

use futures::{Sink, SinkExt, Stream, StreamExt};
use kuroko::join::Invitation;
use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;
use tokio_util::bytes::Bytes;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

const USAGE: &str = "usage:
  sudo kuroko-tun setup (--user <name> | --all [--yes])  install, then join with the invitation on stdin
  sudo kuroko-tun join                                   join again, e.g. after a reboot, with the invitation on stdin
  sudo kuroko-tun uninstall                              remove everything setup installed
  kuroko-tun daemon (--user <name> | --all)              started by the OS; not for direct use

--user <name> sends only that OS user's traffic through the proxy.
--all sends the whole host's traffic through it, your own included.
Until the carrier has joined, that traffic is blocked rather than let out directly.";

/// Which of the host's traffic goes to the proxy.
#[derive(Clone, Debug, PartialEq)]
pub enum Steer {
    User(String),
    All,
}

fn parse_steer(args: &[&str]) -> Result<(Steer, bool), String> {
    match args {
        ["--user", name] => {
            // The name ends up in firewall rules and a launchd file: keep it to safe characters.
            kuroko::state::check_name(name).map_err(|e| e.to_string())?;
            Ok((Steer::User(name.to_string()), false))
        }
        ["--all"] => Ok((Steer::All, false)),
        ["--all", "--yes"] | ["--yes", "--all"] => Ok((Steer::All, true)),
        _ => Err(USAGE.into()),
    }
}

/// Never from the command line: other users can read a process's arguments.
pub fn read_invitation() -> Result<Invitation, String> {
    if io::stdin().is_terminal() {
        eprint!("paste the invitation: ");
        let _ = io::stderr().flush();
    }
    let mut line = String::new();
    io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
    line.parse()
}

/// Moves packets both ways until the connection to the proxy ends.
pub async fn carry<S, T, U>(stream: S, to_tun: &mut T, from_tun: &mut U) -> io::Error
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite,
    T: Sink<Vec<u8>, Error = io::Error> + Unpin,
    U: Stream<Item = io::Result<Vec<u8>>> + Unpin,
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
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.split_first() {
        #[cfg(target_os = "macos")]
        Some((&"setup", rest)) => {
            let (steer, yes) = parse_steer(rest)?;
            macos::setup(steer, yes).await
        }
        #[cfg(target_os = "macos")]
        Some((&"join", [])) => macos::join(read_invitation()?).await,
        #[cfg(target_os = "macos")]
        Some((&"uninstall", [])) => macos::uninstall(),
        #[cfg(target_os = "macos")]
        Some((&"daemon", rest)) => macos::daemon(parse_steer(rest)?.0).await,
        #[cfg(not(target_os = "macos"))]
        Some((&("setup" | "join" | "uninstall" | "daemon"), _)) => Err("kuroko-tun only supports macOS so far".into()),
        _ => Err(USAGE.into()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steer_options() {
        assert_eq!(parse_steer(&["--user", "agent"]), Ok((Steer::User("agent".into()), false)));
        assert_eq!(parse_steer(&["--all"]), Ok((Steer::All, false)));
        assert_eq!(parse_steer(&["--all", "--yes"]), Ok((Steer::All, true)));
        for bad in [&[][..], &["--user"], &["--user", "a", "--all"], &["--user", "x y"], &["--user", "a{b}"], &["--yes"]] {
            assert!(parse_steer(bad).is_err(), "{bad:?}");
        }
    }
}
