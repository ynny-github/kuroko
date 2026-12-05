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
use kuroko_shared::join::Invitation;
use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;
use tokio_util::bytes::Bytes;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

const USAGE: &str = "usage:
  sudo kuroko-tun setup (--user <name> | --all [--yes])  install, then join with the invitation on stdin
  sudo kuroko-tun join                                   join again, e.g. after a reboot, with the invitation on stdin
  sudo kuroko-tun uninstall                              remove everything setup installed
  kuroko-tun daemon (--user <name> | --all)              started by the OS; not for direct use
  kuroko-tun ssh-connect <host> <port>                   run by ssh (ProxyCommand); not for direct use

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
            kuroko_shared::join::check_name(name).map_err(|e| e.to_string())?;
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

/// macOS leaves the TCP and UDP checksums of IPv6 packets unfinished when pf diverts
/// them into the TUN (checksum offload; IPv4 comes through finished; seen on 26.5),
/// and the proxy's stack drops packets whose checksum does not match.
pub fn finish_ipv6_checksum(packet: &mut [u8]) {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return;
    }
    let next = packet[6];
    let field = match next {
        6 => 16,
        17 => 6,
        _ => return, // extension headers and other protocols are left alone
    };
    let len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    if packet.len() < 40 + len || len < field + 2 {
        return;
    }
    let (header, rest) = packet.split_at_mut(40);
    let upper = &mut rest[..len];
    upper[field..field + 2].fill(0);
    let mut sum: u32 = 0;
    let mut add = |bytes: &[u8]| {
        for pair in bytes.chunks(2) {
            sum += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
        }
    };
    add(&header[8..40]);
    add(&(len as u32).to_be_bytes());
    add(&[0, 0, 0, next]);
    add(upper);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let mut checksum = !(sum as u16);
    if next == 17 && checksum == 0 {
        checksum = 0xffff; // zero means "no checksum" in UDP
    }
    upper[field..field + 2].copy_from_slice(&checksum.to_be_bytes());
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
            let mut packet = packet?;
            finish_ipv6_checksum(&mut packet);
            to_proxy.send(Bytes::from(packet)).await?;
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
        Some((&"ssh-connect", [host, port])) => kuroko_tun::sshconnect::run(host, port.parse().map_err(|_| USAGE.to_string())?).await,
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

    /// An IPv6 packet carrying `payload` as `next` (6 TCP, 17 UDP), checksum left as given.
    fn ipv6(next: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend((payload.len() as u16).to_be_bytes());
        p.extend([next, 64]);
        p.extend("fd00::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
        p.extend("2606:4700::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        p.extend(payload);
        p
    }

    /// The one's-complement sum over pseudo-header and payload is 0xffff exactly when the checksum is right.
    fn verifies(packet: &[u8]) -> bool {
        let len = packet.len() - 40;
        let mut sum: u32 = 0;
        let mut add = |b: &[u8]| b.chunks(2).for_each(|c| sum += u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0)));
        add(&packet[8..40]);
        add(&(len as u32).to_be_bytes());
        add(&[0, 0, 0, packet[6]]);
        add(&packet[40..]);
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum == 0xffff
    }

    #[test]
    fn unfinished_ipv6_checksums_are_finished() {
        let mut tcp = [0u8; 21]; // odd length exercises the padding byte
        tcp[12] = 0x50;
        tcp[13] = 0x02;
        tcp[16] = 0x9e; // a partial checksum, as macOS leaves it
        let mut packet = ipv6(6, &tcp);
        assert!(!verifies(&packet));
        finish_ipv6_checksum(&mut packet);
        assert!(verifies(&packet));

        let mut udp = ipv6(17, &[0x30, 0x39, 0, 53, 0, 11, 0x12, 0x34, b'a', b'b', b'c']);
        finish_ipv6_checksum(&mut udp);
        assert!(verifies(&udp));
    }

    #[test]
    fn other_packets_are_left_alone() {
        let icmp = ipv6(58, &[128, 0, 0x12, 0x34]);
        let mut copy = icmp.clone();
        finish_ipv6_checksum(&mut copy);
        assert_eq!(copy, icmp);
        let mut v4 = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0xab, 0xcd, 10, 0, 0, 1, 10, 0, 0, 2];
        let before = v4.clone();
        finish_ipv6_checksum(&mut v4);
        assert_eq!(v4, before);
        let mut short = vec![0x60, 0, 0, 0, 0, 40, 6, 64];
        finish_ipv6_checksum(&mut short); // must not panic on a truncated packet
    }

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
