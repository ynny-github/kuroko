//! What a client's ssh and the proxy agree on (ADR 0009): where the agent and the
//! named connection are reached, and the frames that ask for a connection by name.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Where a client reaches the proxy's ssh-agent: the far end of its TUN, which only it can route to.
pub const AGENT_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 209, 0, 2)), 6022);

/// Where a client's ssh asks the proxy to connect it to a host by name: one frame
/// naming the host and port, one frame answering, then the bytes of SSH.
pub const CONNECT_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 209, 0, 2)), 6023);

/// The request: `<host> <port>`.
pub fn request(host: &str, port: u16) -> String {
    format!("{host} {port}")
}

pub fn parse_request(text: &str) -> Option<(&str, u16)> {
    let (host, port) = text.split_once(' ')?;
    Some((host, port.parse().ok()?)).filter(|(host, _)| !host.is_empty())
}

/// The answer: `ok`, or `error <reason>`.
pub fn answer(result: Result<(), &str>) -> String {
    match result {
        Ok(()) => "ok".to_string(),
        Err(reason) => format!("error {reason}"),
    }
}

pub fn parse_answer(text: &str) -> Result<(), &str> {
    match text.split_once(' ') {
        None if text == "ok" => Ok(()),
        Some(("error", reason)) => Err(reason),
        _ => Err("unexpected answer from the proxy"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_and_answers_round_trip() {
        assert_eq!(parse_request(&request("github.com", 22)), Some(("github.com", 22)));
        for bad in ["github.com", " 22", "github.com x", "github.com 70000"] {
            assert_eq!(parse_request(bad), None, "{bad:?}");
        }
        assert_eq!(parse_answer(&answer(Ok(()))), Ok(()));
        assert_eq!(parse_answer(&answer(Err("not allowed"))), Err("not allowed"));
        assert!(parse_answer("okay").is_err());
    }
}
