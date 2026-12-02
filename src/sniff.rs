//! Reads the destination host name out of the first bytes a client sends, for
//! clients whose DNS the router cannot answer and that therefore arrive addressed
//! to a bare IP. TLS carries the name in the ClientHello, HTTP in the Host header.

#[derive(Debug, PartialEq)]
pub enum Sniff {
    Host(String),
    /// The bytes so far look like TLS or HTTP but stop short of the name.
    NeedMore,
    /// Not TLS or HTTP, or it carries no name.
    Unknown,
}

pub fn host(buf: &[u8]) -> Sniff {
    match buf.first() {
        None => Sniff::NeedMore,
        Some(0x16) => tls(buf),
        Some(b) if b.is_ascii_uppercase() => http(buf),
        Some(_) => Sniff::Unknown,
    }
}

/// Splits `n` bytes off the front, or None if they are not there.
fn take<'a>(buf: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if buf.len() < n {
        return None;
    }
    let (head, rest) = buf.split_at(n);
    *buf = rest;
    Some(head)
}

/// Splits off a block that is prefixed with its own length in `width` bytes.
fn take_block<'a>(buf: &mut &'a [u8], width: usize) -> Option<&'a [u8]> {
    let len = take(buf, width)?.iter().fold(0usize, |acc, b| (acc << 8) | *b as usize);
    take(buf, len)
}

fn tls(buf: &[u8]) -> Sniff {
    // Record header: type, version (2), length (2).
    if buf.len() < 5 {
        return Sniff::NeedMore;
    }
    if buf[1] != 3 {
        return Sniff::Unknown;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if buf.len() < 5 + record_len {
        return Sniff::NeedMore;
    }
    // Everything is present, so any shortfall below is a malformed hello, not a partial one.
    // shortcut: a ClientHello split across several TLS records is not reassembled, add it if a real client does that
    sni(&buf[5..5 + record_len]).map_or(Sniff::Unknown, Sniff::Host)
}

fn sni(mut hello: &[u8]) -> Option<String> {
    if take(&mut hello, 1)? != [1] {
        return None; // not a ClientHello
    }
    take(&mut hello, 3 + 2 + 32)?; // length, version, random
    take_block(&mut hello, 1)?; // session id
    take_block(&mut hello, 2)?; // cipher suites
    take_block(&mut hello, 1)?; // compression methods
    let mut extensions = take_block(&mut hello, 2)?;
    while !extensions.is_empty() {
        let kind = take(&mut extensions, 2)?;
        let mut body = take_block(&mut extensions, 2)?;
        if kind == [0, 0] {
            let mut names = take_block(&mut body, 2)?;
            while !names.is_empty() {
                let name_type = take(&mut names, 1)?;
                let name = take_block(&mut names, 2)?;
                if name_type == [0] {
                    return String::from_utf8(name.to_vec()).ok();
                }
            }
        }
    }
    None
}

fn http(buf: &[u8]) -> Sniff {
    let (head, complete) = match buf.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(end) => (&buf[..end], true),
        None => (buf, false),
    };
    let mut lines = head.split(|b| *b == b'\n');
    let request_line = lines.next().unwrap_or_default();
    // "METHOD target HTTP/1.x": anything else that merely starts with a capital letter is not HTTP.
    if complete && !request_line.trim_ascii_end().ends_with(b"HTTP/1.1") && !request_line.trim_ascii_end().ends_with(b"HTTP/1.0") {
        return Sniff::Unknown;
    }
    let lines: Vec<&[u8]> = lines.collect();
    // Without the end of the head, the last line may be cut mid-value: leave it for the next read.
    let whole = if complete { &lines[..] } else { &lines[..lines.len().saturating_sub(1)] };
    for line in whole {
        let Some((name, value)) = line.split_at_checked(5) else { continue };
        if name.eq_ignore_ascii_case(b"host:") {
            let value = String::from_utf8_lossy(value).trim().to_string();
            // Drop a port, but keep a bracketed IPv6 literal intact for the caller to refuse.
            let host = match value.rsplit_once(':') {
                Some((host, port)) if !port.contains(']') => host.to_string(),
                _ => value,
            };
            return Sniff::Host(host);
        }
    }
    if complete { Sniff::Unknown } else { Sniff::NeedMore }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal TLS 1.2-style ClientHello carrying `name` in the server_name extension.
    fn client_hello(name: Option<&str>) -> Vec<u8> {
        let mut extensions = vec![0, 23, 0, 0]; // an unrelated extension first
        if let Some(name) = name {
            let n = name.len() as u16;
            extensions.extend([0, 0]);
            extensions.extend((n + 5).to_be_bytes());
            extensions.extend((n + 3).to_be_bytes());
            extensions.push(0);
            extensions.extend(n.to_be_bytes());
            extensions.extend(name.as_bytes());
        }
        let mut body = vec![3, 3];
        body.extend([7u8; 32]); // random
        body.extend([0]); // session id
        body.extend([0, 2, 0x13, 0x01]); // cipher suites
        body.extend([1, 0]); // compression
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut handshake = vec![1, 0];
        handshake.extend((body.len() as u16).to_be_bytes());
        handshake.extend(body);
        let mut record = vec![0x16, 3, 1];
        record.extend((handshake.len() as u16).to_be_bytes());
        record.extend(handshake);
        record
    }

    #[test]
    fn tls_server_name() {
        let hello = client_hello(Some("example.com"));
        assert_eq!(host(&hello), Sniff::Host("example.com".into()));
        assert_eq!(host(&client_hello(None)), Sniff::Unknown);
    }

    #[test]
    fn tls_partial_hello_wants_more_at_every_cut() {
        let hello = client_hello(Some("example.com"));
        for cut in 0..hello.len() {
            assert_eq!(host(&hello[..cut]), Sniff::NeedMore, "cut at {cut}");
        }
    }

    #[test]
    fn tls_malformed_hello_is_unknown_not_a_panic() {
        let hello = client_hello(Some("example.com"));
        for i in 5..hello.len() {
            let mut broken = hello.clone();
            broken[i] = 0xff;
            let _ = host(&broken); // must not panic or read out of bounds
        }
        let mut not_hello = hello.clone();
        not_hello[5] = 2; // ServerHello
        assert_eq!(host(&not_hello), Sniff::Unknown);
        assert_eq!(host(&[0x16, 2, 0, 0, 0]), Sniff::Unknown);
    }

    #[test]
    fn http_host_header() {
        assert_eq!(host(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"), Sniff::Host("example.com".into()));
        assert_eq!(host(b"POST /x HTTP/1.1\r\nAccept: */*\r\nhOsT:Example.com:8080\r\n\r\nbody"), Sniff::Host("Example.com".into()));
        assert_eq!(host(b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n"), Sniff::Host("[::1]".into()));
        assert_eq!(host(b"GET / HTTP/1.0\r\n\r\n"), Sniff::Unknown);
    }

    #[test]
    fn http_partial_head_wants_more() {
        assert_eq!(host(b"GET / HTT"), Sniff::NeedMore);
        assert_eq!(host(b"GET / HTTP/1.1\r\nHost: exam"), Sniff::NeedMore);
        // The Host line is whole here, so the name is already certain.
        assert_eq!(host(b"GET / HTTP/1.1\r\nHost: example.com\r\nAcc"), Sniff::Host("example.com".into()));
    }

    #[test]
    fn other_protocols_are_unknown() {
        assert_eq!(host(b"SSH-2.0-OpenSSH_9.9\r\n\r\n"), Sniff::Unknown);
        assert_eq!(host(b"\x00\x00\x00\x08\x04\xd2\x16\x2f"), Sniff::Unknown); // PostgreSQL SSLRequest
        assert_eq!(host(b""), Sniff::NeedMore);
    }
}
