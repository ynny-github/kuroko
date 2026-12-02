//! An entrance for clients that are pointed at the router explicitly: SOCKS5 and
//! HTTP CONNECT on one port. The client names its destination in the request, so
//! no packet reassembly or stand-in addresses are involved.

use crate::policy::Policy;
use crate::router::{Shared, decide_named, forward};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEAD: u64 = 8192;

#[derive(Debug, PartialEq, Clone, Copy)]
enum Kind {
    Socks5,
    Http10,
    Http11,
}

impl Kind {
    fn reply(self, allowed: bool) -> &'static [u8] {
        match (self, allowed) {
            (Kind::Socks5, true) => &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            (Kind::Socks5, false) => &[5, 2, 0, 1, 0, 0, 0, 0, 0, 0], // not allowed by ruleset
            // Answer in the version asked: some clients (BSD nc) reject a 1.1 reply to a 1.0 request.
            (Kind::Http10, true) => b"HTTP/1.0 200 Connection established\r\n\r\n",
            (Kind::Http11, true) => b"HTTP/1.1 200 Connection established\r\n\r\n",
            (Kind::Http10, false) => b"HTTP/1.0 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
            (Kind::Http11, false) => b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
        }
    }
}

#[derive(Debug, PartialEq)]
struct Request {
    kind: Kind,
    host: String,
    port: u16,
}

/// Reads one proxy request. None means the request was something this entrance
/// does not serve and has already been answered.
async fn read_request<S>(stream: &mut S) -> io::Result<Option<Request>>
where
    S: AsyncBufRead + AsyncWrite + Unpin,
{
    let first = stream.fill_buf().await?.first().copied();
    match first {
        Some(5) => socks5(stream).await,
        Some(_) => http(stream).await,
        None => Err(io::ErrorKind::UnexpectedEof.into()),
    }
}

/// No authentication, CONNECT only.
async fn socks5<S>(stream: &mut S) -> io::Result<Option<Request>>
where
    S: AsyncBufRead + AsyncWrite + Unpin,
{
    let mut buf = [0u8; 256];
    stream.read_exact(&mut buf[..2]).await?;
    let methods = buf[1] as usize;
    stream.read_exact(&mut buf[..methods]).await?;
    stream.write_all(&[5, 0]).await?;

    stream.read_exact(&mut buf[..4]).await?;
    let (command, address_type) = (buf[1], buf[3]);
    let host = match address_type {
        1 => {
            stream.read_exact(&mut buf[..4]).await?;
            Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]).to_string()
        }
        3 => {
            stream.read_exact(&mut buf[..1]).await?;
            let len = buf[0] as usize;
            stream.read_exact(&mut buf[..len]).await?;
            String::from_utf8_lossy(&buf[..len]).into_owned()
        }
        4 => {
            let mut addr = [0u8; 16];
            stream.read_exact(&mut addr).await?;
            Ipv6Addr::from(addr).to_string()
        }
        _ => {
            stream.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?; // address type not supported
            return Ok(None);
        }
    };
    stream.read_exact(&mut buf[..2]).await?;
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    if command != 1 {
        stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?; // command not supported
        return Ok(None);
    }
    Ok(Some(Request { kind: Kind::Socks5, host, port }))
}

/// CONNECT only. Plain `GET http://...` forwarding is not served.
async fn http<S>(stream: &mut S) -> io::Result<Option<Request>>
where
    S: AsyncBufRead + AsyncWrite + Unpin,
{
    let bad_request = || io::Error::new(io::ErrorKind::InvalidData, "malformed http request");
    let (mut request_line, mut line) = (String::new(), String::new());
    {
        let mut head = (&mut *stream).take(MAX_HTTP_HEAD);
        head.read_line(&mut request_line).await?;
        loop {
            line.clear();
            if head.read_line(&mut line).await? == 0 {
                return Err(bad_request()); // closed, or the header block is over the limit
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
        }
    }
    let mut parts = request_line.split_whitespace();
    let (method, target) = (parts.next().ok_or_else(bad_request)?, parts.next().ok_or_else(bad_request)?);
    if method != "CONNECT" {
        stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Length: 0\r\n\r\n").await?;
        return Ok(None);
    }
    let (host, port) = target.rsplit_once(':').ok_or_else(bad_request)?;
    let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = port.parse().map_err(|_| bad_request())?;
    let kind = if parts.next() == Some("HTTP/1.0") { Kind::Http10 } else { Kind::Http11 };
    Ok(Some(Request { kind, host, port }))
}

async fn handle(stream: tokio::net::TcpStream, src: SocketAddr, shared: Arc<Shared>) {
    let mut stream = BufReader::new(stream);
    let request = tokio::time::timeout(REQUEST_TIMEOUT, read_request(&mut stream)).await;
    let Ok(Ok(Some(Request { kind, host, port }))) = request else { return };
    let dst = format!("{host}:{port}");
    match decide_named(&host, port, shared.policy()) {
        Ok(target) => {
            if stream.write_all(kind.reply(true)).await.is_ok() {
                forward(shared, stream, src, dst, target).await;
            }
        }
        Err(reason) => {
            shared.log("tcp", src, &dst, None, "deny", reason);
            let _ = stream.write_all(kind.reply(false)).await;
        }
    }
}

/// Serves one client on `listener` until the listener fails. Everything that
/// connects is treated as that client: the port itself is the identity.
pub async fn serve(listener: TcpListener, client: String, policy: Policy) -> io::Result<()> {
    let shared = Shared::new(client, policy)?;
    loop {
        let (stream, src) = listener.accept().await?;
        tokio::spawn(handle(stream, src, shared.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feeds `input` as the client and returns the parsed request plus what was written back.
    async fn parse(input: &[u8]) -> (io::Result<Option<Request>>, Vec<u8>) {
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(input).await.unwrap();
        client.shutdown().await.unwrap(); // a truncated request must end, not wait for more
        let mut server = BufReader::new(server);
        let result = read_request(&mut server).await;
        drop(server);
        let mut written = Vec::new();
        client.read_to_end(&mut written).await.unwrap();
        (result, written)
    }

    fn request(kind: Kind, host: &str, port: u16) -> Option<Request> {
        Some(Request { kind, host: host.into(), port })
    }

    #[tokio::test]
    async fn socks5_domain_and_addresses() {
        let (got, written) = parse(b"\x05\x01\x00\x05\x01\x00\x03\x0bexample.com\x01\xbb").await;
        assert_eq!(got.unwrap(), request(Kind::Socks5, "example.com", 443));
        assert_eq!(written, [5, 0]);

        let (got, _) = parse(b"\x05\x01\x00\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x16").await;
        assert_eq!(got.unwrap(), request(Kind::Socks5, "127.0.0.1", 22));

        let mut v6 = b"\x05\x01\x00\x05\x01\x00\x04".to_vec();
        v6.extend([0u8; 15]);
        v6.extend([1, 0, 80]);
        assert_eq!(parse(&v6).await.0.unwrap(), request(Kind::Socks5, "::1", 80));
    }

    #[tokio::test]
    async fn socks5_refuses_commands_other_than_connect() {
        let (got, written) = parse(b"\x05\x01\x00\x05\x03\x00\x01\x01\x01\x01\x01\x00\x35").await; // UDP ASSOCIATE
        assert_eq!(got.unwrap(), None);
        assert_eq!(written[2..4], [5, 7]);
    }

    #[tokio::test]
    async fn http_connect() {
        let (got, written) = parse(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").await;
        assert_eq!(got.unwrap(), request(Kind::Http11, "example.com", 443));
        assert!(written.is_empty());
        let (got, _) = parse(b"CONNECT [::1]:8443 HTTP/1.0\r\n\r\n").await;
        assert_eq!(got.unwrap(), request(Kind::Http10, "::1", 8443));
    }

    #[tokio::test]
    async fn http_bytes_after_the_head_stay_in_the_stream() {
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(b"CONNECT a.example:22 HTTP/1.1\r\n\r\nSSH-2.0-x").await.unwrap();
        let mut server = BufReader::new(server);
        read_request(&mut server).await.unwrap().unwrap();
        let mut rest = [0u8; 9];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"SSH-2.0-x");
    }

    #[tokio::test]
    async fn http_other_methods_and_garbage() {
        let (got, written) = parse(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n").await;
        assert_eq!(got.unwrap(), None);
        assert!(written.starts_with(b"HTTP/1.1 405"));
        assert!(parse(b"CONNECT example.com HTTP/1.1\r\n\r\n").await.0.is_err());
        assert!(parse(b"CONNECT example.com:99999 HTTP/1.1\r\n\r\n").await.0.is_err());
        assert!(parse(b"CONNECT example.com:443 HTTP/1.1\r\nNo-End: 1\r\n").await.0.is_err());
        let mut huge = b"CONNECT example.com:443 HTTP/1.1\r\nX: ".to_vec();
        huge.extend(vec![b'a'; 3000]);
        let (mut client, server) = tokio::io::duplex(1 << 16);
        for _ in 0..4 {
            client.write_all(&huge).await.unwrap();
        }
        assert!(read_request(&mut BufReader::new(server)).await.is_err());
    }
}
