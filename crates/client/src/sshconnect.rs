//! `kuroko-tun ssh-connect`: what ssh runs as its ProxyCommand, so it reaches a
//! host by name through the proxy, which allows only the names in its `ssh` list (ADR 0009).

use kuroko_shared::join::{HELLO_LIMIT, read_frame, write_frame};
use kuroko_shared::{SSH_CONNECT_ADDR, sshconnect};
use std::time::Duration;
use tokio::net::TcpStream;

pub async fn run(host: &str, port: u16) -> Result<(), String> {
    // Until the carrier has joined nothing answers through the TUN: give up rather than hang ssh.
    let connect = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(SSH_CONNECT_ADDR));
    let mut proxy = connect.await.map_err(|_| "kuroko: the proxy did not answer; is kuroko-tun joined?".to_string())?.map_err(|e| format!("kuroko: {e}"))?;
    write_frame(&mut proxy, sshconnect::request(host, port).as_bytes()).await.map_err(|e| format!("kuroko: {e}"))?;
    let answer = read_frame(&mut proxy, HELLO_LIMIT).await.map_err(|e| format!("kuroko: {e}"))?;
    sshconnect::parse_answer(&String::from_utf8_lossy(&answer)).map_err(|reason| format!("kuroko: {host}:{port}: {reason}"))?;
    // From here ssh speaks SSH over stdin and stdout.
    let mut ssh = tokio::io::join(tokio::io::stdin(), tokio::io::stdout());
    let _ = tokio::io::copy_bidirectional(&mut ssh, &mut proxy).await;
    Ok(())
}
