use kuroko::policy::Config;
use std::process::ExitCode;

const USAGE: &str = "usage: kuroko <config.toml> [client] [--listen <address:port>]

By default: reads IP packets from stdin and writes them to stdout, each prefixed
with its length (4 bytes, big-endian). kuroko-tun feeds it this way from a TUN.
With --listen: serves SOCKS5 and HTTP CONNECT on that address.";

async fn run() -> Result<(), String> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let listen = match args.iter().position(|a| a == "--listen") {
        Some(i) if i + 1 < args.len() => Some(args.drain(i..=i + 1).nth(1).unwrap()),
        Some(_) => return Err(USAGE.into()),
        None => None,
    };
    if args.is_empty() || args.len() > 2 || args.iter().any(|a| a.starts_with('-')) {
        return Err(USAGE.into());
    }
    let path = args.remove(0);
    let client = args.pop().unwrap_or_else(|| "default".into());

    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let mut config: Config = toml::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    let policy = config
        .client
        .remove(&client)
        .ok_or_else(|| format!("{path}: no [client.{client}] section"))?;

    let served = match listen {
        Some(address) => {
            let listener = tokio::net::TcpListener::bind(&address).await.map_err(|e| format!("{address}: {e}"))?;
            kuroko::proxy::serve(listener, client, policy).await
        }
        None => {
            let io = tokio::io::join(tokio::io::stdin(), tokio::io::stdout());
            kuroko::router::run(io, client, policy).await
        }
    };
    served.map_err(|e| e.to_string())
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
