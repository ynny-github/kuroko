use kuroko::policy::Config;
use std::process::ExitCode;

fn usage() -> String {
    "usage: kuroko <config.toml> [client]\n\
     Reads IP packets from stdin and writes them to stdout, each prefixed with its length (4 bytes, big-endian)."
        .into()
}

async fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let path = args.next().filter(|a| !a.starts_with('-')).ok_or_else(usage)?;
    let client = args.next().unwrap_or_else(|| "default".into());

    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let mut config: Config = toml::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    let policy = config
        .client
        .remove(&client)
        .ok_or_else(|| format!("{path}: no [client.{client}] section"))?;

    let io = tokio::io::join(tokio::io::stdin(), tokio::io::stdout());
    kuroko::router::run(io, client, policy).await.map_err(|e| e.to_string())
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
