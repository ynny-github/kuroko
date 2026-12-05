use kuroko_shared::check_name;
use kuroko_shared::join::Invitation;
use kuroko::policy::Config;
use kuroko::state::{INVITATION_TTL, State, unix_now};
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage:
  kuroko serve <config.toml> [--log <file>]       run the proxy; --log writes to a file rotated by size
  kuroko invite <config.toml> <client> [address]  print a one-time invitation for <client>
  kuroko revoke <config.toml> <client>            end <client>'s membership
  kuroko install <config.toml>                    run kuroko serve at login, as this user (macOS)
  kuroko uninstall                                stop running it at login

State (the proxy's key, invitations, joined clients) lives in state/ next to the config.
[address] is where the client reaches the proxy; it defaults to the config's listen.";

const DEFAULT_LISTEN: &str = "127.0.0.1:7000";

fn load(path: &str) -> Result<(Config, State), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let config: Config = toml::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    for name in config.client.keys() {
        check_name(name).map_err(|e| format!("{path}: {e}"))?;
    }
    let dir = Path::new(path).parent().unwrap_or(Path::new(".")).join("state");
    let state = State::open(&dir).map_err(|e| e.to_string())?;
    Ok((config, state))
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["serve", config] | ["serve", config, "--log", _] => {
            // Before loading, so a broken config is reported in the log too.
            if let Some(log) = args.get(3) {
                kuroko::logfile::redirect_stderr(Path::new(log)).map_err(|e| format!("{log}: {e}"))?;
            }
            let (config, state) = load(config)?;
            if let Some(log) = args.get(3) {
                tokio::spawn(kuroko::logfile::keep_rotating(log.into(), config.log.max_mb, config.log.keep));
            }
            let address = config.listen.clone().unwrap_or_else(|| DEFAULT_LISTEN.into());
            let listener = tokio::net::TcpListener::bind(&address).await.map_err(|e| format!("{address}: {e}"))?;
            kuroko::serve::serve(listener, state, config).await.map_err(|e| e.to_string())
        }
        ["invite", config, name] | ["invite", config, name, _] => {
            let (config_parsed, state) = load(config)?;
            if !config_parsed.client.contains_key(name) {
                return Err(format!("{config}: no [client.{name}] section"));
            }
            let address = match args.get(3) {
                Some(address) => address.to_string(),
                None => config_parsed.listen.unwrap_or_else(|| DEFAULT_LISTEN.into()),
            };
            if address.parse::<SocketAddr>().is_ok_and(|a| a.ip().is_unspecified()) {
                return Err(format!("{address} is not an address a client can reach; pass one as [address]"));
            }
            let proxy_id = state.proxy_identity().map_err(|e| e.to_string())?.id;
            let secret = state.invite(name, unix_now()).map_err(|e| e.to_string())?;
            eprintln!("one-time invitation for {name}, valid for {} minutes:", INVITATION_TTL / 60);
            println!("{}", Invitation { address, proxy_id, secret });
            Ok(())
        }
        ["revoke", config, name] => {
            let (_, state) = load(config)?;
            match state.revoke(name).map_err(|e| e.to_string())? {
                true => eprintln!("revoked {name}; a live connection ends within seconds"),
                false => eprintln!("{name} had not joined"),
            }
            Ok(())
        }
        ["install", config] => {
            load(config)?;
            kuroko::service::install(Path::new(config))
        }
        ["uninstall"] => kuroko::service::uninstall(),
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
