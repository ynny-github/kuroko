use kuroko_shared::join::{Invitation, Location};
use kuroko::app::Config;
use kuroko::core::state::{INVITATION_TTL, State, unix_now};
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage:
  kuroko serve <config.toml> [--log <file>]       run the proxy; --log writes to a file rotated by size
  kuroko invite <config.toml> <client> [address]  print a one-time invitation for <client>
  kuroko address <config.toml> [address]          print the proxy's location, for clients that ask to join
  kuroko pending <config.toml>                    list the clients waiting for approval
  kuroko approve <config.toml> <code>             let the client showing <code> in
    --any-source   with invite or approve: the client's resume token works from any address, not only the one it joined from
  kuroko revoke <config.toml> <client>            end <client>'s membership
  kuroko install <config.toml>                    run kuroko serve at login, as this user (macOS, Linux)
  kuroko uninstall                                stop running it at login

State (the proxy's key, invitations, waiting requests, joined clients and their tokens) lives in state/ next to the config.
[address] is where the client reaches the proxy; it defaults to the config's listen.
A joined client gets a resume token to keep on disk, good for 30 days, so it comes back after a reboot by itself.";

const DEFAULT_LISTEN: &str = "127.0.0.1:7000";

fn load(path: &str) -> Result<(Config, State), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let config: Config = text.parse().map_err(|e| format!("{path}: {e}"))?;
    let dir = Path::new(path).parent().unwrap_or(Path::new(".")).join("state");
    let state = State::open(&dir).map_err(|e| e.to_string())?;
    Ok((config, state))
}

/// The address clients are told to reach the proxy at: the one given, else the config's.
fn reachable(config: &Config, given: Option<&&str>) -> Result<String, String> {
    let address = match given {
        Some(address) => address.to_string(),
        None => config.listen.clone().unwrap_or_else(|| DEFAULT_LISTEN.into()),
    };
    if address.parse::<SocketAddr>().is_ok_and(|a| a.ip().is_unspecified()) {
        return Err(format!("{address} is not an address a client can reach; pass one as [address]"));
    }
    Ok(address)
}

/// A request's time left, as a person reads it.
fn time_left(expires: u64, now: u64) -> String {
    let left = expires.saturating_sub(now);
    if left >= 60 { format!("{}m", left / 60) } else { format!("{left}s") }
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let any_source = args.iter().any(|arg| arg == "--any-source");
    let args: Vec<&str> = args.iter().map(String::as_str).filter(|arg| *arg != "--any-source").collect();
    if any_source && !matches!(args.first(), Some(&"invite" | &"approve")) {
        return Err(USAGE.into());
    }
    match args[..] {
        ["serve", config] | ["serve", config, "--log", _] => {
            // Before loading, so a broken config is reported in the log too.
            if let Some(log) = args.get(3) {
                kuroko::features::service::logfile::redirect_stderr(Path::new(log)).map_err(|e| format!("{log}: {e}"))?;
            }
            let (config, state) = load(config)?;
            if let Some(log) = args.get(3) {
                tokio::spawn(kuroko::features::service::logfile::keep_rotating(log.into(), config.log.max_mb, config.log.keep));
            }
            let address = config.listen.clone().unwrap_or_else(|| DEFAULT_LISTEN.into());
            let listener = tokio::net::TcpListener::bind(&address).await.map_err(|e| format!("{address}: {e}"))?;
            kuroko::app::serve(listener, state, config).await.map_err(|e| e.to_string())
        }
        ["invite", config, name] | ["invite", config, name, _] => {
            let (config_parsed, state) = load(config)?;
            let address = reachable(&config_parsed, args.get(3))?;
            let proxy_id = state.proxy_identity().map_err(|e| e.to_string())?.id;
            let secret = state.invite(name, any_source, unix_now()).map_err(|e| e.to_string())?;
            eprintln!("one-time invitation for {name}, valid for {} minutes:", INVITATION_TTL / 60);
            println!("{}", Invitation { address, proxy_id, secret });
            Ok(())
        }
        ["address", config] | ["address", config, _] => {
            let (config_parsed, state) = load(config)?;
            let address = reachable(&config_parsed, args.get(2))?;
            let proxy_id = state.proxy_identity().map_err(|e| e.to_string())?.id;
            eprintln!("the proxy's location, for kuroko-client setup <client> <location>; it holds no secret:");
            println!("{}", Location { address, proxy_id });
            Ok(())
        }
        ["pending", config] => {
            let (_, state) = load(config)?;
            let now = unix_now();
            let waiting = state.requests(now);
            if waiting.is_empty() {
                eprintln!("no client is waiting for approval");
                return Ok(());
            }
            eprintln!("waiting for approval; each shows its code where it runs. kuroko approve {config} <code>");
            for request in waiting {
                println!("{}\tfrom {}\tid {}\t{} left", request.name, request.from, request.id, time_left(request.expires, now));
            }
            Ok(())
        }
        ["approve", config, code] => {
            let (_, state) = load(config)?;
            match state.approve(code, any_source, unix_now()).map_err(|e| e.to_string())? {
                Some(name) => eprintln!("approved {name}; it is joined now, as if it had been invited, and comes back by itself after a reboot"),
                None => return Err("no client is waiting with that code: it was mistyped, has expired, or was approved already".into()),
            }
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
            kuroko::features::service::install::install(Path::new(config))
        }
        ["uninstall"] => kuroko::features::service::install::uninstall(),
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
