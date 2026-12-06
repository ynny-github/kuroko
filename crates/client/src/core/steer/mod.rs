//! Which of the host's traffic goes to the proxy, and how it is made to (`macos`).

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;

// A private point-to-point pair for the TUN, the same on every OS.
pub const ADDRESS: (u8, u8, u8, u8) = (10, 209, 0, 1);
pub const PEER: &str = "10.209.0.2";
pub const ADDRESS6: &str = "fd00:209::1";

/// Which of the host's traffic goes to the proxy.
#[derive(Clone, Debug, PartialEq)]
pub enum Steer {
    User(String),
    All,
}

pub fn parse_steer(args: &[&str]) -> Result<(Steer, bool), String> {
    match args {
        ["--user", name] => {
            // The name ends up in firewall rules and a launchd file: keep it to safe characters.
            kuroko_shared::join::check_name(name).map_err(|e| e.to_string())?;
            Ok((Steer::User(name.to_string()), false))
        }
        ["--all"] => Ok((Steer::All, false)),
        ["--all", "--yes"] | ["--yes", "--all"] => Ok((Steer::All, true)),
        _ => Err("expected --user <name> or --all [--yes]".into()),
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
