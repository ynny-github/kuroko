//! Packets from a TUN the host's routing fills (ADR 0019): with the proxy's host as
//! a Tailscale exit node, root routes what arrives from the tailnet into a TUN the
//! proxy's user may open, and the proxy reads it as one client's traffic.

use crate::core::router::{Client, run_packets};
use futures::StreamExt;
use serde::Deserialize;
use std::io;
use std::sync::Arc;

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The device root made (`ip tuntap add mode tun user <proxy's user> name <device>`).
    pub device: String,
    /// The client name its packets count as, in the log and the rules.
    pub client: String,
}

/// Opens an existing device by name. Its address, routes and state are root's work,
/// done before the proxy starts, so nothing here needs privileges.
pub fn open(device: &str) -> io::Result<tun::AsyncDevice> {
    let mut config = tun::Configuration::default();
    config.tun_name(device);
    #[cfg(target_os = "linux")]
    config.platform_config(|platform| {
        platform.ensure_root_privileges(false);
    });
    tun::create_as_async(&config).map_err(|e| io::Error::other(format!("{device}: {e}")))
}

/// Routes the device's packets as `client`'s until the device fails.
pub async fn carry(device: tun::AsyncDevice, client: Arc<Client>) -> io::Result<()> {
    let (to_tun, from_tun) = device.into_framed().split();
    run_packets(from_tun, to_tun, client).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_names_the_device_and_the_client() {
        let c: Config = toml::from_str("device = \"kuroko0\"\nclient = \"tailnet\"").unwrap();
        assert_eq!(c, Config { device: "kuroko0".into(), client: "tailnet".into() });
        assert!(toml::from_str::<Config>("device = \"kuroko0\"").is_err(), "client is required");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_device_that_cannot_be_opened_is_an_error() {
        if std::process::Command::new("id").arg("-u").output().is_ok_and(|o| o.stdout == b"0\n") {
            return; // root could create it
        }
        let Err(err) = open("kuroko-none0") else { panic!("opened a device that should not exist") };
        assert!(err.to_string().starts_with("kuroko-none0: "), "{err}");
    }
}
