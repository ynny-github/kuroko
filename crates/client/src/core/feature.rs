//! What the daemon asks of each feature at each point of the carrier's life. The
//! composition root hands the daemon the features; the daemon names none (ADR 0011).

use crate::core::join::Joined;
use crate::core::steer::Steer;
use std::sync::Arc;

pub trait Feature: Send + Sync {
    /// When the daemon starts, before it joins.
    fn start(&self, _steer: &Steer) -> Result<(), String> {
        Ok(())
    }

    /// Variables this feature adds to the steered users' environment.
    fn env(&self) -> Vec<(String, String)> {
        Vec::new()
    }

    /// Each time the carrier connects: what the proxy handed over, and the whole
    /// environment, the proxy's list and every feature's own.
    fn connected(&self, _steer: &Steer, _joined: &Joined, _env: &[(String, String)]) {}

    /// After joining, at the person's terminal, for what needs their approval.
    fn joined_here(&self, _joined: &Joined) -> Result<(), String> {
        Ok(())
    }

    /// When the daemon stops.
    fn stop(&self) {}

    /// In `uninstall`, to undo what the feature set up.
    fn uninstall(&self) {}
}

pub type Features = Arc<Vec<Arc<dyn Feature>>>;

/// Tells every feature the carrier has connected, with the whole environment.
pub fn connected(features: &[Arc<dyn Feature>], steer: &Steer, joined: &Joined) {
    for reason in &joined.rejected_env {
        eprintln!("kuroko-client: ignored an environment variable from the proxy: {reason}");
    }
    let mut env = joined.env.clone();
    for feature in features {
        env.extend(feature.env());
    }
    for feature in features {
        feature.connected(steer, joined, &env);
    }
}
