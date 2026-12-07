//! Linux: systemd hands the variables to the user's services.

use crate::core::steer::Steer;

pub fn target(_: &Steer) -> Option<String> {
    None
}

pub fn set_running(_: &str, _: &[(String, String)], _: &[String]) {}

pub fn unset_running(_: &str, _: &[String]) {}

pub fn persist(_: Option<(&str, &str)>, _: &[(String, String)]) {}

pub fn unpersist(_: Option<&str>) {}
