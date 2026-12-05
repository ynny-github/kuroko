//! The proxy: a small core that every feature stands on, and one slice per
//! feature (ADR 0011). What it shares with clients is in kuroko-shared.

pub mod app;
pub mod core;
pub mod features;
