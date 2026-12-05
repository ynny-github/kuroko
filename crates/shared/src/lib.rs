//! What the proxy and its clients both keep to: contracts only (formats, constants,
//! functions of their input), one module per feature they belong to (ADR 0011).

pub mod env;
pub mod http;
pub mod join;
pub mod ssh;
