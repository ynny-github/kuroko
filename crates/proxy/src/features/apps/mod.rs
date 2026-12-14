//! Apps (ADR 0008): for one tool, the rules that insert its secrets and the
//! environment its clients get instead of them.

pub mod claude_code;
pub mod executor;
pub mod github;

use crate::core::insert::Rule;

pub struct App {
    pub rules: Vec<Rule>,
    pub env: Vec<(String, String)>,
}
