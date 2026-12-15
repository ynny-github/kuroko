//! What the proxy inserts into requests: a header carrying a secret, set on every
//! request to one host (ADR 0007). Features that know a secret make rules; the
//! feature that opens HTTPS applies them; neither names the other.

use hyper::header::{HeaderName, HeaderValue};
use std::sync::Arc;

/// A header's value, looked up for each request.
pub trait Secret: Send + Sync {
    /// None once there is no current value, as when a login has expired.
    fn value(&self) -> Option<HeaderValue>;
}

/// A value read once at startup.
pub struct Fixed(HeaderValue);

impl Secret for Fixed {
    fn value(&self) -> Option<HeaderValue> {
        Some(self.0.clone())
    }
}

#[derive(Clone)]
pub struct Rule {
    /// A name or `*.` wildcard.
    pub host: String,
    pub header: HeaderName,
    pub value: Arc<dyn Secret>,
    /// An address such as `localhost:4400` the request goes on to over plain HTTP,
    /// instead of HTTPS to the host itself. Named by the proxy's own configuration;
    /// the secret travels unencrypted to it.
    pub upstream: Option<String>,
}

impl Rule {
    /// A header with a value fixed now. A value with a line break is refused:
    /// it would start a header of its own.
    pub fn fixed(host: &str, header: &str, value: &str) -> Result<Rule, String> {
        let fail = |what: &str| format!("rule for {host}: {what}");
        let mut value = HeaderValue::from_str(value).map_err(|_| fail("the value has characters a header cannot carry"))?;
        value.set_sensitive(true);
        Ok(Rule { host: host.to_string(), header: header_name(host, header)?, value: Arc::new(Fixed(value)), upstream: None })
    }

    /// A header whose value is looked up for each request.
    pub fn looked_up(host: &str, header: &str, value: Arc<dyn Secret>) -> Result<Rule, String> {
        Ok(Rule { host: host.to_string(), header: header_name(host, header)?, value, upstream: None })
    }
}

fn header_name(host: &str, header: &str) -> Result<HeaderName, String> {
    HeaderName::from_bytes(header.as_bytes()).map_err(|_| format!("rule for {host}: invalid header name"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_values_are_sensitive_and_single_line() {
        let rule = Rule::fixed("a.example", "Authorization", "Bearer tok").unwrap();
        let value = rule.value.value().unwrap();
        assert_eq!(value, "Bearer tok");
        assert!(value.is_sensitive());
        assert!(Rule::fixed("a.example", "Authorization", "a\nX-Evil: 1").is_err());
        assert!(Rule::fixed("a.example", "Bad Header", "x").is_err());
    }
}
