//! Host names as rules write them: compared case-insensitively, without the
//! trailing root dot, and with `*.` covering subdomains only.

pub fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// `*.example.com` matches subdomains only, not `example.com` itself.
pub fn matches(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (normalize(pattern), normalize(name));
    match pattern.strip_prefix("*.") {
        Some(suffix) => name.strip_suffix(suffix).is_some_and(|rest| rest.ends_with('.')),
        None => name == pattern,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_wildcard_names() {
        assert!(matches("Evil.example.com", "EVIL.example.com."));
        assert!(!matches("evil.example.com", "notevil.example.com"));
        assert!(matches("*.tracker.example", "a.b.tracker.example"));
        assert!(!matches("*.tracker.example", "tracker.example"));
        assert!(!matches("*.tracker.example", "mytracker.example"));
    }
}
