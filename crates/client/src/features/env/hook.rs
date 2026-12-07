//! What to run when the steered users' environment changes (ADR 0013).

/// Names whose value differs, new names, then names that are gone.
pub fn changed(old: &[(String, String)], new: &[(String, String)]) -> Vec<String> {
    let value = |vars: &[(String, String)], name: &str| vars.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone());
    let differ = new.iter().filter(|(name, v)| value(old, name).as_ref() != Some(v)).map(|(name, _)| name.clone());
    let gone = old.iter().filter(|(name, _)| value(new, name).is_none()).map(|(name, _)| name.clone());
    differ.chain(gone).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_names_new_and_removed_but_not_kept() {
        let v = |pairs: &[(&str, &str)]| pairs.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect::<Vec<_>>();
        assert_eq!(changed(&v(&[("A", "1"), ("B", "2"), ("C", "3")]), &v(&[("A", "1"), ("B", "9"), ("D", "4")])), ["B", "D", "C"]);
        assert!(changed(&v(&[("A", "1")]), &v(&[("A", "1")])).is_empty(), "reconnecting with the same values changes nothing");
        assert_eq!(changed(&[], &v(&[("A", "1")])), ["A"], "the first join counts as a change");
    }
}
