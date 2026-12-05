//! The layout rules of ADR 0011, checked by reading the sources: `core` never names
//! a feature, and a feature never names another feature. It reads paths as text,
//! so a path built inside a macro gets past it; review covers the rest.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Violations still left from before the layout, as (file under crates/, what it
/// names). The migration removes them; the list must only shrink.
const KNOWN: &[(&str, &str)] = &[
    ("proxy/src/core/router.rs", "apps"),
    ("proxy/src/core/router.rs", "http"),
    ("proxy/src/core/router.rs", "network"),
    ("proxy/src/core/router.rs", "ssh"),
    ("proxy/src/core/serve.rs", "http"),
    ("proxy/src/core/serve.rs", "join"),
    ("proxy/src/core/state.rs", "http"),
    ("proxy/src/features/http/mod.rs", "apps"),
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The features a source names through `features::`, alone or in a `{...}` group.
fn named_features(source: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (i, _) in source.match_indices("features::") {
        let rest = &source[i + "features::".len()..];
        let ident = |s: &str| s.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect::<String>();
        if let Some(group) = rest.strip_prefix('{') {
            let group = group.split('}').next().unwrap_or("");
            names.extend(group.split(',').map(|part| ident(part.trim())).filter(|n| !n.is_empty()));
        } else {
            names.insert(ident(rest));
        }
    }
    names.remove("");
    names
}

/// (file, what it names) for every rule broken under `crates/<krate>/src`.
fn violations(crates: &Path, krate: &str) -> BTreeSet<(String, String)> {
    let src = crates.join(krate).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut found = BTreeSet::new();
    for file in files {
        let relative = file.strip_prefix(&src).unwrap();
        let parts: Vec<String> = relative.iter().map(|p| p.to_string_lossy().into_owned()).collect();
        let source = fs::read_to_string(&file).unwrap();
        let named = named_features(&source);
        let name = format!("{krate}/src/{}", parts.join("/"));
        match parts.first().map(String::as_str) {
            Some("core") if !named.is_empty() => {
                found.extend(named.into_iter().map(|feature| (name.clone(), feature)));
            }
            Some("features") => {
                let own = parts.get(1).map(|p| p.trim_end_matches(".rs").to_string()).unwrap_or_default();
                found.extend(named.into_iter().filter(|feature| *feature != own).map(|feature| (name.clone(), feature)));
            }
            _ => {}
        }
    }
    found
}

#[test]
fn core_and_features_keep_their_dependencies_one_way() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let found: BTreeSet<(String, String)> = ["proxy", "client"].iter().flat_map(|k| violations(crates, k)).collect();
    let known: BTreeSet<(String, String)> = KNOWN.iter().map(|(f, n)| (f.to_string(), n.to_string())).collect();
    let new: Vec<_> = found.difference(&known).collect();
    let fixed: Vec<_> = known.difference(&found).collect();
    assert!(new.is_empty(), "core must not name a feature, nor a feature another one (ADR 0011): {new:?}");
    assert!(fixed.is_empty(), "these are fixed: remove them from KNOWN: {fixed:?}");
}

#[test]
fn the_reader_finds_single_and_grouped_names() {
    let source = "use crate::features::network::decide;\nuse crate::features::{http, ssh::agent};\nlet x = super::features::env;";
    let names: Vec<String> = named_features(source).into_iter().collect();
    assert_eq!(names, ["env", "http", "network", "ssh"]);
}

#[test]
fn core_naming_a_feature_and_features_naming_each_other_are_found() {
    let crates = std::env::temp_dir().join(format!("kuroko-arch-{}", std::process::id()));
    let src = crates.join("x/src");
    for (file, text) in [
        ("main.rs", "use crate::features::ssh;"),
        ("core/router.rs", "use crate::features::http::Inserter;"),
        ("features/ssh/mod.rs", "use crate::features::ssh::agent; use crate::features::network;"),
        ("features/env.rs", "use crate::core::config;"),
    ] {
        fs::create_dir_all(src.join(file).parent().unwrap()).unwrap();
        fs::write(src.join(file), text).unwrap();
    }
    let found: Vec<_> = violations(&crates, "x").into_iter().collect();
    let expected = [("x/src/core/router.rs", "http"), ("x/src/features/ssh/mod.rs", "network")];
    assert_eq!(found, expected.map(|(f, n)| (f.to_string(), n.to_string())));
    fs::remove_dir_all(&crates).unwrap();
}
