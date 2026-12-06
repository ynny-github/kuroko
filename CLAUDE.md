# kuroko

A proxy that keeps secrets out of AI-agent environments. Read `GLOSSARY.md` for the
domain words and `docs/adr/` for decisions; `README.md` is the user guide (Japanese).

## Layout (ADR 0011)

```
crates/shared/   kuroko-shared: contracts both sides keep (formats, constants, pure functions)
crates/proxy/    kuroko: the proxy
crates/client/   kuroko-client: the client's carrier
crates/integration-tests/  tests that need both sides, and the architecture test
```

Inside `proxy` and `client`:

- The composition root is the only place that knows both `core` and every feature: `src/app.rs` in the proxy (the config file's shape and the wiring, in the library so tests and examples use it too), `src/main.rs` in the client. `src/main.rs` is otherwise just the command line.
- `src/core/` is what every feature stands on. It does not know any feature.
- `src/features/<feature>/` holds one feature: its code, its config section, its OS-specific parts (`macos.rs`, `linux.rs`, or `unix.rs` when both share it), and its tests.

## Rules

- Dependencies go one way: composition root → features → core. `shared` is a leaf library anyone may use.
- `core` never names a feature. Where core must call a feature, core defines a trait (a port), the feature implements it, and the composition root plugs it in.
- A feature never uses another feature. Talk through a core port instead.
- `shared` holds only contracts: message formats, constants, and functions whose result depends only on their input. No behaviour of either side. Name its modules after the feature the contract belongs to.
- Proxy and client never depend on each other, not even in tests; tests needing both go in `crates/integration-tests`.
- Refer to shared items as `kuroko_shared::...`; no re-exports or aliases across crates.

`crates/integration-tests/tests/architecture.rs` checks the first three rules on every `cargo test`. Its list of known violations is the remaining migration work; it must only shrink.

## Adding a feature

1. Create `features/<feature>/` in each crate that has a side of it, and a `shared` module if both sides must agree on a format.
2. Put its config section type in the feature; add the section to the config type in the composition root.
3. Implement the core ports it needs; add any missing port to `core` only if it is generic (no feature names).
4. Plug it in in the composition root.
5. Write an ADR when the decision is hard to reverse or surprising.

## Working here

- Toolchain via mise: `mise exec -- cargo test --workspace`, `mise exec -- cargo clippy --workspace --all-targets`.
- Commit only when asked. Commit messages: a short summary line, a blank line, then why.
