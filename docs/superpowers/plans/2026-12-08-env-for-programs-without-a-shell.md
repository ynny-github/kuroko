# シェルを通らないプログラムへの環境変数と、変更のフック Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `kuroko-client` が、流し分けたユーザーの OS の環境(Linux は systemd のユーザーマネージャー、macOS は launchd)にも環境変数を入れ、値が変わったら `client.toml` のフックを実行する。

**Architecture:** すべて client の `env` feature の中で行う。OS ごとの部分は `features/env/linux.rs` と `features/env/macos.rs` に分け、共通の手順は `features/env/unix.rs` に残す。書き出す形式(environment.d と LaunchAgent のスクリプト)は OS に依らない純粋な関数として `shell.rs` に置き、どの OS でもテストする。`client.toml` の読み込みと持ち主の検査は composition root(`src/main.rs`)が行い、`Env` に関数として渡す。

**Tech Stack:** Rust 2024、serde + toml(workspace の依存。client に足す)、systemd、launchd。

**Spec:** `docs/adr/0013-give-the-environment-to-programs-started-without-a-shell.md`(背景は ADR 0008、issue #5)

## Global Constraints

- 設定ファイルは `/etc/kuroko/client.toml`。節は `[hooks]`、鍵は `env_changed`。未知の鍵は拒否する(`deny_unknown_fields`、proxy の設定と同じ)。
- フックは root として `/bin/sh -c <command>` で実行する。環境には新しい変数そのもの、`KUROKO_CHANGED`(空白区切りの名前)、`KUROKO_USER`(`--user` の名前、`--all` は空)を入れる。
- フックは、前回と値が違うとき(最初の参加を含む)だけ実行する。接続を待たせない(別のスレッドで実行)。時間の制限は付けない。終了コードと stderr をログに出す。
- `client.toml` が root の持ち物でないか、group か other が書き込めるときは、フックを実行せず理由をログに出す。
- `uninstall` は `client.toml` を消さず、残したことを表示する。
- 流し分け(`--user` / `--all`)は `setup` の引数のまま。`client.toml` に入れない。
- Linux: `/run/systemd/system` がなければ何もしない。`--user` は `~/.config/environment.d/kuroko.conf` をそのユーザーとして書く(`as_user`)。`--all` は `/etc/environment.d/kuroko.conf`。動いているマネージャーへは `systemctl --user set-environment` / `unset-environment` を、`sudo -u '#<uid>'` で実行する。
- macOS: LaunchAgent は `/Library/LaunchAgents/kuroko.client.env.plist`(Label `kuroko.client.env`)。中身は `/bin/sh /etc/kuroko/env.launchd.sh` を `RunAtLoad` で実行するだけ。スクリプトは `--user` のときはその uid のときだけ `launchctl setenv` する。
- ログの書き方は既存どおり `eprintln!("kuroko-client: ...")`。値はログに出さず、名前だけを出す。
- コメントとコードの書き方は周りに合わせる(英語のコメント、`///` は 1〜2 行)。
- 検証: `mise exec -- cargo test --workspace`、`mise exec -- cargo clippy --workspace --all-targets`。Linux 側のコードは macOS ではコンパイルされない。aws-lc-sys が C のクロスコンパイラを要るので、この Mac で `--target aarch64-unknown-linux-gnu` の check もできない。Linux 側は Ubuntu 24.04 VM(ADR 0012)で `cargo test` と `cargo clippy` を実行して確かめる。CI(release.yml)が Linux で `cargo test` を実行する。

## Review Focus

1. **前の版の `/etc/kuroko/state`**(`launchd <uid>` と `names A B` だけで、値がない)が残っているところに新しい版が接続する。前の名前は正しく unset され、すべて「変わった」として扱われてフックが 1 回動くこと → Task 1 のテスト。
2. **`$`、`\`、`"`、`'`、空白を含む値**が、environment.d から読まれたときに文字どおりになること → Task 3 のテスト(Linux では本物の generator で確かめる)。
3. **`--user` のユーザーがログインしていない**(`/run/user/<uid>/bus` がない)。エラーを出さずにマネージャーへの操作を飛ばし、ファイルだけは書くこと → Task 5 のテスト。
4. **`client.toml` がない、TOML として壊れている、未知の鍵がある**。接続は続き、フックは動かず、壊れているときだけ理由がログに出ること → Task 2 のテスト。
5. **フックが失敗する、または終わらない**。接続は待たされず、失敗は終了コードと stderr がログに出ること → Task 2 のテスト。

---

### Task 1: 前回の値を覚え、変わった名前を出す

**Files:**
- Create: `crates/client/src/features/env/hook.rs`
- Modify: `crates/client/src/features/env/mod.rs`(`pub mod hook;`)
- Modify: `crates/client/src/features/env/unix.rs`(`EnvState` と `apply_env`)

**Interfaces:**
- Produces: `hook::changed(old: &[(String, String)], new: &[(String, String)]) -> Vec<String>` は、値が違う名前、足された名前、消えた名前を返す。順は `new` の順、続いて消えた名前を `old` の順に並べる。
- Produces: `EnvState { user: Option<String>, target: Option<String>, vars: Vec<(String, String)> }` の行は `user <name>`、`target <t>`、`var <NAME>=<value>`。`target` は前の `launchd` を置き換える(Task 4 で使う)。

- [ ] **Step 1: 失敗するテストを書く**

`hook.rs`:

```rust
#[test]
fn changed_names_new_and_removed_but_not_kept() {
    let v = |pairs: &[(&str, &str)]| pairs.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect::<Vec<_>>();
    assert_eq!(changed(&v(&[("A", "1"), ("B", "2"), ("C", "3")]), &v(&[("A", "1"), ("B", "9"), ("D", "4")])), ["B", "D", "C"]);
    assert!(changed(&v(&[("A", "1")]), &v(&[("A", "1")])).is_empty(), "reconnecting with the same values changes nothing");
    assert_eq!(changed(&[], &v(&[("A", "1")])), ["A"], "the first join counts as a change");
}
```

`unix.rs` の既存の `EnvState` のテストを次に置き換える:

```rust
#[test]
fn state_round_trips_and_reads_the_old_format() {
    let state = EnvState { user: Some("agent".into()), target: Some("502".into()), vars: vec![("A".into(), "x y=z".into())] };
    assert_eq!(EnvState::parse(&state.to_string()), state);
    assert_eq!(EnvState::parse(""), EnvState::default());
    let old = EnvState::parse("user agent\nlaunchd 502\nnames A B\n");
    assert_eq!(old.target.as_deref(), Some("502"));
    assert_eq!(old.vars.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["A", "B"]);
    assert_eq!(hook::changed(&old.vars, &[("A".into(), "".into())]), ["A", "B"], "old names count as changed, even against an empty value");
}
```

- [ ] **Step 2: 失敗を確かめる**

Run: `mise exec -- cargo test -p kuroko-client env::`
Expected: コンパイルエラー(`changed` がない、`target` / `vars` がない)

- [ ] **Step 3: 実装する**

- `changed` を `hook.rs` に書く。
- `EnvState` の `launchd` を `target` に、`names` を `vars` に変える。`parse` は前の形式も読む。前の `launchd` は `target` に、前の `names` の各名前は値 `"\0"` にする。`"\0"` は ADR 0008 の検査で本物の値にならないので、必ず「変わった」になる。この理由を 1 行のコメントで書く。
- `apply_env` で `removed` は `old.vars` から求める。新しい状態を書く前に `hook::changed(&old.vars, vars)` を求める。空でなければ `kuroko-client: the environment changed: A B` をログに出す(ADR 0013 のログ)。

- [ ] **Step 4: 通ることを確かめる**

Run: `mise exec -- cargo test -p kuroko-client env::`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add crates/client/src/features/env
git commit -m "Remember the client's environment values to tell what changed" -m "ADR 0013: hooks run only when a value changes, so the state keeps values, not just names."
```

---

### Task 2: client.toml のフック

**Files:**
- Modify: `crates/client/Cargo.toml`(`serde.workspace = true`、`toml.workspace = true`)
- Modify: `crates/client/src/features/env/hook.rs`
- Modify: `crates/client/src/features/env/unix.rs`(`Env` にフックを持たせ、`apply_env` の最後で実行する)
- Modify: `crates/client/src/main.rs`(設定の型、読み込み、持ち主の検査、uninstall の表示)

**Interfaces:**
- Consumes: Task 1 の `hook::changed`
- Produces: `hook::Hooks { pub env_changed: Option<String> }`(`Deserialize`、`Default`、`deny_unknown_fields`)
- Produces: `hook::run(command: &str, user: Option<&str>, vars: &[(String, String)], changed: &[String]) -> Result<(), String>`。終わるまで待ち、0 以外で終われば終了コードと stderr を `Err` にする。
- Produces: `pub struct Env { pub hooks: fn() -> Result<Hooks, String> }`。`apply_env` は変わった名前があるとき `hooks()` を呼ぶ。`Err` ならログに出し、`env_changed` があれば `std::thread::spawn` の中で `hook::run` を呼び、`Err` をログに出す(`kuroko-client: env_changed hook: ...`)。
- Produces(`main.rs`): `const CONFIG: &str = "/etc/kuroko/client.toml";`、`struct Config { #[serde(default)] hooks: env::hook::Hooks }`、`fn parse_config(text: &str) -> Result<Config, String>`、`fn trusted(uid: u32, mode: u32) -> Result<(), String>`、`fn hooks() -> Result<Hooks, String>`(ファイルがなければ `Hooks::default()`)。

- [ ] **Step 1: 失敗するテストを書く**

`hook.rs`:

```rust
#[test]
fn the_hook_sees_the_changes_the_user_and_the_values() {
    let out = std::env::temp_dir().join(format!("kuroko-hook-{}", std::process::id()));
    let command = format!(r#"printf '%s|%s|%s' "$KUROKO_CHANGED" "$KUROKO_USER" "$A" > {}"#, out.display());
    run(&command, Some("agent"), &[("A".into(), "it's $x".into())], &["A".into(), "GONE".into()]).unwrap();
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "A GONE|agent|it's $x");
    run(&command, None, &[], &[]).unwrap();
    assert!(std::fs::read_to_string(&out).unwrap().starts_with("||"), "--all passes an empty KUROKO_USER");
    std::fs::remove_file(&out).unwrap();
}

#[test]
fn a_failing_hook_reports_its_status_and_stderr() {
    let e = run("echo broken >&2; exit 3", None, &[], &[]).unwrap_err();
    assert!(e.contains('3') && e.contains("broken"), "{e}");
}
```

`main.rs`:

```rust
#[test]
fn config_reads_the_hook_and_rejects_unknown_keys() {
    assert_eq!(parse_config("[hooks]\nenv_changed = \"/x\"\n").unwrap().hooks.env_changed.as_deref(), Some("/x"));
    assert_eq!(parse_config("").unwrap().hooks.env_changed, None);
    assert!(parse_config("[hooks]\nenv_change = \"/x\"\n").is_err());
    assert!(parse_config("[hooks").is_err());
}

#[test]
fn only_a_root_owned_file_others_cannot_write_is_trusted() {
    assert!(trusted(0, 0o100644).is_ok());
    assert!(trusted(501, 0o100644).is_err());
    assert!(trusted(0, 0o100664).is_err());
    assert!(trusted(0, 0o100646).is_err());
}
```

- [ ] **Step 2: 失敗を確かめる**

Run: `mise exec -- cargo test -p kuroko-client hook config trusted`
Expected: コンパイルエラー

- [ ] **Step 3: 実装する**

- `hook::run`:`Command::new("/bin/sh").args(["-c", command]).envs(vars)` に `KUROKO_CHANGED` と `KUROKO_USER` を足して `output()` する。
- `main.rs` の `hooks()`:`fs::metadata` の `MetadataExt::uid()` と `mode()` を `trusted` に通してから読む。`NotFound` のときは `Ok(Hooks::default())`。`trusted` のエラーには、パスと理由(root の持ち物でない、他人が書き込める)を入れる。
- `features()` は `Arc::new(env::unix::Env { hooks })` にする。
- `uninstall` の分岐:成功した後に `CONFIG` があれば `kept /etc/kuroko/client.toml` を表示する。

- [ ] **Step 4: 通ることを確かめる**

Run: `mise exec -- cargo test -p kuroko-client`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add crates/client
git commit -m "Run the client.toml hook when the environment changes" -m "ADR 0013: services started without a shell need a restart to see new values, and only the user knows which."
```

---

### Task 3: environment.d と LaunchAgent のスクリプトの形式

**Files:**
- Modify: `crates/client/src/features/env/shell.rs`(先頭の doc を「シェルと OS が読むファイル」に直す)

**Interfaces:**
- Produces: `shell::environment_d(vars: &[(String, String)]) -> String` は 1 行に 1 つ `NAME="..."` を書く。
- Produces: `shell::launchd_script(uid: Option<&str>, vars: &[(String, String)]) -> String`。`uid` があれば先頭に `[ "$(id -u)" = <uid> ] || exit 0` を置き、続けて各変数について `/bin/launchctl setenv NAME '<value>'` を書く(引用は `posix_script` と同じ)。

- [ ] **Step 1: 失敗するテストを書く**

```rust
#[cfg(unix)]
#[test]
fn launchd_script_quotes_values_and_checks_the_uid() {
    let script = launchd_script(Some("502"), &[("A".into(), TRICKY.into())]);
    assert!(script.starts_with("[ \"$(id -u)\" = 502 ] || exit 0\n"));
    // Replace launchctl with printf to see what it would get.
    let shown = script.replace("/bin/launchctl setenv", "printf '%s=%s'").replace("[ \"$(id -u)\" = 502 ] || exit 0\n", "");
    assert_eq!(run("/bin/sh", &["-c"], &shown).unwrap(), format!("A={TRICKY}"));
    assert!(!launchd_script(None, &[]).contains("id -u"));
}

#[test]
fn environment_d_keeps_values_literal() {
    let text = environment_d(&[("A".into(), TRICKY.into()), ("B".into(), " lead \"q\" ${HOME} $HOME".into())]);
    // systemd's own reader, where it exists (Linux with systemd).
    let generator = "/usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator";
    if !std::path::Path::new(generator).exists() { return; }
    let dir = std::env::temp_dir().join(format!("kuroko-envd-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("environment.d")).unwrap();
    std::fs::write(dir.join("environment.d/kuroko.conf"), &text).unwrap();
    let out = std::process::Command::new(generator).env_clear().env("XDG_CONFIG_HOME", &dir).output().unwrap();
    let out = String::from_utf8(out.stdout).unwrap();
    assert!(out.lines().any(|l| l == format!("A={TRICKY}")), "{out}");
    assert!(out.lines().any(|l| l == "B= lead \"q\" ${HOME} $HOME"), "{out}");
    std::fs::remove_dir_all(&dir).unwrap();
}
```

- [ ] **Step 2: 失敗を確かめる**

Run: `mise exec -- cargo test -p kuroko-client shell::`
Expected: コンパイルエラー

- [ ] **Step 3: 実装する**

`environment_d` の引用方法は、systemd のこの generator で確かめて決める。最初の案は、二重引用符で囲み、その中の `\ " $` と `` ` `` を `\` で逃がすこと。generator が `$` を展開してしまい、それを逃がす書き方がない場合は、`$` を含む変数を `environment_d` の対象から外す。そのときは `unix.rs` で名前をログに出す(`kuroko-client: <NAME> has a '$', which environment.d would expand; left out`)。どちらにしたかを `environment_d` の doc に 1 行で書く。

- [ ] **Step 4: 通ることを確かめる**

Run: `mise exec -- cargo test -p kuroko-client shell::`
Expected: PASS。macOS では generator のテストは何も確かめずに終わる。Linux の CI で本当に確かめる。Task 5 の Linux VM でも 1 度実行する。

- [ ] **Step 5: Commit**

```bash
git add crates/client/src/features/env/shell.rs
git commit -m "Write the client's environment for environment.d and a login script" -m "ADR 0013: what systemd and launchd read at login, kept as pure formats so every OS tests them."
```

---

### Task 4: OS の部分を分け、macOS に LaunchAgent を足す

**Files:**
- Create: `crates/client/src/features/env/macos.rs`
- Create: `crates/client/src/features/env/linux.rs`(この Task では、何もしない関数だけを置く)
- Modify: `crates/client/src/features/env/mod.rs`(`#[cfg(target_os = ...)] mod macos; mod linux;`)
- Modify: `crates/client/src/features/env/unix.rs`(`set_gui_env`、`unset_gui_env`、`gui_uid` を消し、OS の関数を呼ぶ)

**Interfaces**(`macos.rs` と `linux.rs` は同じ名前を持ち、`unix.rs` は `#[cfg]` の `use` で選ぶ):
- `pub fn target(steer: &Steer) -> Option<String>`:動いているセッションの相手。macOS は今の `gui_uid` と同じ。
- `pub fn set_running(target: &str, vars: &[(String, String)], removed: &[String])`
- `pub fn unset_running(target: &str, names: &[String])`
- `pub fn persist(user: Option<(&str, &str)>, vars: &[(String, String)])`:ログインのときに読まれるものを書く。`user` は `--user` の `(name, uid)` で、`--all` なら `None`。
- `pub fn unpersist(user: Option<&str>)`:`persist` が書いたものを消す。`user` は名前。
- `unix.rs` の `as_user` を `pub(super)` にする(Task 5 が使う)。

- [ ] **Step 1: 失敗するテストを書く**(`macos.rs`)

```rust
#[test]
fn the_agent_runs_the_login_script_at_each_login() {
    let p = agent_plist();
    assert!(p.contains("<string>kuroko.client.env</string>"));
    assert!(p.contains("<array><string>/bin/sh</string><string>/etc/kuroko/env.launchd.sh</string></array>"));
    assert!(p.contains("<key>RunAtLoad</key><true/>"));
}
```

- [ ] **Step 2: 失敗を確かめる**

Run: `mise exec -- cargo test -p kuroko-client env::macos`
Expected: コンパイルエラー

- [ ] **Step 3: 実装する**

- `macos.rs`:`set_running` と `unset_running` には、今の `set_gui_env` と `unset_gui_env` を移す(`removed` の unset もここで行う)。`persist` は `ENV_LAUNCHD = "/etc/kuroko/env.launchd.sh"` に `shell::launchd_script(uid, vars)` を書き、`AGENT = "/Library/LaunchAgents/kuroko.client.env.plist"` に `agent_plist()` を 0644 で書く。書き方は `core/daemon/macos.rs` の `plist` に揃え、`bootstrap` はしない(次のログインから読まれる)。`unpersist` は 2 つのファイルを消す。
- `unix.rs` の `apply_env`:状態の `target` には `os::target(steer)` を入れる。前の target が新しい target と違えば、前の target に `unset_running(old, 前の名前すべて)` を実行する。新しい target には `set_running(t, vars, removed)` を実行する。最後に `persist(user, vars)` を実行する。今の「kept」の比較と同じ考え方で書く。
- `remove_env`:`unset_running(target, 名前すべて)` と `unpersist(state.user)` を実行する。
- `linux.rs`:`target` は `None` を返し、ほかは何もしない(中身は Task 5 で書く)。

- [ ] **Step 4: 通ることを確かめる**

Run: `mise exec -- cargo test -p kuroko-client && mise exec -- cargo clippy -p kuroko-client --all-targets`。Linux 側(何もしない `linux.rs` と `unix.rs` の呼び出し)は VM で `cargo clippy -p kuroko-client --all-targets`
Expected: PASS、警告なし

- [ ] **Step 5: Commit**

```bash
git add crates/client/src/features/env
git commit -m "Restore the client's environment in macOS apps at each login" -m "ADR 0013: launchctl setenv is forgotten at logout; a LaunchAgent sets it again."
```

---

### Task 5: Linux の systemd

**Files:**
- Modify: `crates/client/src/features/env/linux.rs`

**Interfaces:**
- Consumes: Task 4 の 5 つの関数(ここで中身を書く)、`super::unix::as_user`、`shell::environment_d`、`crate::core::os::run`
- Produces: `fn running_uids(run_user: &Path, target: &str) -> Vec<String>`。`target` が `"all"` なら、`run_user` の下にある数字の名前のフォルダのうち、`bus` があるものの名前をすべて返す。uid なら、その uid の `bus` があるときだけ、それだけを返す。

- [ ] **Step 1: 失敗するテストを書く**

```rust
#[test]
fn only_users_whose_manager_runs_are_told() {
    let dir = std::env::temp_dir().join(format!("kuroko-runuser-{}", std::process::id()));
    for (uid, bus) in [("1000", true), ("1001", false), ("gdm", true)] {
        std::fs::create_dir_all(dir.join(uid)).unwrap();
        if bus { std::fs::write(dir.join(uid).join("bus"), "").unwrap(); }
    }
    assert_eq!(running_uids(&dir, "all"), ["1000"]);
    assert_eq!(running_uids(&dir, "1000"), ["1000"]);
    assert!(running_uids(&dir, "1001").is_empty(), "not logged in: nothing to tell, and no error");
    std::fs::remove_dir_all(&dir).unwrap();
}
```

- [ ] **Step 2: 失敗を確かめる**

Run(Linux VM で): `cargo test -p kuroko-client env::linux`
Expected: `running_uids` がないコンパイルエラー

- [ ] **Step 3: 実装する**

- `target`:`/run/systemd/system` がなければ `None`。`--user` なら `id -u <name>` の結果、`--all` なら `"all"`。
- `set_running` / `unset_running`:`running_uids(Path::new("/run/user"), target)` の各 uid について `run("/usr/bin/sudo", &["-u", "#<uid>", "/usr/bin/env", "XDG_RUNTIME_DIR=/run/user/<uid>", "/usr/bin/systemctl", "--user", "set-environment", "A=v", ...])` を実行する。`removed` が空でなければ、同じ形で `unset-environment` も実行する。失敗はログに出すだけにする。
- `persist`:systemd がなければ何もしない。`--user` なら `as_user(name, ENVD_USER_WRITE, &environment_d(vars))` を実行する。`ENVD_USER_WRITE` は `mkdir -p "$HOME/.config/environment.d" && cat > "$HOME/.config/environment.d/kuroko.conf"` とする。`--all` なら `/etc/environment.d/kuroko.conf` に `.new` を書いて rename する(`apply_env` の `replace` と同じ)。
- `unpersist`:`--user` なら `as_user(name, r#"rm -f "$HOME/.config/environment.d/kuroko.conf""#, "")`、`--all` なら `/etc/environment.d/kuroko.conf` を消す。
- `unix.rs` の先頭の `// shortcut: Linux has no launchd...` を消す。モジュールの doc と `mod.rs` の doc を「Linux では systemd」に直す。

- [ ] **Step 4: 通ることを確かめる**

Run(Linux VM で): `cargo test -p kuroko-client && cargo clippy -p kuroko-client --all-targets`
Expected: PASS。Task 3 の generator のテストも、VM では実際に確かめる。

- [ ] **Step 5: Commit**

```bash
git add crates/client/src/features/env
git commit -m "Give the client's environment to systemd user services on Linux" -m "Issue #5, ADR 0013: services started without a shell, such as an IDE server running claude, got none of the variables."
```

---

### Task 6: 文書と実機での確認

**Files:**
- Modify: `README.md`(223 行目あたりの段落と、client の設定の説明)
- Modify: `docs/adr/0008-push-client-environment-per-app-from-the-proxy.md`(Consequences の `launchctl setenv` の文に「ADR 0013 も参照」を足す)

- [ ] **Step 1: README を書く**

次の 3 つを書く。

- 届け方:Linux では systemd のユーザー環境と environment.d、macOS では `launchctl setenv` と LaunchAgent。
- `/etc/kuroko/client.toml` の例(`[hooks] env_changed`)と、フックに渡る 3 つの変数、root で実行されること、持ち主の条件。
- Linux でユーザーのサービスを再起動するフックの例(`systemctl --user -M "$KUROKO_USER@" restart ...`)。

- [ ] **Step 2: 実機で確かめる**(macOS と Ubuntu 24.04 VM の両方で、`--user` で行う)

- 参加した後に、`systemctl --user show-environment`(Linux)、`launchctl getenv CLAUDE_CODE_OAUTH_TOKEN`(macOS、そのユーザーで)に値がある。
- ログアウトしてログインし直した後も値がある。
- `client.toml` に `env_changed = "logger kuroko-test"`(macOS では `/usr/bin/touch /tmp/kuroko-hook`)を書いて `join` し直すと、最初の 1 回だけフックが動く。同じ値で再接続したときは動かない。
- `client.toml` を `chmod 666` にすると、フックが動かず、ログに理由が出る。
- `uninstall` の後、environment.d のファイル、LaunchAgent、`env.launchd.sh` がなく、`client.toml` だけが残っている。

確かめた結果は、ADR 0012 の段落のように ADR 0013 に 1 文で書き足す。LaunchAgent がログイン直後のアプリより遅れるかどうか(ADR の Consequences)も、ここで分かった事実に書き直す。

- [ ] **Step 3: Commit**

```bash
git add README.md docs/adr
git commit -m "Document how the client's environment reaches programs started without a shell" -m "ADR 0013, issue #5."
```
