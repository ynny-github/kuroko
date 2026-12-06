# コードは小さな core と機能ごとのスライスに分ける

proxy と client の crate は、それぞれ `core/` と `features/<機能>/` に分ける。core はどの機能にも要る土台(proxy: 状態のフォルダー、router の本体、client を受け入れる `serve`、挿入の規則や secret の読み方などの共通の型。client: proxy への参加と接続、パケットを運ぶ carrier、流し分け、デーモン、setup と uninstall の手順)である。機能は、1 つの機能のコードを 1 か所にまとめたものである(`join`、`network`、`http`、`apps`、`env`、`ssh`、`service`)。機能を足したり外したりするとき、触る場所はその機能のスライスと、組み立ての 1 行に閉じる。

依存は「組み立て → features → core」の一方通行にする。core は機能を知らない。core が機能を呼ぶところは、core が口(trait)を定義し、機能がそれを実装し、組み立てるところで差し込む。組み立ては、proxy では `src/app.rs`(結合テストや例も同じ組み立てを使うので、ライブラリの中に置く)、client では `src/main.rs` が行う。機能どうしも直接は依存せず、core の口を通す。shared の crate は、どこからでも使える末端のライブラリとし、両側の約束(やりとりの形式、定数、入力だけで決まる関数)だけを置き、振る舞いは置かない。shared のモジュールは、約束が属する機能の名前にする。

各機能は自分の設定の節の型を持ち、設定ファイル全体の型は組み立てるところで各節を並べて作る。OS ごとの処理は、その機能の中(`features/<機能>/macos.rs`、`linux.rs`、両方に共通なら `unix.rs`)と、`core/steer/` や `core/daemon/` の同じ名前のファイルに置く。

元にした考え方は、マイクロカーネル(小さな本体にプラグインを差し込む)、Vertical Slice Architecture(層ではなく機能でまとめる)、Ports and Adapters と依存性逆転(内側が口を定義し、外側が実装する)、Composition Root(組み立ては入口の 1 か所)である。同じ層のスライスどうしが互いを使わない決まりは、Feature-Sliced Design と同じである。

## Considered Options

- **フロントエンドの Feature-Sliced Design の層をそのまま使う**: `pages` や `widgets` は画面のあるアプリのための層で、当てはまらない。
- **大きなファイルを分けるだけ**: ファイルは小さくなるが、機能のコードは散らばったままで、機能を足すたびに多くのファイルに手が入る。
- **機能ごとに crate を作り、proxy 用と client 用を Cargo の feature で切り替える**: ワークスペースでまとめてビルドすると feature が合わさり、client から proxy 用のコードを参照してもコンパイルが通ってしまう。proxy と client が互いに依存しない決まりを守れない。
- **core を別の crate にして、core が機能を知らないことを Cargo に守らせる**: 確かだが crate が増える。同じことはソースを読むテストで毎回確かめられる。

## Consequences

- 決まりはソースを読むテスト(`crates/integration-tests/tests/architecture.rs`)で確かめる。core が `features` を使う、ある機能が別の機能を使う、のどちらかがあれば `cargo test` が失敗する。移し替えの途中で残っている破れは、テストの一覧に書いて許し、解消したら一覧から消す。一覧に残ったままの解消済みの項目も失敗にする。
- テストは文字列で調べるので、マクロで組み立てたパスなどはすり抜ける。判断の要る決まり(shared に振る舞いを置かない、機能の事情を core に書かない)は `CLAUDE.md` に書き、レビューで指摘する。
- 移し替えは振る舞いを変えずに、機能を 1 つずつ行い、そのたびにテストを通してコミットする。
