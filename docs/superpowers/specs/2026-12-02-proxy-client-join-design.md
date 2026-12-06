# proxy と client の連携

[ADR 0001](../../adr/0001-join-clients-with-one-time-invitations.md) の方式を実装する。用語は [GLOSSARY.md](../../../GLOSSARY.md) に従う。

## 形

- `kuroko serve <config>` が常駐し、設定の `listen`(既定 `127.0.0.1:7000`)で TLS 1.3 を待ち受ける。1 つの proxy が複数の client を受け持つ。
- `kuroko invite <config> <名前>` が招待を出す。名前は設定の `[client.<名前>]` に存在しなければならない。
- `kuroko revoke <config> <名前>` が参加を取り消す。
- `sudo kuroko-client join` が標準入力から招待を読み、TUN を作り、proxy に参加して、パケットを運ぶ。
- 接続の中身は、router が受け取る長さ付きのパケットの列。proxy は接続ごとに、参加した名前の規則で router を動かす。

## 決めたこと

- 暗号は rustls の TLS 1.3 の相互認証。鍵と証明書は rcgen で作る。
- id は公開鍵(SPKI)の SHA-256 を base32 にし、4 文字ずつ `-` で区切ったもの。読むときは区切りと大文字小文字を無視する。
- 招待は `kuroko://<アドレス>/<proxy の id>#<合言葉>`。合言葉は 128 ビットの乱数、5 分間有効、1 回限り。
- 状態は設定ファイルの隣の `state/` に置く。proxy を動かすユーザーだけが読み書きできる権限でなければ、起動を拒む。
  - `state/proxy.key`: proxy の鍵。
  - `state/invites/<合言葉の SHA-256>`: 招待。名前と期限。参加で使ったら消す。
  - `state/clients/<名前>`: 参加の記録。id と最後に接続していた時刻。
- 参加の記録は、最後の接続から 24 時間で無効。同じ名前で新しく参加したら置き換える。
- proxy は接続ごとに数秒おきに記録を確かめ、取り消されていたり別の id に置き換えられていたりしたら切る。同じ名前の新しい接続が来たら、古い接続を切る。
- 握手と参加は 10 秒以内に終わらなければ切る。
- client は鍵をメモリの上だけで作る。接続が切れたら、TUN と鍵を保ったまま、間隔を空けて接続し直す。proxy が無効と返したら終わる。
- 入口は招待で参加した client からの TLS の接続だけにする。`kuroko-client -- <コマンド>`、`kuroko --listen`、標準入出力からパケットを読む形は外す。`examples/socks.rs` は開発用に残す。
- テストは単体テストに加え、同じプロセスの中で proxy と client を立てて参加の成功と拒否を確かめるものを 1 本置く。
