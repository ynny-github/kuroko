# Linux では、nftables の印とポリシールーティングで流す

> 印の向き(流す通信に印を付ける)は [ADR 0017](0017-route-everything-but-the-carrier-into-the-tun.md) で逆にした。今は印のない通信を TUN に向ける。

Linux の client では、ADR 0002 の pf の代わりに nftables とポリシールーティングで、選んだ通信を TUN に向ける。`kuroko-client` は `inet kuroko` という自分専用のテーブルを持ち、`route` 型の出口のチェーンで、`--user` なら `meta skuid <uid>` に当てはまる TCP と UDP に印(`0x209`)を付ける。`ip rule` が印の付いたパケットを経路表 209 に回し、経路表 209 は既定の経路を TUN にする。`route` 型のチェーンで印を変えると、カーネルが経路を引き直すので、接続を始めたその場で TUN に入る。規則を変えるときは、テーブルを消して作り直す内容を 1 回の `nft -f` で読み込み、途中の状態を作らない。常駐の `kuroko-client` は systemd のシステムのサービスとして `network-pre.target` より前に起動する。Ubuntu 24.04 の VM で、`--user` の HTTPS が proxy を通って secret が挿入され、拒否した宛先、参加前の通信、ping が止まり、ほかのユーザーの通信は影響を受けず、`uninstall` で何も残らないことを確かめた。

## Considered Options

- **iptables の owner 条件**: 同じことができるが、Ubuntu でも iptables は nftables の上の互換層になっている。テーブルを丸ごと入れ替えられる nftables を直接使う。
- **cgroup で選ぶ**(systemd のスライス、`socket cgroupv2`): ユーザーより細かく選べるが、エージェントの起動のしかたを変える必要がある。ユーザーで選ぶ macOS と揃えた。
- **ユーザーごとのネットワーク名前空間**: 名前解決まで閉じ込められて強いが、エージェントを名前空間の中で起動させる仕組みが別に要る。それが要るなら VM かコンテナで `--all` を使う(ADR 0005)。
- **TPROXY で proxy 側に直接受ける**: TUN を使わずに済むが、client と proxy が別のホストのとき使えない。

## Consequences

- macOS と違い、Linux は ping のソケットの持ち主を知っているので、`--user` でも対象のユーザーの ping を止める。
- 参加していない間は、IPv4 も IPv6 もすぐ拒否する(TCP はリセット)。macOS のように IPv4 が時間切れを待つことはない。
- 名前解決は systemd-resolved が自分のユーザーで行うので、`--user` では制御できない(ADR 0005 のまま)。`--all` では resolved が外に出す問い合わせも TUN に入り、proxy が答えるので、macOS のように名前解決サーバーの設定を書き換えない。
- 印で経路を変えても、送信元のアドレスは元の経路で選ばれたもの(物理の NIC のアドレス)のままになる。返事は TUN から入ってくるので、TUN の逆経路の検査(`rp_filter`)を切る。
- 自分のテーブルだけを持つので、ufw や firewalld の規則とは並んで動く。ただし `nft flush ruleset` のようにすべての規則を消す操作をすると、選んだ通信は TUN を通らずに外へ出る。`kuroko-client` を再起動すれば規則は戻る。
- `nft`、`ip`、`sysctl` は `/usr/sbin` のものを使う。nftables の入っていないシステムでは `setup` が失敗する。
