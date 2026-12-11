# Linux の `--all` では、ホストが転送する通信も流す

> [ADR 0017](0017-route-everything-but-the-carrier-into-the-tun.md) で、転送する通信も経路で TUN に入るようになった。`prerouting` のチェーンは、返事とホスト宛てを除く印と、参加前の拒否のために残っている。

Linux の `--all` では、ホストが自分で出す通信(`output`)に加えて、ホストが転送する通信にも印を付けて TUN に向ける。docker の bridge のコンテナ、libvirt の VM などの通信は、ホストから見ると転送であり、`output` を通らない。そのため ADR 0012 のままでは、`--all` でセットアップしても、コンテナの通信は proxy を通らずに外へ出るか、外へ出られないホストでは一切通信できなかった(issue #2)。`--all` は「このホストの全通信」を流すので、転送も含める。

どの通信を流し、参加していない間に拒否するかの判定は `classify` のチェーン 1 つにまとめ、ホストが出す通信は `output` のチェーンから、転送する通信は `prerouting` のチェーンから、そこへ飛ばす。`prerouting` では経路を引く前に印が付くので、転送も経路表 209 に向く。`prerouting` の側では、宛先がこのホスト自身のもの(`fib daddr type local` など)を除く。docker の公開ポートへの接続は、この時点ではまだ宛先が書き換えられていない(DNAT はこの後)ので、これで除かれる。Ubuntu 24.04 の VM(docker 29.1)で、参加している間は bridge のコンテナの HTTP、HTTPS、名前解決が proxy を通り、拒否した宛先と ping が止まり、参加していない間はコンテナの TCP がすぐ拒否され(`prerouting` からの `reject` が効き)、公開ポートへの外からの接続は参加の前後どちらでも通り、`uninstall` で何も残らないことを確かめた。

## Considered Options

- **印は `prerouting`、拒否は `forward` のチェーンで行う**: `reject` を使えるフックを古い資料どおりに選ぶとこうなるが、除く条件を 2 か所に書くことになり、DNAT で宛先を書き換えられた公開ポートへの接続(`ct status dnat`)も別に除く必要がある。Ubuntu 24.04(Linux 6.8)では `prerouting` から呼んだチェーンの `reject` が効いたので、1 つにまとめた。
- **既定の経路を TUN にする**(wg-quick の `suppress_prefixlength 0`): 経路だけでホストの通信も転送も流れるが、LAN や docker のサブネット宛てが流れなくなり、入ってきた接続への返事を除くために nftables は結局要る。`--user` は印で流すしかなく、仕組みが 2 つになる。
- **docker の bridge(`docker0`、`br-*`)から来た通信だけを流す**: 困るのは docker だけではない。podman、libvirt、このホストを経路にしている別のマシンも同じ転送であり、インターフェースの名前に頼ると漏れが出る。
- **`--user` でも転送を流す**: rootful の docker のコンテナの通信は、どのユーザーのものか見分けられない。また、docker を使えるユーザーは root と同じことができ、kuroko の設定も書き換えられるので、`--user` で閉じ込める対象にならない。

## Consequences

- コンテナや VM の通信も、参加している間は proxy を通り、参加していない間は止まる(ADR 0004)。
- docker は bridge のコンテナの送信元を出口のアドレスに付け替える(masquerade)ので、TUN に入る通信の送信元は TUN のアドレスになる。付け替えない環境では、コンテナのアドレスのまま proxy に届く。
- 既定の bridge のコンテナは、ホストの `resolv.conf` にある名前解決サーバーに直接問い合わせる。これも転送なので TUN に入り、proxy が答える。
- 外からコンテナに入る接続(`docker run -p` の公開ポート)とその返事は流さない(ADR 0004)。
- コンテナからホストの LAN 宛ての通信も、ホストからの通信と同じく proxy に流れる。
- コンテナは proxy の CA を知らないので、HTTPS で secret を挿入する宛てには ADR 0014 の動きになる。
- `prerouting` から呼んだチェーンで `reject` が使えないカーネルでは、テーブルの読み込みが失敗し、`setup` がエラーになる。確かめたのは Linux 6.8 だけである。
- `--user` のとき、rootful の docker のコンテナの通信は流れない。流し分けるユーザーを docker グループに入れてはいけない。
