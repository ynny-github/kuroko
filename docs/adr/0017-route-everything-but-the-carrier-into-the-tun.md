# Linux では、carrier の接続のほかはすべて TUN に向け、漏れるものはキルスイッチで止める

ADR 0012 では、流す通信に nftables で印を付け、`ip rule`(`fwmark 0x209 lookup 209`)で経路表 209 の TUN に回していた。systemd-networkd は起動するとき、自分が作っていない `ip rule` を消す(既定の `ManageForeignRoutingPolicyRules=yes`)。unattended-upgrades がライブラリを更新し、needrestart が networkd を再起動しただけで、印の付いた通信が通常の経路で物理の NIC から外へ出た(issue #7)。nftables の規則が消えたときも、流し忘れた経路(issue #2 の転送)も、同じく漏れになる作りだった。

そこで印の向きを逆にする。`ip rule`(`not fwmark 0x209 lookup 209`)で、印の**ない**通信をすべて TUN に向ける。印を付けるのは、TUN を通してはいけないものだけにする。

- carrier の proxy への接続。ソケットに `SO_MARK` で付ける。パケットに後から付けると、送信元のアドレスが TUN の経路で選ばれ(`10.209.0.1`)、返事が戻らない
- 外から入った接続への返事(`ct direction reply`)と、このホスト宛ての通信(`prerouting` の `fib daddr type local`。DNAT の前なので、docker の公開ポートへの接続も含む)
- ローカルのネットワークに留まる通信(DHCP、マルチキャスト、ブロードキャスト、リンクローカル)と、TCP と UDP 以外(近隣探索、ICMP のエラー)

その上で、`postrouting` にキルスイッチを置く。TUN と `lo` 以外から出ようとする印のない通信は捨てる。参加していない間の即時の拒否と、ping の拒否は、これまでどおり nftables で行う。`kuroko-client` は 5 秒ごとに `ip rule` を確かめ、消えていたら戻す。

systemd-resolved は、問い合わせをその名前解決サーバーのリンク(物理の NIC)に縛って送るので、TUN に向かず、キルスイッチに止められる。そこで、TUN ができたときに resolved の問い合わせ先を TUN の先(`10.209.0.2`)にし、`~.` ですべての名前をそこへ回す。macOS が名前解決のサーバーを `10.209.0.2` に向けているのと同じ形になる。設定は TUN のリンクに付くので、TUN がなくなれば消える。

macOS のコードは変えない。macOS も同じ考え方(carrier の接続だけを除き、ほかは TUN へ、漏れるものは止める)で動いている。違うのは仕組みだけで、carrier の接続を proxy の IP とポートで見分け、pf の `route-to` で TUN に流し、pf の `block` がキルスイッチになる。macOS は `ip rule` を使わないので、issue #7 は起きない。

Ubuntu 24.04 の VM(docker 29.1)で、次を確かめた。

- 参加している間は、ホスト、別のユーザー、docker のコンテナの HTTP・HTTPS と名前解決が proxy を通り、公開ポートへの外からの接続は通り、ping は物理の NIC に出ない
- `ip rule` を消した直後の接続も、物理の NIC には 1 パケットも出ず、5 秒以内に規則が戻った。networkd と resolved を再起動しても、名前解決は続いた
- kuroko の nftables のテーブルを消しても、ホストとコンテナの接続は TUN に入り、proxy に拒否された(外へは出なかった)
- 参加していない間は、ホストとコンテナの TCP がすぐ拒否され、公開ポートは通る
- `uninstall` で何も残らない

## Considered Options

- **今の向き(流す通信に印を付ける)のまま、キルスイッチと規則の復元を足す**: 足す量が最も少なく、resolved の設定も `SO_MARK` も要らない。ただし、nftables の規則が消えたときや、流し忘れた経路があったときは、そのまま漏れる。kuroko は secret と通信を守る道具なので、失敗したときに漏れずに止まる側に倒れる逆向きを選んだ。
- **wg-quick と同じく `suppress_prefixlength 0` を置く**: LAN や docker のブリッジなど直接つながっているネットワーク宛てが、TUN を通らずに直接出るようになる。エージェントが LAN の機器に proxy を通さずつながれるようになるので、置かない。
- **networkd に `ManageForeignRoutingPolicyRules=no` を設定する**: 規則は消えなくなるが、ほかのソフトの規則の扱いまで変えてしまう。
- **netlink を見張って、消えた規則をすぐ戻す**: 止まる時間は短くなるが、作る量が増える。キルスイッチがあるので、5 秒止まるだけで漏れはしない。

## Consequences

- nftables の kuroko のテーブルが消えると、外から入った接続への返事も TUN に向かう。漏れはしないが、ssh などで遠隔から入れなくなり、`kuroko-client` かホストを再起動するまで戻らない。
- インターフェースに縛ったソケットで外へ出るプログラムは、TUN に向かず、キルスイッチに止められる。resolved は設定で対応したが、ほかにあれば、漏れずに通信できなくなる。
- `ip rule` が消えてから戻るまでの最大 5 秒は、ホストの通信が止まる。
- TUN に入る通信の送信元は、TUN のアドレス(`10.209.0.1`)になる。ADR 0012 のときは物理の NIC のアドレスのままだった。
- carrier の接続に印を付けるために、`socket2` を client の依存に加えた(Linux だけ)。ツリーにはもともと tokio の依存として入っていた。
- 以前の版の `ip rule`(`fwmark 0x209 lookup 209`)は、起動と `uninstall` のときに消す。
