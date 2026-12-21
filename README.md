# kuroko

AI エージェントが動く環境(client)に秘密情報を置かずに、認証の必要な通信を行えるようにする proxy です。
client の通信をすべて受け取り、宛先ごとに通すか拒否するかを決め、必要な secret を proxy の側で挿入します。
用語は [GLOSSARY.md](GLOSSARY.md)、要件は [docs/requirements.md](docs/requirements.md) にあります。

## 動かし方

[GitHub Release](https://github.com/ynny-github/kuroko/releases) から、使う側の実行ファイルを取ります。proxy のホストには `kuroko`、client のホストには `kuroko-client` を入れます。

```sh
# 例: Apple Silicon の Mac に proxy を入れる
gh release download v0.1.0 -R ynny-github/kuroko -p 'kuroko-v0.1.0-aarch64-apple-darwin.tar.gz'
gh attestation verify kuroko-v0.1.0-aarch64-apple-darwin.tar.gz -R ynny-github/kuroko   # このリポジトリの workflow で作られたことを確かめる
tar xzf kuroko-v0.1.0-aarch64-apple-darwin.tar.gz && install -m 755 kuroko ~/.local/bin/
```

| ホスト | target |
|---|---|
| Mac(Apple Silicon) | `aarch64-apple-darwin` |
| Linux(x86_64) | `x86_64-unknown-linux-musl` |
| Linux(arm64) | `aarch64-unknown-linux-musl` |

- Linux 版は静的にリンクしてあり、glibc の版によらず動きます。ただし `kuroko-client` の setup は、Debian 系(Ubuntu 24.04 で確認)の CA の登録(`update-ca-certificates`)と起動ファイル(`/etc/bash.bashrc`)、systemd、nftables を前提にしています。
- Mac 版は署名していません。ブラウザで取ると Gatekeeper に止められるので、`gh` か `curl` で取るか、`xattr -d com.apple.quarantine kuroko` を実行してください。
- `v` で始まるタグを push すると、`.github/workflows/release.yml` がテストし、ビルドして Release に置きます。

ソースからビルドするときは次のとおりです。

```sh
mise install
mise exec -- cargo build --release
```

実行ファイルは 2 つで、それぞれ別のクレートです。両方が守る約束(鍵と id、TLS の方式、参加のときのメッセージ、環境変数の一覧の形式と検査、両方が参照する定数)だけを `crates/shared`(`kuroko-shared`)に置き、それぞれの側の振る舞いはその側のクレートに置きます。proxy と client は互いに依存せず、両方を使うテストは `crates/integration-tests` にあります。

- `kuroko`(`crates/proxy`): proxy。常駐して client を受け、判定し、secret を挿入する。一般ユーザーで動かす。
- `kuroko-client`(`crates/client`): client の側で常駐し、TUN を作り、招待か承認で proxy に参加して、パケットを運ぶ。セットアップに root が必要。設定も secret も持たず、ディスクに残すのは 1 回限りの再接続トークンだけ。

### proxy を動かす

```sh
kuroko serve /path/to/kuroko.toml
```

設定の `listen`(既定 `127.0.0.1:7000`)で、client からの TLS の接続を待ち受けます。
proxy の鍵、招待、承認待ちの申し出、参加の記録(再接続トークンのハッシュを含む)は、設定ファイルの隣の `state/` に置きます。このフォルダーは proxy を動かすユーザーだけが読み書きできる権限(`chmod 700`)でなければなりません。

ログインしたときに自動で動かすには、proxy を動かすユーザーで(`sudo` なしで)登録します。macOS では launchd のユーザーのエージェントになり、ログは `~/Library/Logs/kuroko.log` に出ます。Linux では systemd のユーザーのサービス(`~/.config/systemd/user/kuroko.service`)になり、ログは `~/.local/state/kuroko/kuroko.log` に出ます。ログは大きくなると `kuroko.log.1`、`kuroko.log.2` と送られ、それより古いものは消えます(`kuroko serve --log <file>` と同じ)。大きさと残す数は設定で変えられます。

```toml
[log]
max_mb = 10   # これを超えたら新しいファイルにする(既定 10)
keep = 2      # 書いているもののほかに残す古いファイルの数(既定 2。0 なら残さない)
```

```sh
kuroko install /path/to/kuroko.toml   # 登録して、すぐに起動する
kuroko uninstall                      # 止めて、登録を外す
```

- 登録したときの `PATH` で動くので、`claude` や secret を読むコマンドは、登録したシェルで見つかるものが使われます。
- 実行ファイルの場所を記録するので、kuroko を別の場所に入れ直したら登録し直してください。設定を変えたときは、macOS では `launchctl kickstart -k gui/$(id -u)/kuroko.serve`、Linux では `systemctl --user restart kuroko` で再起動します。
- Linux のユーザーのサービスは、ログアウトすると止まります。ログアウトしている間も動かすには `loginctl enable-linger` を実行します。
- Windows にはまだ対応していません。

### client を参加させる

client の名前は、参加の記録、取り消し(`kuroko revoke`)、ログで client を見分けるのに使います。規則はすべての client に共通なので、名前は設定に書かなくてかまいません。
最初の参加のさせ方は 2 つあります。一度参加した client は、再起動の後は自分で戻ります(下の「再起動の後」)。

- **承認**: client が名前を添えて参加を申し出て、人が proxy のホストで承認する。client のホストに入る必要はない。手で動かすときはこちら([ADR 0020](docs/adr/0020-let-clients-in-by-approving-their-request-at-the-proxy.md))。
- **招待**: proxy で 1 回限りの招待を出して、client のホストに貼り付ける。承認する人がいない自動化向け([ADR 0001](docs/adr/0001-join-clients-with-one-time-invitations.md))。

どちらも、client の側では、そのホストの全通信を proxy に流すようにセットアップします(macOS と Linux)。人が普段使うマシンでエージェントを動かすときは、エージェントを VM に入れ、VM の中で client をセットアップします(ADR 0016)。

#### 承認で参加させる

proxy の側で、proxy の所在(アドレスと id を 1 つにした文字列)を印字します。`[address]` は client から proxy に届くアドレスで、省略すると `listen` を使います。所在に秘密は含まれないので、コピーして使い回せます。

```sh
kuroko address /path/to/kuroko.toml [address]
# kuroko://192.168.64.1:7000/ABCD-EFGH-...
```

client の側で、名前と所在を渡してセットアップします。常駐の `kuroko-client` が proxy に参加を申し出て、承認コードが端末に出ます。

```sh
# このホストの全通信を流す(警告と確認が出る。--yes で省ける)
sudo kuroko-client setup agent-vm kuroko://192.168.64.1:7000/ABCD-EFGH-...
# waiting for approval. On the proxy's host, run:
#
#   kuroko approve <config.toml> ABCD-EFGH-IJKL-MNOP
```

proxy のホストで、保留中の申し出を見て、client に出ているコードで承認します。承認した client は、招待で参加したものと同じ扱いになります。

```sh
kuroko pending /path/to/kuroko.toml                      # 名前、接続元、client の id、残り時間
kuroko approve /path/to/kuroko.toml ABCD-EFGH-IJKL-MNOP
```

- 名前と所在は `/etc/kuroko/proxy.toml` に保存されます。再接続トークンで戻れないとき(下の「再起動の後」)、常駐の `kuroko-client` は起動のたびに自分で申し出ます。コードは client のログ(macOS は `/var/log/kuroko-client.log`、Linux は `journalctl -u kuroko-client`)に出ます。client のホストの端末で見たいときや、CA の登録をやり直したいときは `sudo kuroko-client request` を実行します。承認されるまで待ち、承認されたら終わります。
- 承認コードは、申し出 1 件ごとに proxy が発行する乱数で、10 分で期限が切れます。切れたら client は新しいコードで申し出直します。`kuroko pending` にコードは出ません。コードは client の画面から読んでください。同じ名前を名乗った別の相手を、名前だけで承認してしまわないためです。
- 同時に待てる申し出は 16 件です。超えた分は断られ、client は間を置いて申し出直します。参加済みの client の通信には影響しません。
- 取り消した(`kuroko revoke`)client は申し出直して `kuroko pending` に現れ続けますが、承認しなければ入れません。
- 申し出る先を変えるには `sudo kuroko-client request <名前> <所在>` を実行します。

#### 招待で参加させる

proxy の側で、client の名前を指定して招待を出します。招待は 5 分間有効で、1 回だけ使えます。

```sh
kuroko invite /path/to/kuroko.toml agent-mac [address]
```

client の側では、招待を標準入力から渡します。コマンドの引数に書かないでください。同じマシンのほかのユーザーから読めます。

```sh
# このホストの全通信を流す(警告と確認が出る。--yes で省ける)
kuroko invite kuroko.toml agent-vm 192.168.64.1:7000 | sudo kuroko-client setup

# 再接続トークンで戻れなくなったときなど、参加し直すとき
kuroko invite kuroko.toml agent-vm 192.168.64.1:7000 | sudo kuroko-client join
```

別のホストの client には、招待を ssh などで流し込みます(`kuroko invite ... | ssh client-host sudo kuroko-client join`)。

#### 再起動の後

client の鍵はメモリの上だけにあり、常駐の `kuroko-client` が止まると消えます。代わりに、proxy は参加を認めるたびに 1 回限りの再接続トークンを発行し、client はそれだけを `/etc/kuroko/token`(root だけが読める)に残します。再起動した client は新しい鍵を作り、トークンを見せて同じ名前の client として戻ります。人がすることはありません([ADR 0021](docs/adr/0021-bring-clients-back-after-a-reboot-with-a-rotating-resume-token.md))。

- トークンは使うたびに新しいものに置き換わります。client が新しいものを保存したと proxy に伝えるまでは、前のものも使えます。
- 使用済みのトークンが proxy に届いたら、複製されたものとみなして、その client を取り消し、ログに出します。本物の client は次の接続で断られ、承認の申し出に落ちるので、`kuroko pending` に現れます。承認か招待で参加させ直してください。VM のスナップショットを戻したときも同じことが起きます。
- トークンは 30 日で期限が切れます。それより長く止めていた client は、承認か招待で参加させ直します。
- トークンは、既定では参加したときの接続元の IP からしか受け付けません。IP が変わる client は、`kuroko invite --any-source` か `kuroko approve --any-source` で参加させると、どこからでも受け付けます。
- `kuroko revoke` はトークンごと無効にします。

#### セットアップの中身

やめるときは `sudo kuroko-client uninstall` を実行します。`setup` が置いたものをすべて外し、保存した所在と再接続トークンも消します。

以前の版で `setup --user` を使ったホストでは、新しい版に上げる前に、その版の `sudo kuroko-client uninstall` を実行してください。新しい版は `--user` で置いたファイル(ユーザーのホームの fish と environment.d の設定)を消せません。

`setup` は次を行います。

- `kuroko-client` を `/usr/local/libexec/kuroko-client` に置き、macOS では launchd、Linux では systemd(`kuroko-client.service`)に登録する。起動時に自動で立ち上がり、TUN を作って、再接続トークンがあればそれで戻り、なければ保存した所在に申し出るか招待を待つ。
- macOS では、pf の規則を `com.apple/kuroko` の anchor に読み込む。`/etc/pf.conf` は書き換えない。
- Linux では、印のない通信をすべて経路表 209 で TUN に向け、carrier の proxy への接続、外から入った接続への返事、ローカルのネットワークの通信にだけ nftables の `inet kuroko` テーブルで印を付けて、TUN を通さない。コンテナや VM のようにホストが転送する通信も同じく TUN に入る。TUN 以外から出ようとする印のない通信は止める(キルスイッチ)。systemd-resolved があれば、問い合わせを TUN の先(`10.209.0.2`)に向ける。ほかのテーブルは触らない([ADR 0017](docs/adr/0017-route-everything-but-the-carrier-into-the-tun.md))。
- systemd-networkd の再起動などで経路の規則(`ip rule`)が消えても、通信は外へ出ずに止まり、`kuroko-client` が 5 秒以内に規則を戻します。`nft flush ruleset` のように nftables の規則を消しても外へは出ませんが、外から入った接続(ssh など)に返事ができなくなり、遠隔からは入れなくなります。`kuroko-client` を再起動するか、ホストを再起動すると規則が戻ります。
- 招待や申し出の指示を、root だけが開けるソケット(`/var/run/kuroko-client.sock`)で常駐の `kuroko-client` に渡し、参加する。

参加している間だけ、ホストの通信が TUN を通って proxy に流れます。参加していない間(再起動の直後、proxy に拒否された後、異常終了の後)は、ホストの通信は止まり、proxy を通らずに外へ出ることはありません。

- client の鍵はメモリの上だけにあり、常駐の `kuroko-client` が止まると消えます。その後は再接続トークンで戻り、それが使えなければ申し出と承認、または招待からやり直します。
- 接続が切れても、同じ鍵で接続し直します。proxy を再起動しても参加は続きます。
- 最後の接続から 24 時間たった鍵は無効になります(再接続トークンは 30 日)。同じ名前で新しく参加すると、古いほうは無効になります。
- 参加を取り消すと、接続中のものも数秒で切れ、その client の通信は止まります。
- IPv4 と IPv6 の両方を proxy に流します。リンクローカル(`fe80::/10`)宛ての IPv6 は、TUN 越しに返事を受け取れないため拒否します。
- 参加していない間の IPv6 はすぐ拒否されますが、macOS の IPv4 は時間切れで失敗します。Linux ではどちらもすぐ拒否されます。
- macOS では、参加している間、ホストのすべてのネットワークサービスの名前解決サーバーを `10.209.0.2`(TUN の先)に向けます。元の設定は `/var/db/kuroko-client.dns` に控え、`uninstall` で戻します。この設定は DHCP の更新やネットワークの切り替えでも保たれますが、`ipconfig set` のような低レベルの命令で設定し直すと外れます。
- 入ってくる接続とその返事は、proxy を通さずそのまま通します。エージェントが待ち受けを開き、外からの接続への返事として情報を出すことは防げません。
- client は、proxy と同じホストでは使えません。proxy 自身の通信が TUN に戻ってしまうためです。また、所在や招待のアドレスは IP で書く必要があります。参加するまで名前解決もできないためです。

```sh
kuroko revoke /path/to/kuroko.toml agent-mac
```

エージェントの名前解決が kuroko を通らない環境(同じマシンの別ユーザーなど)では、接続は本物の IP 宛てに届きます。その場合は `sniff` を有効にします。

```toml
sniff = true
```

- `sniff = true` のとき、IP 宛ての接続は最初の数バイトからホスト名を読みます(TLS の SNI、HTTP の Host)。読めた名前を、名前で指定された接続と同じに扱います。client が選んだ IP は使わず、kuroko が自分で名前解決した先につなぎます。
- ホスト名が読めない接続(3 秒以内に何も送らない、TLS でも HTTP でもない)は、IP の範囲の `allow` に当てはまらなければ拒否します。ssh は `kuroko-client` が名前を伝えるので、名前で判定します。

判定の記録は、1 件につき 1 行の JSON で標準エラーに出ます。

### Tailscale の exit node で運ぶ

client のホストで TUN を作らず、Tailscale に proxy まで運ばせる形もあります([ADR 0019](docs/adr/0019-receive-tailscale-exit-node-traffic-through-a-tun-on-the-proxy.md))。proxy のホスト(Linux)を Tailscale の exit node にし、client は exit node を選ぶだけで全通信が proxy のホストに届きます。proxy はそこに転送されてきた packet を TUN から読み、判定と挿入を今までどおり行います。client 側の `kuroko-client` は、参加、CA の信頼、環境変数、ssh の署名、名前解決の向け先だけを担います。

proxy のホストでは、root が一度だけ次を用意します。kuroko は TUN を作らず、経路にも触りません。再起動後も保つには、systemd の unit などに置いてください。

```sh
sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1   # exit node の転送に要る
ip tuntap add mode tun user kuroko name kuroko0 && ip link set kuroko0 up   # `kuroko` は proxy を動かすユーザー名に置き換える
ip rule add iif tailscale0 lookup 209 && ip -6 rule add iif tailscale0 lookup 209
ip route add default dev kuroko0 table 209 && ip -6 route add default dev kuroko0 table 209
sysctl -w net.ipv4.conf.kuroko0.rp_filter=2          # 返事の送信元は宛先の IP なので、厳密な検査だと落ちる
nft add table inet kuroko-exit
nft add chain inet kuroko-exit forward '{ type filter hook forward priority 0; }'
nft add rule inet kuroko-exit forward iifname tailscale0 oifname != kuroko0 drop   # 経路の規則が消えても、素の exit node にならない
setcap cap_net_bind_service=+ep "$(command -v kuroko)"   # 53 番で待ち受けるため
tailscale up --advertise-exit-node --snat-subnet-routes=false   # 送信元の 100.x を残す
```

proxy の設定には、その TUN と、client からの名前解決を受ける口を書きます。

```toml
[tun]
device = "kuroko0"
client = "tailnet"          # 判定の記録に出る名前。exit node を使う全 client がこの名前になる

[dns]
listen = "100.64.0.10:53"   # proxy のホストの tailnet の IP
passthrough = ["*.tailnet-name.ts.net"]   # tailnet の名前は 100.100.100.100 にそのまま聞く(MagicDNS)
```

- `[dns]` は `[tun]` の client の対応表で仮の IP を答えるので、`[tun]` なしでは起動しません。`passthrough` に書いた名前だけ、proxy のホストの tailscaled の resolver(`upstream`、既定 `100.100.100.100:53`)にそのまま聞いて本物の答えを返します。client はその名前へは exit node を経由せず、tailnet の経路で直接つながります。
- 送信元を残すために `--snat-subnet-routes=false` を使います。Tailscale はこの flag が exit node の通信にも効くのを不具合として扱っているので(issue #18725)、効かなくなったら `tailscale0` から入る packet を conntrack の対象外(`notrack`)にしてください。

client のホストでは、Tailscale を入れて exit node を選び、Tailscale に resolver を触らせないようにしてから、`--tailscale` でセットアップします。所在や招待のアドレスには proxy のホストの tailnet の IP を書きます。承認でも招待でも参加させられます。

```sh
tailscale up --exit-node=<proxy のホスト名> --accept-dns=false
sudo kuroko-client setup --tailscale agent-vm $(kuroko address kuroko.toml 100.64.0.10:7000)   # 承認で
kuroko invite kuroko.toml agent-vm 100.64.0.10:7000 | sudo kuroko-client setup --tailscale      # 招待で
```

- 名前解決の向け先は、macOS ではすべてのネットワークサービスの DNS サーバー、Linux(systemd-resolved)では `/etc/systemd/resolved.conf.d/kuroko-client.conf` で proxy に向けます。tailscale0 のリンクの設定にしないのは、`--accept-dns=false` でも `tailscale set` のたびに tailscaled がそれを消すためです。向けるのは proxy とつながっている間だけで、切れている間、再起動の直後、`uninstall` の後はホストの元の設定に戻ります(tailscaled が control server の名前を引けなくなるため)。戻っている間の通信は本物の IP で proxy に届き、`allow` の IP の範囲以外は拒否されます。
- exit node の UDP 41641 番を外から届くように開けてください。client がどんな NAT の裏にいても直結になります。DERP の中継を通ると、proxy の userspace の TCP が一度に送る packet を exit node の tailscaled が捨て、取得が数 KB/s まで落ちます。
- `kuroko-client` は TUN も pf/nftables の規則も作りません。参加していない間や Tailscale が落ちている間も、通信は止まらず直接外へ出ます。client が持つ認証情報はダミーだけなので secret は漏れませんが、`[network]` の制御はその間効きません。
- exit node を使える端末は、Tailscale の ACL で、参加している client に限ってください。exit node を使えれば、参加していない端末からも、許された宛先への中継と ssh の署名の依頼が proxy に届きます。
- 判定の記録では、exit node を使う client はすべて `[tun]` の `client` の名前で出ます。どの client かは送信元の `100.x` で見分けます。
- proxy のホストは Linux に限ります。macOS には一般ユーザーが開ける永続の TUN がありません。

## 設定

```toml
listen = "127.0.0.1:7000"   # 省略可

[network]
default = "allow"   # どの項目にも当てはまらない名前の扱い。"allow"(省略時)か "deny"
allow = ["*.github.com", "github.com:22", "192.168.1.10:5432"]
deny = ["gist.github.com", "*.tracker.example"]
```

宛先の規則は `[network]` にまとめます(ADR 0010)。

- 項目には、名前、`*.` のワイルドカード、IP アドレスや範囲(`10.0.0.0/8`)を書き、`:22` のようにポートを付けられます。IPv6 の範囲にポートを付けるときは `[2001:db8::/32]:22` と書きます。ポートのない項目は、すべてのポートに当てはまります。
- 一つの宛先に複数の項目が当てはまるときは、一番具体的な項目で決まります。名前の完全一致はワイルドカードより、`*.` の後ろが長いワイルドカードは短いものより、狭い範囲は広い範囲より、ポート付きはポートなしより強く、同じ強さなら `deny` が勝ちます。書く順番は関係ありません。上の例では `*.github.com` を許しつつ `gist.github.com` だけ止まります。
- `default` が効くのは名前だけです。IP を直接指定した接続は、IP の範囲の `allow` に当てはまるときだけ通ります。
- `http` の規則や app(`claude-code`、`github`、`executor`)の宛先は、`allow` に書かなくても 443 番が許されます。
- 拒否の記録には、決め手になった項目(または `default`)が書かれます。

## 判定の規則

| 通信 | 扱い |
|---|---|
| DNS(UDP の 53 番、宛先は問わない) | kuroko が答える。A には仮のアドレス(`198.18.0.0/15`)を、AAAA には仮のアドレス(`2001:2::/48`)を返す。どのポートでも許されない名前には「存在しない」を返す。それ以外の種類には空の答えを返す |
| 仮のアドレスへの TCP / UDP | 対応するホスト名とポートを `[network]` で判定し、許されれば kuroko が自分で名前解決して中継する |
| それ以外の IP への TCP / UDP | IP の範囲の `allow` に当てはまる場合だけ中継する |
| ICMP | 外への ping を止める |

- `*.example.com` はサブドメインだけに一致し、`example.com` 自体には一致しません。
- IPv4 と IPv6 の両方を扱います。外へつなぐときは、名前解決の結果を返ってきた順に試します。
- ホスト名がループバック、プライベート、リンクローカルなどの内部アドレス(IPv6 では `::1`、`fe80::/10`、`fc00::/7`、マルチキャスト、IPv4 を埋め込んだ形も含む)に解決された場合は、そのアドレスが IP の範囲の `allow` に当てはまらない限り拒否します。エージェントが用意した名前で kuroko のマシンや LAN に届くのを防ぐためです。
- 拒否した TCP は、受けた直後に閉じます。
- UDP の中継は、60 秒通信がなければ終了します。

## 踏み台の先の宛先に、上流の SOCKS5 を通してつなぐ

proxy のホストから直接は届かず、踏み台(`ssh -D` の SOCKS5 など)を通さないと届かない宛先は、名前ごとに上流の SOCKS5 を指定できます([ADR 0018](docs/adr/0018-reach-some-hosts-through-an-upstream-socks5.md))。

```toml
[[upstream]]
hosts = ["*.internal.example", "grafana.example.com"]
socks5 = "127.0.0.1:1080"   # 例: ssh -D 1080 jump.example.com
```

- 名前は proxy のホストで引かず、そのまま上流に渡します。踏み台の先でしか引けない名前でも届きます。
- 中身に触れない中継、`[[http]]` による secret の挿入、`kuroko-client` 経由の ssh のどれにも効きます。
- 通すか通さないかは、今までどおり `[network]` で決まります。`[[upstream]]` が決めるのは経路だけです。
- `hosts` には名前と `*.` のワイルドカードを書きます。一つの名前に複数の項目が当てはまるときは、`[network]` と同じく一番具体的な項目で決まります。IP の範囲やポートは書けません。IP を直接指定した接続には効きません。
- 上流は `IP:ポート` で書き、認証のない SOCKS5 だけに対応します。TCP だけを通し、上流を指定した宛先への UDP は拒否します。
- 上流につながらないときは、直接はつながずに失敗させます。
- 上流に渡した名前は、「内部アドレスに解決されたら拒否する」の検査を受けません。名前を引くのが上流だからです。`hosts` に書いた名前は、踏み台の先の社内のアドレスにも届くものとして扱われます。
- 判定の記録には、上流を通したとき `"via":"127.0.0.1:1080"` が付きます。

## HTTPS の要求に secret を挿入する

```toml
[[http]]
host = "api.github.com"          # *.example.com も書ける
header = "Authorization"
value = "Bearer {secret}"        # {secret} の位置に secret が入る
secret.command = ["op", "read", "op://dev/github/token"]   # secret.file = "/path" でもよい
```

この宛先への HTTPS は、kuroko が proxy の CA で作った証明書で TLS を終端し、要求ごとにヘッダーを secret 入りの値で上書きしてから、本物の宛先に TLS でつなぎ直して送ります。
client 側のツールには、トークンとしてダミーの値を入れておけば足ります。何を送っても上書きされます。

- secret は起動時に 1 回読み込みます。読み込めない、`{secret}` がない、ヘッダーに入れられない文字(改行など)を含む、のいずれかなら kuroko は起動しません。
- Host ヘッダーも宛先の名前で上書きします。1 つの接続先で多数のサイトを扱うサービスで、secret 付きの要求が別のサイトに渡るのを防ぐためです。
- 本物の宛先の証明書は、proxy のホストが信頼する証明書で検証します。検証できなければつなぎません。
- 規則に一致する宛先への平文の `http://` も受け付け、本物の宛先には HTTPS で送ります。80 番に来たものは 443 番に、それ以外の番号に来たものは同じ番号の HTTPS に送ります。secret を付けるのは proxy から本物の宛先への HTTPS の区間だけで、平文で流れるのは client が送ったダミーの値です。client と proxy の間は、client のホストの中か、`kuroko-client` と proxy の間の暗号化された接続です。
- 扱うのは HTTP/1.1 だけです。HTTP/2 しか話さないもの(gRPC など)は、規則を書いた宛先では失敗します。WebSocket などのプロトコルの切り替えにも対応していません。
- 規則のない宛先は、今までどおり中身に触れずに中継します。

### client のツールに環境変数を渡す

app(下の `claude-code`、`github`、`executor`)のないツールには、設定で環境変数を足せます。client は接続するたびに受け取り、シェルの環境に入れます。

```toml
[[http]]
host = "api.openai.com"
header = "Authorization"
value = "Bearer {secret}"
secret.command = ["op", "read", "op://dev/openai/key"]
dummy = "OPENAI_API_KEY"   # client には OPENAI_API_KEY=kuroko-dummy が届く
dummy_prefix = "sk-"       # 省略可。キーの形を確かめるツール向け(sk-kuroko-dummy になる)

[env]
OPENAI_BASE_URL = "https://api.openai.com/v1"
```

- ツールが送るためだけのキーは、規則の `dummy` に名前だけを書きます。値は kuroko が作り、本物は proxy が上書きします。
- `[env]` には、接続先やリージョンのように値がそのまま使われる設定を書きます。secret は書かないでください。`[[http]]` の secret を含む値があると、kuroko は起動しません。
- 同じ名前を app、`dummy`、`[env]` のうち 2 か所から設定すると、kuroko は起動しません。`PATH` や `LD_*` など、シェルや実行に関わる名前は設定できません。
- 値を変えたときは proxy を再起動します。client は接続し直したときに受け取り、開いているシェルでは次のコマンドから効きます。

### シェルを通らずに起動するプログラムに環境変数を渡す

`kuroko-client` は、環境変数をシェルの起動ファイルに入れるだけでなく、OS のユーザーごとの環境にも入れます。そのため、デスクトップのアプリや、systemd のユーザーのサービスとして常駐するプログラム(たとえば、`claude` を子プロセスとして起動する IDE のサーバー)にも届きます(ADR 0013)。

| | 参加したときに、動いているセッションへ | ログインのたびに読まれる場所 |
|---|---|---|
| macOS | `launchctl setenv` | `/Library/LaunchAgents/kuroko.client.env.plist`(`/etc/kuroko/env.launchd.sh` を実行する) |
| Linux(systemd) | `systemctl --user daemon-reload`(下の environment.d を読み直させる) | `/etc/environment.d/kuroko.conf` |

- 参加したときには、macOS は画面の前にいるユーザーに、Linux はユーザーのサービスが動いている全員に入れます。ログインのたびに読まれる場所は、全員に効きます。systemd のない Linux では、どちらも行いません。
- すでに動いているプログラムには届きません。常駐のサービスは、下のフックなどで再起動してください。

#### 値が変わったときにコマンドを実行する

client の設定ファイル `/etc/kuroko/client.toml` にフックを書くと、環境変数の値が変わったとき(最初の参加を含む)に、そのコマンドを root として `/bin/sh -c` で実行します。参加し直しても値が同じなら実行しません。

```toml
[hooks]
env_changed = "/usr/local/bin/restart-agents"
```

フックには、次の環境変数が渡ります。

- `KUROKO_CHANGED`: 変わった変数の名前(空白区切り。消えた名前も含む)。macOS で画面の前にいるユーザーが変わったときは、すべての名前

新しい値そのものは渡しません。root のシェルに proxy の送った変数を入れると、乗っ取られた proxy に root の権限を与えることになるためです。値が要るときは `/etc/kuroko/env.sh` を読んでください。

```sh
#!/bin/sh
# Linux で、agent というユーザーの IDE のサーバーを再起動する例
case " $KUROKO_CHANGED " in
  *" CLAUDE_CODE_OAUTH_TOKEN "*) systemctl --user -M agent@ restart my-ide-server ;;
esac
```

- `client.toml` は root の持ち物で、root 以外が書き込めない必要があります。そうでなければ、フックを実行せずにログに理由を出します。
- 設定はフックを実行するたびに読むので、書き換えても `kuroko-client` の再起動は要りません。
- フックの終わりは待ちません。失敗したときは、終了コードと標準エラー出力をログ(macOS は `/var/log/kuroko-client.log`、Linux は `journalctl -u kuroko-client`)に出します。
- `uninstall` は `client.toml` を消さずに残します。

### client に proxy の CA を信頼させる

proxy の CA は、最初の起動で `state/ca.pem` と `state/ca.key` に作られます。`kuroko-client setup` と `join` は、参加したときに受け取った CA 証明書を、macOS ではシステムのキーチェーンに、Linux では `/usr/local/share/ca-certificates/` に置いて `update-ca-certificates` で、信頼する証明書として登録します。`uninstall` で外します。Linux では `curl` など OpenSSL の証明書の束を読むツールも信頼します。

- macOS は、この登録のときに画面で承認を求めます。`setup` と `join` は、デスクトップのセッションの端末から実行してください。ssh 越しなど、画面の操作ができない場所からは登録に失敗します(参加そのものは成功し、登録だけやり直しが要ります)。
- システムのキーチェーンを使わないツールは、proxy の CA を信頼しません。macOS の `curl`、Node.js、Python の `requests` などです。これらは、規則を書いた宛先で証明書の検証に失敗します。ツールの接続先を `http://` にすれば、CA なしで使えます(上の平文の扱い)。ツールごとに CA を指定してもかまいません(`curl --cacert`、`NODE_EXTRA_CA_CERTS`、`REQUESTS_CA_BUNDLE` など)。
- 証明書を拒否されると、proxy はその client・宛先・TLS の実装(ClientHello の指紋)の組を覚え、次からはその組の通信を TLS を終端せずに中継します(ADR 0014)。secret は付きませんが、コンテナの中から公開のダウンロードなどができるようになります。最初の 1 回は失敗します。覚えた組は proxy を再起動するまで残るので、拒否したあとでツールに CA を指定しても、再起動するまで挿入されません。

## Claude Code に proxy のユーザーのログインを使わせる

```toml
[claude-code]
```

client の Claude Code は、proxy を動かしているユーザーの Claude Code のサブスクリプションのログインで動きます。client にはダミーのトークンしか置かれません(ADR 0008)。

- proxy を動かすユーザーで、先に `claude` を起動して `/login` を済ませておきます。proxy はそのログインを macOS ではキーチェーンから、ほかの OS では `~/.claude/.credentials.json` から読みます。ログインがなければ proxy は起動しません。
- proxy は `api.anthropic.com` と `mcp-proxy.anthropic.com` への要求の `Authorization` を、そのログインのトークンで上書きします。
- client には、参加や再接続のたびに `CLAUDE_CODE_OAUTH_TOKEN`(ダミー)、`CLAUDE_CODE_OAUTH_SCOPES`、`CLAUDE_CODE_SUBSCRIPTION_TYPE`、`CLAUDE_CODE_RATE_LIMIT_TIER` が届きます。`kuroko-client` はこれに `NODE_EXTRA_CA_CERTS`(`/etc/kuroko/ca.pem` に書いた proxy の CA。キーチェーンへの登録の承認は要らない)を足して `/etc/kuroko/env.sh`(zsh と bash)と `/etc/kuroko/env.fish` に書きます。zsh は `/etc/zshenv`、bash は `/etc/bashrc` に足した 1 行から読みます。fish は `/usr/local/share/fish/vendor_conf.d/kuroko.fish` から読みます。シェルを通らずに起動するプログラムには、OS のユーザーごとの環境で渡します(上の「シェルを通らずに起動するプログラムに環境変数を渡す」)。対話のシェルはプロンプトのたびに読み直すので、開いたままのシェルでも次のコマンドから新しい値が効きます。すでに動いているプログラムには届きません。
- トークンの期限が 5 分を切ると、proxy は proxy のユーザーで `claude mcp list` を実行し、Claude Code にトークンを更新させます。`claude` に `PATH` が通っている必要があります。
- 設定を変えたら proxy を再起動します。client は再接続したときに新しい環境変数を受け取ります。

## gh と git に proxy のユーザーの GitHub のログインを使わせる

```toml
[github]
# token.command = ["gh", "auth", "token"]   # 省略時。token.file = "..." も書ける
```

- トークンは、proxy の起動時に `gh auth token`(proxy を動かすユーザーの gh のログイン)から 1 回だけ読みます。トークンを変えたら proxy を再起動します。
- proxy は `api.github.com`、`uploads.github.com`、`raw.githubusercontent.com` への要求の `Authorization` を `Bearer <トークン>` に、`github.com`(git over HTTPS)への要求を `Basic`(ユーザー名 `x-access-token`)に上書きします。
- client には `GH_TOKEN`(ダミー)が届きます。gh はこれでログイン済みとして動きます。git には何も要りません。
- git over SSH には、下の ssh-agent を使います。

## executor に proxy のユーザーの Executor のログインを使わせる

[Executor](https://executor.sh) の CLI と MCP クライアントは、proxy だけが持つ Executor の資格で動きます。client にはダミーしか置かれません。

```toml
[executor]
# token.command = ["op", "read", "op://dev/executor/pat"]   # 省略時は proxy のユーザーの executor login を使う。token.file = "..." も書ける
# host  = "https://api.executor.sh"                          # 省略時。self-host なら自分の origin
# hosts = ["mcp.executor.sh", "api.executor.sh"]             # 省略時。host を変えたら必須
# upstream = "http://localhost:4400"                         # self-host に proxy から平文で届くとき。省略時は host に https でつなぐ
```

- `token` を書かなければ、proxy を動かすユーザーの `executor login` のサインインを使います。先にそのユーザーで `executor login` を実行し、ブラウザの承認画面で **Access** に scoped connection(使う app と、app ごとのツール)を、**Approvals** に承認のしかたを選んでください。この絞り込みはサーバー側で固定され、client から変えられません。proxy は起動時に `executor whoami` と `executor apps credential get`(Git の credential helper)を実行してアクセストークンを受け取り、期限が近づくと同じ命令で受け取り直します。更新は CLI 自身が行います。`executor` に PATH が通っていて、そのユーザーのキーチェーン(Linux では Secret Service)が読める必要があります。サインインがなければ proxy は起動せず、途中で切れたら挿入をやめてログに出します。
- `token` を書くと personal access token(PAT)を使います。PAT は Executor の Account settings → Tokens で作り、起動時に 1 回だけ読みます。PAT で絞れるのは組織と期限だけで、ツールや承認モードは絞れず、client 側が承認を自動にできます。CI のように、エージェント専用の組織で使うときのための選択肢です。
- proxy は `hosts` への要求の `Authorization` を `Bearer <トークン>` に上書きします。
- client には `EXECUTOR_ACCESS_TOKEN`(ダミー)と `EXECUTOR_HOST`(`host` の値)が届きます。executor CLI はこの 2 つで、`executor login` なしに動きます。`apps` の命令には `--organization` を付けてください(環境変数のトークンで動かすときの CLI の決まり)。Claude Code などの MCP クライアントは、`.mcp.json` に `"Authorization": "Bearer ${EXECUTOR_ACCESS_TOKEN}"` と書けば同じ資格で動きます。組織は client 側が `/org/<組織>/mcp` の URL や `--organization` で指定します。proxy は `X-Executor-Organization` に触りません。
- self-host では、`host` に `https://` の origin を書き、`hosts` に API と MCP のホスト名を書きます。CLI は MCP の宛先を `host` の `.well-known/oauth-protected-resource/mcp` から見つけるので、API と別の名前なら両方が要ります。self-host の証明書は proxy のホストが信頼している必要があります。
- self-host に TLS を用意したくないときは `upstream` を書きます。proxy は `hosts` への要求を、client との間は proxy の CA の https のまま、`upstream` へは平文の http で中継し、proxy のユーザーのサインインも `upstream` に対して行います(`executor login --host http://localhost:4400`)。Executor の container を proxy と同じ機械で動かすか、ssh の port forward で proxy の loopback に出してください。CLI が http を受け付けるのは loopback だけです。Executor 側は `BETTER_AUTH_URL` を既定の `http://localhost:4400` のままにします。トークンの検証は Host が設定済みの origin と違えばその origin に倒れるので、`host` の名前は Executor に知らせなくて構いません。client から見える名前は `host` のままで、`EXECUTOR_HOST` も変わりません。proxy と `upstream` の間はトークンが平文で流れるので、loopback か信頼できる網の中だけで使ってください。
- executor CLI は、サーバーの 401 をすべて「Run executor login」と表示します。proxy 側のサインインや PAT が切れたときもそう見えます。
- CLI は起動時に `github.com` の Release から実体を取ります。`[network]` で `github.com` を許していない client では動きません。

## ssh に proxy の鍵で署名させる

```toml
[network]
allow = ["github.com:22", "*.example.com:22"]   # ssh で接続してよい先も [network] で決める

[[ssh_agent]]
key.file = "/path/to/id_ed25519"   # key.command = [...] も書ける。起動時に 1 回読む
```

client の ssh には、proxy が ssh-agent として見えます(ADR 0009)。鍵は client に渡らず、署名だけを貸します。ssh は接続先と直接、暗号化したままつながるので、本物のホスト鍵を確かめられ、ポート転送なども使えます。

- **鍵は client 専用のものを作り、client に入らせたいホストにだけ登録してください。** proxy は接続先を確かめずに署名するので、鍵が使える範囲は、鍵を登録した場所そのものです。普段使いの鍵を渡すと、それが登録されたすべてのホストに入れます。GitHub のアカウントに登録した鍵は、そのアカウントが触れるすべてのリポジトリに使えます。リポジトリで絞るなら deploy key を使います。
- 署名するのは SSH のログインだけです。コミットなどほかのデータへの署名、鍵の追加、削除、ロック、転送された agent からの依頼は断ります。
- `kuroko-client` は、ホストのどのユーザーも使えるソケット `/var/run/kuroko/ssh-agent.sock` を作り、`SSH_AUTH_SOCK` をそこに向けます。
- `kuroko-client` は、ホストのすべての ssh に `ProxyCommand` で `kuroko-client ssh-connect %h %p` を使わせます(`/etc/ssh/ssh_config.d/kuroko.conf`)。ssh の接続先の名前が proxy に届き、proxy はその名前とポートを `[network]` で判定してつなぎます。この道を通らない直接の接続は、IP の範囲の `allow` になければ拒否されます。ほかの `ProxyCommand` や `-J` とは組み合わせにくくなります。

## テスト

```sh
mise exec -- cargo test
```

単体テストのほかに、同じプロセスの中で proxy と client を立てて、招待と承認による参加の成功と拒否、保留の上限、再接続トークンによる復帰と複製の検知を本物の TLS で確かめるテスト(`crates/integration-tests/tests/join.rs`)があります。パケットを受けて外へ中継するまでの一連の経路を通すテストはありません。

## curl で試す

`crates/proxy/examples/socks.rs` は手で試すための道具です。SOCKS5 で受けた接続を IP パケットに変えて、参加の手順を通さずに直接 router に流します。

```sh
mise exec -- cargo run -p kuroko --example socks -- config.toml
curl -x socks5h://127.0.0.1:1080 http://example.com/   # 名前を router に解決させる
curl --socks5 127.0.0.1:1080 http://192.168.1.10:5432/ # IP を直接指定する
```
