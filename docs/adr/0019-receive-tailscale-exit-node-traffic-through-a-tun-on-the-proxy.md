# Tailscale の exit node が運んだ通信を、proxy が TUN から受ける

状態: 実装済み。2026-12-17 に Ubuntu 26.04 と Tailscale 1.106.6 の exit node と、Ubuntu 24.04 の client(VM)で、参加、CA、仮の IP と MagicDNS の名前解決、exit node 越しの HTTP と HTTPS の中継(IPv4、IPv6)、送信元 `100.x` の保存、IP 直指定の拒否、`revoke` 後に resolver が戻って本物の IP への通信が拒否されることを確認した。直結の経路では 5 MB の取得が約 20 MB/s だった。client の Claude Code は、ダミーのトークンのまま proxy の挿入で動いた。

client が proxy に届く経路は、これまで client のホストの TUN と carrier の TLS だった。別の場所にある client を Tailscale 越しに proxy へ届けたいが、`kuroko-client` の流し分けは同じホストの tailscaled の通信も TUN に入れるので、carrier が proxy に届く道(Tailscale)と、Tailscale が外に出る道(carrier)が互いに依存して、どちらも立ち上がらない。そこで、packet を運ぶ役だけを Tailscale に渡す形を足す。proxy のホストを Tailscale の exit node にし、client(エージェントのホスト)の全通信を exit node に運ばせ、exit node に届いた転送の packet を、proxy が TUN から直接読む。それ以外(参加、CA の信頼、ダミーの環境変数、ssh の署名、宛先の判定、secret の挿入、名前解決の答え)は、今までどおり kuroko が行う。

## 仕組み

proxy のホスト(Linux)では、root が一度だけ次を用意する。kuroko は TUN を作らず、経路も触らない。

```sh
ip tuntap add mode tun user kuroko name kuroko0 && ip link set kuroko0 up
ip rule add iif tailscale0 lookup 209               # -6 も同じ
ip route add default dev kuroko0 table 209
sysctl -w net.ipv4.conf.kuroko0.rp_filter=2          # 返事の送信元は宛先の IP
nft add rule inet kuroko forward iifname tailscale0 oifname != kuroko0 drop   # 規則が消えても素の exit node にならない
tailscale up --advertise-exit-node --snat-subnet-routes=false
```

- `tailscale0` から入った転送の packet だけが経路表 209 に入り、`kuroko0` へ向く。proxy 自身の通信はこの規則に当たらず、通常の経路で外へ出る。ホスト自身宛ての packet は `local` の表が先に効くので、TUN には入らない。
- proxy は設定に書いた TUN を一般ユーザーのまま開き、1 つの client として router につなぐ。router の受け口を「長さ付きのバイト列」から「packet の流れ」に広げ、TLS の carrier と TUN の両方がそこに入る。
- 返事は router が宛先の IP を送信元にして TUN に書き、カーネルが `100.x` 宛てとして `tailscale0` から client に返す。
- SNAT を切るのは、client の `100.x` を送信元に残すためである。WireGuard で認証された相手に結び付いた値なので、後で client の見分けに使える。

```toml
[tun]
device = "kuroko0"
client = "tailnet"          # 判定の記録に出る名前

[dns]
listen = "100.proxy:53"     # client からの問い合わせを受ける口。53 番は setcap か nftables の転送で
passthrough = ["*.tailnet-name.ts.net"]   # MagicDNS の名前は 100.100.100.100 にそのまま聞く
```

client では、Tailscale を入れて exit node を選び、`tailscale up --accept-dns=false` にして、`kuroko-client` を「TUN を作らない」選択肢でセットアップする。この `kuroko-client` は、tailnet 越しに proxy の `100.proxy:7000` へ TLS で参加し、CA の信頼、環境変数、ssh の署名の仲介を今までどおり行い、client の resolver を `100.proxy`(kuroko の DNS の口)に向ける。TUN、流し分け、キルスイッチは持たない。

名前解決は次のとおり動く。client の問い合わせは tailnet の経路で kuroko の DNS の口に直接届く(exit node の転送ではない)。kuroko は tailnet の名前(`passthrough`)だけを proxy のホストの tailscaled の resolver(`100.100.100.100`)にそのまま聞いて本物の `100.x` を返し、それ以外には仮の IP を返す。client は仮の IP につなぎ、その packet が exit node に転送されて TUN に入るので、名前での判定が今までどおり効く。DNS の口が仮の IP を払い出す対応表は、TUN の client のものを使う。

役割の分担は次のとおりである。

| 役割 | 担うもの |
|---|---|
| client の packet を proxy のホストまで運ぶ。暗号化と送信元の認証 | Tailscale |
| `tailscale0` から入った packet を `kuroko0` へ回す。返事を戻す | Linux の経路制御(root の準備) |
| 参加、client の見分け、CA、環境変数、ssh の署名 | `kuroko-client`(TUN なし)と proxy |
| 宛先の判定、secret の挿入、名前解決の答え | proxy |

## Considered Options

- **client のホストで `kuroko-client` と tailscaled を同居させ、tailscaled の通信を流し分けから除く**: Linux なら tailscaled が自分の通信に付ける印(`0x80000/0xff0000`)を `ip rule` とキルスイッチで通す数行で済み、kuroko の作りを変えない。1 台の client を Tailscale 越しに届かせるだけなら、こちらが小さい。ただし macOS の pf には印がなく、tailscaled の通信を見分けられない。この ADR はそれを置き換えるものではなく、client に TUN を作らせない別の形を足す。
- **exit node に `kuroko-client` を入れ、転送の通信を TUN で運ぶ**: ADR 0015 のとおり、いまの client は転送も流すので、コードを変えずに動く。しかし packet を TUN と TLS に二重に包んで別ホストの proxy へ運び、MASQUERADE で送信元を失い、tailscaled 自身の通信を proxy の規則で許す必要があり、DNS は偶然 proxy を通る。「このホストの通信を流す」道具をルーターとして使う形で、筋が悪い。
- **TPROXY で転送の接続を proxy のソケットに引き渡す**: 透過 proxy の標準の作りだが、packet ではなく接続を受けるので router の作りと噛み合わず、TCP、UDP、DNS、ICMP を別々に受ける必要がある。TUN の入口のほうが変更が小さい。
- **tailnet の global nameserver を kuroko に向ける**: exit node を使っていない端末も kuroko に聞きに来て、仮の IP を受け取って壊れる。送信元で答えを分ければ避けられるが、kuroko が tailnet 全体の DNS サーバーになる。client の resolver を直接向ければ、Tailscale の管理画面に依存せず、kuroko の中で完結する。
- **exit node のホストの resolver を kuroko に向ける**: tailscaled が中継する client の問い合わせはこれで kuroko に届くが、proxy 自身の名前解決と、`claude`、`op`、`gh` などホストの CLI も仮の IP を受け取って壊れる。中継の問い合わせとホストの問い合わせは送信元で見分けられない。
- **`sniff = true` で名前を読む**: DNS の口を作らずに済むが、TLS でも HTTP でもない通信(ssh、生の TCP、UDP)は IP の `allow` でしか判定できなくなる。DNS の口のほうが、名前での判定をそのまま保てる。
- **client の `kuroko-client` にキルスイッチを持たせる**: Tailscale が落ちた間、client の通信は proxy を通らず直接外へ出る。しかし client が持つ認証情報はダミーだけなので、推論の呼び出しが失敗してエージェントは次の行動を取れない。残るのは、迂回の前に動き出していた処理と、仕込まれていた常駐の処理で、これはプロセスの隔離の領分として要件の対象外である。キルスイッチを持たないことで、client 側は OS の仕組み(nftables、pf)に一切触れず、macOS の client もそのまま使える。
- **送信元の `100.x` を使わず、exit node を使う client をすべて 1 つの client とだけ扱う**: いまは規則が全 client 共通なので、最初はこれで足りる。SNAT を切っておくのは、後で client ごとに分けるための備えである。

## Consequences

- 誰の packet が proxy に届くかを決めるのは、招待ではなく Tailscale の ACL(誰が exit node を使えるか)になる。**exit node を使える端末は、参加している client に限る**こと。exit node を使えれば、参加していない端末でも、許された宛先への中継と、TUN の向こう側の決まったアドレスへの ssh の署名の依頼が届くためである(ADR 0009 の「同じホストのほかのユーザーも頼める」が、tailnet の端末に広がる)。参加している client の `100.x` と packet の送信元を突き合わせて、参加していない送信元を断るのは、次の段階で行う。
- client には「参加するまで止める」(ADR 0004)がない。Tailscale が落ちた間は通信の制御(R2、R6)が効かないが、secret は漏れない(N6)。`kuroko revoke` は参加を切り、以後の認証付きの要求と推論を失敗させる。
- tailnet の名前への通信は kuroko を通らず、Tailscale の経路で直接つながる。`[network]` の判定は tailnet の中には及ばない。
- exit node を使う client の通信はすべて 1 つの TUN の client に入り、smoltcp の stack 1 つで処理される。ソフトウェアの暗号しかない機械(Raspberry Pi 4 など)では、1 コアの速さが全 client の上限になる。
- proxy のホストは Linux に限る。root の準備は再起動後も保つこと。`iif` の規則が消えると packet は通常の経路で外へ出るが、`forward` の drop があるので、素通しにはならず止まる。
- `--snat-subnet-routes=false` が exit node の通信にも効くことを Tailscale は不具合として扱っている(issue #18725)。効かなくなったら、`tailscale0` から入る packet を conntrack の対象外(`notrack`)にして MASQUERADE を避ける。1.106.6 では、この flag で MASQUERADE の規則が消えることを確認した。
- 判定の記録は、exit node を使う全 client が TUN の client の名前で出る。どの client かは送信元の `100.x` で追う。
- MagicDNS は client の `--accept-dns=false` と kuroko の `passthrough` で保つ。proxy のホストでは tailscaled に DNS を任せたままでよく、ループしない。
- client(Linux)の resolver は、tailscale0 のリンクではなく systemd-resolved の global の設定(`resolved.conf.d` の drop-in)で向ける。`--accept-dns=false` でも、`tailscale set` のたびに tailscaled はそのリンクの DNS 設定を消すので(1.106.6 で確認)、リンクの設定だと戻すまでの間、物理のリンクの resolver に本物の IP を聞きに行き、その答えが cache に残って proxy に拒否され続ける。
- resolver を proxy に向けるのは、`kuroko-client` が proxy とつながっている間だけである。daemon の起動と停止、接続が切れたとき(proxy の再起動、Tailscale の停止、`revoke`)に元へ戻し、つながり直したときに向け直す。向けたままだと、tailscaled 自身が control server の名前を host の resolver で引くため、再起動の後に tailnet の中の proxy へ聞きに行って登録が終わらず、Tailscale が二度と上がらない(実機で確認)。つながっていない間は本物の IP への通信が exit node 経由で proxy に届き、`allow` の IP の範囲以外は拒否される。
- proxy の userspace の TCP(smoltcp)には輻輳制御がなく、window ぶんを一度に送る。client と exit node が DERP の中継でつながっていると、exit node の tailscaled が中継の queue からあふれた packet を捨て(`magicsock_send_derp_dropped`)、取得が数 KB/s まで落ちた。直結なら約 20 MB/s 出る。exit node の UDP 41641 を開ければ、client が symmetric NAT の裏でも直結になった(2026-12-19、Lima の user-mode network で確認)。中継でも出るようにするには、netstack-smoltcp に輻輳制御(smoltcp の cubic)を入れる必要がある。
- IPv6 も同じ経路で扱う(`ip -6 rule`、経路表 209 の `::/0`)。Tailscale の `--stateful-filtering` は 1.106.6 では既定で off だった。on にしたときの返事の扱いは未確認。
- `kuroko-client` の TUN なしの選択肢は、client の `setup` の 1 つの flag として足し、feature(`env`、`http`、`ssh`)には手を入れない。
