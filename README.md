# kuroko

エージェントが動く環境の通信をすべて受け取り、宛先ごとに通すか拒否するかを決める router です。
OS 固有の機能は使いません。通信を kuroko まで運ぶ仕組み(VM の NIC、TUN など)は含みません。

## 動かし方

```sh
mise install
mise exec -- cargo build --release
target/release/kuroko config.toml [client]
```

入口は 2 種類あります。判定の規則と記録は共通です。

### proxy として待ち受ける

```sh
target/release/kuroko config.toml [client] --listen 127.0.0.1:1080
```

指定したアドレスで SOCKS5 と HTTP の CONNECT を受けます。エージェント側は proxy として指定します。

```sh
export HTTPS_PROXY=http://127.0.0.1:1080 ALL_PROXY=socks5h://127.0.0.1:1080
```

```
# ~/.ssh/config
Host *
    ProxyCommand nc -X connect -x 127.0.0.1:1080 %h %p
```

- 宛先はエージェントが要求の中で名前か IP で指定します。名前は拒否リストと、IP は `allow_ip` と照合します。
- kuroko 自身は通信を止めません。エージェントが kuroko を通さずに外へ出られないようにするのは、OS のファイアウォールの役目です(macOS の pf、Windows のファイアウォール、Linux の nftables で、エージェントのユーザーの外向き通信を loopback 以外すべて拒否する)。
- このポートにつないだものは、すべてその client として扱います。同じマシンの他のユーザーからも届く点に注意してください。
- `http://` の URL をそのまま中継する方式(CONNECT を使わない proxy)と、SOCKS5 の UDP には対応していません。

### TUN で受け取る

TUN を作る役と、判定や鍵を扱う役は、別の実行ファイルです。

- `kuroko-tun`: TUN インターフェースを作り、パケットをそのまま運ぶだけ。root が必要。設定も鍵も持たない。
- `kuroko`: 運ばれてきたパケットを受けて判定する。一般ユーザーで、別のマシンでも動かせる。

`kuroko-tun` は `--` の後に書いたコマンドを起動し、その標準入出力にパケットを流します。

```sh
# 同じマシンの別ユーザーで router を動かす
sudo kuroko-tun -- sudo -u router kuroko /path/to/config.toml

# 別のマシンで router を動かす(鍵と設定はそのマシンにだけ置く)
sudo kuroko-tun -- sudo -u me ssh router-host kuroko /path/to/config.toml
```

起動時にインターフェース名とゲートウェイのアドレスを標準エラーに出します。エージェント側の設定は要りませんが、エージェントの通信を TUN へ向ける経路の設定は OS の側で行います。`kuroko-tun` は経路を変更しません。
`kuroko-tun` 自身と、それが起動したコマンドの通信が TUN に戻らないようにしてください。下の例のようにユーザーを条件にすれば、エージェント以外のユーザーの通信は対象になりません。

macOS で特定のユーザーの通信だけを向ける pf の規則の例です(`utun5` は起動時に表示された名前に、`agent` は対象のユーザーに置き換える)。`/etc/pf.conf` は書き換えず、既存の `com.apple/*` の下に読み込みます。

```
pass out quick route-to (utun5 10.209.0.2) inet proto { tcp udp } from any to ! 127.0.0.0/8 user agent
block return out quick inet6 proto { tcp udp } from any to ! ::1 user agent
```

```sh
sudo pfctl -E                                   # 表示された Token を控える
sudo pfctl -a com.apple/kuroko -f rules.pf
# 戻すとき
sudo pfctl -a com.apple/kuroko -F all
sudo pfctl -X <Token>
```

kuroko は IPv6 を扱わないので、2 行目で対象のユーザーの IPv6 を拒否します。これがないと、IPv6 の通信は kuroko を通らずに外へ出ます。

エージェントの名前解決が kuroko を通らない環境(同じマシンの別ユーザーなど)では、接続は本物の IP 宛てに届きます。その場合は `sniff` を有効にします。

```toml
[client.default]
sniff = true

[[client.default.ssh]]
host = "github.com"
ip = ["140.82.112.0/20"]   # この範囲への 22 番を github.com とみなす。省略すると host をその場で名前解決して照合する
```

- `sniff = true` のとき、IP 宛ての接続は最初の数バイトからホスト名を読みます(TLS の SNI、HTTP の Host)。読めた名前を、名前で指定された接続と同じに扱います。エージェントが選んだ IP は使わず、kuroko が自分で名前解決した先につなぎます。
- ホスト名が読めない接続(3 秒以内に何も送らない、TLS でも HTTP でもない)は、`allow_ip` か `ssh` の規則に一致しなければ拒否します。
- SSH には読めるホスト名がないので、`ssh` の規則の `ip`(なければ `host` の名前解決の結果)と宛先の IP を照合します。

### パケットを受け取る

`--listen` を付けないと、標準入力から IP パケットを読み、標準出力へ IP パケットを書きます。
パケットは 1 つずつ、先頭に長さ(4 バイト、ビッグエンディアン)を付けて並べます。
判定の記録は、1 件につき 1 行の JSON で標準エラーに出ます。
`client` を省略すると `default` を使います。

## 設定

```toml
[client.default.dns]
deny = ["evil.example.com", "*.tracker.example"]

[[client.default.allow_ip]]
cidr = "192.168.1.10/32"
port = 5432              # 省略するとすべてのポート
```

## 判定の規則

| 通信 | 扱い |
|---|---|
| DNS(UDP の 53 番、宛先は問わない) | kuroko が答える。A レコードには仮のアドレス(`198.18.0.0/15`)を返す。`dns.deny` の名前には「存在しない」を返す。A 以外には空の答えを返す |
| 仮のアドレスへの TCP / UDP | 対応するホスト名を kuroko が自分で名前解決し、そこへ中継する |
| それ以外の IP への TCP / UDP | `allow_ip` に一致する場合だけ中継する |
| IPv6、ICMP | 捨てる |

- `*.example.com` はサブドメインだけに一致し、`example.com` 自体には一致しません。
- ホスト名がループバック、プライベート、リンクローカルなどの内部アドレスに解決された場合は、そのアドレスが `allow_ip` にない限り拒否します。エージェントが用意した名前で kuroko のマシンや LAN に届くのを防ぐためです。
- 拒否した TCP は、受けた直後に閉じます。
- UDP の中継は、60 秒通信がなければ終了します。

## SSH のログインを肩代わりする

```toml
[[client.default.ssh]]
host = "github.com"
port = 22                # 省略すると 22
```

この宛先への SSH は kuroko が終端し、kuroko が持つ鍵で本物の宛先にログインし直します。
エージェント側は鍵を持つ必要がなく、どんな認証を申し出ても受け入れられます。ユーザー名はエージェントが指定したものをそのまま使います。

鍵の取得元は規則ごとに `key` で選びます。

```toml
key = "agent"                                              # 省略時。ssh-agent(SSH_AUTH_SOCK)に署名を頼む
key.command = ["op", "read", "op://dev/github/private_key"] # 起動時に実行し、出力を鍵として読む
key.file = "/path/to/id_ed25519"                           # 起動時にファイルから読む
```

- `agent` では鍵は ssh-agent の外に出ません。ssh-agent にある鍵を順に試します。
- `command` と `file` では、鍵は起動時に 1 回読み込まれ、kuroko のメモリに置かれます。読み込めなければ kuroko は起動しません。パスフレーズ付きの鍵には対応していません。

- 本物の宛先のホスト鍵は、kuroko を動かすユーザーの `~/.ssh/known_hosts` に登録されている必要があります。未登録や不一致の場合はログインを拒否します。
- エージェントに見せるホスト鍵は、指定がなければ kuroko が起動のたびに作ります。固定する方法は下の「ホスト鍵を固定する」を見てください。
- 中継するのはコマンド実行、シェル、サブシステム(sftp)です。ポート転送、X11、agent の転送は断ります。
- 規則のない宛先への SSH は、ほかの TCP と同じく中身に触れずに中継します。

### ホスト鍵を固定する

エージェントの ssh から見ると、接続先のホスト鍵は本物のものではなく kuroko のものになります。
鍵を固定して、その公開鍵をエージェント側で信頼させると、ホスト鍵の検証を切らずに使えます。

```sh
ssh-keygen -t ed25519 -N '' -f kuroko_host_key   # kuroko 側で 1 回だけ作る
```

```toml
[client.default]
ssh_host_key.file = "/path/to/kuroko_host_key"   # key と同じく command も使える
```

エージェント側の `known_hosts` に、公開鍵(`kuroko_host_key.pub` の先頭 2 項目)を 1 行置きます。`*` はすべての宛先に一致します。

```
* ssh-ed25519 AAAA...
```

## テスト

```sh
mise exec -- cargo test
```

単体テストだけがあります。パケットを受けて外へ中継するまでの一連の経路を通すテストはありません。

## curl で試す

`examples/socks.rs` は手で試すための道具です。SOCKS5 で受けた接続を IP パケットに変えて router に流します。

```sh
mise exec -- cargo run --example socks -- config.toml
curl -x socks5h://127.0.0.1:1080 http://example.com/   # 名前を router に解決させる
curl --socks5 127.0.0.1:1080 http://192.168.1.10:5432/ # IP を直接指定する
```
