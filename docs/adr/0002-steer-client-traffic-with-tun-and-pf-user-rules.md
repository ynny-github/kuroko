# client の通信は、TUN と pf のユーザー条件で proxy に流す

> ユーザー条件で流し分けることは [ADR 0016](0016-steer-only-the-whole-host.md) で取りやめた。今はホストの全通信を流す。

client の通信を、環境変数や各ツールの設定によらず proxy に流す必要がある(R2)。macOS の native では、`kuroko-client` が TUN を作り、pf の `route-to` 規則で対象のユーザーの外向きの TCP と UDP をその TUN に向ける。規則は `/etc/pf.conf` を書き換えず、既存の `com.apple/*` の下の anchor に読み込む。macOS 26.5 の VM で、proxy の設定を持たないユーザーの HTTP、HTTPS、大きな転送が proxy を通り、応答も元の接続に戻り、対象外のユーザーの通信は影響を受けないことを確かめた。

## Considered Options

- **proxy として待ち受け、各ツールに proxy を指定させる**(SOCKS5、HTTP CONNECT): 作るのは簡単だが、proxy の設定を読まないツールが通らず、R1 と R2 に反する。
- **マシン全体を TUN に流す**(tun2proxy の `--setup` と同じ形): ユーザーを選べず、人の通信も巻き込み、DNS の設定もマシン全体で変わる。
- **Network Extension**: ユーザーやアプリで選べるが、Apple の開発者署名と、利用者によるシステム拡張の承認が要る。
- **VM の NIC を直接受ける**: VM の client には有力だが、macOS の native には使えない。

## Consequences

- 名前解決は OS の別プロセスが行うので、proxy に届かない。接続は本物の IP 宛てに届くため、proxy は通信の最初の数バイト(TLS の SNI、HTTP の Host)からホスト名を読む。SSH のように読めない通信は、規則に結び付けた IP の範囲で判別する。
- pf の規則は IPv4 だけを TUN に向ける。kuroko は IPv6 を扱わないので、対象のユーザーの IPv6 は別の規則で拒否する。この規則がないと、IPv6 の通信は proxy を通らずに外へ出ることを、試験で確かめた。
- 規則の読み込みと TUN の作成には root が要る。セットアップのコマンドがこれを行う。
- 他の OS では、同じ役割を別の仕組み(Linux の nftables、Windows のドライバー)で担う必要がある。
