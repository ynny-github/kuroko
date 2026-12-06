# client の環境変数は、proxy が app ごとに決めて配る

ツールに secret の代わりのダミーや CA の場所を教える環境変数は、proxy が規則と一緒に app ごとに決め、client が接続するたびに送る。`kuroko-client` は受け取った一覧で client のユーザーの環境を置き換えるので、proxy の設定を変えて再起動すれば、client は再接続したときに追従する。利用者が client で別の手順を踏むことはない。

app は kuroko のコードで書き、app ごとに専用の設定を持つ(最初は `claude-code` だけ)。proxy の中で展開し、client に送るのは環境変数の一覧だけなので、client は app を知らない。利用者が app を足す仕組みは、まだ作らない。

app のないツールには、利用者が設定で変数を足せる。足す変数は、間違えたときの害の違う 2 種類に分ける。

- **ダミー**: ツールが送るためだけのキー。`[[http]]` の規則に `dummy = "OPENAI_API_KEY"` と名前だけを書き、値は kuroko が `kuroko-dummy` として作る。キーの形を確かめるツールのために、`dummy_prefix` で先頭を足せる。値を書かせないので、ダミーの欄に本物のキーを書く間違いが起こらない。規則と一緒に書くので、規則を消せばダミーも消える。
- **普通の設定**: 接続先の URL やリージョンのように、値がそのまま使われるもの。`[env]` に値を書く。ここは secret を書かない場所である。proxy は起動時に、`[env]` の値が `[[http]]` の secret を含んでいたら止まる。貼り間違いを捕まえるためで、手で書いた secret は防げない。

app、ダミー、`[env]` のどれか 2 つが同じ名前を設定したら、proxy は起動しない。

## 守りの境界

client は、乗っ取られた proxy からは守らない。client は proxy の CA を信頼しているので、乗っ取られた proxy は環境変数を使わなくても HTTPS の中身を書き換えられる。client が確かめるのは、受け取った一覧で client が壊れないことだけである。

- 名前は `[A-Za-z_][A-Za-z0-9_]*`、値は改行と NUL を含まないこと。値は引用してから書き出し、シェルの文として解釈されないようにする。
- `PATH`、`HOME`、`DYLD_*`、`NODE_OPTIONS` など、一般的で増えない名前と、`kuroko-client` 自身が設定する CA の変数は受け付けない。これは設定の書き間違いで client を壊さないための一覧であり、守りの境界ではない。proxy も起動時に同じ確認をして、書き間違いを早く知らせる。
- 環境変数の値に `{secret}` は書けない。secret が client に渡る道は作らない。

## claude-code の subscription

Claude Code の subscription(`/login` のログイン)は、proxy を動かすユーザーでログインしておく前提にする。proxy はそのログインの認証情報を読み、`api.anthropic.com` と `mcp-proxy.anthropic.com` への要求の `Authorization` を本物のアクセストークンで上書きする。client には `CLAUDE_CODE_OAUTH_TOKEN` にダミーを、`CLAUDE_CODE_OAUTH_SCOPES`、`CLAUDE_CODE_SUBSCRIPTION_TYPE`、`CLAUDE_CODE_RATE_LIMIT_TIER` に proxy のログインの値を配る。

Claude Code は環境変数で渡されたトークンを、手元で推論だけの権限とみなし、プロフィールや claude.ai のコネクターの要求を送らない。`CLAUDE_CODE_OAUTH_SCOPES` はこの手元の判断だけを変える。実際の権限は、proxy が差し込む本物のトークンでサーバーが決める。Claude Code 2.1.287 で、この変数がないとコネクターの要求が送られず、あると送られて通ることを確かめた。

client に届くのはダミーだけで、更新用トークンと `/login` の本物のアクセストークンは届かない。client の Claude Code はダミーを期限のないトークンとして扱い、自分では更新しない。proxy は上書きのたびに保存先の新しい値を使うので、proxy のユーザーの Claude Code が更新すれば、client はそのまま追従する。

一方、本物のトークンを使ってサーバーに発行してもらう、目的と期限の限られたトークン(組織のメモリ、Claude Design、クラウドセッションなど)は、応答として client に届く。これは受け入れる。client は proxy につながっている間、本物のトークンの権限をもともと使えるので、増えるのは、そのトークンが proxy を通らずに、client を外した後も期限まで使えることだけである。

## Considered Options

- **ダミーも普通の設定も区別せずに `[env]` に書かせる**: 一番単純だが、ダミーの欄に本物のキーを書く間違いを防げず、上書きの規則を消してもダミーが残る。よく使うツールは、これまでどおり app にまとめ、宛先、ヘッダー、ダミーの形を一度書けば済むようにする。
- **client に許可する名前の一覧を持たせる**: 新しいツールに対応するたびに client を更新することになり、proxy への追従と合わない。
- **名前や値の形(`*_API_KEY` など)で絞る**: `AWS_REGION` のようにキーと一緒に変えたい名前や、URL の値を弾いてしまう。乗っ取られた proxy への守りにもならない。
- **`claude setup-token` のトークンだけを使う**: client が推論だけの権限とみなすので、コネクターなどが使えない。
- **`/login` が作る認証情報のファイルを、ダミーで client に作る**: client が Claude Code の保存場所と形式を知る必要がある。macOS ではユーザーのログインキーチェーンに書くことになり、root の常駐側からは書きにくい。ダミーの更新用トークンを使った更新を、proxy が横取りして答える必要もある。
- **client の `/login` を proxy が横取りして、本物のトークンを抜き取る**: 応答の書き換えが要り、proxy の仕事が増える。proxy のユーザーでログインしておけば要らない。
- **設定を起動中に読み直して、つながっている client に送る**: proxy と client の間の接続に、パケット以外の知らせを流す仕組みが要る。再起動で足りるうちは作らない。

## Consequences

- 環境変数は、変更の後に起動したプロセスにしか届かない。動いているエージェントは起動し直す必要がある。
- `kuroko-client` は環境変数を zsh と bash 用、fish 用のスクリプトに書き、GUI のアプリには `launchctl setenv` で渡す。シェルが読む行は、zsh と bash ではシステムの起動ファイルに足し、`--user` のときはそのユーザーの uid のときだけ読むようにする。zsh には置くだけで読まれる場所がなく、どこかの起動ファイルに 1 行が要るためである。fish では `--user` のとき、そのユーザーの `conf.d` に、そのユーザーの権限で置く(root が書くと、ホームに置かれたリンクでほかのファイルを書き換えさせられる)。ユーザーが自分で消しても、通信できなくなるだけである。対話のシェルはプロンプトのたびにスクリプトを読み直すので、開いたままのシェルでも次のコマンドから新しい値が効く。すでに動いているプログラムには届かない。`uninstall` でどれも戻す。
- CA の変数は app によらず、`kuroko-client` が自分で `NODE_EXTRA_CA_CERTS` だけを足す。指す先は、接続のたびに書き出す proxy の CA のファイルなので、キーチェーンへの登録(画面での承認)がなくても Node.js 系のツールは CA を信頼する。これで ADR 0007 の、システムのキーチェーンを見ないツールが CA を信頼しない問題の一部が、ツールごとの設定なしで解ける。証明書の束を置き換える型の変数(`SSL_CERT_FILE`、`REQUESTS_CA_BUNDLE`)は、OS の信頼する証明書に proxy の CA を足した束を作る必要があるので、まだ扱わない。
- `CLAUDE_CODE_OAUTH_SCOPES`、`CLAUDE_CODE_SUBSCRIPTION_TYPE`、`CLAUDE_CODE_RATE_LIMIT_TIER` は Claude Code の文書にない変数であり、Claude Code の更新で使えなくなることがある。`claude-code` の app は、そのときに直す前提で持つ。
- Claude Code 2.1.287 は、トークンを使う処理の直前に、期限の 5 分前を過ぎていれば更新する。決まった時刻に更新する処理は見当たらない。そのため proxy のユーザーで Claude Code を使わない間は、アクセストークンの期限が切れる。そこで proxy は、保存先の期限が 5 分前を過ぎていたら、proxy のユーザーで `claude mcp list` を実行して Claude Code に更新させる。推論を使わずに、トークンを使う処理を通るからである(`claude auth status` では更新されないことを確かめた)。更新の手順、ロック、保存先への書き戻しは Claude Code に任せ、proxy では作らない。アクセストークンの期限は 8 時間である。
