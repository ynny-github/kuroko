# kuroko

AI エージェントが動く環境に秘密情報を置かずに、認証の必要な通信を行えるようにするための道具。network の制御と secret の挿入だけを行う。

## Language

**proxy**:
client の通信を受け取り、宛先ごとに通すか通さないかを決め、必要な secret を挿入するもの。このツールの本体。
_Avoid_: router、broker、gateway

**client**:
通信を proxy に流す側の、ネットワーク上で 1 つのホストとして振る舞う単位。物理マシン 1 台、VM 1 台、コンテナ 1 つがそれぞれ 1 つの client であり、同じ OS の中のユーザーは別の client として区別しない。
_Avoid_: エージェント環境、sandbox

**secret**:
client に置かず、proxy だけが持つ認証情報。SSH の鍵や API のトークンなど。secret を使ってサーバーが発行する、目的と期限の限られた認証情報は含まない。
_Avoid_: credential、資格情報

**挿入**:
client が持たない secret を、proxy が client の通信に代わりに使うこと。
_Avoid_: 差し込み、injection

**拒否の記憶**:
proxy の CA を信頼せず証明書を拒否した相手を、client・宛先・ClientHello の指紋の組で覚えたもの。覚えた組の通信には挿入せず、中身に触れずに中継する。proxy のメモリにだけあり、再起動で消える。コードでは `Refusals`。
_Avoid_: ブラックリスト、除外リスト

**セットアップ**:
client の通信を proxy に流すために、client のあるホストで 1 回だけ行う準備。
_Avoid_: 導入、インストール

**所在**:
proxy のアドレスと id を 1 つの文字列にしたもの(`kuroko://<アドレス>/<proxy の id>`)。公開情報で、client はこれだけで proxy を見分けてつなぐ。招待は所在に合言葉を足したもの。コードでは `Location`。
_Avoid_: URL、エンドポイント

**招待**:
proxy が client の名前を決めて発行する、1 回限りで数分だけ有効な参加の資格。所在と合言葉を含む。承認する人がいない自動化のための形。
_Avoid_: token、トークン

**申し出**:
client が招待を持たずに、名前を添えて proxy に参加を求めること。proxy は接続を開いたまま承認を待ち、数と期限に上限を付ける(ADR 0020)。コードでは `Request`。
_Avoid_: 申請、リクエスト

**承認コード**:
proxy が申し出 1 件ごとに発行する乱数の文字列。client に見せ、人がそれを読んで proxy のホストで打つ。秘密ではなく、申し出を指し示す札。
_Avoid_: PIN、ワンタイムパスワード

**承認**:
人が proxy のホストで承認コードを打ち、その申し出の client を参加済みにすること。以後は招待で参加したものと同じ扱い。
_Avoid_: 許可、認可

**再接続トークン**:
proxy が参加を認めるたびに発行して client に渡す、1 回限りの乱数の文字列。client はこれだけをディスクに残し、再起動の後に新しい鍵で見せて、人の手なしに同じ名前の client として戻る。使うと新しいものに置き換わり、使用済みのものが来たら複製とみなして client を取り消す。既定では参加したときの接続元からしか受け付けない(ADR 0021)。
_Avoid_: refresh token、セッション、cookie

**参加**:
client が招待か承認によって、または再接続トークンで、proxy にその名前の client として受け入れられること。
_Avoid_: ペアリング、登録、enroll

**流し分け**:
client のあるホストの通信を、TUN を通して proxy に向けること。今はホストの全通信を流す(ADR 0016)。Tailscale の exit node に運ばせ、proxy が TUN から受ける形もある(ADR 0019)。管理者権限を持つ相手に対する守りの境界ではない。
_Avoid_: フィルター、横取りの条件

**規則**:
client の通信について、宛先ごとの扱いと、使う secret を決める設定。今はすべての client に同じ規則を当てる。
_Avoid_: policy、ルール

**app**:
ある道具に secret を挿入するために要るもの(宛先、上書きするヘッダー、client の環境変数、CA の読ませ方)をまとめた単位。
_Avoid_: profile、プロファイル、プラグイン

**ダミー**:
client に secret の代わりに置く値。proxy が本物で上書きするので、値そのものは使われない。
_Avoid_: placeholder、偽の secret
