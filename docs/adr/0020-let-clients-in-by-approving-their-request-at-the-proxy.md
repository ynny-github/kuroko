# 参加を、client の申し出を proxy の側で承認する形でも受け付ける

状態: 実装済み。同じプロセスで proxy と client を立てる統合テストで、申し出から承認、承認後の再接続、接続が切れた申し出の消滅、保留の上限を確かめた。実機での確認はまだ。

ADR 0001 の招待は、再起動のたびに人が proxy で招待を出し、client のホストに貼り付ける必要がある。client が手元にない(VM、別のマシン)と、貼り付けのために ssh で入ることになり、手順が 2 か所にまたがる。そこで、ADR 0001 が「保留中の接続を、人が proxy の側で承認する」として検討した方式を足す。Tailscale が `tailscale up` でログイン URL を見せ、人がそれを別の場所で開いて承認するのと同じ形である。招待は、承認する人がいない自動化のために残す。鍵をディスクに残さない方針(ADR 0001)は変えないので、再起動のたびに承認は要る。変わるのは、人が手を動かす場所が proxy のホスト 1 か所になることである。

## 仕組み

- client は、proxy のアドレスと id(**所在**: `kuroko://<アドレス>/<proxy の id>`)と、自分が名乗る名前を `/etc/kuroko/proxy.toml` に保存する。どちらも公開情報で、鍵も合言葉も含まない。root の所有で root 以外が書けないときだけ読む。他人が書ければ、別の proxy の所在に書き換えて通信を引き込めるためである。
- 常駐の `kuroko-client` は起動のたびに、メモリの上で鍵を作り、所在の id の proxy にだけ接続し、`request <名前>` を送る。
- proxy は、その接続のために**承認コード**を発行して `pending <コード>` を返し、接続を開いたまま待つ。コードは 80 bit の乱数を base32 の 4 文字ずつ 4 組にしたもので、人が読んで打つ長さと、当てずっぽうが通らない長さの両方を満たす。proxy はコードそのものではなくハッシュを、名前、client の id、接続元、期限と一緒に `state/requests/` に置く。
- client はコードをログと、`kuroko-client setup` や `kuroko-client request` の端末に出す。
- 人は proxy のホストで `kuroko pending` で保留中を見て、`kuroko approve <コード>` で承認する。承認とは、`state/clients/<名前>` にその id を記録することであり、招待で参加したときと同じ記録になる。以後の扱い(24 時間の期限、同じ名前での置き換え、`revoke`)も同じである。
- `kuroko serve` は待っている接続ごとに 1 秒おきに記録を確かめ、記録されたら同じ接続に `ok <名前>`、CA、環境変数を送る。ここからは招待で参加したときと同じである。
- `kuroko pending` はコードを出さない。コードは client の画面にしかないので、承認する人は必ず client を見ることになり、同じ名前を名乗って申し出た別の相手を、名前や接続元だけで承認してしまうことがない。

### 流れ

```mermaid
sequenceDiagram
    participant H as 人
    participant A as kuroko approve / pending<br/>(proxy のホストの別プロセス)
    participant S as state/<br/>(requests/ と clients/)
    participant P as kuroko serve
    participant C as kuroko-client<br/>(client のホストで常駐)

    Note over C: 起動。鍵をメモリに作る。<br/>/etc/kuroko/proxy.toml の所在と名前を読む
    C->>P: TLS(所在の id と proxy の鍵を照合)
    C->>P: request agent-vm
    alt 待っている申し出が 16 件
        P-->>C: error too many requests ...(間を置いて申し出直す)
    else
        P->>S: requests/<コードのハッシュ> ← 名前, id, 接続元, 期限(10 分)
        P-->>C: pending ABCD-EFGH-IJKL-MNOP
        Note over C: コードをログと端末に出し、<br/>接続を開いたまま何も送らずに待つ
        loop 1 秒ごと、期限まで
            P->>S: clients/agent-vm に この id があるか
        end
        H->>C: 画面やログでコードを読む<br/>(sudo kuroko-client request でも見られる)
        H->>A: kuroko pending(名前、接続元、id、残り時間。コードは出ない)
        H->>A: kuroko approve ABCD-EFGH-IJKL-MNOP
        A->>S: requests/ の 1 件を消し(1 回限り)、<br/>clients/agent-vm ← id(招待と同じ記録)
        P->>S: 記録を見つける
        P-->>C: ok agent-vm、CA、環境変数
        Note over P,C: 以後は招待で参加したときと同じ
    end
```

申し出が入らずに終わる道は 3 つある。期限が来たら serve が `error` で切る。client が先に切ったら(読みが EOF)、serve は `requests/` の 1 件を消す。待っている間に client が何か送っても切る。どの場合も枠は返り、`kuroko approve` はそのコードで何もしない。

### client の session

```mermaid
stateDiagram-v2
    [*] --> 申し出中: 起動、または kuroko-client request<br/>鍵を新しく作る
    申し出中 --> 保留: pending <コード>(コードを表示)
    申し出中 --> 申し出中: error(上限)や接続の失敗<br/>1 秒から 30 秒まで間を空けて
    保留 --> 参加済み: ok(承認された)
    保留 --> 申し出中: error(期限切れ)。新しい鍵とコードで
    参加済み --> 再接続中: 接続が切れた
    再接続中 --> 参加済み: resume が ok
    再接続中 --> 再接続中: 接続の失敗
    再接続中 --> 申し出中: resume が error(取り消し、置き換え、24 時間の期限)<br/>新しい鍵で
```

招待で入った session は、`申し出中` の代わりに `join <合言葉>` を 1 回だけ試み、`再接続中` で `error` を受けたら止まって次の招待を待つ。それ以外は同じである。

## 保留の上限と期限

- 同時に待てる申し出は 16 件。超えた申し出は `error` で即座に断る。参加済みの client の通信には影響しない。
- 期限は 10 分。過ぎたら proxy が `error` で切る。client は新しい鍵とコードで申し出直し、新しいコードを出す。コードを読んでから打つまでの時間として 10 分あれば足り、長くしても占める枠は変わらない。
- 接続が切れた申し出は消す。proxy の再起動では `state/requests/` を空にする。接続が生き残らないので、申し出も残らない。
- proxy が拒否した(取り消された、置き換えられた、期限が切れた)client も、申し出で参加したものは申し出直す。取り消した client は `kuroko pending` に現れ続けるが、承認しなければ入れない。

## 守る条件

- 承認コードはコマンドの引数に書いてよい。合言葉と違って、コードを知っても proxy の状態フォルダーに書けなければ何もできない。
- client が待っている間に proxy に何かを送ったら切る。待っている接続は何も送らない約束である。
- 申し出の名前は招待の名前と同じ検査(`check_name`)を通す。

## Considered Options

- **招待だけのまま**: 変更がないが、再起動のたびに client のホストに手を伸ばす必要が残る。
- **client が切って問い合わせを繰り返す(ポーリング)**: 接続を抱えなくて済むが、承認の対象が「接続」から「鍵」に変わり、コードを鍵に結び付けて保存する必要が増える。接続を開いたまま待つほうが、切れたら消えるという単純な寿命になる。
- **保留の一覧から名前で承認する(コードなし)**: 貼り付けが要らないが、同じ名前を名乗った別の相手を見分けられない。
- **短いコードを両側で見比べる**: ADR 0001 が退けたとおり、一致する鍵を総当たりで作れる。ここでは proxy がコードを発行して接続に結び付けるので、client の側で作る余地がない。
- **Web の画面で承認する**: 今回は作らない。コマンドだけで済む範囲で始める。

## Consequences

- 再起動の後、人がすることは proxy のホストでの `kuroko approve` だけになる。client のホストに入る必要はない。
- client のログと `kuroko-client request` の端末に承認コードが出る。コードは秘密ではないが、どの client のものかは人が見て判断する。
- `state/requests/` のファイルが、proxy の異常終了で残ることがある。起動時に消すので、動いている proxy の一覧には出ない。
- 鍵を残さない方針は変わっていないので、承認も招待も再起動のたびに要る。これを無くす候補は ADR 0001 のとおりである。
