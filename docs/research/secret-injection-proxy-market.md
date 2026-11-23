# AI エージェント向け proxy 型 secret injection ツールの市場調査

- 調査日: 2026-11-22(特記のない数値・状態はすべてこの日に取得)
- GitHub の star 数・最終 push 日・作成日は `gh api repos/<owner>/<repo>` の値
- 表記: **[確認]** = 一次情報(公式ドキュメント、公式ブログ、リポジトリ、仕様)で確認。**[二次]** = 報道や検索結果の要約でのみ確認。**[推測]** = 調査者の解釈
- 結論は出していない。判断材料の整理のみ

## 要点

1. **HTTP(S) の「プレースホルダーを見せて proxy で本物に差し替える」機能は、2026 年中に主要プラットフォームの標準機能になった。** Claude Code 本体(sandbox の `mask` モード)、Codex CLI(`credential_masking`)、Claude Managed Agents、OpenAI Agents API、Gemini Managed Agents、Docker Sandboxes、Vercel / Deno / Daytona / E2B / Modal / Cloudflare の各 sandbox がすべて持っている [確認]。
2. **ローカル・個人向けでも HTTP は既に埋まっている。** Claude Code と Codex CLI は自前で持ち、エージェント非依存では Docker Sandboxes(ローカルは無料)、nono(5,068 star)、OpenShell(21,853 star)、Varlock(4,988 star)がある [確認]。
3. **専業 OSS の先行 2 つは個人向けから離れた。** Infisical Agent Vault(2,521 star)は OSS 単体版を「個人プロジェクトを含め非推奨」とし Infisical 本体へ統合。OneCLI(3,651 star、YC S26)は「チーム向けエージェントハーネス」に転換 [確認]。理由が「個人向けでは収益化できない」なのかは未確認 [推測の余地あり]。
4. **HTTP 以外は、プラットフォーム側がほぼ手を付けていない。** Claude Code の公式ドキュメントは sandbox 内で「素の `ssh` とほとんどの DB ドライバーは接続できない」と明記し、Modal と Infisical の proxy は gRPC / WebSocket 非対応と明記している [確認]。
5. **ただし HTTP 以外にも先行例はある。** Infisical Agent Vault は PostgreSQL / MySQL / SSH を proxy 側ログインで提供済み(Infisical 基盤が必要)。個人向けローカル OSS では Cloak(postgres / mysql / ssh / http、3 star)、mcp-warden(14 star)などがあるが、いずれも star が一桁〜二桁にとどまる [確認]。
6. **需要の証拠は「問題の存在」については強く、「個人が専用ツールにお金や手間を払う」については弱い。** インシデントや CVE、Show HN の反応(150 点前後)、Infisical の Series B(4,000 万ドル、Agent Vault 注力を明言)はある一方、同種の個人向け OSS が数十個あって大半が star 20 未満である [確認]。
7. **HTTP 以外は「通信中の値の差し替え」では実現できず、プロトコルごとの終端と再認証が必要。** SCRAM はパスワードを送らず、SSH 公開鍵認証の署名はセッション ID を含むため [確認]。実装コストは HTTP より一段高い [推測]。

## 1. 競合・類似物の比較

### 1.1 最も近いもの(エージェント向け credential proxy 専業 / 機能)

| 名前 | 何をするか | proxy 型か | 対応プロトコル | 対象 | OSS / 価格 | 活発さ |
|---|---|---|---|---|---|---|
| Infisical Agent Vault(Infisical 統合版) | エージェントの通信に本物の credential を付与。アクセスバンドル、時間制限つきセッション、セッションログ、hook | はい(MITM forward proxy。DB / SSH は `infisical agent-vault connect` がローカルポートを開き proxy 経由で接続、proxy がログイン) | HTTP/1.1(HTTPS / 平文)、MCP、PostgreSQL、MySQL、SSH。**非対応: WebSocket、gRPC など HTTP/2 専用、SOCKS5 越しの直接 TCP** | 自前インフラでエージェントを動かす組織寄り(proxy は別ホスト推奨、Docker / K8s / systemd)。個人も対象と明記 | 月 5,000 brokered request まで無料、以後 1 万 request あたり 1 ドル。Enterprise は個別。Infisical Cloud またはセルフホスト Infisical が必要 | Infisical は 2026-10-27 に Series B 4,000 万ドル(評価額 6 億ドル)[二次]。本体リポジトリ 30,670 star |
| Infisical/agent-vault(OSS 単体版) | 上の原型。単一バイナリの vault + MITM proxy | はい | HTTP / HTTPS のみ | 個人〜チーム | MIT(`ee` 除く) | 2,521 star、2026-03-27 作成、最終リリース v0.40.2(2026-10-22)。**README 冒頭で「個人プロジェクトを含め、どの用途でも推奨しない。Infisical の Agent Vault を使え」と明記**(2026-10-27〜11-03 のコミットで追記) |
| OneCLI | 当初は Rust 製の credential vault + gateway。v2 で「チーム向け sandbox つきエージェントハーネス」に転換 | はい(Rust gateway が HTTPS を MITM、host / path で照合しヘッダーかクエリに注入) | HTTP / HTTPS。SSH Terminator は sandbox への入口用で、外向き注入ではない | チーム(IdP 連携、Slack、従業員ごとのエージェント) | Apache-2.0(`ee/` は本番利用に契約が必要)。クラウド版あり(価格未確認) | 3,651 star、2026-03-08 作成、v2.20.0(2026-11-09)。YC S26。Show HN 161 点(2026-03-12)、110 点(2026-07-23)、Launch HN 88 点(2026-08-19) |
| nono | カーネル強制の sandbox + ローカル reverse proxy による credential 注入(phantom token)。OS keystore / 1Password / Bitwarden などから取得 | はい(127.0.0.1 の reverse proxy と CONNECT 傍受) | HTTP/1.1、HTTP/2 CONNECT、SSE、MCP Streamable HTTP、AWS SigV4。非 HTTP の記載なし | 個人〜チーム、ローカル | OSS(ライセンスは本調査で未確認) | 5,068 star、2026-01-31 作成、最終 push 2026-11-20 |
| OpenShell | 自律エージェント用ランタイム。provider の credential は「承認済みエンドポイントでのみ有効」 | はい(検索結果の要約では、環境変数にプレースホルダーを置き proxy が解決)[二次] | 未確認(provider ドキュメントの取得に失敗) | 個人〜フリート | OSS | 21,853 star、2026-02-24 作成、最終 push 2026-11-21 |
| Varlock | `.env.schema` ベースの設定管理に credential proxy を追加。`varlock proxy run --sandbox -- claude` | はい(ローカル MITM、loopback) | HTTP / HTTPS のみ記載 | 個人開発者、ローカル | MIT | 4,988 star(dmno-dev/varlock)、最終 push 2026-11-19。組み込み sandbox は macOS のみ、単体では「hard boundary ではない」と自認 |
| superfly/tokenizer | 暗号化した secret をクライアントに持たせ、proxy が復号して注入する HTTP proxy | はい | HTTP | インフラ運用者(Fly.io 自身の用途) | Apache-2.0 | 509 star、2023-04-14 作成、最終コミット 2026-11-18。リリースなし |
| Fly.io Connectors / API Gateway | Sprite(エージェント用 VM)からの HTTP API 呼び出しに組織レベルで credential を付与。OAuth の自動更新 | はい(Fly の control plane 側) | HTTP API、S3 互換 | Fly.io 利用者 | Fly.io のサービス(価格未確認) | 公開日未確認 |
| Tailscale Aperture | LLM プロバイダーの API キーを gateway 側で注入する AI gateway。Claude Code / Codex / Gemini CLI に対応 [二次] | はい(LLM API 向け) | LLM API(HTTP) | 組織 | 有償サービス。2026-08-26 GA [二次]。価格未確認 | `tailscale/aperture` リポジトリは存在しない(404) |
| agentgateway | エージェント / MCP 用 proxy。egress での credential 注入、OAuth token exchange | はい | HTTP / MCP | Kubernetes 前提の組織 | OSS | 6,348 star、最終 push 2026-11-21 |

出典:
- Infisical Agent Vault 概要 https://infisical.com/docs/documentation/platform/agent-vault/overview / proxy https://infisical.com/docs/documentation/platform/agent-vault/proxies.md / DB・SSH https://infisical.com/docs/documentation/platform/agent-vault/databases-and-ssh / 価格 https://infisical.com/pricing.md
- OSS 版 README https://github.com/Infisical/agent-vault / ローンチ記事(2026-04-22) https://infisical.com/blog/agent-vault-the-open-source-credential-proxy-and-vault-for-agents / Agent Proxy 記事(2026-07-30) https://infisical.com/blog/agent-proxy
- Series B [二次] https://www.securityweek.com/secrets-management-firm-infisical-valued-at-600-million-after-40-million-raise/ , https://www.bankinfosecurity.com/infisical-raises-40m-to-secure-ai-agent-credentials-a-33297
- OneCLI https://github.com/onecli/onecli / YC launch https://www.ycombinator.com/launches/RoJ-onecli-your-ai-agents-shouldn-t-be-holding-raw-secrets / HN https://news.ycombinator.com/item?id=47353558 , https://news.ycombinator.com/item?id=49023427 , https://news.ycombinator.com/item?id=49363710
- nono https://github.com/nolabs-ai/nono / https://nono.sh/docs/cli/features/credential-injection
- OpenShell https://github.com/ai-openshell/openshell
- Varlock https://github.com/dmno-dev/varlock / https://varlock.dev/guides/proxy/sandboxing/
- tokenizer https://github.com/superfly/tokenizer / Connectors https://fly.io/connectors.md
- Aperture [二次] https://tailscale.com/docs/aperture/what-is-aperture , https://tailscale.com/blog/aperture-ga
- agentgateway https://github.com/agentgateway/agentgateway / https://agentgateway.dev/blog/2026-07-27-credential-injection-ai-agent-egress-cb4a/

### 1.2 sandbox / エージェント提供元が持つ credential injection

| 提供元 | 仕組み | 対応範囲 | ローカルで動くか | 状態・日付 |
|---|---|---|---|---|
| Claude Code(sandbox) | `sandbox.credentials` の `mode: "mask"`。コマンドにはセッションごとの sentinel を見せ、sandbox proxy が許可ホスト宛てリクエストで本物に置換。`injectHosts` で宛先を限定。AWS SigV4 の再署名あり | HTTP(S)。TLS 終端(`network.tlsTerminate`)が必須で、これは experimental。ファイルの mask は Linux / WSL2 のみ(macOS は deny 相当)。ストリーミングアップロード、presigned URL、SigV4A は失敗 | はい(macOS / Linux / WSL2) | ファイル mask は v2.1.221 以降(npm 公開 2026-08-03)、`awsPairs` / `sigv4` は v2.1.224 以降(2026-08-07)。mask 設定はユーザー設定などからのみ有効で、リポジトリ内の `.claude/settings.json` では無視される |
| anthropics/sandbox-runtime | 上の基盤。`credentials.envVars` / `credentials.files`、`tlsTerminate`、`filterRequest` | 同上。SOCKS 経由の git over SSH は通すが中身は見ない(`refuseOpaqueTunnels` で拒否可能) | はい | 7,216 star、最終 push 2026-11-13。credential masking のコミットは 2026-06-18 から |
| Claude Managed Agents(vault) | `environment_variable` credential。sandbox には不透明なプレースホルダー、egress で置換。`allowed_hosts`、`injection_location`(header / body) | HTTP リクエストのヘッダーと本文。署名計算(SigV4 など)は不可、OAuth の交換で返るトークンは sandbox に平文で届く。**セルフホスト sandbox では未対応(「自分で proxy を動かせ」と記載)** | いいえ(Anthropic ホスト) | beta(`managed-agents-2026-04-01`) |
| OpenAI Codex CLI(network-proxy) | MITM hook による「exact secret substitution」。ヘッダーの `placeholder` 一致で置換、`body_secret_substitution`、AWS SigV4 再署名。ローカルは `[features] credential_masking = true` | HTTPS(443)。presigned URL、SigV4a などは拒否 | はい | 該当コミットは 2026-10-21〜10-23。feature flag の裏にある。公式ドキュメントサイト側での説明は未確認 |
| OpenAI Agents API(vault) | sandbox にプレースホルダー、network proxy が承認ホストにだけ本物を供給 | HTTPS の 443 / 8443、ヘッダーのみ。署名などローカル計算は不可。**`openai_hosted` 環境のみ。セルフホストは「自分で用意するインフラ」** | いいえ | 日付・beta 表記は未確認 |
| Gemini Managed Agents(Credentials API) | プレースホルダー `__GEMINI_CRED_<id>__`、egress proxy が `trusted_domains` 宛てでだけ置換。header / query / body を指定 | 例はすべて HTTPS。プロトコル制限の明記なし | いいえ | 状態・日付の明記なし |
| Docker Sandboxes(`sbx`) | ホスト側 HTTP/HTTPS proxy が認証ヘッダーを書き換え。sandbox には `proxy-managed` などの sentinel。secret は OS keychain | HTTP(S) のヘッダー。組み込みは anthropic / cursor / github / google / openai など 11 サービス。カスタム secret は experimental でヘッダーのみ(本文不可)。**SSH は agent forwarding(鍵はホストに残る)**。DB / 生 TCP の記載なし | はい(ローカル microVM) | `sbx` CLI とローカル実行は商用含め無料。HN 694 点(2026-08-10) |
| Vercel Sandbox | firewall の `transform` でヘッダーを注入。VM の外で実行 | HTTPS ヘッダー。リテラル IP や独自 DNS では注入を迂回される | いいえ | 2026-02-23 公開(Pro / Enterprise)。2026-08-05 に Hobby でも利用可 [二次] |
| Deno Sandbox | env にはプレースホルダー、承認ホスト宛てでだけ実体化 | 外向きリクエスト(プロトコルの明記なし) | いいえ | 2026-02-03 公開、HN 533 点。**公式ブログの注記によれば 2026 年 11 月時点で新規顧客は利用不可** |
| Daytona | プレースホルダー + egress proxy。レスポンスに本物が出たらプレースホルダーに戻す | HTTPS のヘッダーのみ(本文・クエリ・平文 HTTP は不可)。Basic 認証は例外的に対応 | いいえ | OSS リポジトリ(71,295 star)は 2026 年 6 月で開発を非公開化しアーカイブ |
| E2B | ネットワークルールの `transform` と `Secret.fill()`。egress proxy が注入 | HTTPS のみ。宛先ホスト単位 | いいえ | beta 表記・価格は未確認 |
| Modal | Outbound Policy。SNI を見て該当ドメインだけ TLS 終端しヘッダー注入 | HTTPS の 443、HTTP/1.1 のみ。**gRPC など HTTP/2 専用は動かない**。ECH は素通し | いいえ | beta / experimental |
| Cloudflare Sandbox | outbound handler(Workers ランタイム側)が credential を付与。`interceptHttps` は opt-in | HTTP / HTTPS のみ(「handler は HTTP と HTTPS だけを傍受する」) | `wrangler dev` で再現可 | 2026-04-13 の changelog あり(本文は未取得) |
| Cursor | Cloud Agents の Secrets は暗号化された環境変数として注入 [二次]。credential 注入 proxy の公式記載は見つからず | — | — | 未確認(存在しないことの確認まではできていない) |

出典:
- Claude Code https://code.claude.com/docs/en/sandboxing / バージョン日付 https://registry.npmjs.org/@anthropic-ai/claude-code
- sandbox-runtime https://github.com/anthropics/sandbox-runtime
- Managed Agents vault https://platform.claude.com/docs/en/managed-agents/vaults
- Codex https://github.com/openai/codex/blob/main/codex-rs/network-proxy/README.md
- OpenAI vault https://developers.openai.com/api/docs/guides/agents-api/tools/vaults / https://developers.openai.com/api/docs/guides/agents-api/environments/security
- Gemini https://aistudio.google.com/docs/agent-credentials
- Docker https://docs.docker.com/ai/sandboxes/security/credentials/ / https://docs.docker.com/ai/sandboxes/ / HN https://news.ycombinator.com/item?id=49239751
- Vercel https://vercel.com/changelog/safely-inject-credentials-in-http-headers-with-vercel-sandbox / https://vercel.com/docs/sandbox/concepts/firewall / Hobby [二次] https://vercel.com/changelog/full-sandbox-egress-firewall-now-available-on-hobby-plan
- Deno https://deno.com/blog/introducing-deno-sandbox / https://docs.deno.com/sandbox/security/ / HN https://news.ycombinator.com/item?id=46874097
- Daytona https://www.daytona.io/docs/en/secrets.md / https://github.com/daytonaio/daytona
- E2B https://docs.e2b.dev/secrets/inject
- Modal https://modal.com/docs/guide/sandbox-secret-injection
- Cloudflare https://developers.cloudflare.com/sandbox/sdk/guides/outbound-traffic/ / https://developers.cloudflare.com/changelog/post/2026-04-13-sandbox-outbound-workers-tls-auth/
- Cursor [二次] https://infisical.com/blog/secure-secrets-management-for-cursor-cloud-agents

### 1.3 個人向け・小規模 OSS(GitHub 検索で見つかったもの)

「agent secret proxy」「credential injection proxy」「secretless agent」「credential broker AI agents」などで検索した結果。2026 年に作られた同種のリポジトリが数十個あり、大半は star 20 未満。

| リポジトリ | 内容 | 非 HTTP | star | 最終 push |
|---|---|---|---|---|
| earendil-works/gondolin | ローカル microVM sandbox。プレースホルダーによる secret 注入。**SSH egress をホスト側で終端し、ホストの ssh-agent / 鍵で上流に再接続** | SSH(exec のみ。対話シェル、sftp は不可) | 2,469 | 2026-11-13 |
| jingkaihe/matchlock | microVM + MITM proxy による secret 注入 | なし | 655 | 2026-11-09 |
| mathematic-inc/earl | エージェント用 CLI proxy。OS keychain の secret、HCL テンプレート | 未確認 | 114 | 2026-11-04 |
| tech4242/aquaman | 既存 vault(Keychain、1Password、Bitwarden)を使う credential proxy | 未確認 | 39 | 2026-11-19 |
| dtkav/agent-creds | macaroon と Envoy による一時 credential | なし | 32 | 2026-08-29 |
| ashlrai/phantom-secrets | ローカル proxy + MCP、`phm_` トークンに置換 | 未確認 | 20 | 2026-11-22 |
| getaegis/aegis | ローカルの透過 proxy | 未確認 | 16 | 2026-08-06 |
| ermoluk/mcp-warden | MCP 用ローカル credential broker。**API、SSH、DB をプリセット経由で**、secret は OS keychain | SSH、DB(MCP ツール経由) | 14 | 2026-11-10 |
| mmartinez/postern | 1Password / Bitwarden の secret を仲介する HTTPS proxy | なし | 11 | 2026-11-19 |
| Chekunin/cloak | **ローカル daemon が credential ごとにネイティブプロトコルの listener を開く。postgres / mysql / ssh / http**。macOS デスクトップアプリあり | PostgreSQL、MySQL、SSH(鍵・パスワード、SFTP、ポート転送) | 3 | 2026-05-21 |
| psypilot/blindvault | API キーと DB パスワードを平文で見せない broker | DB | 3 | 2026-06-29 |
| nnemirovsky/sluice | SOCKS5 proxy + MCP gateway、Telegram 承認。README は HTTP / WebSocket / gRPC / SSH / IMAP / SMTP の傍受をうたう | 記載あり(注入の範囲は未検証) | 2 | 2026-11-18 |

出典: 各 `https://github.com/<owner>/<repo>`。gondolin SSH は https://earendil-works.github.io/gondolin/ssh/ 、cloak は https://github.com/Chekunin/cloak 。

Hacker News での反応(Algolia API で取得):
- Show HN: Agent Vault — 156 点、55 コメント(2026-04-22) https://news.ycombinator.com/item?id=47865822
- Show HN: Kontext CLI – Credential broker for AI coding agents — 70 点(2026-04-14) https://news.ycombinator.com/item?id=47765374 (リポジトリは特定できず)
- Matchlock — 148 点(2026-02-08) https://news.ycombinator.com/item?id=46932343
- 一方、AgentSecrets(3 点)、Vultrino(3 点、2 回投稿)、Outpost(2 点)、mcp-warden(1 点)など、同種の Show HN の多くは一桁点 https://news.ycombinator.com/item?id=47167691 , https://news.ycombinator.com/item?id=49167812 , https://news.ycombinator.com/item?id=48554287 , https://news.ycombinator.com/item?id=50241410

### 1.4 HTTP 以外の先行例(DB / SSH で proxy 側が credential を持つもの)

| 名前 | 内容 | プロトコル | 対象 | 状態 |
|---|---|---|---|---|
| CyberArk Secretless Broker | クライアントに secret を扱わせない接続 broker。エージェント時代以前(2017 年)からある | MySQL、PostgreSQL、SSH / SSH-Agent(Beta)、HTTP(Basic、Conjur、AWS。Beta) | 企業(Conjur 連携、sidecar) | Apache-2.0、399 star、v2.0.0(2026-09-16)、最終コミット 2026-08-20 |
| Infisical Agent Vault | 1.1 を参照。エージェント向けで DB / SSH を proxy 側ログインにした、確認できた中で唯一の資金力ある製品 | PostgreSQL、MySQL、SSH | 組織〜個人 | 提供中 |
| Teleport | 短命証明書による DB アクセス。DB への MCP アクセス、エージェント向け「Beams」 | PostgreSQL、MySQL、MongoDB、Redis、SQL Server、Oracle、Snowflake ほか多数 | 企業 | AGPL-3.0、21,126 star、最終 push 2026-11-17。上流への認証方式の詳細は本調査で未確認 |
| Hoop.dev | エージェント向けに再定位。DB の前に置く sidecar でマスキング、ガードレール、レビュー。「変えるのはポートだけ」 | PostgreSQL、SQL Server、HTTP(sidecar)。gateway 側は K8s、SSH、RDP など | チーム | MIT(ワイヤプロトコルの codec は非公開モジュール)、864 star、最終 push 2026-11-19 |
| HashiCorp Boundary | セッション仲介と credential injection | SSH、RDP など | 企業 | **Community Edition は 2026-10-08 にアーカイブ。今後は HCP Boundary / Enterprise のみ**(4,063 star) |
| StrongDM | — | — | 企業 | 未確認。OSS の `strongdm/leash`(エージェント sandbox、600 star)は最終 push 2026-04-06 |
| Formal | — | — | 企業 | 未確認(`formalco/formal` は存在しない) |
| Envoy credential injector | 外向き HTTP リクエストに workload の credential を注入する HTTP フィルター。Generic と OAuth2 client credentials | HTTP のみ | インフラ運用者 | Envoy 本体の一部 |

出典: https://github.com/cyberark/secretless-broker / https://goteleport.com/docs/enroll-resources/database-access/ / https://github.com/hoophq/hoop / https://github.com/hashicorp/boundary / https://github.com/strongdm/leash / https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/credential_injector_filter

### 1.5 secret 管理・エージェント認証ベンダー(proxy 型ではない、または未確認)

| 名前 | 確認できたこと | proxy 型か |
|---|---|---|
| 1Password | Claude Code プラグイン(beta)は 1Password Environments と連携。MCP サーバーは secret の値をエージェントに返さないが、マウントした `.env` を読むプロセスは本物の値を得る。別に「1Password for Claude」(ブラウザーでのログイン代行、2026-07-16)[二次] | いいえ(プラグインに proxy の記載なし) |
| Doppler | MCP サーバー(2026-02)と、`doppler run` で期限つきトークンから環境変数を注入する方式 [二次] | いいえ(環境変数注入) |
| HashiCorp Vault | 「native AI agent support」(2026-05-12)、「agentic IAM」GA(2026-09-01)。短命 credential の発行が中心 [二次] | 未確認(注入 proxy の発表は見つからず) |
| Akeyless | SecretlessAI(2025-07)、Agentic Runtime Authority(2026-09)。Gateway 経由で JIT credential [二次] | Gateway 型(企業向け) |
| Aembit | MCP Identity Gateway。無料枠あり [二次] | Gateway 型(企業向け) |
| Astrix | 2026 年 5 月に Cisco が買収完了、単体販売は 2026-06 末で終了 [二次] | 未確認 |
| Keycard | 2025-10 に 3,800 万ドルで stealth 解除 [二次] | 未確認 |
| Composio / Arcade.dev / Nango / Pipedream Connect | ツール呼び出しと OAuth の代行(managed auth)。credential はベンダー側に保管 [二次] | ツール / API 層であり、ネットワーク proxy ではない [推測] |

出典: https://www.1password.dev/integrations/claude-plugin / https://1password.com/blog/1password-for-claude / https://www.doppler.com/agents / https://hashicorp.com/en/blog/announcing-native-ai-agent-support-in-hashicorp-vault / https://www.akeyless.io/press-release/akeyless-launches-secretlessai-pioneering-approach-to-secure-ai-agents/ / https://aembit.io/blog/aembit-iam-for-agentic-ai-is-now-generally-available/ / https://www.securityweek.com/keycard-emerges-from-stealth-mode-with-38-million-in-funding/

候補に挙がったが該当しなかったもの:
- **stripe/smokescreen**: egress を制限する HTTP proxy(1,413 star)。credential 注入機能は確認できなかった https://github.com/stripe/smokescreen
- **mitmproxy ベースの専用ツール**: 目立つものは見つからなかった。Agent Vault の README は「mitmproxy や squid は改造が必要」と位置づけている https://github.com/Infisical/agent-vault
- **Infisical Agent Sentinel**: MCP gateway として Agent Vault のローンチ記事で言及されているのみ。詳細は未確認

## 2. プラットフォームに吸収されるリスク

### 既にカバーされている範囲 [確認]

- **ローカルの Claude Code**: 環境変数とファイルの mask、ホスト限定、SigV4 再署名まで本体にある(1.2 参照)。
- **ローカルの Codex CLI**: ヘッダー / 本文のプレースホルダー置換と SigV4 再署名がリポジトリにある(feature flag つき、2026-10 追加)。
- **各社のホスト型エージェント**: Anthropic、OpenAI、Google の 3 社すべてが「プレースホルダー + egress 置換」を提供。
- **エージェント非依存のローカル sandbox**: Docker Sandboxes が無料で提供し、Claude Code、Cursor、Codex など複数エージェントに対応。
- **クラウド sandbox**: Vercel、Daytona、E2B、Modal、Cloudflare、Fly.io がそれぞれ提供。

### 残っている範囲

| 領域 | 状況 | 根拠 |
|---|---|---|
| HTTP 以外(DB、SSH、SMTP など) | プラットフォーム側はほぼ未対応 | Claude Code:「plain `ssh`, most database drivers, and similar tools can't connect, even to an allowed host」。Docker: SSH は agent forwarding のみ、DB の記載なし。Cloudflare: handler は HTTP / HTTPS のみ。Modal: 非 TLS プロトコルは対象外 |
| gRPC / HTTP/2 専用、WebSocket | 一部で明示的に非対応 | Modal「HTTP/2-only traffic, including gRPC, will not work」。Infisical proxy は WebSocket と gRPC を非対応と記載 |
| セルフホスト / ローカルで動かすホスト型エージェント | 提供元が「自分で proxy を用意せよ」と書いている | Anthropic(self-hosted sandboxes では `environment_variable` 未対応)、OpenAI(「This is infrastructure you provide」) |
| macOS でのファイル型 credential の mask | Claude Code では deny に落ちる | 「On macOS, sandboxed commands can't read the file at all」 |
| 署名・交換型の認証 | SigV4 は Claude Code / Codex / nono が対応済み。それ以外の署名方式や OAuth の交換結果は各社とも未対応か制限つき | Anthropic「Substitution is outbound only」、OpenAI「cannot supply the real secret for local computation」 |
| Cursor、Gemini CLI のローカル実行 | 注入 proxy の公式記載を見つけられなかった | 未確認。Gemini CLI 0.61.0 は sandbox にホストの `~/.gemini` をマウントしなくなった [二次] https://thenewstack.io/gemini-cli-prompt-injection-safeguards/ |

### 吸収の速度に関する事実

- Vercel(2026-02-23)、Deno(2026-02-03)から始まり、sandbox-runtime の masking コミット(2026-06-18)、Claude Code のファイル mask(2026-08-03)、Codex のコミット(2026-10-21〜23)と、約 9 か月で主要プラットフォームに広がった [確認]。
- Claude Code の git over SSH は現在 SOCKS で素通ししているだけだが、sandbox-runtime には SSH 関連の issue / PR が継続して出ている(#474「ssh config が参照する鍵の読み取り拒否」など)https://github.com/anthropics/sandbox-runtime/issues/474 [確認]。DB / SSH の credential 注入を計画している証拠は見つからなかった。
- Claude Code は `httpProxyPort` / `socksProxyPort` で外部 proxy に委譲できる。その場合「フィルタリングの責任は外部 proxy に移る」と明記されている [確認]。外部ツールが差し込める口は公式に残っている。

## 3. 需要の証拠

### 困っている証拠

- **インシデント・研究**
  - Black Hat USA 2026(2026-08-05、Novee Security): GitHub issue 経由の prompt injection で CI の secret に到達。Claude Code Action は CVE-2026-54316、Gemini CLI は CVE-2026-12537(CVSS v4 10.0)。CSA の研究ノート(2026-08-08)https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-coding-agent-cicd-secrets-20260808-csa/ [確認]。なお同ノートの推奨策は「短命で狭い credential」であり、credential proxy は挙げていない。
  - GitGuardian「State of Secrets Sprawl 2026」(2026-03-17): Claude Code が co-author のコミットは secret 漏洩率 3.2%(全体 1.5%)。MCP 設定ファイルから 24,008 件の secret。AI サービスの secret 漏洩は前年比 81% 増 https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/ [確認]。ただし同レポートは「漏洩は人間のワークフローを通じて起きている」とも書いている。
  - Cursor の README 経由での環境変数窃取(0din)、Codex の AGENTS.md 経由(Backslash、2026-07)[二次] https://www.0din.ai/blog/stealing-environment-keys-from-cursor-ide-with-a-malicious-readme , https://www.backslash.security/blog/openai-codex-injection-in-agents-md-exfiltrating-credentials
- **GitHub issue(anthropics/claude-code)**
  - #72274「Cross-session credential leakage: production database modified on unauthorized host」(2026-06-29、リアクション 32)https://github.com/anthropics/claude-code/issues/72274
  - #24185「.env を読んで secret をインラインスクリプトに書き込む」(コメント 24)https://github.com/anthropics/claude-code/issues/24185
  - #44868「CLAUDE.md で禁止しても .env の secret を露出する」(コメント 10)https://github.com/anthropics/claude-code/issues/44868
- **HN / OSS の反応**
  - Show HN の Agent Vault 156 点、OneCLI 161 点、Docker Sandboxes 694 点、Deno Sandbox 533 点(1.2、1.3 参照)。
  - 「Bubblewrap: A nimble way to prevent agents from accessing your .env files」187 点、140 コメント(2026-01-15)https://news.ycombinator.com/item?id=46626836
  - star の伸び: agent-vault は約 8 か月で 2,521、onecli は約 8 か月で 3,651、nono は約 10 か月で 5,068、OpenShell は約 9 か月で 21,853。
  - OneCLI の YC ローンチページは「32 万ダウンロード以上」「NanoClaw(3 万 star 以上)の既定の credential 層」と主張(自己申告)。
- **資金調達**
  - Infisical: Series B 4,000 万ドル、評価額 6 億ドル(2026-10-27)。Agent Vault への注力を表明 [二次]。
  - OneCLI: YC S26 [確認、HN タイトル]。
  - Keycard 3,800 万ドル(2025-10)、Oasis Security 1.2 億ドル(2026-03)など、エージェント / 非人間 ID 領域 [二次] https://www.securityweek.com/keycard-emerges-from-stealth-mode-with-38-million-in-funding/
- **HTTP 以外への要望**
  - Agent Vault の HN スレッドで「WebSocket のフレーム内で認証する場合も動くか」という質問があり、作者は追加プロトコルの必要性を認めている https://news.ycombinator.com/item?id=47865822
  - Infisical がその後 PostgreSQL / MySQL / SSH を追加した事実そのもの(需要があったと読めるが、要望の件数は未確認)[推測]。

### 困っていない(.env で済ませている)証拠、需要が弱い証拠

- **個人向けの同種 OSS の大半が伸びていない。** 1.3 のとおり、2026 年に作られた数十個のうち star 100 を超えるのは数個。ユーザーの構想に最も近い Cloak(ローカル、postgres / mysql / ssh / http)は 3 star で、最終 push は 2026-05-21 [確認]。
- **「Ask HN: How are you managing secrets with AI agents?」は 2 点、5 コメント**(2026-01-30)https://news.ycombinator.com/item?id=46825555 [確認]。
- **先行 2 社が個人向け単体ツールから離れた**(要点 3)。OneCLI の README は「需要の多くは Hermes / OpenClaw などの自律エージェントを動かす個人とチームから来た」としたうえで、チーム向けに転換した理由を「multiplayer management が欠けていた」と説明している [確認]。
- **Agent Vault の HN スレッドでの懐疑**: 「これではデータの持ち出しは防げない」「エージェントを隔離するのにコンテナを使っている」https://news.ycombinator.com/item?id=47865822 [確認]。
- **GitGuardian の留保**: 漏洩の主因は人間のワークフローであり、ツールの失敗と単純には読めない [確認]。Radware の調査も「貼り付けられた鍵の主な出どころはエージェントではなかった」としている [二次、本文は取得できず] https://www.radware.com/blog/posts/the-new-code-env-code-measuring-credential-leakage/
- **1Password / Doppler の公式な推奨は今も環境変数注入**(`op run`、マウントした `.env`、`doppler run`)。大手 secret 管理ベンダーは個人開発者に proxy を求めていない [確認 / 二次]。
- `.env` をそのまま使い続けている個人開発者の割合を示す調査データは見つからなかった。

## 4. HTTP 以外のプロトコルでの技術的な制約

### 仕様で確認できたこと

- **PostgreSQL の SCRAM**: サーバーが選んだ乱数をパスワードと混ぜたハッシュを送る方式で、平文パスワードは流れない。`SCRAM-SHA-256-PLUS` はサーバー証明書の署名を混ぜ(`tls-server-end-point`)、中間者を防ぐ https://www.postgresql.org/docs/current/sasl-authentication.html [確認]
- **MySQL の `caching_sha2_password`**: キャッシュがあるときはチャレンジ・レスポンスで平文を送らない。ないときは TLS か RSA 鍵交換が必須 https://dev.mysql.com/doc/refman/8.4/en/caching-sha2-pluggable-authentication.html [確認]
- **SSH の公開鍵認証**: 署名対象の先頭が session identifier(RFC 4252 §7)。セッションごとに異なるため、別セッションの署名は使えない https://www.rfc-editor.org/rfc/rfc4252 [確認]
- **HTTP でも残る制約**(各社ドキュメントより)[確認]
  - 署名を計算するクライアント(AWS SigV4 など)はプレースホルダーで署名してしまう。Claude Code / Codex / nono は proxy 側で再署名して回避。presigned URL、SigV4A、ストリーミング署名は Claude Code と Codex の両方で不可
  - 置換は外向きのみ。OAuth の交換で返るトークンは平文で届く(Anthropic)。Daytona はレスポンス側も書き戻す
  - 起動時に credential の形式を検証するクライアントはプレースホルダーを拒否する(Anthropic、Varlock)
  - proxy 環境変数を無視するクライアント、独自の CA ストアを使うクライアントは通らない(Claude Code、nono: macOS の Go 製ツールは `SSL_CERT_FILE` を無視。sandbox-runtime: JVM は `HTTPS_PROXY` を無視)
  - ECH は素通しになる、HTTP/2 専用は非対応(Modal)
  - 宛先ホスト単位の注入では、sandbox 内のどのプロセスでもそのホストに secret つきで到達できる(E2B)
  - プレースホルダーを Base64 などに変換すると一致しない(Daytona、Basic 認証のみ例外)

### そこから導かれること [推測]

- **「通信中の値を差し替える」方式は DB と SSH では成立しない。** SCRAM も SSH 公開鍵認証も、秘密そのものではなくセッション固有の値から計算した証明を送るため、proxy が流れてきたバイト列を置換しても認証は通らない。proxy は (a) クライアントに対してはサーバーとして振る舞い、(b) 上流に対しては本物の credential を持つクライアントとして別セッションを張る、という「終端 + 再認証」をプロトコルごとに実装する必要がある。
  - これは実際に先行例が採っている形である [確認]: Cloak(「decrypts the real credential, authenticates upstream with it, and proxies the traffic」)、Infisical(「the proxy logs in to the server with the service's account」)、gondolin(「it authenticates to the host-side proxy, and the host authenticates upstream」)。
- **不可能ではないが、プロトコルごとの実装になる。** HTTP は 1 つの MITM で全サービスを覆えるが、DB / SSH はエンジンごとにワイヤプロトコルの実装が要る。Hoop.dev はワイヤプロトコルの codec を非公開モジュールにしており [確認]、ここが差別化要素になっていることがうかがえる。
- **終端すると失われるもの**
  - SSH: ホスト鍵の検証主体が proxy に移る。gondolin は「一時的なホスト鍵を使い、post-quantum 鍵交換に非対応のため、ゲストの OpenSSH が警告を出すことがある」とし、対応は非対話の exec チャネルのみ(対話シェル、sftp は不可)[確認]。
  - DB: クライアント証明書認証(mTLS)やチャネルバインディングを要求する構成では、proxy が鍵と証明書を持つ側になる必要がある。
  - 透過性: HTTP は `HTTPS_PROXY` で既存ツールをそのまま通せるが、DB / SSH は接続先を proxy のアドレスに書き換える必要がある(Cloak は `127.0.0.1:54200`、Infisical は `connect` が開くローカルポート、Hoop は「ポートだけ変える」)[確認]。Infisical は「SOCKS5 越しに `ssh` や `psql` が直接つなぐ形は非対応」と明記している [確認]。
- **ローカル実行固有の問題**: ローカルポートは同じマシンの他ユーザーからも届く。Infisical は「ports accept connections from any user on the machine」として共有マシンではコンテナ / VM を推奨、Cloak は「compromised computer or user account」は防げないと明記 [確認]。proxy と vault がエージェントと同じマシン・同じユーザーで動く場合、sandbox なしでは境界にならない(Varlock も「hard boundary ではない」と自認、Agent Vault は別ホストへの配置を要求)[確認]。
- **SSH agent forwarding という代替**: Docker Sandboxes は鍵をホストに残したまま agent を転送する [確認]。鍵は漏れないが、sandbox 内のプロセスは agent に任意の署名を依頼できるため、宛先やコマンドの制限にはならない [推測]。
- SMTP、IMAP、Redis、MongoDB などは本調査では仕様を確認していない。

## 5. 空いている領域の候補

すべて [推測]。根拠となる事実は上の各節を参照。

1. **ローカルで動く、個人向けの DB / SSH credential 仲介。** プラットフォーム側は未対応で、Claude Code は sandbox 内から DB / SSH に「つながらない」とまで書いている。対応済みの Infisical は Infisical 基盤と別ホストの proxy を前提とし、個人向けの Cloak / mcp-warden は伸びていない。「空いている」のか「需要がない」のかは、手元の証拠では区別できない。
2. **sandbox と組み合わせる前提の、非 HTTP 用の差し込み部品。** Claude Code の `httpProxyPort` / `socksProxyPort`、Anthropic と OpenAI の「セルフホストでは自分で proxy を用意せよ」という記述は、外部ツールが入る口が公式に残っていることを示す。単体の境界としては弱いというのが各ツールの共通認識なので、sandbox を自作せず既存のものに乗る形が先行例(Varlock、Agent Vault)の落ち着き先になっている。
3. **gRPC / HTTP/2 専用、WebSocket のフレーム内認証。** Modal と Infisical が明示的に非対応。HN でも質問が出ている。ただし Claude Code と Codex の対応状況は未確認。
4. **エージェントをまたぐ単一のローカル設定。** Claude Code と Codex はそれぞれ別の設定形式で持っており、Cursor と Gemini CLI のローカル版は未確認。Docker Sandboxes と nono が既にこの位置にいるため、HTTP だけでは差が出にくい。
5. **Infisical OSS 版の非推奨化と OneCLI の転換で空いた「単一バイナリ・アカウント不要・個人向け」の位置。** 両者が離れた事実は確認済みだが、離れた理由が市場の小ささにあるなら、空いているのではなく捨てられた位置ということになる。

逆に、**空いていないと言える領域** [確認に基づく]:
- ローカルの Claude Code / Codex CLI における HTTP(S) ヘッダーへの secret 注入
- AWS SigV4 の再署名
- ホスト型エージェント / クラウド sandbox における HTTP(S) の secret 注入
- 企業向けの DB / SSH アクセス仲介(Teleport、CyberArk、Infisical、Hoop など)

## 6. 未確認事項

- **StrongDM、Formal**: エージェント向け DB アクセス製品の現状を一次情報で確認できなかった。
- **Teleport**: 上流 DB への認証方式の詳細、エージェント向け「Beams」の内容と提供状態。
- **OpenShell**: provider の対応プロトコル(ドキュメントページが 404)。プレースホルダー方式という点は検索結果の要約のみ。
- **Cursor、Gemini CLI、Jules、Antigravity**: ローカル実行時の credential 注入機能の有無。「公式記載が見つからなかった」までで、「存在しない」ことは確認していない。
- **Codex CLI の `credential_masking`**: 既定で有効か、公式ドキュメントサイトに記載があるか、安定版に入っているか。確認したのはリポジトリの README とコミット日のみ。
- **Claude Code の環境変数 mask**: 最初に入ったバージョンと日付(ファイル mask の v2.1.221 のみ確認)。SOCKS 経由の通信に対する mask の挙動。ドキュメントの末尾約 1.2 万字は未読。
- **Infisical Agent Vault の DB / SSH**: エンジンごとの認証方式(SCRAM、鍵の種類)、TLS 要件、対話シェルや SFTP の可否。エンジン別ページは未取得。「Agent Proxy」と「Agent Vault」の名称の関係(記事内で記述が食い違う)。
- **Infisical が OSS 単体版を非推奨にした理由、OneCLI がチーム向けに転換した理由のうち収益面の事情**。公開されている説明(設計上の分離、multiplayer の需要)以上のことは分からない。
- **資金調達の一次情報**: Infisical Series B は報道のみで、公式リリースは未取得。Aembit、Astrix、Keycard、Composio、Arcade.dev、Nango、Pipedream の最新の調達額・価格は一次情報で確認していない。
- **Tailscale Aperture、Fly.io Connectors の価格**。Fly.io の Sprites と tokenizer の関係(Connectors のページに tokenizer の記述はない)。
- **Docker MCP Gateway の secret 機能**(docker/mcp-gateway は 1,643 star で存在。内容は未調査)。Docker Sandboxes の GA / experimental の区分。
- **Radware の調査**: 本文を取得できず(ブラウザー検証ページ)、検索結果の要約のみ。
- **Reddit**: 検索していない。個人開発者の声は HN と GitHub issue のみ。
- **SMTP、IMAP、Redis、MongoDB、gRPC の認証仕様**: 未調査。PostgreSQL の TLS 開始手順(SSLRequest)など、proxy 実装に関わる細部も仕様ページでは確認していない。
- **個人開発者が `.env` で済ませている割合**: 定量的なデータは見つからなかった。
- **Kontext CLI**(HN 70 点): リポジトリを特定できなかった。
