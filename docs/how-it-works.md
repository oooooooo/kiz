# kiz の仕組み

kiz の使い方は [README.md](../README.md)、詳しい手順は [guide.md](guide.md)、監視するもの・しないものは [monitoring.md](monitoring.md) にあります。

脆弱性と侵入を監視する OSS の仕組みを、**コマンド一発で入れ、標準の設定のまま使える**ようにするパッケージです。
Wazuh、Zabbix、Trivy を組み合わせ、毎日見る画面はダッシュボード 1 つだけにします。通知先は差し替えられます。

## できること（v0.1）

| 機能 | 状態 |
| --- | --- |
| kiz server に Wazuh と Zabbix を一括で起動（Docker Compose） | ✅ |
| Zabbix の初期パスワードを自動で変更 | ✅ |
| 通知先をプラグインで追加（Teams Workflows、Slack、PagerDuty、汎用 Webhook） | ✅ |
| 通知のルール（重要度 → 通知先）を設定ファイルから Zabbix に自動で投入 | ✅ |
| Linux エージェントの台ごとの鍵（Zabbix） | ✅ |
| 毎朝の生存通知と自己チェック（Zabbix を通らない予備の経路で送る） | ✅ |
| kiz server 自身の CPU、メモリ、ディスク、ネットワークのグラフ | ✅ |
| kiz の各部品（Zabbix、Wazuh、kiz-core、ダッシュボード）が止まったら通知 | ✅ |
| 問題と次にやることだけを出すダッシュボード（対応・傾向・期限・台帳） | ✅ |
| Zabbix 自体が止まったら 10 分以内に通知（kiz-core が予備の経路で送る） | ✅ |
| 脆弱性（Trivy）とサポート期限（endoflife.date）の検査（`./kiz scan`） | ✅ |
| アプリのコードに書かれた秘密の値の検査（`./kiz scan kiz-server`） | ✅ |
| 対象サーバのアプリの秘密の値の検査（対象サーバの上で調べる kiz agent） | 一部（探して kiz server に送るまで。ダッシュボードに出すのは次の版） |
| アプリの Docker の検査（Dockerfile・compose の設定、ベースイメージと動いているコンテナの脆弱性） | ✅ |
| サーバ・Lambda・RDS・EC2 の台帳（OS、期限、IP、ポート、アプリ） | ✅ |
| ダッシュボードの共有（HTTPS ＋ Microsoft ログイン、`./kiz share`） | ✅（本番で設定） |
| Wazuh のアラートを Zabbix に転送し、ダッシュボードに「侵入の疑い」として出す | ✅ |
| 監視対象サーバへの一括配布（Ansible） | 🚧 |
| AWS の設定（CloudTrail、Object Lock、Budgets） | 🚧 |
| Wazuh の初期パスワードの自動変更（インストールと更新のとき） | ✅ |

## Wazuh のアラート

Wazuh のアラートは、Zabbix を通してダッシュボードの「対応」に**侵入の疑い**として出ます。通知も Zabbix のほかの問題と同じルールで届きます。設定は要りません。

| Wazuh のルールのレベル | 重要度 |
| --- | --- |
| 12 以上 | Critical |
| 10〜11 | High |
| 7〜9 | 注意 |
| 10〜11 のうち、SSH のパスワードの総当たり | High（専用のカード） |

- 根拠には、最後のアラートの要約（どのサーバ、どのルール、どこから）が出ます。
- SSH のパスワードの総当たりは、ほかの侵入の疑いと別のカードと通知にします。インターネットに SSH を開いたサーバには一日中届き、同じカードだと、ほかの侵入の疑いの通知が出なくなるためです。短い時間に何度も失敗した相手がログインできると Critical で出ますが、すべては出ないので、ログインされたかはカードの手順で確かめます。
- 同じカードのアラートが 30 分出なければ、自動で消えます。Zabbix で手動で閉じることもできます。
- 設定の検査（CIS ベンチマークの不合格など）は、侵入の跡ではないので出しません。kiz server 自身のディスクの満杯も、「ディスク」として出るので、ここには出しません。
- 送る最低のレベルは `.env` の `KIZ_WAZUH_MIN_LEVEL`（標準は 7）で変えられます。
- Wazuh の画面で検索できるのは 90 日分、日ごとの圧縮ファイル（kiz server の中）は 1 年分です。それより古いものは自動で消えます。日数は `.env` の `KIZ_WAZUH_SEARCH_DAYS` と `KIZ_WAZUH_KEEP_DAYS` で変え、`./kiz update` で反映します。

## エージェントのつなぎ方

どのエージェントも、対象サーバから kiz server へ送るだけです。kiz server は対象にログインせず、エージェントは対象のポートを開けません。

```text
app01（対象サーバ）                              kiz server
  kiz agent, Falco, CrowdSec --> Wazuh agent --> 1514  Wazuh
  Zabbix agent --------------------------------> 10051 Zabbix
  OpenTelemetry Collector ---------------------> 4318  (9000: 証明書の受け取り)
```

- **認証：** Wazuh と Zabbix は台ごとの鍵、Collector は台ごとの証明書（7 日、自動で取り直し）です。持たないエージェントのデータは受けません。
- **入れ方：** Wazuh agent と kiz agent は `./kiz scan app01` が入れます。ほかは、`./kiz scan app01` が出す 1 行を app01 で実行します。kiz server 自身は、`./kiz install` が出すコマンドで入れます。
- **版：** kiz が `versions.env` で固定し、勝手に上がりません。

つながらないとき、鍵を替えるとき、古いエージェントを直すときの手順は [guide.md](guide.md#つながらないとき) にあります。

## kiz server 自身の監視

`./kiz install` だけで、kiz server 自身も監視対象になります。設定は要りません。

- **グラフ：** Zabbix の「データ収集 → ホスト」にある **kiz server** を開くと、CPU、メモリ、ディスク、ネットワークのグラフが見られます。
- **部品の停止：** Zabbix サーバ、PostgreSQL、Zabbix の画面、Wazuh（manager、API、indexer、dashboard、filebeat）、kiz-core、ダッシュボード、Wazuh のアラートの転送のどれかが 3 分止まると、重要度 High で通知します。復旧したときも通知します。
- **Zabbix 自体の停止：** Zabbix が止まっても、10 分以内に別の経路で通知します。

**侵入検知：** Linux では、`./kiz install` の最後に、kiz server のホストに Wazuh エージェント（名前は `kiz-server`）を入れるコマンドを出します（おすすめ。kiz は sudo を使わないので、利用者が実行します）。ホストへの SSH ログイン、sudo、`/etc` や `.env` の書き換えは、このエージェントで見ます。`./kiz install` が出すコマンドが、鍵をパイプで渡します（画面には出ません）。

- 確かめ方：`./kiz scan` の `kiz-server` の行に問題が出ていないこと。

## `./kiz install` がすること

`./kiz install` は次の処理を行います。何度実行しても安全です（既存のパスワード、証明書、データは残ります）。

1. 前提条件を確認。足りないもの（Docker、git、`vm.max_map_count` など）があれば、一覧と、この OS で入れるコマンドを出して止まる（kiz は sudo を使わない）
2. `config/kiz.toml` と `.env`（ランダムなパスワードと通知先の URL。秘密の値はすべてこの 1 ファイル）を作成
3. Wazuh 公式の Docker 構成（wazuh-docker）を、固定したバージョンで取得
4. Wazuh の証明書を作成
5. kiz-core をビルドし、設定ファイルを検証
6. 全体を起動
7. Zabbix に通知の設定を投入し、テスト通知を送信（Teams の URL を飛ばしたときは送らない。あとで `./kiz notify set-teams-url`）
8. kiz server 自身に Wazuh エージェントを入れるコマンドを、理由と一緒に出す（おすすめ。利用者が実行する）

ソースからのビルドはしません。各ツールは公式のイメージを `versions.env` の版で取得します。kiz server の部品と Trivy のイメージは、digest（イメージの中身から計算した値。あとから別のイメージに付け替えられない）でも固定します。

## kiz が作るもの

Zabbix の中で kiz が作るものは、名前が `KIZ` か `kiz-` で始まります。kiz はこれらだけを作り直し、人が手で作った設定には触れません。

## 既知の制限（v0.1）

- 本番の Ubuntu 26.04 での起動試験はまだです。
- ダッシュボードの共有（`./kiz share`）は、実際の Cloudflare での確認がまだです。
- 検査（`./kiz scan`）は手動です。定期実行は PC やサーバの cron で設定します（[guide.md の「定期実行」](guide.md#定期実行)）。
- 対象サーバの kiz agent が見つけた秘密の値、時間切れで調べられなかったアプリ、読めなかったファイルは、まだダッシュボードと通知に出ません（次の版）。`./kiz scan` が出すのは、kiz agent が動いていない・探せなかった台だけです。
- 対象サーバの kiz agent は、x86_64 の Ubuntu で確かめました。arm64 の台は、実機ではまだです。
- kiz server 自身の検査（`./kiz scan kiz-server`）は、アプリの中に開けない `.env` という名前のフォルダがあると、止まります。
