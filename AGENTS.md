# AGENTS.md — kiz を開発する AI へ

> Keep Infra Zen. ／ 傷に気づき、築く。

kiz は「傷（kizu）」「気づく（kizuku）」「築く（kizuku）」から。マスコットは木兎（みみずく）。

## 目的（すべての判断はここに戻る）

**サーバ、アプリ、脆弱性、EoL（サポート期限）の問題が一目で把握でき、次にやるべきこともわかること。**

- 問題がなければ見なくてよい。ダッシュボードは「対応が必要なことはありません」とだけ出す。
- 問題があるときは、1 件ごとに **何が起きたか → 原因と根拠 → やること（コピーできるコマンド） → 直ったことの確かめ方** まで出す。
- 文字を読まなくても分かる：**色 = 重要度、形（アイコン） = 種類**。色だけに頼らない（明るさと形も変える）。
- 100 台・100 関数以上が前提。問題は **台ごとではなく種類ごとに 1 行** にまとめ、「問題の多い場所」は 1 行 = 1 台か 1 アプリ（重い順の上位 10 行）。
- コマンド一発（`./kiz install`）で入り、標準の設定のまま使える。kiz の秘密の情報は `.env` 1 つだけ（AWS の認証は、利用者の `~/.aws` の、読み取りだけの `kiz-reader` ロールのプロファイルを使う。docs/decisions.md の 76.）。
- **kiz server は対象に SSH しない。** 対象サーバの情報は、対象サーバのエージェントが kiz server へ送る。対象サーバのエージェントを入れる・版を上げる・外す作業は、利用者が PC で実行する `./kiz scan`・`./kiz remove` が、利用者の SSH と、対象サーバでの利用者の sudo で行う（docs/decisions.md の 75。Wazuh エージェントと kiz agent は `./kiz scan <対象>` が入れる。ほかのエージェントは、実装までは、下の表と手順にある「対象で 1 行を実行する」形のまま）。kiz server には、対象へログインする鍵も sudo のパスワードも置かない。
- **Zabbix、Wazuh、Trivy、Docker を知らなくても使える。** 利用者が触るのはダッシュボードと `./kiz` だけ。道具の名前（Zabbix、Wazuh など）は、何が動いているかを伝えるために出してよい。ただし、道具の使い方を知らないとできない手順（Zabbix の画面の場所、道具のコマンド、コンテナ名、検査の番号）は出さない。道具で調べないと分からないことは、kiz が集めてカードの根拠に出す。
- **コマンドはシンプルに。** 利用者がふだん使うのは `install`、`start`、`stop`、`update`、`scan`、`remove`。対象を足すのも、確かめるのも `./kiz scan` の 1 つにする（docs/decisions.md の 62.）。

新しい機能や変更は「これで問題が早く見つかり、次の一手が早く決まるか」で判断する。見るだけの情報、グラフの飾り、問題のないものの一覧は増やさない。

## 全体の構成

```text
対象（サーバ・アプリ・AWS）
  ├─ Zabbix エージェント（台ごとの鍵）──→ Zabbix ─┐
  ├─ ./kiz scan <ssh名> <フォルダ>（SSH で読むだけ）─→ Trivy ──┤
  └─ ./kiz scan --aws（一覧 API だけ）  ─→ endoflife.date
                                               ↓
                     kiz-core（通知・自己監視・検査結果の保存）
                                               ↓
          ダッシュボード :5490（対応 / 傾向 / 期限） ・ Teams などに通知
```

| 部品 | 役割 | 場所 |
| --- | --- | --- |
| Wazuh 4.14（manager / indexer / dashboard） | 侵入検知・調査画面 | 公式 wazuh-docker を `vendor/` に取得し `compose/wazuh.override.yml` で絞る |
| Zabbix 8.0 LTS + PostgreSQL 18 | 死活・負荷の監視、トリガー、通知アクション | `compose.yaml` |
| 新しい監視（docs/decisions.md の 82.・87.。移し終えるまで Zabbix と並べて動かす） | kiz-collector（OpenTelemetry Collector の Core 版。kiz server 自身のメモリとディスクを、ホストの `/` を読み取り専用で読み、OTLP で送る）→ VictoriaMetrics（90 日溜める。画面 vmui は、Host を確かめる門番ができるまで開けない）→ vmalert（`compose/vmalert/rules.yml`。Zabbix の Linux のテンプレートと同じ値：ディスクは 5 分続けて 80% で注意・90% で High、inode は 5 分のうち 1 回でも 80% で注意・90% で High、メモリ 90% で High、値が 30 分届かないと High）→ Alertmanager（`compose/alertmanager/alertmanager.yml`。まとめ、High の間は同じディスクの注意を抑える、kiz-core へ送る）。ネットワークは 3 つで、どれも外へ出られない（`internal`）：kiz-collector は VictoriaMetrics にだけ届く（`kiz-metrics-in`）。VictoriaMetrics、vmalert、Alertmanager、kiz-core は `kiz-metrics`。対象サーバの値の入り口と VictoriaMetrics は `kiz-metrics-otlp`。規則のテストは `kiz-core/tests/metrics_rules_test.yml`（vmalert-tool） | `compose.yaml`、`compose/vmalert/`、`compose/alertmanager/`、`compose/kiz-collector/` |
| 対象サーバの値の入り口（docs/decisions.md の 86.） | step-ca（kiz の CA。公式のイメージを kiz の `compose/step-ca/start.sh` で起動する：公式の起動は CA のパスワードをログに出すため。パスワードは `.env` の `KIZ_CA_PASSWORD`（`scripts/agent-key.sh env` が一度だけ作り、変えない。環境変数で渡す：compose は読み取り専用のコンテナに秘密のファイルを渡せない。CA の記録に出る 1 回限りの合図は `start.sh` が伏せる）。最初の作りは `.setup/` で作ってから移す（途中で止まっても半端に残らない）。root の鍵は CA に残さない（中間の鍵だけで署名する）。CA 自身が kiz-server・kiz-otlp・kiz-ca・localhost と IP アドレスの証明書を断る（CA 全体の方針。provisioner の方針は standalone の step-ca が読まない）。証明書は 7 日。`./kiz agent-key --copy otel <対象>` が `compose/step-ca/token.sh` から、その台の名前だけに使える 15 分・1 回限りの合図を受け取り、クリップボードに置く（出せないときは step の理由を出す）。対象は kiz-ca の名前で 9000 につなぐ。compose の中でも kiz-ca の名前で答える（イメージの health check がその名前で聞く））と otlp-gateway（`kiz_core/otlp_gateway.py`。4318。kiz の CA の証明書が無い送り手を断り、`POST /v1/metrics` だけを、証明書の名前で VictoriaMetrics に渡す：送られた `host.name` は VictoriaMetrics の `extra_label` が置き換える。台ごとに最後に送った時刻と証明書の期限を `seen.json` に残す（読めないファイルは `seen.json.bad-…` に除けてログに出す）。VictoriaMetrics が断った理由と `Retry-After` は Collector に返す。1 分ごとに、自分と CA（`https://kiz-ca:9000/health`）が動いていることを VictoriaMetrics に書き、止まると vmalert の `KizGatewayDown`・`KizCaDown` が知らせる（入り口が止まっているあいだは、対象の台ごとの「値が届いていない」を Alertmanager が抑える）。ネットワークは VictoriaMetrics とだけの `kiz-metrics-otlp`（internal）、CA の `kiz-ca`、自分のポートを出す `kiz-otlp`（後の 2 つはポートを出すので internal でない）。自分の証明書（kiz-otlp、1 年）は CA が CA の volume の `kiz-otlp-tls/` に書き、ゲートウェイは CA の volume を読み取り専用・CA のグループで読む）。どちらも `.env` の `KIZ_OTLP_LISTEN`（既定は 127.0.0.1：対象が使うまで開けない）で待ち受け、ポートは `KIZ_CA_PORT`（9000）・`KIZ_OTLP_PORT`（4318）で変えられる | `compose.yaml`、`compose/step-ca/`、`kiz_core/otlp_gateway.py`、`scripts/agent-key.sh` |
| 対象サーバの Collector（ホストに直接。docs/decisions.md の 86.） | 対象サーバのメモリとディスクを、台ごとの証明書で入り口（4318）へ送る（`./kiz scan <対象>` が出す 1 行を、利用者が対象で実行し、`OTel key:` で止まったら PC で `./kiz agent-key --copy otel <対象>` を実行して貼り付ける）。1 行は、Collector（Core 版）と step を GitHub のリリースから取り、`versions.env` の `OTELCOL_SHA256_*`・`STEP_SHA256_*` で確かめて `/opt/kiz-otel` に置く（取ったものは `bin/dist` に残し、次の実行は root だけの場所に写してから同じハッシュで確かめて使う。置いてあるプログラムは使い回さない）（版は `OTELCOL_IMAGE`・`STEP_CLI_IMAGE` と同じ）。合図に入った台の名前と root の指紋を確かめ、合図は step に環境変数で渡す（引数に出さない）。秘密鍵は対象で作る。step は CA の証明書の名前（kiz-ca）で CA につなぐので、step にだけ kiz server の住所を kiz-ca と見せる（最初は mount の名前空間、取り直しは systemd の `BindReadOnlyPaths`。対象の `/etc/hosts` は変えない）。どちらも root でない `kiz-otel` で動き、取り直し（`kiz-otel-renew.timer`、1 時間ごと、残りが 5 日を切ったら）のあと Collector を起動し直す。ポートは開けない。マシンの ID（`/etc/machine-id`。無ければ送らない）の sha256 の頭 16 桁を `X-Kiz-Machine` で送り、入り口が名前ごとに、最後に送った時刻と一緒に 4 つまで残す（送らない・形の違う送り手は `unknown` の 1 台に数える：省いて 2 台目を隠せないように）（`./kiz core otel-hosts` が、1 日のうちに送った 2 台以上を `./kiz scan` に知らせる）。Collector は kiz server を名前で呼び、取り直しの前に、root が名前を引き直して kiz-ca の住所を書き直す（`kiz-otel-hosts`。kiz server はポートを IPv4 で出すので、IPv4 の住所を先に使う）。行は、前のフォルダを、新しい Collector の最初の 30 秒の送信に誤りが無いと分かるまで残し、それまでに止まると（送信を kiz server が断ったときも）前のフォルダに戻し、止めた取り直しのタイマーを動かし直す。前の実行が残した `.old` は使わない。kiz server の住所は、IPv4 の住所を順に試し、CA が答えるものを使う。行は、合図を聞く前に、端末があること、`kiz-otel` の利用者がログインできないシステムの利用者であること、`/opt/kiz-otel` が root だけのものであること、mount の名前空間を作れることを確かめる | `scripts/otel-agent-setup.sh` |
| 対象サーバの Falco（ホストに直接。docs/decisions.md の 83.） | 対象サーバの侵入の疑い（コンテナの中のシェル、`/etc/shadow` の読み取り、`/etc` への書き込み、利用者の追加、`authorized_keys`、コンテナの中の `wget`・`curl`。kiz が選んだ 6 つの規則だけ）。`./kiz scan <対象>` が、Falco が動いていない台と、Falco の設定が古い・読めない台に、Wazuh エージェントの行のあとに出す 1 行（鍵は無い）。Falco の tarball（`versions.env` の `FALCO_SHA256_*`）と規則（incubating・sandbox の `*_SHA256`）を download.falco.org から取ってハッシュで確かめ、`/opt/kiz-falco` に置く。modern eBPF で動き（BTF の無いカーネルでは止まる）、ポートを開けず、知らせを 1 件 1 行の JSON で `/var/lib/kiz-falco/events.json`（root だけが読む。logrotate で毎日と、10 分ごとのタイマー `kiz-falco-rotate.timer` で 100 MB を超えたら回し、7 つ残す。知らせごとにファイルを開く：開いたままだと回したあとに 4 KB ずつ溜まった）に書く。知らせにはコマンドの行（`proc.cmdline`）を入れない（引数に秘密の値が入りうるため。規則ごとに出力を置き換える）。止まっても systemd がまた起動する（`Restart=always`）。行は PATH を固定し、1 度に 1 つしか動かず（`/run/kiz-falco.lock`）、書く場所（`/opt`、`/var/lib/kiz-falco`、unit など）が root だけのものでなければ、何も変えずに止まる。Wazuh エージェントを先に再起動してから Falco を起動する。Wazuh エージェントの `ossec.conf` に kiz の印の付いた localfile を足して読ませ、manager の kiz の規則 100510 が High の警告にする（`/usr/bin/dpkg` が動かしたプログラムの `/etc` の書き込みと利用者の追加は、100511〜100517 が、kiz の証明書の取り直しは 100518 が、レベル 3 の記録だけにする。docs/decisions.md の 91。場所は `(台の名前) any->/var/lib/kiz-falco/events.json` で照らす）。ホストの Wazuh エージェント自身のプログラム（`/var/ossec/bin/`、`container.id = host`）の読み書きは例外。100510 は kiz が入れる 6 つの規則の名前だけを照らす。行は、Wazuh エージェントが無い台では何も変えずに止まる。新しい Falco が起動しない、または 15 秒のうちに起動し直したときは、前の Falco、unit、logrotate、タイマー、`ossec.conf` に戻す | `scripts/falco-agent-setup.sh`、`compose/wazuh-manager/kiz_rules.xml` |
| 対象サーバの CrowdSec（ホストに直接。docs/decisions.md の 83.・84.） | 対象サーバの SSH のパスワードの総当たりと、Web のサーバへの探り（kiz が選んだ 9 つの規則：`ssh-bf`、`ssh-slow-bf`、`http-probing`、管理画面、悪い User-Agent、秘密のファイル、`../`、SQL インジェクション、XSS）。`./kiz scan <対象>` が、CrowdSec が動いていない x86_64 の台に、Wazuh エージェントの行のあとに出す 1 行（鍵は無い）。CrowdSec の Linux の配布物（GitHub のリリース。`versions.env` の `CROWDSEC_SHA256_LINUX_X64`）と、規則とそのデータ（crowdsecurity/hub と sec-lists の、`versions.env` の `CROWDSEC_*_COMMIT` のファイル。sha256 は `scripts/crowdsec-items.txt`。./kiz scan が gzip と base64 で行に入れる）を取ってハッシュで確かめ、`/opt/kiz-crowdsec` に置く。hub の一覧は空にし、CrowdSec と cscli は hub に取りに行かない。中央の API につながず（`online_client` を書かない）、国と AS の地図（GeoIP）も入れない（固定できないため。2026-12-19 に利用者が決めた）。CrowdSec は攻撃者の書いた行を読むので、root でないシステムの利用者 `kiz-crowdsec` で、どのファイルも読めるが（`CAP_DAC_READ_SEARCH`）、書けるのは自分のフォルダだけ（`ProtectSystem=strict`）、ネットワークは無し（`IPAddressDeny=any`、`AF_UNIX` だけ）で動く。自分の API は自分の run フォルダの socket で、ポートを開けない。ブロック（bouncer、decision）はしない（対象に書き込まない）。SSH は journal の root の行（`_UID=0`。ほかの利用者が `logger` で偽の sshd の行を書けない。`SYSLOG_IDENTIFIER` で絞ると、systemd 255 の journalctl が続けて書かれた行の最後の 1 行しか渡さない）、Web は `/var/log/nginx/*.log`、`/var/log/apache2/*.log`、`/var/log/httpd/*_log`。知らせは 1 件 1 行の JSON（規則の名前、攻撃元の IP、件数、時刻だけ。試された利用者名や URL は入れない）で `/var/lib/kiz-crowdsec/alerts/alerts.json`（親のフォルダは root だけのもの。100 MB で回し、7 つ残す）に書き、Wazuh エージェントの `ossec.conf` に kiz の印の付いた localfile を足して読ませ、manager の kiz の規則 100520 が High の警告にする。`ossec.conf` は自分の印の区間だけを変え（Falco の行が書いた区間は残す。`/run/kiz-wazuh-conf.lock`）、始めと終わりの印がそろわないときは何も変えずに止まる。入れたものの版、コミット、規則の一覧を `/opt/kiz-crowdsec/kiz-stamp` に書き、`./kiz scan` がこの kiz のものと違えば行をまた出す。行は Falco と同じく、PATH の固定、1 度に 1 つ（`/run/kiz-crowdsec.lock`）、書く場所の持ち主の確かめ、Wazuh エージェントが無い台では何もしない、新しい CrowdSec が 15 秒のうちに起動しない・起動し直したときに、前の CrowdSec、unit、データベース（`/var/lib/kiz-crowdsec/db`。丸ごと写せたときだけ）、有効・動いているかと、Wazuh エージェントが動いていたかに戻す。最初の実行では、作った利用者とフォルダも消す | `scripts/crowdsec-agent-setup.sh`、`scripts/crowdsec-items.txt`、`compose/wazuh-manager/kiz_rules.xml` |
| Zabbix エージェント（ホストに直接） | 対象サーバの死活・負荷（`./kiz scan <対象>` が出す手順で、利用者が対象で 1 行を実行し、鍵を聞かれたら PC で `./kiz agent-key --copy zabbix <対象>` を実行して貼り付ける）。送るだけでポートを開けない。鍵（PSK）は台ごとで、kiz server が `.env` の `KIZ_ZABBIX_AGENT_MASTER_KEY` から計算し、そのときに Zabbix に台を作る（自動登録はしない。docs/decisions.md の 70.）。版は `ZABBIX_VERSION` に固定 | `scripts/zabbix-agent-setup.sh`、`scripts/agent-key.sh` |
| zabbix-agent（コンテナ） | kiz server 自身（CPU・メモリ・ディスク・各部品のプロセス） | `compose.yaml`、`kiz_core/zabbix/selfmon.py` |
| kiz-core（Python 3.14、標準ライブラリのみ。イメージは distroless：シェルが無い） | 通知チャネル、Zabbix への設定反映（bootstrap）、Zabbix の死活監視、検査結果の取り込み | `kiz-core/kiz_core/`、`kiz-core/Dockerfile` |
| kiz-dashboard | 読み取り専用のダッシュボード | `kiz_core/dashboard/` |
| Wazuh エージェント（ホストに直接） | kiz server 自身（`./kiz install` の最後。鍵は `./kiz agent-key --print wazuh kiz-server` からパイプで渡す）と対象サーバ（PC の `./kiz scan <対象>` が `scripts/scan-install.sh` で入れる：kiz が開いた SSH の接続（`scripts/lib/target-ssh.sh`。ホストの鍵が無いか変わったら止まる、転送なし、端末なし、利用者の多重化の接続を使わない）で、対象の sudo（パスワードは PC で聞き、接続で sudo にだけ渡す）で、この PC のリポジトリの `wazuh-agent-setup.sh` を root で動かす。台の鍵は、root の処理がこの実行の合図の語と一緒に `kiz-ready` と言ってから kiz server（`.kiz-server` か `KIZ_SERVER` だけ。`scripts/lib/kiz-server.sh`）から受け取り、接続で root の処理に渡す。sudo が入力を記録する台（`log_input`）、kiz が入れていないエージェントの台、kiz が作っていない登録のある台では止まる）の侵入検知。鍵は kiz server の manager が台ごとに作り（kiz が作った台は、ID ごとに名前と鍵の sha256 を manager の `/var/ossec/etc/kiz-keyed/` に残す）、manager は登録を受け付けない（`remote_enrollment` と `force` を切った設定を `./kiz` が公式のものから作り、1515 を開けない）。1515 を閉じる前の登録は `./kiz update` が 1 回だけ消す。版は `WAZUH_VERSION` に固定し、Wazuh のリモートアップグレードと active response（manager からの操作の命令。`ossec.conf` の先頭の kiz のブロックで切る）は断る（版は対象で 1 行を実行し直して上げる。docs/decisions.md の 64.）。同じ 1 行が kiz agent（`/opt/kiz-agent/sets/<ID>/kiz-agent`。版を上げるときは、Betterleaks と設定と組にした新しいフォルダを横に作り、`ossec.conf` を書き換えて切り替え、前のフォルダを消す。Betterleaks を取れないときは前の組を残して止まる。まず台の行（起動からの時間、動いているカーネル、再起動待ち、動いているコンテナ）を出し、台の中のアプリを探し、アプリの持ち主の権限で、ネットワークなしで、アプリのロックファイルと版のファイル（URL の認証の部分を除き、gzip と base64 で、番号・全体の数・ハッシュ付きの行に分けて）と、Docker のファイルのイメージの参照だけ（中身は送らない。docs/decisions.md の 74.）を送り、Betterleaks に秘密の値を探させ、場所と、台ごとの鍵で作った値の HMAC だけを送る）と Betterleaks（GitHub の配布物を `versions.env` のハッシュで確かめる）を置き、エージェントの command wodle（`kiz-agent`、`verify_sha256`、1 日 1 回と起動のとき、1 時間に 1 回まで）から呼ばせる。探さないファイルの名前は `config/kiz.toml` の `[secrets] skip` | `scripts/wazuh-agent-setup.sh`、`scripts/scan-install.sh`、`scripts/lib/target-ssh.sh`、`scripts/kiz-agent`、`scripts/agent-key.sh` |
| Trivy（`TRIVY_IMAGE`、digest で固定） | 脆弱性の検査（kiz server 上で実行） | `./kiz scan-ingest` |
| kiz-agent-scan（Trivy の公式イメージ） | kiz agent が送ったアプリのロックファイルと版のファイル（`trivy fs`）と、OS のパッケージの一覧（`trivy rootfs`。docs/decisions.md の 78.）を、実行ごとに 1 回、1 つずつ検査する。kiz-core が書いたもの（volume `kiz-agent-scan-in`）を読むだけで、結果は自分の volume（`kiz-agent-scan-out`。kiz-core は読むだけ）に書く。kiz の秘密の情報もほかの volume も持たず、自分だけのネットワーク。Trivy のデータベースだけを取りに行く | `compose/kiz-agent-scan/scan.sh` |
| wazuh-forward | Wazuh のアラート（`alerts.json`）を Zabbix の「KIZ Wazuh alerts」に送る（読み取り専用。Zabbix が断った警告は、間を 1・2・4・8 分あけて送り直し、5 回断られたら送らずに、そのことを `kiz.forward.error` で知らせる。待つのは 5,000 値まで）。kiz agent の行（kiz の規則のグループ `kiz_agent`）は Zabbix に送らず、Wazuh が鍵で確かめた台ごと・kiz server の日ごとに volume `kiz-agent-spool` に残す（1 行 32 KB、1 台 1 日 5,000 行と「終わった」の行 48 行まで。超えたら Critical。読み直した行は ID で除き、数えない。ディスクが一杯でも転送は止めず、`kiz.forward.alive` を止めて知らせる。8 日で消す）。台ごとに、最後の「終わった」の行を `last.json`（`./kiz scan` が読む）、最後の台の行を `host.json`（kiz-core が読む）にも残す | `kiz_core/wazuh.py`、`kiz_core/zabbix/wazuhmon.py` |
| kiz の規則と Filebeat の絞り込み | manager の規則（kiz agent の command wodle の行だけをレベル 3、ほかの場所から来た同じ形の行は High の「偽の行」。対象サーバの Falco の行は 100510（記録だけにするものは 100511〜100518）、CrowdSec の行は 100520 で High）と、kiz agent の行を indexer に入れない Filebeat の設定（起動のたびのフック。形が想定と違えば足さずに起動し、`./kiz update`・`./kiz scan` が知らせる） | `compose/wazuh-manager/kiz_rules.xml`、`compose/wazuh-manager/kiz-filebeat-drop.sh` |
| wazuh-web-guard（Caddy） | Wazuh の画面（http）の前の門番。宛先（`Host`）が localhost・127.0.0.1・::1 の要求だけを通す（DNS rebinding を断る） | `compose/wazuh-guard/Caddyfile` |
| share-tunnel（cloudflared） | ダッシュボードの共有（`./kiz share`）。Cloudflare へ外向きにつなぐだけで、ポートは開けない。ダッシュボードは Access の署名つきのトークンを確かめる | `scripts/share.sh`、`kiz_core/dashboard/access.py` |
| wazuh-retention | Wazuh の日ごとのアラートのファイルを 1 年で消す（wazuh の利用者で、ログの volume だけ、ネットワークなし）。indexer の 90 日は `./kiz update` が入れる ISM の方針 | `kiz_core/wazuh_retention.py`、`scripts/update-wazuh-retention.sh` |
| `./kiz`（コマンド） | 利用者が使うただ 1 つのコマンド。中身は `scripts/` に振り分け、ほかは `docker compose` に渡す | `kiz`、`scripts/` |

### kiz-core のモジュール

| パス | 中身 |
| --- | --- |
| `notify/` | 通知チャネル（teams_workflow、slack、pagerduty、webhook）。Zabbix の webhook 用 JS も持つ |
| `i18n.py` | ダッシュボードの言語（日本語と英語）：kiz server の既定（`KIZ_LANG`、`KIZ_TIMEZONE`。`./kiz` が `kiz.toml` から渡す）、wazuh-forward の理由の訳、`/api/state` を見る人の言語にする `localize` |
| `router.py`、`events.py`、`config.py` | `config/kiz.toml` の読み込みと、重要度・カテゴリから通知先への振り分け |
| `serve.py` | 毎朝の生存通知と、5 分ごとの Zabbix の死活監視（Zabbix を通さず直接通知）。部品ごとの見張りは、知らせたか・届かなかった通知先・最後の知らせを `/var/lib/kiz/kiz-watchdog*.json` に残し、kiz-core が起動し直しても「直りました」と送り直しを続ける（続けて失敗した回数は残さない：`./kiz update` は Zabbix も起動し直すため）。PC の `./kiz scan` の知らせで、届かなかった通知先には、5 分ごとに、まだあるカードだけを送り直す（`findings/publish.py` の `retry_scans`。`kiz.toml` を周回ごとに読み直す。通知先ごとに送り、送れたらその場で記録する。1 回の周回は 1 分まで、失敗した通知先はその周回で 1 回だけ試す。読めない記録は書き換えず、壊れた記録は `.broken-<時刻>` に除ける。検査の知らせは、結果を保存する前に「保存できたら送る」として書き、保存できなかった知らせは送らない。それを確かめられない・書けないときは、検査を保存しない） |
| `zabbix/bootstrap.py` | 通知の媒体、通知用ユーザー、アクションを Zabbix に反映。kiz の自動登録のアクションは消す（何度実行しても同じ結果） |
| `zabbix/hostkey.py` | 対象サーバの台ごとの Zabbix の鍵を計算し、Zabbix に台を作る（`./kiz agent-key --copy zabbix <対象>`） |
| `zabbix/selfmon.py` | Zabbix の組み込みの「Zabbix server」ホスト（ID 10084。同じ名前で人が作った台は変えない）を kiz server 自身にし、各部品のプロセスを監視するテンプレートを作る。macro は `Managed by kiz` の印か前の kiz が作ったもの、項目は名前が `KIZ:` で始まるものだけを変え、人が作ったもの（と、無効にされた台、kiz のポートより先に使われる macro）は `./kiz update` の `WARN:` で知らせる |
| `zabbix/wazuhmon.py` | Wazuh のアラートを受けるホスト「KIZ Wazuh alerts」とトリガー（レベル 12 以上 Critical、10〜11 High、7〜9 注意。10〜11 のうち SSH のパスワードの総当たり（`wazuh._guesses_ssh`）は、専用の項目 `wazuh.guess` とトリガーに分け、ほかの警告の通知を止めないようにする。どのトリガーも `nodata()` を含み、警告が止まると 30 分で消える）。同じホストに kiz 自身の問題（タグ `scope=kiz`。侵入の疑いにしない）：kiz agent が 1 日の上限を超えた台（Critical、台ごとに 1 件）、kiz server が台の行を 1 時間か 64 MB まで書けずに残すのをやめたこと（Critical、台ごと。知らせは Zabbix が受け取るまで送り直す）と、wazuh-forward が 30 分、警告を送り・残せていないこと（High。保存がすべて成功し、送り直しを待つアラートがなく、kiz server が送るのをやめたアラートから 35 分たった周回だけ送る `kiz.forward.alive` が止まる） |
| `sca.py` | OS の設定の不備（Wazuh の CIS の基準の検査）から、kiz が選んだ項目だけをカードにする。wazuh-forward が結果を `sca-state.json` に溜め、kiz-core が 5 分ごとに検査結果にして通知する |
| `metrics.py` | 新しい監視と kiz-core のつなぎ。Alertmanager の知らせ（`POST :8091/alertmanager`。Alertmanager の IP からだけ受ける）を、知らせごとに始まり 1 回・終わり 1 回、始まりを受けたチャネルへ送る（送れなかったチャネルには、Alertmanager が送り直したときにそこだけへ。送った先は `/var/lib/kiz/metrics-told.json`）。Alertmanager が今持つ知らせを、出どころ `kiz-metrics` のカードにする（知らせを受けたときと、5 分ごと。Alertmanager が答えないときは前のカードを残す）。VictoriaMetrics・vmalert・Alertmanager が止まったら、部品ごとの見張りが知らせる（`serve.py` の `parts_watchdogs`） |
| `otlp_gateway.py` | 対象サーバの Collector の値の入り口（`python -m kiz_core otlp-gateway`、compose の otlp-gateway）と、`./kiz scan <対象>` が聞く `./kiz core otel-hosts`（`seen.json` から、台ごとに ok・30 分を超えて届かない・証明書が切れた、2 台以上のマシン、動かしたポート）。TLS で kiz の CA の証明書を確かめ、接続ごとの握手は受け付けた後の別のスレッドで行う（握手しない相手が他を止めない）。要求ごとに証明書の期限を確かめ（本体を読んだあとにも）、1 時間を過ぎた接続は答えたあとに閉じる（Collector は新しい接続でだけ取り直した証明書を使う）。1 つの要求は 90 秒まで、1 台の接続は 4 つまで。本体の長さは `Content-Length` 1 つだけで受ける |
| `otel_cards.py` | 対象サーバの Collector のカード（5 分ごと、出どころ `kiz-otel`）：合図を出して 30 分たっても値が一度も届かない台（`./kiz agent-key --print otel <対象>` が、合図を渡す前に `./kiz core otel-token <対象>` で `/var/lib/kiz/otel-tokens.json` に残す。残せなければ合図を渡さない）、証明書の残りが 4 日を切った・切れた台、30 日を超えて値が届かない台（vmalert は 30 日までしか遡らない）。入り口の `seen.json` は読むだけ。読めない記録は前のカードを残す。新しい High は 1 回だけ送る（`findings/publish.py`） |
| `agent_hosts.py` | kiz agent の台の行（wazuh-forward が台ごとに `host.json` に残した最新の 1 行）を 5 分ごとに読み、出どころ `kiz-agent` の検査結果にする（再起動待ちのカード、台帳の稼働・カーネル・コンテナ）。新しい High は通知する（`findings/publish.py`。sca と同じ） |
| `agent_files.py` | kiz agent のアプリのファイルの行を、台ごとに最新のそろった実行から組み直す（ハッシュ、gzip、大きさの上限、Docker のファイルはイメージの参照だけ。2 時間でそろわなければ前の結果を残す）。`agent_apps.py` が使う |
| `agent_apps.py` | 台ごとに最新のそろった実行のロックファイルと版のファイルを、5 分ごとに `kiz-agent-scan` の読む volume に書き、その Trivy の結果を、出どころ `kiz-agent-apps` の検査結果にする（脆弱性と、Ruby・Rails・Node.js の期限。判定は `findings/build.py` と同じ）。確かめられなかったもの（そろわない、検査の失敗、kiz agent が読めなかったアプリやファイル、探し終えなかった実行で見つからなかったアプリ）は前のカードを残し、台帳にその理由を出す。kiz agent の版が 3 より前の実行は使わない |
| `agent_os.py` | kiz agent が送った OS のパッケージの一覧（Debian 系の dpkg の、Trivy が判定に使う欄と os-release。rpm はまだ）の Trivy の結果を、出どころ `kiz-agent-os` の検査結果にする（脆弱性、検索用のパッケージ、OS の期限。判定は PC の検査と同じ `findings/build.py`）。PC の検査と kiz agent の観測のうち、新しいほうの OS のカードを画面に出す（`findings.newest_os`）。PC の検査で保存済みのカードは、もう一度は知らせない。kiz agent の版が 4 より前の実行は、OS を検査しない |
| `zabbix/dashuser.py` | ダッシュボード用の読み取り専用ロール・ユーザー・API トークン（`/var/lib/kiz/dashboard.token`） |
| `findings/` | 検査結果（脆弱性・EoL・再起動待ち・秘密の値）の組み立て（`build.py`）、Docker の設定とイメージ（`docker.py`）、CVSS のスコア（`cvss.py`、検索だけに使う）、endoflife.date（`eol.py`）、保存と通知の判定（`__init__.py`）、通知と、届かなかった通知先への送り直し（`publish.py`。送り直す一覧は、kiz-core の出どころは各自のファイル、PC の検査は `/var/lib/kiz/scan-unsent/<出どころ>.json`） |
| `dashboard/collect.py` | Zabbix の問題と検査結果を「種類ごとのグループ」と台の一覧（台帳のグループ）にまとめる。傾向（線形の予測） |
| `dashboard/runbook.py` | 問題の種類の判定と、原因・やること・確かめ方のひな形 |
| `dashboard/server.py`、`static/index.html`、`static/search.js` | 標準ライブラリの HTTP サーバと、ビルド不要の HTML 1 枚。DOM を触らない計算（検索、版の比較、URL、ポート）は `search.js` に置き、`kiz-core/tests/js/` で `node --test` する |

## データの約束

### 重要度

| kiz | Zabbix | 検査結果 | 色 |
| --- | --- | --- | --- |
| critical | Disaster(5) | Trivy CRITICAL、EoL 超過 | 赤 `--critical` |
| high | High(4)、Average(3) | Trivy HIGH、EoL 半年以内、再起動待ち | オレンジ `--high` |
| warning（注意） | Warning(2) | EoL 1 年以内 | 黄 `--warning` |
| （出さない） | Information 以下 | MEDIUM 以下、修正版のない脆弱性（CISA の KEV に載ったものは出す。docs/decisions.md の 79.。まだ無い） | — |

**EoL の閾値はユーザーが決めたもの**：1 年前から注意、半年前から High（通知）、過ぎたら Critical。勝手に変えない。

**脆弱性の重要度は Trivy の CRITICAL / HIGH で決める（ユーザーが決めたもの）**：CVSS より分かりやすいため。CVSS は検索（`cvss>=9`）にだけ使い、重要度・色・通知には使わない。

### 種類（kind）とアイコン

`down`（✕）、`disk`（円筒）、`resource`（メーター）、`security`（侵入の疑い）、`vuln`（盾）、`eol`（砂時計）、`reboot`（↻）、`secret`（鍵。秘密の値）、`config`（スライダー。Docker の設定の不備）、`other`。追加するときは `runbook.KIND_LABEL`、`collect.FINDING_KIND_LABEL`、`index.html` の `ICON` / `KIND` を揃える。

### finding（検査結果の 1 件）

```json
{"id": "安定したハッシュ", "kind": "vuln|eol|reboot|secret|config", "level": "critical|high|warning",
 "asset": "app01", "assetGroup": "サーバ", "key": "vuln|bundler|rails",
 "title": "…", "where": "/path/Gemfile.lock", "next": "次の一手（1 行）",
 "cause": "原因（根拠つきの文）", "evidence": ["根拠の行", "…"],
 "steps": [{"text": "やること", "cmd": "コピーできるコマンド（なければ空）",
            "source": {"name": "Ubuntu の文書", "url": "https://…"}}],
 "verify": "直ったことの確かめ方", "end": "YYYY-MM-DD（EoL のみ）", "days": 207,
 "sw": [["rails", "8.1.3.1"]], "scope": "/srv/myapp", "cvss": 9.8}
```

- `steps[].source` は、その手順の出典（`kiz_core/sources.py`）。公式の文書か、信頼できる情報源の手順を使う。無いときだけ kiz が作り、使い捨てのコンテナで確かめてから `KIZ` を付ける（実サーバで試さない）。
- `sw`（その場所のソフトと版）、`scope`（アプリのフォルダ）、`cvss`（脆弱性のいちばん高いスコア。無ければ `null`）は検索用。
- `key` が同じものは、ダッシュボードで台・関数をまたいで 1 行にまとまる。台に依存する値を `key` に入れない。
- 保存先は `/var/lib/kiz/findings/<source>.json`（`source` ごとに上書き）。`inventory` には期限に関係なく、確認した EoL をすべて入れる（期限タブの「1 年以上先」に使う）。
- `assets[].packages` は、サーバの OS のパッケージの `[[名前, 版], …]`（検索だけに使う。脆弱性がなくても入れる。上限 `build.PACKAGES_MAX`）。1 つも読めなかった検査は「分からない」なので `packages` を入れず、`findings.merge_host` が前の一覧と、それを読んだ日（`packagesAt`）を残す。数が多いので `/api/state` には入れず、ダッシュボードが検索するときに `/api/packages` から読む。
- 通知は `findings.new_alerts()`：Critical / High のうち、新しく出たか重要度が上がったものだけを、検査 1 回につき 1 通にまとめる。すでにあるカードに CVE が足されたとき（docs/decisions.md の 78.）と、KEV に新しく載ったとき・修正版が出たとき（79.）も知らせる（まだ無い）。

## ルール（守ること）

### 安全

- kiz の秘密の情報は `.env` だけ（例外：kiz server が止まったことを知らせる Teams のフローの URL と、合図の鍵を確かめる値は、Cloudflare の Worker の秘密の値に置く。docs/decisions.md の 77.）。表示しない、ログに出さない、コミットしない。`.env` を `source` しない（`docker compose --env-file` で読む）。
- kiz server は対象サーバに SSH しない。対象サーバの情報は、対象サーバのエージェント（Zabbix、Wazuh、kiz）が kiz server へ送る。kiz server に、対象サーバへログインする鍵と sudo のパスワードを置かない。
- 対象サーバへの SSH と sudo は、利用者が PC で実行する `./kiz scan`・`./kiz remove` だけが、利用者の `~/.ssh/config` と、対象サーバでの利用者の sudo で行う（docs/decisions.md の 75.）。台の鍵と sudo のパスワードは、PC のファイル、クリップボード、コマンドの引数、環境変数、画面とログに出さない。
- kiz は、kiz server の上で sudo を実行しない。kiz server で root が要る作業（Docker、kiz server 自身のエージェント、カーネルの設定）は、kiz が「どこで・何を実行するか」をコマンドで示し、利用者が実行する。
- AWS の認証は、`~/.aws` に置いたまま使う（kiz に写さない）。使うのは `kiz-reader` ロールの、読み取りだけのプロファイル。権限を守るのは、リポジトリに置くロールのポリシー。`./kiz scan --aws` は、読む前に、決まった書き込みとデータを読む操作が許されず、要る一覧が許されることをシミュレーターで確かめ、違うときと確かめられないときは何も読まずに止め、ロールの作り方を出す（docs/decisions.md の 76.。まだ無い）。検査のコンテナには、読み取り専用で必要なものだけを渡す。
- `./kiz` は AWS に書き込まない。kiz server のマシン（本番の Lightsail、開発用 EC2）を作るのは、開発者が実行する `./dev`（`infra/` の CDK）だけ（docs/decisions.md の 44〜57）。作るものには `managed-by=kiz` のタグを付ける。タグを付けられないもの（Lightsail の固定 IP）は、CDK のスタックが持ち主の印になる。インスタンスと固定 IP は Retain にし、作り直す変更は `./dev` が断る。
- ルールが安全と食い違うときは、安全を優先し、食い違いを利用者に伝える。
- 各コンテナには必要な変数だけを渡す。Zabbix の Admin パスワードは使い捨ての `kiz-bootstrap` だけが受け取る。ダッシュボードは読み取り専用のトークンだけを使う。
- 画面とポートは `127.0.0.1` だけで待ち受ける（例外はエージェント用の 10051・1514（`KIZ_AGENT_LISTEN` で制御）と、対象サーバの証明書と値の 9000・4318（`KIZ_OTLP_LISTEN` で制御。既定は 127.0.0.1））。
- 検査は対象に書き込まない（エージェントが読むだけ、`./kiz scan <対象> <フォルダ>` は SSH の利用者の権限で読むだけ、AWS は一覧取得だけ）。対象に書き込むのは、エージェントを入れる・版を上げる・外すとき（`./kiz scan <対象>`、`--add-folder`、`./kiz remove <対象>`）だけ（docs/decisions.md の 75。Wazuh エージェントと kiz agent は `./kiz scan <対象>` が書き込む。ほかは、実装までは、それらが示したコマンドを、利用者が対象サーバで実行したときだけ）。ソースコードと秘密の情報は集めない。アプリから集めるのは、ロックファイルと版ファイル（Docker のファイルはイメージの参照だけ。docs/decisions.md の 74.）と、ソースコードの調べの場所と規則の名前（81.。まだ無い）。台から集めるのは、OS のパッケージの一覧（78.。まだ無い）、起動からの時間、カーネル、再起動待ち、コンテナの一覧。
- kiz が作った Zabbix のオブジェクトには `KIZ:` の接頭辞（後ろに空白 1 つ）か `Managed by kiz` の印を付ける。印のないもの（人が作ったもの）は変更も削除もしない。
- bootstrap とインストールは何度実行しても同じ結果になるように作る（既存の秘密、証明書、データは残す）。
- ダッシュボードの HTML では、データを `textContent` で入れる（`innerHTML` は使わない）。

### ライセンス（kiz は AGPL-3.0-or-later）

- kiz の変更はすべて AGPL-3.0-or-later で公開する。外部からの貢献も AGPL-3.0-or-later で受け付ける（CLA は使わない）。
- ダッシュボードの右下の表示（動いている版と `/source` へのリンク）は消さない（AGPL-3.0 の第 13 条）。
- Zabbix、Wazuh、Trivy などは公式のイメージと公式のリポジトリから取得して、そのまま使う。改変したイメージを作らない。イメージや AMI にまとめて配らない（GPL / AGPL の義務がかかる）。
- ほかのソフトのコードを kiz のリポジトリに写さない。特に wazuh-docker などの GPLv2 だけのコードは、AGPL-3.0 と混ぜられない。やりとりは API、ネットワーク、コマンドの呼び出しだけにする。
- 新しいソフトやデータを使うときは、[docs/licenses.md](docs/licenses.md) の表に足す。製品の名前やロゴに Zabbix、Wazuh の商標を使わない。

### コマンド

- 開発は `./dev`（`./dev test`、`./dev ec2 …`。開発は Linux（WSL2 を含む）だけ：docs/decisions.md の 44.）、それ以外（インストール、検査、通知、kiz server の操作）はすべて `./kiz`。利用者に `./dev` を使わせない。
- 利用者がふだん使うコマンドは次のとおり。`remove` は、今はフォルダとリージョンの結果を消すだけ（台を外すのは TODO.md の 1）。たまに使うもの（`notify`、`config`、`status`）は、`./kiz` の一覧でふだん使うものと分けて出す。
  - `./kiz install`：最初の 1 回
  - `./kiz start`・`./kiz stop`：kiz server を動かす、止める（データは残す）
  - `./kiz update`：設定を変えたとき、新しい版にするとき
  - `./kiz scan`：全部の台の状態。`./kiz scan <対象>`：対象を足す（対象サーバで実行する 1 行を出す）、確かめ直す
  - `./kiz remove <対象> <フォルダ>`・`./kiz remove --aws <プロファイル> <リージョン>`：その結果を kiz server から消す。検査は、検査したフォルダとリージョンの結果だけを置き換える（docs/decisions.md の 62.）。`--secrets` を付けると、そのアプリの秘密の値の結果だけを消す（直したあと。対象サーバの秘密の値は、今は確かめ直せない）
  - `./kiz remove <対象>`：外す（PC から ssh して、kiz のエージェントを外す。まだ無い。75.）
  - `./kiz scan --targets <ファイル>`（ファイルに書いた台と AWS を回す）、`./kiz scan <対象> --add-folder <フォルダ>`（kiz agent が探すフォルダを足す）：まだ無い（75.）
- 複数のコマンドを組み合わせる手順（`build && up && bootstrap` など）を文書や画面に書かない。必要なら `update` に入れる。
- `./kiz` の後ろが決まったコマンドでなければ、そのまま `docker compose` に渡す（`./kiz logs -f`、`./kiz exec …`）。
- `./kiz` だけを実行すると、コマンドの一覧を「kiz server で」「PC から」に分け、使う頻度（First time、Often、Sometimes、When something is wrong）で出す。コマンドを足したら一覧も直す。
- コマンドの中身のスクリプトの名前は、コマンドに合わせる（`./kiz share` → `scripts/share.sh`、`./kiz update --dry-run` → `scripts/update-dry-run.sh`）。コマンドの中で使う部品は「コマンド-役割」（`install-certs.sh`）。
- Zabbix のオブジェクトの名前は `KIZ:` で始め、環境変数は `KIZ_*` にする。この接頭辞を変えると、bootstrap が今あるオブジェクトを人が作ったものと見なして 2 重に作るので、変えるときは環境を作り直す。

### 画面と文言

- ダッシュボードは日本語と英語（`config/kiz.toml` の `[general] lang` が既定で、見る人が画面で切り替える。docs/decisions.md の 72.）。英語の文言は `kiz_core/i18n.py` と、それを呼ぶところに置き、日本語と一緒に直す（移し途中：TODO.md）。通知と文書の手順の文言は日本語。`./kiz` の表示は英語（63.）。どちらも短く、具体的に、自明なことは出さない。原因は「根拠つきの文」で書く。
- コマンドはコピーしてそのまま動くもの。まだ無いコマンドは出さない。
- 手順は「どこで実行するか（kiz server、対象サーバ、開発環境）」が分かるように書く。
- 問題のないものは出さない（「問題なし ○ 台」の 1 行と、期限タブの「1 年以上先」だけは例外）。
- 実データでない値（設計案、テスト用の値）を画面や文書に出すときは「サンプル」と明記する。

### バージョン

- 版はすべて `versions.env` に固定する（`latest` は使わない）。新しい版は `./kiz update --dry-run` で確かめる。
- Trivy 0.69.4〜0.69.6 は改ざんされた版（CVE-2026-33634）なので使わない。
- コミットの検査（`./dev vulns`）は、リポジトリの中の Trivy の例外のファイル（`.trivyignore`、`.trivyignore.yaml`、`trivy.yaml`）を読まない。コミットが自分の検査に例外を足せないため。例外は `dev` の `kiz_trivy_exceptions` にだけ、規則・ファイル・理由を 1 つずつ書く（規則だけの例外は全部のファイルに効くので書かない）。今は、テストの中だけで systemd を root で動かす `kiz-core/tests/fixtures/otel-target/Dockerfile` の DS-0002 の 1 つだけ（2026-12-13 に利用者が決めた）。

## 開発の流れ

人向けの開発の説明は [docs/development.md](docs/development.md)。利用者と決めたことは [docs/decisions.md](docs/decisions.md)（変えるときは利用者に聞く）、その理由と実機で確かめたことは [docs/decision-reasons.md](docs/decision-reasons.md)（同じ番号）、セキュリティの道具を入れた・入れない理由は [docs/security-tools.md](docs/security-tools.md)。監視の道具の比べと、kiz server の部品ごとのメモリとディスクの実測は [docs/monitoring-tools.md](docs/monitoring-tools.md)。利用者向けの文書は、短い [README.md](README.md)（はじめかたとダッシュボードの見方）、詳しい手順の [docs/guide.md](docs/guide.md)、仕組みの [docs/how-it-works.md](docs/how-it-works.md) に分ける。README.md には、開発の話（`./dev`、開発用 EC2、Mac）と、部品の中身（コンテナ名、Zabbix・Wazuh の仕組み）を書かない。

```shell
./dev test               # ユニットテスト（kiz-core/tests。本物の Betterleaks、Trivy、git filter-repo も：github.com、Trivy のデータベース、Docker、uvx か pipx が要る。道具が無いテストは飛ばさずに失敗する）、shellcheck、zizmor、Bandit、秘密の値と脆弱性の検査
./dev ci <ブランチ>      # コミットした状態の複製で ./dev test（GitHub の CI も、PR と main への push ごとにこれを流す。fuzz・ミューテーションは流さない：docs/decisions.md の 89.）
./dev weekly             # 週に 1 回（./dev weekly install のタイマー）：GitHub の main に前の回から入った変更の fuzz とミューテーション。見つけたものは issue（ラベル weekly-check）に、全部は ~/.local/state/kiz-dev/weekly/
./dev fuzz [--all] [--keep]          # fuzz（Atheris）。./dev weekly は前の回の main からの変更が届く入口だけを 1 分ずつ
./dev mutate [--base <ref>]                   # origin/main（か <ref>）から変えた関数（bash は行）だけのミューテーション。気づかれない壊し方を全部出し、あれば終了コード 3（確かめられなかったファイルがあれば 1）
./dev mutate kiz-core/kiz_core/<ファイル>.py   # ミューテーション（mutmut）：テストが気づかない壊し方を出す（結果は mutants/ に残し、次は変わった関数だけ流し直す）
./dev mutate scripts/<ファイル>                # シェルのスクリプトのミューテーション（universalmutator と kiz-core/mutation/bash.rules）
./dev ec2 start          # 開発用 EC2（t3.xlarge・毎晩 21:00 JST に自動で停止）
./dev ec2 update         # コードを EC2 へ送り、EC2 で ./kiz update（.env、config/kiz.toml、vendor/ は送らない）
./dev ec2 tunnel         # localhost:15490 ダッシュボード / :15491 Zabbix / :15492 Wazuh（5490 は本番の ssh kiz）
./kiz scan <ssh名> <アプリのフォルダ>        # 検査（結果は .kiz-server → 開発用 EC2 → この PC の順に送る）
./kiz scan --aws <AWS プロファイル> [region…]
```

- 開発の PC はディスクが足りないので、スタックは開発用 EC2 で動かす。開発の PC で `./kiz install` を実行しない。
- kiz-core のコードを変えたら `./kiz update` が必要（イメージに焼き込まれるため）。`kiz-bootstrap` も同じイメージを使う。
- テストの差し替え：Zabbix の API は `tests/test_bootstrap.py` の `FakeZabbix`、ダッシュボードは `tests/test_dashboard.py` の `FakeAPI`、検査は `tests/test_findings.py`（endoflife.date は `EolDB(fetch=…, cache_dir=None)` で差し替え）を使う。
- 実機で確かめるときは、部品を止めて（例：`docker stop kiz-wazuh.dashboard-1`）、ダッシュボードと通知まで流れることを見る。終わったら必ず戻す。
- 通知を試すときは、テスト用の Teams フロー（`.env` の `TEAMS_SEC_URL`）だけを使う。ほかのフローには送らない。
- コミットとプッシュは頼まれたときだけ。

### 「できた」と報告する前に

コードを変えて「できた」と報告する前と、コードレビューをするときは、必ず [docs/code-review.md](docs/code-review.md) を読み、そこにある `grep` を実行する。codex にレビューを頼むときも、この文書を読ませる。

fuzz・性質のテスト・ミューテーション（2026-12-18 に利用者が決めた。docs/development.md の「開発のコマンド」）：

- fuzz の入口（`kiz-core/fuzz/fuzz_*.py`）が届くファイルを変えた PR は、PR を作る前に `./dev fuzz --keep` を流し、増えた `kiz-core/fuzz/corpus/` もコミットする。入口を壊した入力は、先に単体テストを書いて直し、`kiz-core/fuzz/crashes/<名前>/` に残す。
- 外から来る入力（対象サーバ、Alertmanager、Cloudflare、利用者の設定、対象で実行する行に渡す値）を読む関数を足したら、fuzz の入口と始めの入力（`seed-*`）を足す。Python の関数もシェルの関数も（シェルは `fuzz/shell.py` で bash を動かし、入口の `REACHES` にスクリプトを書く。`fuzz_crowdsec_*.py` が例）。`./dev fuzz` の「fuzz: no target reaches the change」は、入口が足りないしるしのことがある：差分の関数ごとに確かめる。
- どんな入力でも成り立つことがある関数（分けて送ったものが元に戻る、何度実行しても同じ、順番によらない、上限を超えない）を足したら、例の入力のテストに加えて、性質のテスト（`kiz-core/pbt/`、Hypothesis）を足す。
- マージの前に `./dev mutate` は流さない（docs/decisions.md の 89.）。変更に関係するテストを手元で流し、GitHub の CI が通ったことを確かめてからマージする。
- `./dev ci` は fuzz とミューテーションを流さず、`./dev weekly` が週に 1 回、その週に main に入った変更に流す。見つけたものは、`./dev weekly` が GitHub の issue（ラベル `weekly-check`）に 1 つにまとめる。会話を始めたら、開いている `weekly-check` の issue を `gh issue list --label weekly-check` で確かめ、あれば利用者に伝え、直すかを聞いてから直す。直すときは、壊れた fuzz の入口と気づかれない壊し方ごとに、直すか、壊しても動きが変わらない理由を issue に書き、全部を終えたら issue を閉じる。

## 新しいことを足すとき

| やりたいこと | 触る場所 |
| --- | --- |
| 問題の種類と手順を増やす | `dashboard/runbook.py` の `classify()` と `_BUILDERS`。手順は具体的なコマンドで |
| kiz の部品の監視を増やす | `zabbix/selfmon.py` の `STACK_CHECKS` と `SERVICE_OF` |
| 検査の対象を増やす（言語・OS・クラウド） | `findings/build.py`（`_fix_cmd`、`host_findings`、`aws_findings`）、収集は `scripts/scan-*.sh` |
| EoL を判定する製品を増やす | `findings/build.py` の検出と `eol.NAMES`。製品名は endoflife.date の ID |
| 利用者のコマンドを増やす | `kiz` の `case` と先頭の一覧（`./kiz help`）。中身は `scripts/` に置き、`tests/test_kiz_cli.py` に振り分けのテストを足す |
| 通知先を増やす | `notify/` に `Channel` のサブクラスを足し、`CHANNEL_TYPES` に登録（Zabbix 用の JS も） |
| 画面を変える | `dashboard/static/index.html`。`ICON`・`COLOR` を共通で使い、スマホ幅でも崩れないこと。計算は `search.js` に置き、先に `kiz-core/tests/js/` にテストを書く（TDD） |

## まだ無いもの

[TODO.md](TODO.md) に優先度の高い順にまとめている。終わったら TODO.md から消す。

まだ直していない弱点（悪用のしかたが分かるもの）と、実在のサーバ・会社・人の名前は、このリポジトリのファイル、issue、PR、コミットの文に書かない。
