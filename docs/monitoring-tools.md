# 監視の道具の比べ

kiz の死活・負荷の監視（今は Zabbix）と、侵入検知（今は Wazuh）を、ほかの道具に替えるか・減らすかを考えるための比べ（2026-11-28）。決めたことは [decisions.md](decisions.md)、kiz が今なにを見ているかは [monitoring.md](monitoring.md)。

## 結論（2026-12-13 に決め直した）

死活・負荷は OpenTelemetry の形式（OTLP）と VictoriaMetrics に替える（decisions.md の 82.）。侵入検知は、Wazuh を manager とエージェントだけに減らし、CrowdSec と Falco を足す（83.。2026-12-13）。2026-12-12 の「Falco は入れない」、2026-12-02 の「侵入検知は Falco と CrowdSec に替える」、2026-11-28 の結論は、比べの経緯として残す。

## Wazuh あり・なしの 2 台での実測（調整したあと、2026-12-05〜12-12）

decisions.md の 83. を決めた比べ。下の「2026-12-05 の 2 台での実測」で知らせなかった場面を、それぞれの道具の設定で調整してから、同じ場面と、ふだんの運用の雑音を比べた。

- Wazuh ありの台（開発用 EC2）の調整：`/etc` と `.ssh` を who-data（eBPF）で見張る、nginx のログを読む、Docker のできごと（docker-listener と、そのための Python の仮想環境）、`/etc`・`.ssh`・kiz のフォルダにファイルが足されたときの重さを 7 に上げる manager の規則（100690）。
- Wazuh なしの台の調整：Falco は場面を捉えた 7 つの規則だけにし、「Write below etc」はホストだけにした。CrowdSec は手元のアドレスを捨てる `crowdsecurity/whitelists` を外した。

| 場面 | Wazuh | Falco と CrowdSec |
| --- | --- | --- |
| SSH の総当たり（外の IP） | 重さ 10 | CrowdSec |
| 総当たりのあとの成功したログイン | 重さ 12（規則 40112） | 知らせない（すぐ使える規則が無い） |
| SSH の総当たり（手元のアドレス） | 知らせない（規則 5712 は出したあと 60 秒は出さない） | CrowdSec |
| 利用者の追加 | 重さ 15（規則 40501「Attacks followed by the addition of an user」）と 8 | Falco（Notice） |
| `/etc` の変更 | 重さ 7、誰が変えたかも出る | Falco（Error）、コマンドも出る |
| kiz のファイルの変更 | 重さ 7 | Falco |
| SSH の鍵の追加 | 重さ 7、誰が変えたかも出る | Falco |
| コンテナの中のシェル | 重さ 3（カードにならない） | Falco（3 つの規則） |
| Web への攻撃 | 重さ 10（規則 31151） | CrowdSec |
| SSH の root ログインを許す | 設定の検査が動かない（Wazuh 4.14.10 のエージェントに Ubuntu 26.04 の方針が無い）。ファイルの変更として重さ 7 | ファイルの変更として Falco（Error） |

ふだんの運用の雑音（2026-12-10 01:33〜12-12 15:34 JST、約 62 時間。2 台とも Ubuntu の自動の更新（unattended-upgrades）が動き、12-12 11:49 に同じ運用の作業（`apt-get upgrade` と nginx のコンテナの取得と起動）を cron で 1 回動かした。Wazuh は重さ 7 以上で開発用 EC2 自身のもの。計測のために cron の設定を直した操作は数えない）：

| 時刻（JST） | 何が起きたか | Wazuh | Falco | CrowdSec |
| --- | --- | --- | --- | --- |
| 12-10 06:42 | Wazuh なしの台の自動の更新 | 0 | 10 | 0 |
| 12-11 06:24〜06:41 | 2 台のパッケージの更新 | 130 | 2 | 0 |
| 12-11 18:26 | `/boot` のカーネルのファイルと `/usr/bin/visudo-rs` の変更 | 6 | 0 | 0 |
| 12-12 06:24 | 開発用 EC2 の自動の更新（unattended-upgrade） | 85 | 0 | 0 |
| 12-12 11:49 | 運用の作業（2 台で 16〜17 個のパッケージ） | 100 | 1 | 0 |
| 12-12 12:54 | snap のマウントのファイル | 1 | 0 | 0 |
| 合計 | | 322 | 13 | 0 |

- Wazuh の 322 件：パッケージの規則（2902、2903、2904）197 件、ファイルの変更・追加・削除 124 件（うち調整の規則 100690 が 51 件）、コンテナの終わり 1 件。
- kiz は、直近 30 分の Wazuh の警告のうち、いちばん高い重さの帯を 1 つの問題として出す（`kiz_core/zabbix/wazuhmon.py`）。30 分以上あいだのあいた警告のまとまりは、Wazuh 5 回、Falco 3 回。
- CrowdSec が 0 件なのは、Wazuh なしの台の SSH と Web をセキュリティグループで手元の PC にだけ開いていたため。
- 毎日 10:30 の運用の作業は、cron の行の `%` が改行に置き換わって動かず（`man 5 crontab`）、2026-12-12 に直して 1 回だけ動かした。
- Wazuh にしか無いもの：結び付けの規則（40112、40501）、変わったファイルの持ち主・権限・sha256（`alerts.json` の `uname_after`・`perm_after`・`sha256_after`）、MITRE ATT&CK の戦術と技術（Falco はタグだけ）。kiz が Wazuh に任せている仕事：kiz agent を動かして行を運ぶ（`kiz_core/wazuh.py` の `Spool`）、送ってきた台の確かめ（`agent_hosts.py`）、OS の設定の検査（`sca.py`）、台帳の「監視」の Wazuh の行。kiz-core は manager が書く警告のファイルだけを読むので、indexer と画面を外しても、この 4 つの仕事と結び付けの規則は残る。ファイルの持ち主・権限・sha256 と MITRE ATT&CK は警告のファイルに残るが、kiz のカードには出ない（`wazuh.parse` が送るのは重さ、台、規則、説明、パス、送り元だけ）ので、Wazuh の画面が無くなると見る場所が無くなる。indexer と画面を外した状態で kiz を動かすのは、まだ試していない。

## Wazuh あり・なしの 2 台での実測（2026-12-05）

decisions.md の 83. の比べの 2 回目。Wazuh を外したら、kiz が Wazuh に任せている仕事を代わりにできるかを、2 台に同じ攻撃をかけて比べた。

- Wazuh ありの台：開発用 EC2（t3.xlarge、Ubuntu 26.04.1 LTS、カーネル 7.0.0-1018-aws）。kiz server と、kiz が入れた Wazuh のエージェントのまま。
- Wazuh なしの台：同じ AMI（`ubuntu-resolute-26.04-amd64-server-20261104.1`）と型で、計測のあいだだけ作って消した台（カーネル 7.0.0-1016-aws）。Wazuh は入れず、次を入れた。
  - Falco 0.45.2（modern_ebpf）。規則は Stable（`falco_rules.yaml`）に、incubating（`falco-incubating-rules-6.0.1`）、sandbox（`falco-sandbox-rules-6.2.0`）、kiz のフォルダへの書き込みの規則 1 つを足した。
  - CrowdSec v1.8.2（`crowdsecurity/linux`、`crowdsecurity/sshd`、`crowdsecurity/nginx`）。手元のアドレスを捨てる `crowdsecurity/whitelists` は外した。bouncer は入れない。
  - Collector 0.166.0 と VictoriaLogs v1.55.0。Falco の行と kiz agent の行を送って溜めた。
  - kiz agent（`scripts/kiz-agent`）を、systemd のタイマー（1 日 1 回）とサービスで root で動かした。
- 攻撃：外の IP（PC）から 2 台へ SSH の総当たりと Web への攻撃。各台で次の 7 つを起こした（総当たりと Web への攻撃は、もう片方の台の手元のアドレスへ）。試したあとは、2 台とも利用者、ファイル、鍵の行、コンテナ、nginx を消し、`/etc/hosts` と `authorized_keys` のハッシュが試す前と同じことを確かめた。2 台目は消し、足したセキュリティグループの規則も消した。

| 場面 | Wazuh あり（Wazuh の警告。kiz のカードになるのは重さ 7 以上） | Wazuh なし（Falco、CrowdSec） |
| --- | --- | --- |
| SSH の総当たり（外の IP から） | 規則 5712、重さ 10（カードになる） | CrowdSec `ssh-bf` など 4 つ |
| SSH の総当たり（手元のアドレスから） | 規則 5710、重さ 5 が 12 件だけ（カードにならない） | CrowdSec `ssh-bf` など 4 つ |
| 利用者の追加 | 規則 40501「Attacks followed by the addition of an user」、重さ 15 | Falco「User mgmt binaries」（Notice、incubating） |
| `/etc` の変更 | 知らせない（調べるのは 12 時間ごと） | Falco「Write below etc」（Error、sandbox）。`/etc/hosts` と新しいファイルの両方 |
| kiz のフォルダへの書き込み | 規則 554「File added to the system」、重さ 5（すぐに出るが、カードにならない） | Falco の kiz の規則（Warning） |
| `authorized_keys` に鍵を足す | 知らせない | Falco「Adding ssh keys to authorized_keys」（Warning、incubating） |
| コンテナの中でシェル、`/etc/shadow` を読む、外へ通信 | 知らせない | Falco「Terminal shell in container」「Read sensitive file untrusted」「Launch Ingress Remote File Copy Tools in Container」など |
| Web への攻撃（外の IP からも手元のアドレスからも） | 知らせない（nginx のログを読んでいない） | CrowdSec `http-probing` など 4 つ |

- Wazuh ありの台は、総当たりのあと同じ PC からの正しいログインを、規則 40112「Multiple authentication failures followed by a success」（重さ 12）として知らせた。
- 何もしない 5 分（08:59〜09:04 UTC）：Wazuh ありの台は重さ 3 の警告が 3 件、Wazuh なしの台は Falco も CrowdSec も 0 件。ただし場面を起こしたあいだ、Falco はほかにも「Unexpected UDP Traffic」「BPF Program Not Profiled」「Non sudo setuid」「Launch Sensitive Mount Container」「Launch Package Management Process in Container」（Error。nginx のコンテナの起動）を出した。
- Wazuh の仕事の代わり（kiz が Wazuh に任せている仕事のうち、作らずに試せたもの）：
  - kiz agent を root で 1 日 1 回動かす：systemd のタイマーとサービスで動いた（`Result=success`、台の行、OS の一覧、ファイルの行、終わりの行）。状態の置き場所（`/var/lib/kiz-agent`、root の 700）は、今は Wazuh の設定の仕組みが作るので、別に作る必要があった（無いと `no_state` で終わる）。
  - 記録を溜めて検索する：Falco と kiz agent の行は、Collector で VictoriaLogs に入り、LogsQL で数えられた。Collector を再起動すると、同じ行を始めからもう一度送った（ファイルは 8 行、VictoriaLogs は 16 行）。読んだ位置を残す設定が要る。
- メモリと CPU（`docker stats` を 1 分ごとに 5 回。Wazuh のエージェントは `ps` の RSS の合計で、共有の分を重ねて数えている。`ps` の %CPU は起動からの平均なので載せない）：

| 台 | 部品 | メモリ |
| --- | --- | --- |
| Wazuh あり | Wazuh manager | 980 MiB〜1.01 GiB |
| Wazuh あり | Wazuh indexer | 1.61 GiB |
| Wazuh あり | Wazuh の画面 | 242 MiB |
| Wazuh あり | wazuh-forward | 20 MiB |
| Wazuh あり | Wazuh のエージェント（ホスト） | 417〜468 MiB |
| Wazuh なし | Falco | 59 MiB |
| Wazuh なし | CrowdSec | 38〜42 MiB |
| Wazuh なし | Collector | 36〜43 MiB |
| Wazuh なし | VictoriaLogs | 13〜15 MiB |

- 知らせの中身（試した時間の Wazuh の警告 61 件、Falco の行 256 件、CrowdSec の警告 16 件を読んだ）：

| 見たこと | Wazuh | Falco | CrowdSec |
| --- | --- | --- | --- |
| 何が起きたか | 元のログの行と、そこから取った値（送り元の IP、利用者、UID）。ファイルは、パス、持ち主、権限、sha256 | プロセス、コマンドの全体、親から `sshd-session` までの親の連なり、利用者とログインした利用者（loginuid）、コンテナの名前とイメージ | 送り元の IP、何件を何秒で、狙われた利用者、要求のパス、User-Agent、読んだログ |
| 誰が変えたか（ファイル） | 出ない（既定では、変えたプロセスと利用者を取らない） | 出る（コマンドと、ログインした利用者） | 当てはまらない |
| 複数のできごとの結び付け | ある（規則 40112「失敗が続いたあとの成功」、40501「攻撃のあとの利用者の追加」、重さ 15） | 無い（1 つずつ） | 同じ送り元・同じ場面のできごとを 1 件にまとめる。場面をまたいだ結び付けは無い |
| 重さ | 0〜15。kiz は 7 以上をカードにするので、手元のアドレスからの総当たり（5）と kiz のフォルダへのファイルの追加（5）はカードにならない | 規則ごとの重さ。利用者の追加は Notice、CrowdSec の起動が `/etc/crowdsec` に書いたことは Error で、そのままでは知らせの重さに使えない | 重さは無い（どれも「ban」） |
| MITRE ATT&CK | 番号、戦術、技術 | タグ（例：T1098） | 警告には無い |
| 知らせるまで | 1 秒未満（利用者の追加、kiz のフォルダ）。`/etc` は 12 時間ごと | 1 秒未満（コンテナの場面は、コンテナの起動を含めて 9.5 秒） | 1 秒未満 |
| 雑音 | 試した時間の 61 件のうち、重さ 3 が 33 件、5 が 24 件（カードにならない）。正しいログインを規則 40112（重さ 12）として知らせた | 256 件のうち、場面からのものは 33 件。残りは、SSH でログインするたびの「Read ssh information」（Error）「Non sudo setuid」「Unexpected UDP Traffic」、`chronyc`、Docker の `iptables`、CrowdSec の起動が `/etc/crowdsec` に書いた「Write below etc」（61 件）など。何もしない 5 分は 0 件 | 場面からのものだけ（16 件）。何もしない 5 分は 0 件 |

- 試していないこと：Wazuh なしの台の知らせを、kiz のカードと通知にすること（kiz の側を作る必要がある）。kiz agent の行を OTLP と台ごとの証明書で運ぶこと。OS の設定の不備の 4 項目を kiz agent が確かめること。

## 侵入の検知の実測（2026-12-05、開発用 EC2）

decisions.md の 83. の比べ。開発用 EC2（t3.xlarge、Ubuntu 26.04.1 LTS、カーネル 7.0.0-1018-aws）を対象サーバに見立て、入れたままの設定で 4 つの場面を起こした。

- Falco 0.45.2（modern_ebpf、`/etc/falco/falco_rules.yaml` の 25 個の規則）と CrowdSec v1.8.2（集まりは `crowdsecurity/linux`、`crowdsecurity/sshd`、`crowdsecurity/nginx`。中央の API は切り、ブロックの部品（bouncer）は入れない）は、2026-12-02 と同じ形のコンテナで動かした。
- Wazuh は、開発用 EC2 の kiz server のもの（版は確かめていない）の indexer と画面のコンテナを止め、manager だけにした。対象の側は、kiz が入れた Wazuh のエージェントのまま（journald と `/var/log/dpkg.log` を読み、`/etc` の改ざんは 43200 秒ごとに調べる。リアルタイムではない）。
- 試した場面：SSH の総当たり（存在しない利用者で 12 回）、利用者の追加（`useradd`）、`/etc` の変更（ファイルを作り、`/etc/hosts` に 1 行足す）、Web への攻撃（nginx を入れ、SQL インジェクション、`../` で `/etc/passwd`、`.env` などの要求と、無い `.php` を 40 回）。試したあとは、利用者、ファイル、nginx、測る用のコンテナを消し、indexer と画面を戻した。

| 場面 | Falco | CrowdSec | Wazuh manager |
| --- | --- | --- | --- |
| SSH の総当たり | 知らせない | 外の IP からは知らせた（`ssh-bf`、`ssh-slow-bf` など）。127.0.0.1 からは知らせない | 知らせた（規則 5712、重さ 10） |
| 利用者の追加 | 知らせない | 知らせない | 知らせた（規則 5902、重さ 8） |
| `/etc` の変更 | 知らせない | 知らせない | 知らせない（試してから 6 分のあいだ。調べるのは 12 時間ごと） |
| Web への攻撃 | 知らせない | 外の IP の行は知らせた（`http-probing`、`http-admin-interface-probing`、`http-bad-user-agent`、`http-crawl-non_statics`） | 知らせない（nginx のログを読んでいない） |

- CrowdSec は、`crowdsecurity/whitelists`（`crowdsecurity/linux` に入っている）で `127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16` からの行を捨てる。127.0.0.1 から送った SSH の 24 行と nginx の 70 行は、`cscli metrics` で全部「Lines whitelisted」だった。そのため SSH は PC から開発用 EC2 の公開の IP へ試し、Web は、開発用 EC2 がポート 80 を外に開けていないので、試験用のアドレス（203.0.113.10）から来たことにした nginx の行を、ログに書き足して試した。Web の行は Wazuh と Falco の比べには入らない。
- Falco が出したのは、Zabbix の DB を確かめる `pg_isready` が `/etc/shadow` を読んだ「Read sensitive file untrusted」（04:48〜04:55 UTC に 43 件）だけ。25 個の規則のうち、名前が `/etc`、利用者、SSH に当たりそうなものは「System user interactive」「Netcat Remote Code Execution in Container」「Disallowed SSH Connection Non Standard Port」で、どれも 4 つの場面に当たらなかった。
- Wazuh は、総当たりのあと同じ IP からの正しいログインを「Multiple authentication failures followed by a success」（規則 40112、重さ 12）と知らせた。
- どの道具も、ファイアウォールに書かなかった。CrowdSec は攻撃元を「ban」と決めたが、bouncer が無いので規則にはならない（`iptables-save` と `nft list ruleset` に試験用のアドレスは 0 件。前と後で変わった規則は、Docker がコンテナのネットワークのために書いたものだけ）。
- メモリと CPU（`docker stats` を 1 分ごと）：

| 部品 | メモリ | CPU |
| --- | --- | --- |
| Falco | 62 MiB（起動して 3 分は 113 MiB） | 0.6〜4.5% |
| CrowdSec | 35 MiB（起動して 3 分は 201 MiB） | 0.0% |
| Wazuh manager（脆弱性の検査あり。脆弱性のデータを取り込んでいるあいだ） | 0.88〜1.03 GiB | 121〜166% |
| Wazuh manager（脆弱性の検査を止めたもの） | 700 MiB | 0.4〜0.7% |

- Wazuh manager の CPU は、脆弱性の検査（`wazuh-modulesd` の vulnerability-scanner。ログに「Initiating update feed process」）だった。kiz は Wazuh の脆弱性の検査を使っていない（80.）。止めた値は、manager の中の `ossec.conf` の `<vulnerability-detection>` を `no` にして測り、測り終えて元に戻した。

## 実測（2026-12-02、開発用 EC2、新しい構成を 100 台分の負荷で）

新しい構成（decisions.md の 82.〜87.）を、今の Zabbix と Wazuh と並べて 3 時間（06:11〜09:13 UTC）動かした。100 台分の負荷は、本物の 1 台（172 系列）の値に ±5% の揺れを足して 99 台分に写したもの（合わせて約 17,700 系列、60 秒ごと）。メモリは `docker stats` を 5 分ごとに 37 回とった最大。

| 部品 | メモリ（最大） | CPU（平均） |
| --- | --- | --- |
| VictoriaMetrics | 112 MiB | 0.5% |
| OTLP の受け口（Collector の Core 版、mTLS） | 33 MiB | 0.3% |
| step-ca | 30 MiB | 0.9% |
| VictoriaLogs | 28 MiB | 0.2% |
| Alertmanager | 25 MiB | 0.2% |
| vmalert（値用、ログ用） | 22 MiB、7 MiB | 0.2%、0.2% |
| **kiz server 側の合計** | **約 257 MiB** | |
| Falco（modern_ebpf） | 72 MiB | 1.7% |
| CrowdSec | 51 MiB | 0.0% |
| Collector（hostmetrics、filelog） | 42 MiB | 0.8% |
| **対象サーバ側の合計（1 台）** | **約 165 MiB** | |
| 外す予定のもの（同じ時間）：Wazuh の indexer、manager、画面、Zabbix 一式、wazuh-forward など | 約 3.4 GiB | manager は平均 7.6%、最大 126% |

- kiz server 自身にも Collector、Falco、CrowdSec を入れ、外さない kiz-core、ダッシュボード、kiz-agent-scan（約 0.2 GiB）を足しても、1 GiB 未満。
- VictoriaMetrics のディスクは、3 時間で 307 万サンプル、13.6 MB 増えた（1 サンプル約 4.4 バイト）。100 台で 90 日なら多くて約 10 GB。揺れを足した値は圧縮が効きにくく、3 時間ではデータの合併も進まないので、本物の台ではこれより小さい見込み（90 日は溜めて測っていない）。
- VictoriaLogs は 3 時間で 48 KB（Falco の行だけ。kiz agent の行と auth.log の量は測っていない）。
- Trivy（0.76.2）は、データベース（1.7 GB）を取ってきて OS のパッケージを調べるあいだ、メモリが約 120 MiB（プロセスの `VmHWM`）。コンテナの最大（約 2.1 GiB）は、書いたデータベースのファイルのキャッシュを含む。
- 見つかったこと：Falco が 30 分に 33 件を出した（ほとんどは、Zabbix の DB を確かめる `pg_isready` が `/etc/shadow` を読んだこと）。`DiskFullIn7Days`（6 時間の `predict_linear`）が、データの少ないうちに 193 系列で「出かけ」になった。Falco の行が JSON の文字列のまま入り、重さ（`priority`）で検索できない。

## 2026-11-28 の時点の結論

- 死活・負荷は Zabbix のままにする。替える価値があるのは、次の 2 つの場合だけ。
  1. 対象に入れるエージェントを 1 つにしたいとき：Wazuh の接続と、kiz agent が送る数値で見る。
  2. 履歴を長く、少ないディスクで持ちたいとき：VictoriaMetrics と vmagent か Telegraf。
- Wazuh の manager とエージェントは残す。先に減らす候補は、Wazuh の indexer と画面（下の「Wazuh の画面と indexer」）と、kiz が使っていない Wazuh の脆弱性の検査（下の「実測」）。
- どれも、開発用 EC2 で測ってから決める。

## 死活・負荷の道具

kiz server のメモリは、対象が 100 台のときの目安（実機では測っていない）。

| | Zabbix 8.0（今） | Prometheus と node_exporter | VictoriaMetrics と vmagent か Telegraf | Netdata | Wazuh の接続と kiz agent の数値 | Uptime Kuma・Gatus |
| --- | --- | --- | --- | --- | --- | --- |
| 対象に入れるもの | Zabbix のエージェント（root でない） | node_exporter（root でない） | node_exporter と vmagent、または Telegraf | Netdata のエージェント | 増やさない（Wazuh のエージェントだけ） | 増やさない |
| 対象のポート | 開けない（送るだけ） | **開ける**（Prometheus が読みに来る）。対象に Prometheus の Agent モードを置けば、送る形にもできる | 開けない（送る） | 開けない（送れる。エージェントの画面のポートを閉じる設定が要る） | 開けない | 送る形なら開けない。外からつなぐ形では、つながる口が対象に要る |
| 台ごとの確かめ | 台ごとの鍵（PSK。decisions.md の 70.） | node_exporter の TLS と認証を設定して足す | 送り手の確かめを足す必要がある（vmauth の mTLS は有償版） | 送る鍵（API キー。全部の台で 1 つにもできるので、台ごとにするのは設定しだい） | Wazuh の台ごとの鍵をそのまま使う | 送る形では、見張りごとのトークン。外からつなぐ形では無い |
| kiz server のメモリの目安 | 0.5〜1 GB（server、PostgreSQL、web） | 0.3〜1 GB | 0.1〜0.5 GB | 1 GB 以上（1 秒ごとの値を持つ） | 分からない（保存の仕方を決めていない） | 0.1 GB ほど |
| 履歴・傾向 | ある | ある | ある（少ないディスクで長く持てる） | ある（細かい） | kiz が作る | 死活と応答の時間だけ |
| 判定・回復の通知 | ある（成熟している） | Alertmanager を足す | vmalert を足す | ある | **kiz が作る** | ある（死活だけ） |
| kiz が書くコード | 少ない（今ある） | 多い（受け口、判定のつなぎ） | 多い | 中くらい | **いちばん多い** | 少ない（死活だけ） |
| ライセンス | AGPL-3.0 | Apache-2.0 | Apache-2.0（Telegraf は MIT） | GPL-3.0 以上 | — | MIT（Uptime Kuma）、Apache-2.0（Gatus） |
| kiz との合い方 | ◎ 今の作り | △ 対象のポートを開ける | ○ 送る形にできるが、部品が増える | △ 重い | ○ エージェントが 1 つになる。作り直しが大きい | △ 台の負荷は分からない。kiz server を外から見張る役には合う |

## 実測（2026-11-28、開発用 EC2、t3.xlarge、対象は数台）

メモリは `docker stats`、ディスクはコンテナの中の `du -sm`（1 回の測りで）、マシン全体は `df`。単位は GiB と MiB。

| 部品 | メモリ | ディスク |
| --- | --- | --- |
| Wazuh の indexer | 1.6 GiB（ヒープ 1 GB。decisions.md の 51.） | 48 MiB（`/var/lib/wazuh-indexer`） |
| Wazuh の画面 | 251 MiB | — |
| Wazuh の画面の門番（Caddy） | 51 MiB | — |
| Wazuh の manager | 660 MiB | 14.8 GiB（`/var/ossec/queue`。うち 13.4 GiB が脆弱性の検査のデータベース `queue/vd`、1.2 GiB が indexer へ送るための状態 `queue/indexer`（このうち送るのを待つ量は測っていない）） |
| Zabbix（server、web、PostgreSQL、エージェント） | 519 MiB | 318 MiB（PostgreSQL） |
| kiz の部品（kiz-core、ダッシュボード、転送、保存の期限、アプリの検査） | 140 MiB | — |
| マシン全体 | 使用 3.5 GiB / 15.4 GiB（`free`） | 36.0 GiB / 60.9 GiB（`df`） |

- Wazuh の manager の脆弱性の検査（`vulnerability-detection`）が、ディスクの約 13 GiB を使っている。kiz の脆弱性のカードは Trivy だけで作り、Wazuh の脆弱性の検査は使っていない。起動の直後にディスクが一杯になった件（TODO.md の 0.）も、これが展開した分と考えられる（未確認）。
- 対象が数台なので、indexer のディスクは小さい。台が増えると、アラートの数に比例して増える（indexer は 90 日、`alerts.json` の日ごとのファイルは 1 年残す）。

## Wazuh の画面と indexer

kiz のカード（侵入の疑い、OS の設定の不備）は、`alerts.json` と SCA の結果から作り、indexer を使わない。indexer と画面は、Wazuh のグラフ、90 日のアラートの検索（decisions.md の 13.）、Wazuh が集めた台の中身（パッケージなど）と Wazuh の脆弱性の画面のためにある。外すときは、13. を決め直す。

| | 残す（今） | 外す（manager だけ） |
| --- | --- | --- |
| よいところ | Wazuh の画面で、90 日のアラートを検索し、グラフで見られる。調べるときに、Wazuh の使い方を知っている人には速い | メモリが約 1.9 GB 減る（実測の indexer、画面、門番の合計）。indexer のディスク（アラートに比例して増える）と、indexer へ送るための状態（今 1.2 GiB）が無くなる。版を上げる・脆弱性を直す部品が 3 つ減る（OpenSearch とその画面は、脆弱性の公開が多い）。indexer のパスワードと証明書（56.）が要らなくなる |
| よくないところ | 上のメモリとディスクを使い続ける。画面は Wazuh の使い方を知らないと使えない（kiz のふだんの使い方には要らない。調べるときだけの画面） | 90 日の検索とグラフ、Wazuh の台の中身と脆弱性の画面が無くなる。調べるときは、`alerts.json` の日ごとのファイル（1 年）を読む。Wazuh の公式の Docker の構成は indexer があることを前提にしているので、manager の Filebeat と、manager から indexer への送り（indexer connector）を止める設定を、kiz が足して確かめる必要がある（未確認） |

## kiz server の見張り

kiz server が止まったことは、kiz が書く Cloudflare の Worker が知らせる（decisions.md の 77.）。比べたもの：毎朝の生存通知だけ、対象の kiz agent、healthchecks.io、Cronitor、Better Stack、Gatus・Uptime Kuma・healthchecks を別のマシンで動かす、CloudWatch、Cloudflare の上で動く既存の道具（UptimeFlare など）。理由は decision-reasons.md の 77.。

## 決めていないこと

- Wazuh の indexer、画面、脆弱性の検査を外したあとのメモリとディスクを、開発用 EC2 で測る（外すことは 83. で決めた。2026-12-12）。
