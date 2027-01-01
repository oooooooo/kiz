<!-- markdownlint-disable MD013 -- Japanese prose and tables do not wrap at 80 columns -->

# 独自の Web サービスを動かす Ubuntu に入れるとよい WAF、IDS、IPS、EDR

自分で作った Web サービスを、1 台か数台の Ubuntu のサーバで公開するときに入れるとよいもの（2026-12-05）。kiz が自分で入れる道具とその理由は [security-tools.md](security-tools.md) と [decisions.md](decisions.md) の 83.・84. にある。

選んだのは、オープンソースのライセンスで、無料で、台数の上限なく自分のサーバで動くもの。事実には出典を付けた。ライセンスは 2026-12-05 に GitHub の API（`gh api repos/<owner>/<repo>/license`）と LICENSE の本文で確かめた。設定や手順の細部は、入れる版の公式の文書に従う。

## 勧める組み合わせ

| 役目 | 勧めるもの | ライセンス |
| --- | --- | --- |
| ログと HTTP の要求から攻撃を見つける（IDS、WAF の検知） | CrowdSec の Security Engine（[README](https://github.com/crowdsecurity/crowdsec#readme)：IDS/IPS と WAF を 1 つに持ち、ログと HTTP の要求を調べる） | [MIT](https://github.com/crowdsecurity/crowdsec/blob/master/LICENSE) |
| 攻撃元の IP をファイアウォールで止める（IPS） | CrowdSec の firewall bouncer（[README](https://github.com/crowdsecurity/cs-firewall-bouncer#readme)：CrowdSec の判定を取り、ファイアウォールのブロックの一覧に入れる） | [MIT](https://github.com/crowdsecurity/cs-firewall-bouncer/blob/main/LICENSE) |
| HTTP の要求を止める（WAF） | Web のサーバの bouncer。要求を Security Engine の AppSec に渡し、その結果で要求を止める（[CrowdSec の WAF の紹介](https://docs.crowdsec.net/docs/appsec/intro/)） | nginx の bouncer は [MIT](https://github.com/crowdsecurity/cs-nginx-bouncer/blob/main/LICENSE)、HAProxy の bouncer は [MIT](https://github.com/crowdsecurity/cs-haproxy-spoa-bouncer/blob/main/LICENSE)、Traefik のプラグインは [Apache-2.0](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/main/LICENSE) |
| カーネルのイベントから不審な動きを見つける（EDR の検知） | Falco（[README](https://github.com/falcosecurity/falco#readme)：システムコールなどのカーネルのイベントを規則で見て、おかしな動きを見つけて知らせる） | [Apache-2.0](https://github.com/falcosecurity/falco/blob/master/LICENSE) |
| Falco の検知を人に知らせる | Falcosidekick（[README](https://github.com/falcosecurity/falcosidekick#readme)：Falco のイベントを、チャット、通知、ログなどの設定した先へ送る） | [Apache-2.0](https://github.com/falcosecurity/falcosidekick#license)（[LICENSE](https://github.com/falcosecurity/falcosidekick/blob/master/LICENSE) には元の作者の MIT の表示も入っている） |

勧める理由：

- 見つけるのは CrowdSec の 1 つの Security Engine で、止めるのは各 bouncer。WAF の規則は Security Engine に置き、各 Web のサーバの bouncer は要求を Security Engine に渡すので、規則の更新が 1 か所で済む（[CrowdSec の WAF の紹介](https://docs.crowdsec.net/docs/appsec/intro/)）。
- Falco は、CrowdSec が見るログと HTTP の要求（[README](https://github.com/crowdsecurity/crowdsec#readme)）とは別に、カーネルのイベントを見る。Falco の役目は見つけて知らせること（[README](https://github.com/falcosecurity/falco#readme)）で、止めることは勧める組み合わせに入れていない。
- 軽い。kiz の開発用 EC2 で 3 時間、5 分ごとに測った最大は、CrowdSec が 51 MiB、Falco が 72 MiB（[monitoring-tools.md](monitoring-tools.md) の「実測（2026-12-02）」）。測った条件は同じ節にある。

## 独自のアプリが多いとき

WAF だけを、CrowdSec の AppSec から ModSecurity v3 と OWASP CRS に替える（2026-12-08）。IDS・IPS と EDR は、勧める組み合わせのまま。

| 役目 | 勧めるもの |
| --- | --- |
| WAF | nginx + ModSecurity v3 + OWASP CRS |
| IDS・IPS | CrowdSec の Security Engine（ログからの検知）+ firewall bouncer（IP の遮断） |
| EDR の検知 | Falco + Falcosidekick |

替える理由：

- CrowdSec の AppSec の規則の中心は virtual patching で、既知の脆弱性ごとの規則（例：[vpatch-CVE-2017-9841](https://github.com/crowdsecurity/hub/blob/master/appsec-rules/crowdsecurity/vpatch-CVE-2017-9841.yaml)）。独自のアプリの脆弱性には CVE が付かないので、この規則には当たりにくい。
- CRS は、攻撃の型で見つける汎用の規則（[README](https://github.com/coreruleset/coreruleset#readme)：OWASP Top Ten を含む広い攻撃からアプリを守る）なので、独自のアプリへの攻撃にも当たる。
- CRS は誤検知を例外（rule exclusion）で減らす必要があり、その例外は ModSecurity の書き方で書く（[CRS の誤検知と調整](https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/)）。アプリが多いと例外も多くなるので、CRS の資料がそのまま使える ModSecurity の方が調整しやすい。

別の案：

| 別の案 | 勧めるものより良い点 | 勧めるものより悪い点 |
| --- | --- | --- |
| CrowdSec の AppSec に CRS を読み込ませる | WAF の規則も Security Engine の 1 か所に置ける | Hub の `crowdsecurity/appsec-crs` は「Non-Blocking」で、要求をその場では止めない（[コレクションの定義](https://github.com/crowdsecurity/hub/blob/master/collections/crowdsecurity/appsec-crs.yaml)）。止めるには `crowdsecurity/appsec-crs-inband` を選ぶ（[コレクションの定義](https://github.com/crowdsecurity/hub/blob/master/collections/crowdsecurity/appsec-crs-inband.yaml)）。例外の書き方が CRS の資料と同じかは確かめていない |

入れるときに気をつけること：

- **CRS は Ubuntu のパッケージから入れない。** Ubuntu の `modsecurity-crs` は、24.04（noble）で 3.3.5、26.04（resolute）で 3.3.8（[Launchpad](https://launchpad.net/ubuntu/+source/modsecurity-crs)）で、CRS の 3.3.x は 2026 年の第 3 四半期でサポートが終わった（[CRS の SECURITY.md](https://github.com/coreruleset/coreruleset/blob/main/SECURITY.md)）。CRS の [GitHub のリリース](https://github.com/coreruleset/coreruleset/releases) から v4 を入れる（[CRS の導入の手順](https://coreruleset.org/docs/1-getting-started/1-1-crs-installation/)）。版を長く変えないなら、2027 年の第 3 四半期までセキュリティの修正が出る LTS の v4.25.x にする（同じ SECURITY.md）。
- **最初は、要求を止めずに記録だけにする。** ModSecurity の `SecRuleEngine DetectionOnly`（[ModSecurity v3 の文書](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v3.x%29)）と、誤検知が最も少ない CRS の paranoia level 1（[CRS の paranoia level](https://coreruleset.org/docs/2-how-crs-works/2-2-paranoia_levels/)）で始める。
- **アプリごとに、主な操作を試して誤検知を探す。** ログイン、フォームの送信、アップロード、API の呼び出しを試し、ログに出た正しい要求に例外を書く。例外はアプリごとのファイルに分け、規則の番号と、パスや引数の名前で範囲を絞る（[CRS の誤検知と調整](https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/)）。
- **誤検知が出なくなったアプリから止めるモードにする。** nginx の接続部品の `modsecurity_rules` は `server` と `location` に書ける（[ModSecurity-nginx の README](https://github.com/owasp-modsecurity/ModSecurity-nginx#readme)）ので、アプリごとに `SecRuleEngine On` にできる。アプリを変えたら、誤検知を探し直す。
- **CrowdSec に ModSecurity のログを読ませるのは、全部のアプリを止めるモードにしてから。** Hub の `crowdsecurity/modsecurity` は、nginx のエラーのログに出た ModSecurity の行を読み、重さが CRITICAL の行が 1 つ出ただけで、その IP を遮断の対象にする（[パーサ](https://github.com/crowdsecurity/hub/blob/master/parsers/s01-parse/crowdsecurity/modsecurity.yaml)、[シナリオ](https://github.com/crowdsecurity/hub/blob/master/scenarios/crowdsecurity/modsecurity.yaml)）。記録だけのあいだに入れると、誤検知でも正しい利用者の IP が止まる。
- **ModSecurity の保守は OWASP に移った。** Trustwave の支援は 2024-07-01 に終わり（[Trustwave の告知](https://www.levelblue.com/security-resources/software-updates/end-of-sale-and-trustwave-support-for-modsecurity-web-application-firewall/)）、OWASP が引き継いだ（[OWASP ModSecurity](https://owasp.org/projects/modsecurity)）。v3 は 2026-12-21 に v3.0.19 が出ている（[リリース](https://github.com/owasp-modsecurity/ModSecurity/releases/tag/v3.0.19)。2026-12-25 に確かめた）。

## 入れるときに気をつけること

### CrowdSec

- **CrowdSec の公式のリポジトリから入れる。** Ubuntu の標準のパッケージの CrowdSec は、Ubuntu 24.04（noble）、25.10（questing）、26.04（resolute）で 1.4.6（[Launchpad](https://launchpad.net/ubuntu/+source/crowdsec)）で、AppSec には Security Engine 1.6.0 以上が要る（[CrowdSec の WAF の手順](https://docs.crowdsec.net/docs/appsec/quickstart/general_setup/)）。CrowdSec も公式のリポジトリからの導入を勧めている（[CrowdSec の Linux への導入](https://docs.crowdsec.net/u/getting_started/installation/linux/)）。
- **公式のリポジトリからの更新は、自動では入らない。** `unattended-upgrades` が既定で更新するのは、Ubuntu 自身の配布元だけ（[Ubuntu の自動更新](https://documentation.ubuntu.com/server/how-to/software/automatic-updates/)）。CrowdSec の配布元を `/etc/apt/apt.conf.d/50unattended-upgrades` に足すか、自分で更新する。
- **Web のサーバの bouncer は、AppSec に要求を渡せるものを選ぶ。** 公式の手順には、nginx・OpenResty、Traefik、HAProxy（SPOA）、Apache などがある（[CrowdSec の WAF の手順](https://docs.crowdsec.net/docs/appsec/quickstart/general_setup/)）。
- **WAF は、有効にするとすぐ要求を止める。** 規則を入れ、AppSec を有効にし、bouncer から要求を渡すと、AppSec の in-band の規則に当たった要求はその場で止まる（[CrowdSec の WAF の紹介](https://docs.crowdsec.net/docs/appsec/intro/)）。入れたら、ログイン、アップロード、フォームの送信など、自分のサービスの主な操作をひととおり試し、正しい操作が止められないことを確かめる。WAF が動いていることは、公式の手順の「Testing WAF Component」で確かめる。
- **CrowdSec は既定で、検知の情報を CrowdSec の中央の API（Central API）に送る。** 送るのは、検知したシナリオ（検知の規則）の名前・ハッシュ・版、判定の時刻、台の ID（`machine_id`）、攻撃元の IP（分かれば位置の情報も）、ログインのときに有効な規則の一覧と、Console のための Security Engine と bouncer の名前と版（[Central API と交わすデータ](https://docs.crowdsec.net/docs/central_api/intro/)）。送りたくなければ、`config.yaml` の `online_client` の節をコメントにして CrowdSec を再起動する。そうすると、みんなで集めたブロックの一覧を受け取れなくなり、Console から管理できなくなるが、台の中での検知と遮断は続く（[Central API を止める手順](https://docs.crowdsec.net/u/troubleshooting/configuration/)）。

### Docker と ufw

- **Docker で公開したポートは ufw では守れない。** Docker のコンテナへの通信は、ufw が使う `INPUT` と `OUTPUT` のチェーンに届く前に振り分けられる（[Docker と ufw](https://docs.docker.com/engine/network/packet-filtering-firewalls/)）。アプリのポートは `127.0.0.1` だけに公開し、外からは Web のサーバ経由でだけ届くようにする。別のマシンから `nmap` などで、届くポートを確かめる。

### Falco

- **カーネルを確かめる。** Falco の modern eBPF の部品は、カーネルに BPF の ring buffer と BTF を求める。目安はカーネル 5.8 以上で、Falco は、これらがあるかを自分で調べ、足りないものを知らせられる（[Falco のカーネルの要件](https://falco.org/docs/concepts/event-sources/kernel/)）。
- **正しい動きからも警告が出る。** kiz の開発用 EC2 では、Falco が 30 分に 33 件を出し、ほとんどはデータベースの死活を確かめる `pg_isready` が `/etc/shadow` を読んだものだった（[monitoring-tools.md](monitoring-tools.md)）。最初の数週間は、自分の台で正しい動きから出る警告を、規則の例外で減らす。
- **通知が届くことを確かめる。** 入れたら、警告が出る操作をして、Falcosidekick の通知が担当者に届くことを見る。

## 別の案

| 役目 | 別の案 | ライセンス | 勧めるものより良い点 | 勧めるものより悪い点 |
| --- | --- | --- | --- | --- |
| WAF（nginx） | ModSecurity v3 と OWASP CRS（[ModSecurity-nginx の README](https://github.com/owasp-modsecurity/ModSecurity-nginx#readme)：nginx と ModSecurity v3 をつなぐ nginx のモジュール） | ModSecurity は [Apache-2.0](https://github.com/owasp-modsecurity/ModSecurity/blob/v3/master/LICENSE)、nginx の接続部品は [Apache-2.0](https://github.com/owasp-modsecurity/ModSecurity-nginx/blob/master/LICENSE)、CRS は [Apache-2.0](https://github.com/coreruleset/coreruleset/blob/main/LICENSE) | CrowdSec を入れずに WAF だけを使いたいときに向く | WAF の道具なので、IDS・IPS は別に選ぶ |
| WAF（Apache HTTP Server） | ModSecurity v2.9 と OWASP CRS（[ModSecurity-apache の README](https://github.com/owasp-modsecurity/ModSecurity-apache#readme)：ModSecurity v3 の Apache の接続部品は本番には使えず、Apache には v2.9.x を勧める） | CRS は [Apache-2.0](https://github.com/coreruleset/coreruleset/blob/main/LICENSE) | Apache で使える | WAF の道具なので、IDS・IPS は別に選ぶ |
| WAF（Caddy） | OWASP Coraza と OWASP CRS（[coraza-caddy の README](https://github.com/corazawaf/coraza-caddy#readme)：Caddy に WAF の機能を足し、CRS と ModSecurity の書き方に対応する） | Coraza は [Apache-2.0](https://github.com/corazawaf/coraza/blob/main/LICENSE)、Caddy の接続部品は [Apache-2.0](https://github.com/corazawaf/coraza-caddy/blob/main/LICENSE) | Caddy に組み込める | WAF の道具なので、IDS・IPS は別に選ぶ |
| IDS・IPS | Fail2ban（[README](https://github.com/fail2ban/fail2ban#readme)：`/var/log/auth.log` などのログを読み、ログインの失敗が多い IP をファイアウォールの規則で止める） | GPL-2.0-or-later（[ソースの表示](https://github.com/fail2ban/fail2ban/blob/master/fail2ban/server/server.py)。[COPYING](https://github.com/fail2ban/fail2ban/blob/master/COPYING) は GPL v2 の本文） | 軽い | ログを見て IP を止める道具なので、WAF は別に選ぶ |
| EDR | Wazuh（[README](https://github.com/wazuh/wazuh#readme)：侵入検知、ログの分析、ファイルの改ざんの監視、脆弱性の検出、設定の検査など。Wazuh Indexer と組み合わせて、警告を検索し、画面で見られる） | GitHub の最新のリリース [v4.14.11](https://github.com/wazuh/wazuh/releases/tag/v4.14.11) は [GPL-2.0](https://github.com/wazuh/wazuh/blob/v4.14.11/LICENSE)。開発中の `main` では、エンジンが AGPL-3.0-or-later に変わっている（[LICENSE](https://github.com/wazuh/wazuh/blob/main/LICENSE)）。indexer は [Apache-2.0](https://github.com/wazuh/wazuh-indexer/blob/main/LICENSE.txt)、画面の基盤は [Apache-2.0](https://github.com/wazuh/wazuh-dashboard/blob/main/LICENSE.txt)、画面のプラグインは [GPL-2.0](https://github.com/wazuh/wazuh-dashboard-plugins/blob/main/LICENSE) | 多くの機能を 1 つで持ち、画面がある | 中央の部品が重い。kiz の開発用 EC2 では manager 660 MiB、indexer 1.6 GiB、画面 251 MiB（[monitoring-tools.md](monitoring-tools.md) の「実測（2026-11-28）」） |

## 必要なときだけ入れるもの

| 道具 | ライセンス | 入れるとき |
| --- | --- | --- |
| ClamAV（[README](https://github.com/Cisco-Talos/clamav#readme)：マルウェアを見つけるウイルス対策のエンジン） | [GPL-2.0](https://github.com/Cisco-Talos/clamav/blob/main/COPYING.txt) | 利用者がファイルをアップロードできるサービスで、そのファイルを調べるとき。公式は 3 GiB 以上のメモリを勧めている（[ClamAV の要件](https://docs.clamav.net/)） |
| AIDE（[README](https://github.com/aide/aide#readme)：ファイルの権限、持ち主、大きさ、時刻、ハッシュをデータベースに記録し、変わったファイルを見つける） | GPL-2.0-or-later（[ソースの表示](https://github.com/aide/aide/blob/master/src/aide.c)。README は GPL v2 と書く） | 変わったファイルを、記録した基準と比べて調べたいとき |
| Suricata | [GPL-2.0](https://github.com/OISF/suricata/blob/main/LICENSE) | 通信そのものを見たいとき。IDS と、通信を止める IPS（インライン）の両方に使える（[Suricata とは](https://docs.suricata.io/en/latest/what-is-suricata.html)） |

## 入れないもの

| 道具 | 理由 |
| --- | --- |
| Falco Talon | Kubernetes 向けの対応の部品（[README](https://github.com/falcosecurity/falco-talon#readme)） |
| Snort | Snort 3 は IPS で、IDS としても動かせる（[README](https://github.com/snort3/snort3#readme)）。Suricata も IDS と IPS の両方に使える（[Suricata とは](https://docs.suricata.io/en/latest/what-is-suricata.html)）ので、両方は要らない。無料の規則は 2 つで、Registered Ruleset は有料版より 30 日遅れ、ゼロデイの規則を含まない。もう 1 つは Community Ruleset（GPLv2）（[Snort の規則の違い](https://www.snort.org/faq/what-are-the-differences-in-the-rule-sets)） |
| open-appsec | 本体は [Apache-2.0](https://github.com/openappsec/openappsec/blob/main/LICENSE)。本番に勧められている Advanced Model は、open-appsec のポータルにログインして取る（[Advanced Model の取り方](https://docs.openappsec.io/getting-started/using-the-advanced-machine-learning-model)） |
| Elastic Defend | Elastic License 2.0 で、オープンソースのライセンスではない（[LICENSE](https://github.com/elastic/endpoint/blob/main/LICENSE.txt)） |
| OpenEDR | COMODO AVAILABLE SOURCE LICENSE で、オープンソースのライセンスではない（[LICENSE](https://github.com/ComodoSecurity/openedr/blob/main/LICENSE.md)） |
