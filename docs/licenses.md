# ライセンス

kiz は [GNU Affero General Public License v3.0](../LICENSE) 以降（AGPL-3.0-or-later）です。

kiz は、下のソフトとデータを**改変せず、配布もせず**に使います。各ソフトは、インストールのときに公式のイメージや公式のリポジトリから取得します（Wazuh の Docker 構成は `vendor/` に取得し、コミットしません）。kiz とのやりとりは API、ネットワーク、コマンドの呼び出しだけで、kiz のコードには含まれません。

| 使っているもの | ライセンス | 取得元 |
| --- | --- | --- |
| Zabbix | AGPL-3.0 | 公式のイメージ |
| Wazuh（manager、agent） | GPLv2（解析の engine は AGPL-3.0） | 公式のイメージ、公式の apt / dnf リポジトリ |
| wazuh-docker | GPLv2 | 公式の GitHub（インストール時に `vendor/` へ） |
| Wazuh indexer、Wazuh dashboard | Apache-2.0 | 公式のイメージ |
| PostgreSQL | PostgreSQL License | 公式のイメージ |
| Trivy | Apache-2.0 | 公式のイメージ |
| Betterleaks | MIT | 公式のイメージ（秘密の値の検査。`./kiz scan kiz-server`）、公式の GitHub の配布物（対象サーバの kiz agent。ハッシュを確かめて入れる） |
| Caddy | Apache-2.0 | 公式のイメージ（Wazuh の画面の前の門番） |
| VictoriaMetrics、vmalert | Apache-2.0 | 公式のイメージ（死活・負荷の値を溜めて判定する） |
| Prometheus Alertmanager | Apache-2.0 | 公式のイメージ（判定の結果をまとめて kiz に渡す） |
| OpenTelemetry Collector（Core 版） | Apache-2.0 | 公式のイメージ（kiz server の死活・負荷の値を送る）。対象サーバには、行が公式の配布物（GitHub のリリース）を入れる |
| step（smallstep の CLI） | Apache-2.0 | 公式の配布物（GitHub のリリース）を対象サーバの行が入れる（証明書の受け取りと取り直し） |
| step-ca（smallstep） | Apache-2.0 | 公式のイメージ（対象サーバの台ごとの証明書を出す CA） |
| Falco と Falco の規則（falcosecurity/rules） | Apache-2.0 | 公式の配布物（download.falco.org）を対象サーバの行が入れる（侵入の疑いを Wazuh エージェントで kiz server に送る）。Falco は署名、どれもハッシュを確かめる |
| CrowdSec と CrowdSec の規則・データ（crowdsecurity/hub、crowdsecurity/sec-lists） | MIT | 公式の配布物（GitHub のリリース）と、hub・sec-lists の決めたコミットのファイルを対象サーバの行が入れる（SSH の総当たりと Web への探りを Wazuh エージェントで kiz server に送る）。どれもハッシュを確かめる。中央の API にはつながない |
| cloudflared | Apache-2.0 | 公式のイメージ（ダッシュボードの共有だけ） |
| Python | PSF-2.0 | 公式のイメージ（kiz のイメージを kiz server で組み立てるときに使う） |
| distroless（`gcr.io/distroless/cc-debian13`） | Apache-2.0（中の Debian のパッケージは、それぞれのライセンス） | 公式のイメージ（kiz のイメージの土台） |
| zizmor、Bandit | MIT、Apache-2.0 | PyPI（開発者の検査だけ。利用者は使いません） |
| Hypothesis、Atheris、mutmut、pytest、universalmutator | MPL-2.0、Apache-2.0、BSD-3-Clause、MIT、Apache-2.0（リポジトリの LICENSE。PyPI の表示は MIT） | PyPI（開発者のテストだけ：性質のテスト、fuzz、ミューテーション。利用者は使いません） |
| git filter-repo | MIT | PyPI（開発者の検査だけ。秘密の値のカードが、利用者の開発環境で入れて使う手順として名前を出します。kiz は入れません） |
| AWS CDK（aws-cdk-lib、aws-cdk） | Apache-2.0 | npm（開発者が本番の Lightsail を作るときだけ。`infra/`。利用者は使いません） |
| [endoflife.date](https://endoflife.date) のデータ | MIT | API |
| [Primer Octicons](https://github.com/primer/octicons) の `mark-github` | MIT（Copyright (c) GitHub Inc.） | ダッシュボードの右下のアイコン（`kiz_core/dashboard/server.py`） |

- kiz を改変して、ネットワーク越しにほかの人に使わせる（ホスティングする）ときは、改変した kiz のソースをその人たちに渡す必要があります（AGPL-3.0 の第 13 条）。改変しないで使うだけなら、この義務はありません。
- ダッシュボードの右下に、動いている版（コミット）とソースへのリンク（`/source`）を出しています。`/source` は、その版のコミット（`./kiz build` のときに焼き込む）を指します。kiz を改変した人は、`.env` の `KIZ_SOURCE_URL` を自分のソースに向けてください。
- Zabbix と Wazuh を改変したイメージを作って配ったり、ネットワーク越しに提供したりすると、それぞれの GPL / AGPL の義務もかかります。
- Zabbix、Wazuh などの名前は、それぞれの持ち主の商標です。kiz は、これらのソフトを作っている会社とは関係のない、独立したプロジェクトです。
