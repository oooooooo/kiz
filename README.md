# kiz

> **現在は beta です。** 使う前に [既知の制限](docs/how-it-works.md#既知の制限v01) を確かめてください。

サーバの障害と侵入の疑い、アプリの脆弱性、OS・言語・AWS のサポート期限（EoL）を 1 つの画面にまとめる、監視の OSS です。
問題ごとに、原因と、次に実行するコマンドを出します。

## はじめかた

### 1. kiz server に入れる

Ubuntu（x86_64）、メモリ 8 GB、ディスク 64 GB 以上のサーバで実行します。git が要ります。Docker などが足りなければ、入れるコマンドが出ます。

```shell
cd ~ && git clone https://github.com/oooooooo/kiz.git && cd kiz
./kiz install
```

### 2. PC からつなぐ

PC の `~/.ssh/config` に書きます（IP、ユーザー名、鍵は自分のものに）。

```text
Host kiz
  HostName <kiz server の IP>
  User ubuntu
  IdentityFile ~/.ssh/id_ed25519
```

```shell
git clone https://github.com/oooooooo/kiz.git && cd kiz
echo kiz > .kiz-server
./kiz server tunnel        # つないでいる間、画面を開けます
```

### 3. ブラウザで開きます

| 画面 | URL | ログイン（パスワードは kiz server の `.env`） |
| --- | --- | --- |
| **ダッシュボード** | <http://localhost:5490> | 不要 |
| Zabbix | <http://localhost:5491> | `Admin`、`KIZ_ZABBIX_ADMIN_PASSWORD` |
| Wazuh | <http://localhost:5492> | `admin`、`KIZ_WAZUH_ADMIN_PASSWORD` |

## サーバを足す（SSH）

PC の kiz のフォルダで実行します（トンネルとは別の端末で）。`app01` は `~/.ssh/config` の Host 名で、SSH の鍵でログインできるサーバです。
app01 から kiz server の 1514・10051/tcp に届くようにしておきます。

```shell
ssh -o BatchMode=yes app01 true   # ログインできることを確かめる
./kiz scan app01                  # OS を検査し、エージェントを入れる（app01 の sudo を使う）
./kiz scan app01 /srv             # /srv の下のアプリを検査する（読むだけ）
./kiz scan                        # 全部の対象の状態と、次に実行するコマンド
```

残りのエージェントを足す手順は `./kiz scan app01` が出します（[詳しい手順](docs/guide.md#サーバにエージェントを入れる)）。

## AWS を足す

PC の kiz のフォルダで実行します。AWS には書き込みません。
要るものは、AWS CLI、Python 3、Lambda・RDS・EC2 の一覧を読めるプロファイル（例：`prod`）です。

```shell
aws sts get-caller-identity --profile prod     # 認証を確かめる
./kiz scan --aws prod                          # 既定のリージョン
./kiz scan --aws prod ap-northeast-1 us-east-1 # リージョンを選ぶ
```

`ce:GetCostAndUsage` の権限があれば、料金も読みます（Cost Explorer、1 回 0.01 USD）。

## ダッシュボードの見方

色が重要度（赤 = Critical、オレンジ = High、黄 = 注意）、アイコンの形が問題の種類です。

| タブ | 分かること |
| --- | --- |
| **対応** | 今やること。カードを開くと、原因、コピーできるコマンド、直ったことの確かめ方が出ます |
| **傾向** | CPU・メモリ・ディスクの増え方と、何日で 90% になるか。AWS の料金 |
| **期限** | OS・言語・DB などのサポート期限。1 年前から注意、半年前から High、過ぎたら Critical |
| **台帳** | サーバ・関数・DB の一覧。OS、IP、ポート、アプリ |

検索欄は全部のタブに効きます。例：`app01`、`AWS prod`、`nginx>=1.24`、`app01 rails<8`、`cvss>=9`（[書き方](docs/guide.md#検索)）

## ふだんのコマンド

```shell
./kiz scan app01 /srv        # PC：直したあとに、検査し直す
./kiz update --dry-run       # kiz server：更新で変わることを見る
./kiz update                 # kiz server：更新と、.env・config/kiz.toml の変更の反映
./kiz notify set-teams-url   # kiz server：Teams の通知先を入れる
./kiz help                   # コマンドの一覧
```

## もっと詳しく

- [詳しい使い方](docs/guide.md)：共有、通知先、定期実行、SSH の予備の鍵
- [Teams の通知の準備](INSTALL.md)
- [仕組み](docs/how-it-works.md)、[監視するもの・しないもの](docs/monitoring.md)
- [開発](docs/development.md)

[AGPL-3.0-or-later](LICENSE)（[使っているソフトのライセンス](docs/licenses.md)）
