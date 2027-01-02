# kiz が監視するもの・しないもの

kiz が何を見ていて、何を見ていないかを、仕組みごとにまとめます。「監視していない」ものは、kiz のほかに別の道具で見るか、kiz に足すか（[TODO.md](../TODO.md)）を決めてください。

いちばん大きな「監視していない」は、**脆弱性・EoL・秘密の値の検査が、定期的には動かないこと**です。検査は、利用者が `./kiz scan` を実行したときだけ動きます。実行しない限り、新しく公開された脆弱性は kiz に出ません。定期的に見たいときは、`./kiz scan <対象> <フォルダ>` を cron で実行してください。このコマンドは秘密の値を検査しません。対象サーバの秘密の値を検査する方法は、まだありません。前の `--secrets` は、アプリの `.env` などの秘密の値そのものを、この PC と kiz server に送っていたので、kiz はこの送り方をやめました（`--secrets` を付けても、`./kiz scan` は警告を出し、ほかの検査だけをします）。kiz の開発者が、kiz agent で対象サーバの上で検査するように直します（[TODO.md](../TODO.md)）。

## Zabbix（死活・負荷）

対象サーバの Zabbix エージェントが、定期的に（多くの値は 1 分ごとに）kiz server へ送ります。

| 監視している | 監視していない |
| --- | --- |
| 対象サーバの死活と負荷（CPU、メモリ、ディスクの使用率、エージェントの応答）。Zabbix の標準テンプレート「Linux by Zabbix agent active」を使う | Windows のサーバ（kiz の手順は Linux だけ） |
| kiz server 自身の CPU、メモリ、ディスク、ネットワーク | アプリの中の指標（応答時間、エラーの率、キューの長さなど） |
| kiz の部品のプロセス（Zabbix、PostgreSQL、Wazuh の各部品、kiz-core、ダッシュボード、アラートの転送など） | 外からの HTTP の死活（URL の監視）、証明書の期限、DNS |
| Zabbix 自体の停止（kiz-core が 5 分ごとに確かめ、Zabbix を通さずに通知する） | 対象サーバのプロセスやサービスの個別の監視（標準テンプレートにあるもの以外） |

## Wazuh（侵入検知・OS の設定）

対象サーバの Wazuh エージェントが、kiz server へ送ります。

| 監視している | 監視していない |
| --- | --- |
| 侵入の疑い：Wazuh のアラートのうち、レベル 7 以上（12 以上は Critical、10〜11 は High、7〜9 は注意。SSH のパスワードの総当たりは専用の High のカード） | レベル 6 以下のアラート |
| OS の設定（CIS の基準）：kiz が選んだ 4 項目だけ（SSH で root がログインできる、SSH で空のパスワードを受け付ける、`/etc/shadow` のパーミッション、空のパスワードの利用者） | CIS の残りの項目（Ubuntu では約 280 項目のうち約 120 項目が不合格になるので、kiz は出さない） |
| kiz server 自身の改ざん：kiz のフォルダ、`config/`、`scripts/` などのファイルの書き換えと削除（「注意」で出る） | kiz server のそのほかのファイル |
| | 対象サーバのファイルの改ざんの全部（Falco が見る `/etc` への書き込みなどは出る） |

## 脆弱性と EoL（Trivy と endoflife.date）：`./kiz scan <対象>`

| 監視している | 監視していない |
| --- | --- |
| OS のパッケージの脆弱性（Critical / High で、修正版があるもの） | Medium 以下の脆弱性、修正版の無い脆弱性 |
| アプリのロックファイルの脆弱性（Gemfile.lock、package-lock.json、go.sum、uv.lock など） | ロックファイルの無いアプリのライブラリ |
| 再起動待ち（入れたカーネルが、動いているカーネルより新しい） | まだ直していないカーネルの脆弱性 |
| Docker：Dockerfile と compose の設定の不備、`FROM` のイメージと動いているコンテナのイメージの脆弱性 | 非公開のレジストリのイメージ、その場でビルドしただけのイメージ、`FROM ${変数}` のイメージ、Docker Hub、ghcr.io、gcr.io、quay.io、public.ecr.aws、mcr.microsoft.com、registry.k8s.io と、`config/kiz.toml` の `[images] registries` に足したもののほかのレジストリのイメージ（台帳に「検査していないイメージ」として出る） |
| EoL：OS、Ruby、Rails、Node.js、Python、PHP、PostgreSQL など（1 年前から注意、半年前から High、過ぎたら Critical） | アプリの言語の期限切れの一部（`go.mod` の Go、`uv.lock` の Python など）。今は台帳にしか出ない |
| 検査のときの CPU・メモリ・ディスクの使用率（Zabbix エージェントの無い台のため） | 検査と検査の間の変化 |

## コードに書かれた秘密の値（Betterleaks）

| 監視している | 監視していない |
| --- | --- |
| `./kiz scan kiz-server <フォルダ>` のとき：kiz server の上のアプリのコード（1 MB 未満のファイル）の API キー、トークンなど | 対象サーバのアプリ（kiz agent を準備中。前の検査で見つかったものは残るが、利用者が直しても kiz は確かめ直せない） |
| | 依存のフォルダ（`node_modules` など）、`.git`、ログ、データのフォルダとファイル（`uploads`、`storage`、csv、sql など） |
| | kiz server の上のアプリの `.env` |

## AWS：`./kiz scan --aws <プロファイル> [リージョン…]`

一覧の API を読むだけです。AWS には何も書きません。

| 監視している | 監視していない |
| --- | --- |
| Lambda のランタイムの EoL | AWS の設定（CloudTrail、S3 の Object Lock、Budgets） |
| RDS・Aurora のエンジンの版の EoL | IAM、セキュリティグループ、公開された S3 などの設定の不備 |
| EC2 のインスタンスと AMI の名前から分かる OS の EoL | GuardDuty などの AWS の脅威の検知 |
| 1 日ごとの料金（Cost Explorer、90 日分。1 回の検査で 0.01 USD かかる） | Lambda・EC2・RDS の中の脆弱性 |
| | 検査していないリージョン |

## 通知

- 毎朝 1 通の生存通知を送ります。届かなければ、kiz か通知の経路が止まっています。
- 新しく出た Critical / High と、重要度が上がったものを、検査 1 回につき 1 通にまとめて送ります。
- 注意（warning）だけのものは通知しません。ダッシュボードにだけ出ます。

## kiz agent（アプリの検査）

まだありません。今は、`./kiz scan` が PC から SSH で、対象サーバのアプリを読んでいます。
