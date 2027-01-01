# kiz

> **Keep Infra Zen.**
> 傷に気づき、築く。

kiz は「傷（kizu）」「気づく（kizuku）」「築く（kizuku）」から。マスコットは木兎（みみずく）です。

## はじめかた

**0. kiz server を 1 台用意します**（Ubuntu、メモリ 8 GB、ディスク 64 GB 以上。下の「必要なもの」）

社内のサーバでも、手元の Linux（WSL2 など）でもかまいません。ただし、止めている間は監視も止まります。

Amazon Lightsail なら、コンソールで Ubuntu の 8 GB のプラン（月 44 USD）を作り、固定 IP を付け、ファイアウォールの 22 番を自分の IP だけにします。画面のポート（5490 など）は開けません（トンネルで開きます）。

**1. kiz server でインストールします**（足りないものがあれば、入れるコマンドが出ます。Teams の URL は、あとからでも設定できます）

```shell
git clone https://github.com/oooooooo/kiz.git && cd kiz
./kiz install
```

**2. 自分の PC からトンネルを張ります**（画面は kiz server の中からしか開けない設定です。つないでいる間だけ開けます）

PC の `~/.ssh/config` に一度だけ書きます（`<kiz server の IP>` と鍵のファイルは自分のものに）。

```text
Host kiz
  HostName <kiz server の IP>
  User ubuntu
  IdentityFile ~/.ssh/id_ed25519
  ExitOnForwardFailure yes
  LocalForward 127.0.0.1:5490 127.0.0.1:5490
  LocalForward 127.0.0.1:5491 127.0.0.1:5491
  LocalForward 127.0.0.1:5492 127.0.0.1:5492
```

あとは、PC で `ssh kiz` を実行してつないでいる間、下の画面を開けます。`~/.ssh/config` を使わないときは、`./kiz install` の最後に出る `ssh -L …` の 1 行でも同じです。kiz server が手元の PC（WSL2 など）なら、トンネルは要らず、そのまま `http://localhost:5490` を開けます。

PC にもこのリポジトリがあるなら、接続先を一度 `.kiz-server` に書けば `./kiz server tunnel` だけで済みます（ブラウザも自動で開きます）。接続先は `~/.ssh/config` の Host 名か `user@host` です。

```shell
echo monitor01 > .kiz-server   # 一度だけ（Git には入りません）
./kiz server tunnel             # ほかに ./kiz server ssh / status / logs
```

**3. ブラウザで開きます**

| 画面 | URL | ログイン |
|---|---|---|
| **ダッシュボード**（毎日見る画面） | http://localhost:5490 | 不要（読み取り専用。トンネルを張れる人だけが開けます） |
| Zabbix（設定・詳しいグラフ） | http://localhost:5491 | `Admin`。パスワードは kiz server の `.env` にある `KIZ_ZABBIX_ADMIN_PASSWORD` |
| Wazuh（調査用） | http://localhost:5492 | `admin`。パスワードは kiz server の `.env` にある `KIZ_WAZUH_ADMIN_PASSWORD` |

脆弱性と侵入を監視する OSS の仕組みを、**コマンド一発で入れ、標準の設定のまま使える**ようにするパッケージです。
Wazuh、Zabbix、Trivy を組み合わせ、毎日見る画面はダッシュボード 1 つだけにします。通知先は差し替えられます。

## できること（v0.1）

| 機能 | 状態 |
|---|---|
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

kiz が監視するもの・しないものは [docs/monitoring.md](docs/monitoring.md) にまとめています。

## 必要なもの

- Docker Engine と Docker Compose v2.24.4 以降（下の「コンテナ実行環境」を参照）
- メモリ 8 GB 以上（Wazuh の検索エンジンと Zabbix を同居させるため）
- ディスク 64 GB 以上（Wazuh の脆弱性のデータベースが、起動のたびの展開を含めて約 20 GB を使うため）
- Linux（Ubuntu 26.04 LTS など。x86_64）
- Teams の Workflows で作った Webhook URL（作り方は [INSTALL.md](INSTALL.md)）

## コンテナ実行環境（商用でも無料のもの）

| 環境 | おすすめ | ライセンス | メモ |
|---|---|---|---|
| Linux | Docker Engine ＋ Compose プラグイン | Apache 2.0（無料） | Docker 公式の apt リポジトリ（docker-ce、docker-compose-plugin）、または Ubuntu の docker.io と docker-compose-v2 |
| 使わない | Docker Desktop | 大企業は有料 | 従業員 250 人以上、または年間売上 1,000 万ドル以上の組織は有料サブスクリプションが必要 |
| 使わない | OrbStack | 商用は有料 | 個人の非商用利用のみ無料 |
| 使わない | Podman / Apple container | 無料 | 今回使う Compose の機能（include、!override、!reset）や、Wazuh が必要とする memlock の設定で互換性の問題が出やすい |

## ダッシュボード

http://localhost:5490 は、**対応が必要なものだけ**を出す 1 画面です。問題がなければ「対応が必要なことはありません」とだけ表示します。

- **対応：** 問題の多い場所（台とアプリ）を重い順に 10 行、重要度と種類ごとの件数つきで出します（色 = 重要度、形 = 問題の種類）。問題は種類ごとにまとめ、原因と根拠、やること（コピーできるコマンド付き）、直ったことの確かめ方を出します。
- **傾向：** CPU、メモリ、ディスクを 7 日・30 日・90 日で表示し、増えているものを上に並べて「このペースだと何日で 90% か」を出します。`./kiz scan` で検査したサーバ（検査のたびに 1 点）と、AWS の 1 日ごとの料金も出ます。
- **期限：** OS、言語、ライブラリ、Lambda ランタイム、RDS エンジンのサポート期限（EoL）を、近い順に表示します。
- **言語：** 日本語と英語です。既定は `config/kiz.toml` の `[general] lang`（`"ja"` か `"en"`）で、変えたら `./kiz update` を実行します。見る人は画面の右上で切り替えられ、選んだ言語はそのブラウザに残ります。英語にしても、今は kiz 自身の問題の 1 種類のカードのほかは日本語で出ます。
- **台帳：** サーバ・関数・DB の一覧です。グループごとにまとめ、対応の多い順に並べます（問題のないものは畳みます）。
  - グループの横に、AWS ならアカウント ID、サーバならホスト名が出ます。
  - 対象を開くと、OS、期限、IP、待ち受けポート（ssh、dns などの名前と、全体に公開か内部だけか）、アプリ（GitHub などへのリンク）、傾向のグラフが出ます。
  - 「外部公開」「暗号化なし」「再起動待ち」は名前の横に印が出ます。

### 検索

上の検索欄は、すべてのタブに効きます。スペースで区切ると「すべてを満たすもの」になります。検索欄の右の「? 書き方」で、下の表を画面でも見られます。

今のタブ・検索・開いたグループ・アプリは、ブラウザのアドレス欄の URL（`#tab=inv&q=...&g=...&a=...&app=...`）に残ります。その URL をそのまま共有できます（開ける人については「ダッシュボードを共有する」）。

| 書き方 | 意味 |
|---|---|
| `app01`、`AWS prod`、`Lambda` | 名前、グループ |
| `123456789012` | AWS アカウント ID（台帳のグループの横にも出ます） |
| `ubuntu`、`mysql`、`myapp`、`外部公開` | OS、ランタイム、エンジン、アプリ、印 |
| `nginx`、`nginx>=1.24` | サーバの OS のパッケージ（apt・dnf などで入れたもの）。脆弱性がなくても、入っているサーバが台帳に出ます |
| `node>=22`、`ruby<3.3`、`ubuntu<=22.04` | 版の比較（`>=` `>` `<=` `<`） |
| `rails@7.2`、`rails=7.2` | その版（7.2.x すべて） |
| `ruby~>3.2` | Gemfile と同じ：3.2 以上 4 未満（`~>3.2.1` は 3.2.1 以上 3.3 未満） |
| `node^22` | npm と同じ：22 以上 23 未満 |
| `cvss>=9`、`cvss<7` | 脆弱性の CVSS（その場所でいちばん高いスコア）。重要度の色は Trivy の CRITICAL / HIGH のまま |

- `node>22` は 23 以上です（22.x は含みません）。22 を含めるときは `node>=22` と書きます。
- `cvss` は版ではなく数として比べます。`cvss>9` に 9.8 は入ります。CVSS は Trivy の結果にあるもので、Trivy が CVSS を持たない脆弱性と、この機能より前の検査結果は出ません。
- 版で絞り込んだときは、**そのもの自体の問題と、その上で動くパッケージの脆弱性だけ**が出ます。たとえば `node<=22` なら、Node.js 22 以下の期限と、Node.js 22 以下のアプリにある npm（yarn、pnpm）パッケージの脆弱性です。同じアプリにある Ruby や Rails の問題は出ません（それは `ruby<3.3` や `rails<8` で探します）。OS の版（`ubuntu<24`）なら、その OS のパッケージの脆弱性です。
- `node` と `nodejs`、`postgres` と `postgresql` は同じものとして扱います。
- 版が分かるのは、OS、Lambda のランタイム、RDS のエンジン、`.ruby-version`・`.nvmrc`・`.node-version`、Gemfile.lock の Rails、脆弱性が見つかったパッケージ、それにサーバの OS のパッケージ（`./kiz scan <ssh名>` で読んだもの）です。アプリのパッケージ（npm、gem など）は、脆弱性のないものの版をまだ集めていません。
- OS のパッケージは名前の全部で探します（`libc6` は `libc` では出ません）。バイナリのパッケージの名前とソースのパッケージの名前（`openssh-server` と `openssh`）のどちらでも出ます。版は配布元の改訂を除いた版です（`1.24.0-2ubuntu7.5` は `1.24.0`）。配布元は古い版のまま修正を入れるので、版が古くても脆弱性があるとは限りません。版は数字だけを比べます（`1.0.2t` と `1.0.2u` は同じ版として比べます）。ソースから入れたもの（`/usr/local` など）とコンテナの中のものは出ません。パッケージを確かめていない台（この機能より前に検査した台、Zabbix だけで見ている台、AWS の一覧だけの EC2）は、パッケージの名前では探せないので、検索欄の下にその台の名前が出ます。検査でパッケージを読めなかった台は、前の一覧で探し、台帳の「パッケージ」にいつの一覧かが出ます。

## ダッシュボードを SSH で見せる

SSH の公開鍵を受け取れる人には、ダッシュボードだけを見せられます。見る人のアカウント `kiz-view` で張れるのは、kiz server の 127.0.0.1:5490（ダッシュボード）へのトンネルだけです。Zabbix と Wazuh の画面、コマンドの実行、ファイルの取得は、sshd が断ります。`.env` の `KIZ_DASHBOARD_PORT` で画面のポートを変えたときは、下の 5490 をすべてその番号に替えます。

1. **kiz server で、見る人のアカウントを一度だけ作ります**（kiz server の管理者が実行します）。

   ```shell
   sudo adduser --disabled-password --gecos "" kiz-view
   sudo install -d -m 700 -o kiz-view -g kiz-view /home/kiz-view/.ssh
   sudo tee /etc/ssh/sshd_config.d/10-kiz-view.conf > /dev/null <<'EOF'
   Match User kiz-view
     AuthenticationMethods publickey
     MaxSessions 0
     AllowTcpForwarding local
     PermitOpen 127.0.0.1:5490
     PermitTTY no
     X11Forwarding no
     AllowAgentForwarding no
     AllowStreamLocalForwarding no
     PermitTunnel no
     ForceCommand /usr/sbin/nologin
   EOF
   sudo sshd -t
   sudo systemctl reload ssh
   sudo sshd -T -C user=kiz-view | grep -E '^(maxsessions|allowtcpforwarding|permitopen) '
   ```

   最後の行が `maxsessions 0`、`allowtcpforwarding local`、`permitopen 127.0.0.1:5490` の 3 行を出せば、設定が効いています。途中でエラーが出たら、手順 2 に進みません（設定が効く前に鍵を足すと、見る人がコマンドを実行できます）。

2. **見る人の公開鍵を足します**（kiz server の管理者が実行します）。見る人から公開鍵のファイル（`~/.ssh/id_ed25519.pub` など）を受け取り、kiz server に `viewer.pub` の名前で置きます。`<見る人の名前>` は、空白のない名前（例：`sato`）に置き換えます。1 行目から鍵だけを取り出し、名前を付けて足します。2 行目が鍵の指紋を 1 行出さなければ、3 行目を実行しません。Lightsail なら、ファイアウォールの 22 番に見る人の IP も足します。

   ```shell
   awk 'NR == 1 { print $1, $2, "<見る人の名前>" }' viewer.pub > viewer.key
   ssh-keygen -l -f viewer.key
   sudo tee -a /home/kiz-view/.ssh/authorized_keys < viewer.key
   ```

3. **見る人が、自分の PC でトンネルを張ります。** `<kiz server の IP>` は、管理者から聞いた IP に置き換えます。つないでいる間、<http://localhost:5490> を開けます。宛先は `127.0.0.1:5490` と書きます（`localhost:5490` と書くと、sshd が断ります）。

   ```shell
   ssh -N -L 127.0.0.1:5490:127.0.0.1:5490 kiz-view@<kiz server の IP>
   ```

見せるのをやめるときは、kiz server で、その人の名前の行をすべて消し、つないだままのトンネルを切ります（2 行目は、`kiz-view` の人全員のトンネルを切ります。ほかの人は、つなぎ直せば見られます）。

```shell
sudo sed -i '/ <見る人の名前>$/d' /home/kiz-view/.ssh/authorized_keys
sudo pkill -u kiz-view
```

## ダッシュボードを共有する（Teams / Slack にリンクを貼る）

アドレス欄の URL は、今のタブ・絞り込み・開いたグループを含みます。ただ、トンネル経由で開いた画面の URL（`http://localhost:5490/#...`）は、SSH トンネルをつないだ人しか開けません。SSH を使える人には、上の「ダッシュボードを SSH で見せる」で見せられます。SSH を使えない人に Teams や Slack に貼って**見てもらう**には、ダッシュボードを Cloudflare（Cloudflare Tunnel と Cloudflare Access）で共有します。

- kiz server のポートは開けません（kiz server から Cloudflare へ、外向きにつなぎます）。
- ログインは **passkey**（Touch ID、Windows Hello、スマホ、セキュリティキーなど）か、**Microsoft（Entra ID）** から選べます。見られるのは、決めたメールアドレスかドメインの人だけです。
- 見る人に要るのはブラウザだけです（Cloudflare のアカウントもアプリも要りません）。
- 画面の中身は Cloudflare を通ります。社外にデータを出せない組織では使わないでください。

1. **Cloudflare の画面で用意します。**
   - 共有に使うドメインの DNS を Cloudflare で管理する
   - Zero Trust でトンネルを作り、トークンを控える。公開する名前（例：`kiz.example.com`）を足し、サービスを `http://kiz-dashboard:8090` にする
   - 同じ名前に Access のアプリ（self-hosted）を作る。ログインの方法に Passkeys（と必要なら Entra ID）を選び、決まり（Allow）に見てよい人のメールアドレスかドメインを入れる。アプリの AUD タグを控える
   - Cloudflare のアカウントそのものに passkey かセキュリティキーを付ける（乗っ取られると、誰でも通せるようになるため）
2. **kiz server で設定します。** 公開する名前、チーム名（`<チーム名>.cloudflareaccess.com`）、AUD タグ、トンネルのトークン（表示されない入力）を聞かれます。

   ```shell
   ./kiz share setup
   ./kiz share status     # Cloudflare Access のログインへ進めば OK
   ```

3. **見る人に URL を伝えます。** 招待のメールは届きません。見る人は URL を開き、passkey なら「Don't have a passkey? Set one up.」から、メールに届くコードで確かめて登録します。

やめるときは `./kiz share off` です（ダッシュボードはトンネル経由だけに戻ります）。設定は `.env` の `KIZ_SHARE_*` と `COMPOSE_PROFILES=share` に入ります。

- ダッシュボードは、Cloudflare Access を通っていない要求を断ります。Access のアプリを作り忘れても、公開されません。
- ダッシュボードは読み取り専用です。ログインした人が Zabbix や Wazuh を操作することはできません。
- 見せるのをやめる人は、Access の決まりから外し、その人のセッションも Cloudflare の画面で取り消します（開いている画面は、セッションの期限まで見え続けます）。

## 脆弱性とサポート期限の検査

検査のコマンドは `./kiz scan` の 1 つです。PC から SSH や AWS の API で読み、kiz server 上の Trivy（`versions.env` の `TRIVY_IMAGE`。digest で固定した公式のイメージ）で調べます。フォルダを付けた `./kiz scan <対象> <フォルダ>` と `./kiz scan --aws` は**読み取りだけ**で、対象に何も入れず、sudo も使いません。フォルダを付けない `./kiz scan <対象>` は、OS を読んだうえで、Wazuh エージェントと kiz agent が無いか古いときは、対象の sudo で入れるか版を上げます（「[サーバにエージェントを入れる](#サーバにエージェントを入れる)」）。

`./kiz scan <対象>` が kiz agent を入れた台では、kiz agent が 1 日 1 回、アプリのロックファイルと版のファイルを kiz server へ送り、kiz server が自動で調べます（イメージの検査は、まだ `./kiz scan <対象> <フォルダ>` だけです）。

### 全部の対象の状態を見る

```shell
./kiz scan
```

サーバと AWS アカウントを 1 行ずつ、最後に検査した日と一緒に出します。足りないもの（Wazuh エージェントが無い・つながっていない、アプリのフォルダを渡していない、7 日以上検査していない）がある対象には、次に実行するコマンドを出します。

### kiz server の上のアプリを検査する

kiz server で、アプリを置いているフォルダを指定します。SSH も sudo も要りません。

```shell
./kiz scan kiz-server ~/src ~/apps
./kiz scan kiz-server ~/src         # ~/src のアプリだけを検査し直す（~/apps の結果は残る）
```

- 検査で置き換わるのは、指定したフォルダの下のアプリの結果だけです。ほかのフォルダのアプリの結果は、前の検査のまま残ります。フォルダを指定しないと、kiz server の OS だけを検査します。
- 検査をやめるフォルダは、`./kiz remove kiz-server <フォルダ>` で結果を消します。
- 1 週間検査していないアプリは、`./kiz scan` が、検査し直すコマンドと一緒に出します。
- 読めないフォルダがあると、どこが読めないかを出して止まります。
- コードに書かれた秘密の値（API キー、トークンなど）も、Betterleaks で探します。コードは kiz server の上で読むだけで、どこにも写さず、送りません（検査はネットワークなしで動きます）。残すのは場所と種類だけで、値は残しません。依存のフォルダ（`node_modules` など）と `.env` は探しません（`config/betterleaks.toml`）。`.env.prd`、`.env.example` などは探します。ほかに探さないファイルは、`config/kiz.toml` の `[secrets] skip` に名前で足します（例：`skip = [".env.prd"]`）。
- 指定したフォルダの下で、ロックファイル（Gemfile.lock、package-lock.json、uv.lock など）のあるフォルダを、6 段の深さまで探してアプリと見なします。リポジトリの中の小さなプロジェクト（ロックファイルのあるフォルダ）も、それぞれ 1 つのアプリです。
- 読むものは、下の「サーバのアプリの脆弱性を確認する手順」と同じです（OS のパッケージ、ロックファイルと版のファイルだけ）。ソースコードを読むのは、上の秘密の値の検査だけです。
- 結果は、ダッシュボードの kiz server のマスに出ます。

### サーバのアプリの脆弱性を確認する手順

1. **PC から対象サーバに SSH できることを確かめます**（`~/.ssh/config` の Host 名でも `user@host` でも可。sudo は要りません）。

   ```shell
   ssh app01 true
   ```

2. **検査します。** 指定したフォルダの下で、ロックファイルのあるフォルダを 6 段の深さまで探し、それぞれを 1 つのアプリにします（`./kiz scan kiz-server` と同じ）。`/srv/scripts` の下に `shop/` と `blog/` があれば、2 つのアプリです。

   ```shell
   ./kiz scan app01 /srv/myapp            # 1 つのアプリ
   ./kiz scan app01 /srv                  # /srv の下のアプリを全部
   ./kiz scan app01                       # OS（前に検査したアプリの結果は残る）。Wazuh エージェントと kiz agent も入れる・上げる（sudo）
   ```

   - 検査で置き換わるのは、指定したフォルダの下のアプリの結果だけです。どの PC から、どの順で検査しても、ほかのフォルダのアプリの結果は消えません。
   - 検査をやめるフォルダは、`./kiz remove app01 <フォルダ>` で結果を消します。
   - 1 週間検査していないアプリは、`./kiz scan` が、検査し直すコマンドと一緒に出します。
   - SSH の利用者が読めないフォルダ（コンテナのデータなど）は、持ち主・グループ・パーミッションと一緒に出します。データだけなら `./kiz scan app01 <フォルダ> --skip <外すフォルダ>` で検査から外します（毎回付けます）。読めなかったフォルダと外したフォルダの下のアプリは、前の検査の結果が残ります。
   - ロックファイルが 1 つも無いフォルダは、ライブラリを検査できないことと、することを表示します。
   - Wazuh エージェントが無い台、kiz server につながっていない台には、`./kiz scan <対象>` が入れます（「[サーバにエージェントを入れる](#サーバにエージェントを入れる)」）。

   `./kiz scan` が SSH で読むのは、次のものだけです。ソースコードや秘密の情報は読みません（秘密の値は、下の kiz agent が対象サーバの上で探します）。
   - OS：`/etc/os-release`、OS を見分けるファイル（あれば `/etc/lsb-release`、`/etc/debian_version`、`/etc/system-release`）、パッケージの一覧（dpkg / rpm）、カーネルの版、稼働日数
   - サーバ情報：ホスト名、IP、CPU・メモリ、待ち受けポート（`ss -tlnp`。sudo なしなので他のユーザーのプロセス名は出ません）、CPU・メモリ・ディスクの使用率
   - アプリ：ロックファイルと版ファイル（Gemfile.lock、package-lock.json、yarn.lock、go.sum、requirements.txt、.ruby-version など）、Docker のファイル（Dockerfile、docker-compose.yml、compose.yaml）、`.git/config` のリモート URL（台帳のリンク用。URL に含まれる認証情報は捨てます）
   - コンテナ：`docker ps` の名前とイメージ（SSH のユーザーが Docker を使えるときだけ）

   **Docker の検査**は kiz server の Trivy で行います。
   - Dockerfile と compose の設定の不備（Critical / High。例：root で動く）は「対応」に**設定の不備**として出ます。
   - Dockerfile の `FROM` のイメージと、動いているコンテナのイメージは、Trivy がレジストリから取って脆弱性を調べます（kiz server に Docker の操作権限は要りません）。非公開のレジストリや、その場でビルドしただけのイメージは調べられません。`FROM ${変数}` のイメージも調べません。
   - kiz server が Trivy に調べさせるのは、Docker Hub、ghcr.io、gcr.io、quay.io、public.ecr.aws、mcr.microsoft.com、registry.k8s.io のイメージだけです。イメージの名前は対象サーバの Dockerfile が決めるので、Dockerfile を書き換えた人が kiz server に社内のレジストリ（`10.0.0.5:5000/x` など）へつながせないためです。ほかのレジストリのイメージも調べるときは、kiz server の `config/kiz.toml` の `[images] registries` に、名前とポートを足します（例：`registries = ["registry.example.com", "10.0.0.5:5000"]`）。次の検査から調べます。
   - 調べなかったイメージは、台帳のサーバの「検査していないイメージ」に、使っている場所と理由を出します（`./kiz scan` の表示にも出ます）。前の検査の結果は消さずに残します。

   **対象サーバのアプリの秘密の値は、対象サーバの上で kiz agent が探します。** kiz agent は、`./kiz scan <対象>` が Wazuh エージェントと一緒に入れます（「[サーバにエージェントを入れる](#サーバにエージェントを入れる)」）。kiz agent は値そのものを送りません。送るのは、値のある場所と、その台だけが持つ鍵で作った値の HMAC だけです。見つけた値をダッシュボードに出すのは、次の版です。前の版の `--secrets` は、アプリの `.env` などのファイルを、この PC と kiz server に送っていました。秘密の値そのものが対象サーバの外に出るので、kiz はこの送り方をやめました。
   - `--secrets` を付けても、`./kiz scan` は警告を出して、ほかの検査だけをします。cron に残っていても、検査は止まりません。
   - 前の検査で見つかった秘密の値は「対応」に残ります。kiz は今は確かめ直せないので、そのフォルダ（中のアプリを含む）の秘密の値をすべて直したら、PC で `./kiz remove <ssh名> <アプリのフォルダ> --secrets` を実行して、その結果を消します（カードにコマンドが出ます）。このコマンドは、そのフォルダとその下の秘密の値の結果を、直していないものも含めてすべて消します。

3. **ダッシュボード（http://localhost:5490）で見ます。** 上の検索欄にサーバ名（例：`app01`）を入れると、そのサーバだけになります。`app01 rails<8` のように版も足せます（書き方は「[検索](#検索)」）。
   - **対応：** 脆弱性（Critical / High、修正版があるもの。コンテナイメージを含む）、Docker の設定の不備、再起動待ち、秘密の値（前の検査で見つかったもの）。カードを開くと、どのファイルのどのパッケージか、上げるコマンド（例：`bundle update rails --conservative`）、確かめ方が出ます。
   - **期限：** OS、Ruby、Rails、Node.js などのサポート期限。
   - **台帳：** OS、期限、IP、待ち受けポート、アプリの一覧。

4. **直したら、もう一度検査します。** 直ったものは一覧から消えます。新しく Critical / High になったものは、まとめて 1 通だけ通知します。

### AWS アカウントを検査する

```shell
./kiz scan --aws prod                         # プロファイルの既定のリージョン
./kiz scan --aws prod ap-northeast-1 us-east-1
```

- 検査で置き換わるのは、検査したリージョンの結果だけです。ほかのリージョンの結果は残ります。検査をやめるリージョンは、`./kiz remove --aws prod <リージョン>` で結果を消します。
- **読むもの：** アカウント ID、Lambda（ランタイム、メモリ）、RDS（エンジンの版、エンドポイント、外部公開、暗号化）、EC2（インスタンス、IP、AMI、セキュリティグループ）の一覧と、Cost Explorer の 1 日ごとの料金（1 回 0.01 USD、12 時間キャッシュ）。読み取りの API だけを使います。
- **検索：** 検索欄にプロファイル名（`AWS prod`）や種類（`Lambda`、`RDS`、`EC2`）を入れると、その範囲だけになります。

### 期限の決まり

endoflife.date から取得し、**1 年前から注意、半年前から High、過ぎたら Critical** です。

### 定期実行

結果は `.kiz-server` に書いた kiz server に送られます。毎日見るには、対象に SSH できる社内の PC やサーバの cron に入れます。検査は、渡したフォルダのアプリだけを確かめ直すので、アプリのフォルダも渡します（`/srv` はサンプル）。

```cron
0 6 * * * cd /path/to/kiz && ./kiz scan app01 /srv && ./kiz scan --aws prod
```

## Wazuh のアラート

Wazuh のアラートは、Zabbix を通してダッシュボードの「対応」に**侵入の疑い**として出ます。通知も Zabbix のほかの問題と同じルールで届きます。設定は要りません。

| Wazuh のルールのレベル | 重要度 |
|---|---|
| 12 以上 | Critical |
| 10〜11 | High |
| 7〜9 | 注意 |

- 根拠には、最後のアラートの要約（どのサーバ、どのルール、どこから）が出ます。
- 同じレベルのアラートが 30 分出なければ、自動で消えます。Zabbix で手動で閉じることもできます。
- 設定の検査（CIS ベンチマークの不合格など）は、侵入の跡ではないので出しません。kiz server 自身のディスクの満杯も、「ディスク」として出るので、ここには出しません。
- 送る最低のレベルは `.env` の `KIZ_WAZUH_MIN_LEVEL`（標準は 7）で変えられます。
- Wazuh の画面で検索できるのは 90 日分、日ごとの圧縮ファイル（kiz server の中）は 1 年分です。それより古いものは自動で消えます。日数は `.env` の `KIZ_WAZUH_SEARCH_DAYS` と `KIZ_WAZUH_KEEP_DAYS` で変え、`./kiz update` で反映します。

### サーバにエージェントを入れる

対象サーバの侵入検知と OS の設定の検査は Wazuh エージェントが、死活と負荷の監視は Zabbix エージェントが、kiz server に送ります。ディスクとメモリの値は、新しい監視の OpenTelemetry Collector も送ります（Zabbix を外すまでは、両方が送ります）。コンテナの中でシェルが開いた、`/etc/shadow` が読まれた、といった動きは Falco が見つけ、Wazuh エージェントが kiz server に送ります。SSH のパスワードの総当たりと、Web のサーバ（nginx、Apache）への探りは CrowdSec がログから見つけ、同じく Wazuh エージェントが送ります（Falco と CrowdSec は Wazuh エージェントのあとに入れます。CrowdSec は x86_64 の台だけです。攻撃元の IP を CrowdSec の会社には送りません。CrowdSec は root ではない専用の利用者で、ネットワークなしで動きます）。

1. **この PC で（kiz のフォルダで）** `./kiz scan app01` を実行します。
   - **Wazuh エージェントと kiz agent は、`./kiz scan app01` が入れます**（無いとき、版が古いとき、kiz server につながっていないとき、kiz agent が古いとき）。この PC の `ssh app01` の設定（`~/.ssh/config` の住所、利用者、踏み台、鍵）でログインし、app01 の sudo で入れます。app01 の sudo がパスワードを聞くときは、`./kiz` がこの PC の端末で聞きます（画面には出しません。パスワードは app01 の sudo にだけ渡ります）。台の鍵は、app01 の sudo が通ったあとに kiz server から受け取り、SSH で app01 に渡します（クリップボードにも画面にも出しません）。終わると、エージェントごとに「configured」と、kiz server につながったか（または報告待ち）を出します。
   - kiz server は `.kiz-server`（か `KIZ_SERVER`）に書いたものだけを使います。書いていないとき、kiz server につながらないとき、kiz server と この PC の kiz の Wazuh の版が違うとき、app01 の鍵（ホストの鍵）がまだ `known_hosts` に無いか変わったとき、app01 から kiz server の 1514 に届かないとき、app01 の sudo が端末を求めるとき（`requiretty`）や、コマンドが読む入力を記録するとき（`log_input`）、kiz が入れていない Wazuh エージェントが app01 にあるとき、kiz server に kiz が作っていない app01 の登録があるときは、app01 を変えずに止まり、理由を出します。
   - 端末の無い実行（cron など）では、パスワードを聞く台は失敗として出ます。
   - フォルダを付けた `./kiz scan app01 <フォルダ>` は、読むだけで、エージェントを入れません。
   - app01 に `sudo` が無いとき（共用のレンタルサーバ）は、エージェントを入れられません。`./kiz scan app01` は、`./kiz scan` が確かめること（OS のパッケージと、渡したフォルダのアプリの脆弱性と期限、再起動待ち。実行したときだけ）と、見張れないこと（死活、CPU・メモリ・ディスク、侵入の疑い、SSH のパスワードの総当たり、アプリの秘密の値）を出して終わります。sudo を入れると、次の `./kiz scan app01` がエージェントを入れます。
   - `~/.ssh/config` で app01 に `UserKnownHostsFile /dev/null` が効いていると、ssh はホストの鍵を記録しないので、ホストの鍵を確かめられず、kiz はつなぎません。そのときは `./kiz scan app01` が、`Host *` より前に置く設定のまとまり（`StrictHostKeyChecking accept-new` と `UserKnownHostsFile ~/.ssh/known_hosts`）と、信頼できるネットワークから一度ログインする手順を出します。最初のホストの鍵はそのまま記録し、そのあと鍵が変わったときだけ ssh が止まります。
   - ほかのエージェント（Zabbix、Collector、Falco、CrowdSec）は、まだ足す手順を番号付きで出します。手順には、どのマシンで実行するかが書いてあります。
2. **app01 にログインして**（`ssh app01`）、出た行（`sudo env ZABBIX_VERSION=… bash -c "…"`、`sudo env OTEL_HOSTNAME=… bash -c "…"`、`sudo env FALCO_AGENT_NAME=… bash -c "…"`、`sudo env CROWDSEC_AGENT_NAME=… bash -c "…"`）を、手順の順に 1 回ずつ実行します。sudo のパスワードを聞かれます。行は app01 でしか動かず、ほかのマシンで実行すると、何も変えずに止まります。app01 のホスト名が `localhost` のままのときは、行を出さずに、ホスト名を付けるコマンドを出します。
3. 鍵を聞く行は、そこで止まります。そこで **この PC で** 鍵をクリップボードに入れ、app01 に貼り付けて Enter を押します（画面には出ません）。行をコピーする前に鍵をコピーすると、行のコピーで鍵がクリップボードから消えるので、この順にします。
   - Zabbix の行（`Agent key:`）：`./kiz agent-key --copy zabbix app01`。app01 だけの鍵を kiz server が作ります。
   - Collector の行（`OTel key:`）：`./kiz agent-key --copy otel app01`。app01 の名前だけに使える、15 分・1 回だけの鍵です。行は、この鍵で kiz の CA から app01 の証明書（7 日）を受け取ります。秘密鍵は app01 で作り、app01 の外に出ません。
   - kiz は 3 分後に、クリップボードにまだ鍵があれば空にします（クリップボードを読み戻せない PC では、自分で別のものをコピーして消してください）。Windows のクリップボードの履歴（Win+V）を使っているときは、貼り付けたあとに履歴からも消してください。
   - 行は実行するたびに鍵を聞くので、kiz server を移したあとも、同じ手順で新しい鍵に替わります。
4. **この PC で** `./kiz scan` を実行し、app01 の行に問題が出ていないことを確かめます。ダッシュボードの台帳でも、app01 の「監視」に、届いているものと足りないものが出ます。

- kiz server の住所は、`.kiz-server` に書いた kiz server から求めます（`ssh -G` の住所）。Zabbix などの行は、kiz server がこの PC のときは、app01 から見たこの PC の住所を使い、app01 から届かなければ、SSH のトンネルでつなぐ手順を出します。
- kiz server 自身には `./kiz install` が入れます（「kiz server 自身の監視」）。
- 版は `versions.env` の `WAZUH_VERSION`・`ZABBIX_VERSION`（kiz server と同じ）に固定し、勝手に上がらないよう apt / dnf で止めます。Ubuntu・Debian・RHEL 系に対応します。
- Wazuh は、kiz server が台ごとに作った鍵でつなぎます。kiz server は登録を受け付けません（登録のポート 1515 を開けません）。kiz が作っていない同じ名前の登録を、`./kiz scan app01` は替えません。替えるときは、この PC で `./kiz agent-key --copy wazuh app01` を実行します（消して作り直すので、その古い鍵ではつながらなくなります。新しい鍵はクリップボードにも入り、3 分後に消えます）。そのあと `./kiz scan app01` を実行します。
- 台ごとの鍵より前（2026-11-16 より前）に入れた Wazuh エージェントは、パスワードなしで登録しています。kiz server の `./kiz update` は、1515 を閉じたあとに、そのような登録を 1 回だけ消し、消した台ごとに、鍵を替える手順（対象サーバは `./kiz scan app01`、kiz server 自身は kiz server で実行する 1 行）を出します。消した台の Wazuh は、手順を実行するまで kiz server に届きません。止めたくないときは、この版に上げる `./kiz update` の前に、この PC で台ごとに `./kiz scan app01` を実行し、「kiz が作っていない鍵」と出た台の手順で鍵を替えておきます（kiz server 自身は、前の版の `./kiz update` が出す 1 行）。この版に上げるときの `./kiz update --dry-run` は、まだ前の版で動くので、消す登録を出しません。そのあとに人が足した登録は消さず、`./kiz update` が名前と手順を出します。
- Zabbix は、台ごとの鍵（PSK）を持つエージェントのデータだけを受けます。台は `./kiz agent-key --copy zabbix app01` が kiz server に作り、エージェントが自分で台を足すこと（自動登録）はできません。台ごとの鍵は、kiz server の `.env` の 1 つの鍵（`KIZ_ZABBIX_AGENT_MASTER_KEY`。`./kiz install`・`./kiz update` が作ります）から作るので、kiz server を作り直しても、`.env` があれば同じ鍵になります。`.env` を失うと、全部の台で行を実行し直すことになります。
- 台ごとの鍵より前（2026-11-21 より前）に入れた Zabbix エージェントは、全部の台で同じ鍵（`KIZ_ZABBIX_AGENT_PSK`）で送っています。その鍵を持つほかの台が、その台のふりをして値を送れます。そのような台は `./kiz scan` に出るので、`./kiz scan app01` が出す手順で、行を実行し直して台ごとの鍵に替えます。替えるまでは、今の鍵のまま届きます。
- kiz server 自身の値は、対象サーバとは別の鍵（`KIZ_ZABBIX_SELF_PSK`）を持つものだけを受け取ります。対象サーバの鍵では、kiz server の値を送れません。Zabbix エージェントは送るだけで、対象でポートを開けません。
- 鍵を持たないエージェントのデータは受けません。その台は `./kiz scan` とダッシュボードに、足す手順と一緒に出ます。
- ほかの Zabbix に送っているエージェントは、黙って kiz に向けません。そのまま向けるなら、1 行の `sudo env` の後ろに `ZABBIX_TAKE_OVER=1` を足します。
- Collector の行は、Collector と step（証明書を受け取る道具）を GitHub から取り、`versions.env` の sha256 で確かめて `/opt/kiz-otel` に入れます。どちらも root でない利用者 `kiz-otel` で動きます。証明書は 1 時間ごとに確かめ、残りが 5 日を切ると取り直します（systemd のタイマー `kiz-otel-renew.timer`）。app01 が 5 日以上（長くて 7 日）止まっていると証明書が切れるので、`./kiz scan app01` が出す行を、新しい鍵で実行し直します。Collector はポートを開けません。
- Collector の行には、kiz server の CA（9000）と、値の入り口（4318）に届くことが要ります。kiz server の `.env` に `KIZ_OTLP_LISTEN=0.0.0.0` を書いて `./kiz update` を実行するまでは、kiz server の外からは届きません。届かないときは、行が何も変えずに止まり、この手順を出します。ポートの番号は `.env` の `KIZ_CA_PORT`・`KIZ_OTLP_PORT` で変えられ、`./kiz scan` の出す行がその番号を使います。
- 1 つの台の名前で、マシンの ID（`/etc/machine-id`）の違う 2 台以上が 1 日のうちに値を送ると、`./kiz scan app01` がそのことを出します（ID を作り直した複製のサーバか、鍵を先に使ったほかのマシン）。ID を作り直さずに複製したマシンは、見分けられません。
- kiz server の名前は、取り直しのたびに引き直します（kiz server の住所が変わっても届きます）。
- Wazuh と Zabbix の台の名前に `@` は使えません。`./kiz scan user@host` の形ではなく、`~/.ssh/config` に `Host` で名前を付けて検査します。
- Wazuh エージェントは、kiz server から版を変えられません（Wazuh のリモートアップグレードを断ります。乗っ取られた kiz server が、脆弱性のある古い版を入れられないため）。`./kiz update` で kiz server の Wazuh を上げたあと、版の古いエージェントは `./kiz update` と `./kiz scan` に出ます。`./kiz scan app01` が上げます（登録と鍵はそのまま使います）。
- 2026-11-14 より前に入れた Wazuh エージェントは、まだリモートアップグレードを断りません（kiz server からも `./kiz scan` からも見分けられません）。その台では、app01 でエージェントを外してから（`sudo apt-get purge wazuh-agent`、RHEL 系は `sudo dnf remove wazuh-agent`）、この PC で `./kiz scan app01` を実行すると、断る設定で入れ直します（登録と鍵はそのまま使います）。
- エージェント名は SSH の Host 名（例：`app01`）です。`./kiz scan app01` と同じ名前になり、検索でそろって出ます。
- 対象から kiz server の 1514・10051/tcp に届く必要があります（PC が開いた SSH を通さずに）。kiz server の `.env` は `KIZ_AGENT_LISTEN=0.0.0.0` にします。
- `./kiz scan app01` は、Wazuh エージェントと一緒に、kiz agent と、秘密の値を探す Betterleaks も入れます。Betterleaks は、その台が github.com の公開の配布物から取り、kiz が決めたハッシュと合うものだけを入れます（その台から github.com へ HTTPS で出られることが要ります。出られない台にも Wazuh エージェントと kiz agent は入り、`./kiz scan` が「Betterleaks が無い」と出します）。kiz agent は、1 日 1 回（台ごとに 01:00〜05:00 のどこか）と Wazuh エージェントの起動のときに動きます（1 時間に 1 回まで、1 回 25 分まで。残ったアプリは次の回に先に調べます）。調べるのは、`/srv`、`/var/www`、`/opt`、`/home`、`/app`、`/usr/share/nginx/html` の下のアプリです（`/root` は調べません）。アプリごとに、そのフォルダの持ち主の権限（root の持ち物は nobody）で、ネットワークなしで読むので、持ち主が読めないファイルは読みません（読めなかったことを送ります）。今は、動いたことを kiz server に知らせます（見つけた秘密の値をダッシュボードに出すのは次の版です）。アプリの脆弱性は、今も `./kiz scan app01` が SSH で読みます。
- `config/kiz.toml` の `[secrets] skip`（探さないファイルの名前）を変えたら、`./kiz update` のあと、台ごとに `./kiz scan app01` を実行します（kiz agent を入れ直します）。kiz server から一覧を受け取れないときは、入れずに止まります。
- kiz agent の知らせが届いていない台、古い kiz agent の台、秘密の値を探せなかった台は、`./kiz scan` に理由と一緒に出ます。`./kiz scan app01` が入れ直します（kiz server 自身は、`./kiz update` が出す 1 行を kiz server で実行します）。


## kiz server 自身の監視

`./kiz install` だけで、kiz server 自身も監視対象になります。設定は要りません。

- **グラフ：** Zabbix の「データ収集 → ホスト」にある **kiz server** を開くと、CPU、メモリ、ディスク、ネットワークのグラフが見られます。
- **部品の停止：** Zabbix サーバ、PostgreSQL、Zabbix の画面、Wazuh（manager、API、indexer、dashboard、filebeat）、kiz-core、ダッシュボード、Wazuh のアラートの転送のどれかが 3 分止まると、重要度 High で通知します。復旧したときも通知します。
- **Zabbix 自体の停止：** Zabbix が止まっても、10 分以内に別の経路で通知します。

**侵入検知：** Linux では、`./kiz install` の最後に、kiz server のホストに Wazuh エージェント（名前は `kiz-server`）を入れるコマンドを出します（おすすめ。kiz は sudo を使わないので、利用者が実行します）。ホストへの SSH ログイン、sudo、`/etc` や `.env` の書き換えは、このエージェントで見ます。`./kiz install` が出すコマンドが、鍵をパイプで渡します（画面には出ません）。

- 確かめ方：`./kiz scan` の `kiz-server` の行に問題が出ていないこと。

## インストール

使うコマンドはすべて `./kiz` です（`./kiz` だけを実行するとコマンド一覧が出ます）。

### kiz server で実行するもの

| コマンド | 内容 |
|---|---|
| `./kiz install` | 最初のインストール（足りないものとコマンドを出す。Teams の URL は飛ばせる。何度実行しても安全） |
| `./kiz update` | `.env` や `config/kiz.toml` を変えたあと、kiz の新しい版を取り込むとき（新しいコードの取得、ビルド、起動、Zabbix への反映） |
| `./kiz start` / `stop` | kiz の起動、停止（データは残る）。ふだんは要りません（kiz server を再起動しても自動で起動します） |
| `./kiz status` / `logs -f [部品]` | 部品が動いているか、ログ（困ったときに） |
| `./kiz scan` | 全部の対象の状態と、次に実行するコマンド |
| `./kiz scan kiz-server [フォルダ…]` | kiz server の上のアプリの脆弱性・期限の検査（例：`~/src ~/apps`。置き換わるのは指定したフォルダの下だけ。SSH なし） |
| `./kiz scan --aws <プロファイル> [リージョン…]` | AWS アカウントの期限の検査 |
| `./kiz update --dry-run [--notify]` | `./kiz update` で変わること（kiz の新しい変更と部品の版）と、kiz がまだ使っていない新しい版を出す。何も変えない（`--notify` で Teams などにも送る） |
| `./kiz uninstall` | kiz を kiz server から消す（部品、データ、イメージ、kiz が作ったファイル）。`uninstall` と打って確かめる。エージェントを入れた対象サーバごとに、エージェントと鍵を消す 1 行を出す。`.env`（鍵）、`config/kiz.toml`、PC から検査するときに使うもの（`.kiz-server` など）は残し、消すコマンドを出す |
| `./kiz notify test [通知先]` | テスト通知を送る |
| `./kiz notify set-teams-url` | Teams の URL を伏せ字で入力して差し替え |
| `./kiz share setup` / `status` / `off` | ダッシュボードの共有（本番） |

### PC から実行するもの

kiz server は `.kiz-server`（または環境変数 `KIZ_SERVER`）に書いたものです。

| コマンド | 内容 |
|---|---|
| `./kiz server tunnel` / `ssh` / `status` / `logs [部品]` | kiz server の画面を開く、ログイン、部品が動いているか、ログ |
| `./kiz scan <ssh名> [フォルダ…]` | サーバの脆弱性・期限の検査。フォルダを付けないときは、Wazuh エージェントと kiz agent を SSH と対象の sudo で入れるか版を上げる。ほかのエージェントが無ければ、足す手順を出す。置き換わるのは指定したフォルダの下だけ。**PC からだけ**（kiz server は対象にログインしないので、kiz server では断る） |
| `./kiz remove <ssh名> <フォルダ>` / `remove --aws <プロファイル> <リージョン>` | そのフォルダの下のアプリ、そのリージョンの結果を kiz server から消す（対象サーバと AWS には何もしない）。`/`・`all` は全部。`./kiz remove <ssh名> <フォルダ> --secrets` は、そのフォルダの秘密の値の結果を、直していないものも含めてすべて消す（脆弱性など、ほかの種類の結果は残る） |
| `./kiz agent-key --copy zabbix <ssh名>` | その台の Zabbix エージェントの鍵を、この PC のクリップボードに入れる（画面には出さない）。無ければ kiz server が台を作る |
| `./kiz agent-key --copy wazuh <ssh名>` | その台の Wazuh エージェントの鍵を、この PC のクリップボードに入れる（画面には出さない）。無ければ kiz server が作る。kiz が作っていない同じ名前の登録は消して作り直す（`./kiz scan` が止まったときに、替えるために使う） |
| `./kiz agent-key --copy otel <ssh名>` | その台の Collector の行が証明書を受け取るための、15 分・1 回だけの鍵を、この PC のクリップボードに入れる（画面には出さない） |
| `./kiz scan …` | kiz server と同じ（結果は kiz server に送る） |

PC で要るのは bash、ssh、Python 3 です（`./kiz scan --aws` は AWS CLI も）。Docker は要りません。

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

## 通知先を増やす

`config/kiz.toml` に通知先とルートを追加し、秘密の値は `.env` に書きます（秘密の値を置くのは `.env` だけです）。

```toml
[notify.channels.pagerduty]
type = "pagerduty"
routing_key = "${PAGERDUTY_ROUTING_KEY}"

[[notify.routes]]
severity = ["critical"]
to = ["teams-sec", "pagerduty"]
```

```bash
echo 'PAGERDUTY_ROUTING_KEY=xxxx' >> .env      # またはエディタで .env を編集
./kiz update && ./kiz notify test pagerduty
```

Zabbix が止まっていても、生存通知と自己チェックの失敗は kiz から直接届きます。

## 秘密の値の扱い

- 秘密の値（DB と Zabbix のパスワード、通知先の URL や鍵）は、すべて `.env` の 1 ファイルにまとめています（権限 600、Git の対象外）。インフラ担当者は `.env` だけを編集すれば済みます。各部品には、必要な値だけを渡します。
- 注意：docker グループに入っているユーザーは、実質的に root と同じ権限を持ちます。ファイルを分けても、このユーザーからは守れません。kiz server にログインできる人と、docker グループに入れる人を絞ってください。
- **kiz server に入る SSH の鍵には、予備を 1 つ持ってください。** kiz server は、全部のサーバの情報と通知先の鍵を持っています。ふだんの鍵をなくしたとき、予備の鍵が無いと入れなくなります。
  - 予備の鍵は、パスフレーズを付けて作ります（PC で `ssh-keygen -t ed25519 -f ~/.ssh/kiz-backup -C kiz-backup`）。
  - 予備の秘密鍵（`~/.ssh/kiz-backup`）は、エンドツーエンドの暗号化のあるパスワードの管理の道具に貼り、PC からは消します（`rm ~/.ssh/kiz-backup`）。道具には多要素認証を付け、パスフレーズは同じ道具に入れずに覚えておきます。無料で使える Bitwarden なら、**セキュアノート**に、秘密鍵のファイルの中身（`-----BEGIN OPENSSH PRIVATE KEY-----` から `-----END OPENSSH PRIVATE KEY-----` まで）をそのまま貼ります。セキュアノートは無料のプランで使え、パスフレーズで暗号化したままの鍵が残ります。ファイルの添付は有料のプランだけです。「SSH キー」の項目は、無料のプランで使えるか、取り込んだ鍵のパスフレーズが残るかを、Bitwarden の文書で確かめられなかったので、勧めません。
  - **Notion、Evernote などのノートには置かないでください。** サービスの側が中身を読めるので、サービスやアカウントが破られると、秘密鍵がそのまま漏れます。
  - 予備の公開鍵（`~/.ssh/kiz-backup.pub`）が kiz server の `~/.ssh/authorized_keys` に無ければ、PC で `ssh -o ClearAllForwardings=yes kiz 'echo >> ~/.ssh/authorized_keys && cat >> ~/.ssh/authorized_keys' < ~/.ssh/kiz-backup.pub` を実行して足します（`ClearAllForwardings`：トンネルを張ったままでも動くように。`echo`：ファイルの最後に改行が無いと、予備の鍵が前の鍵の行につながって使えないため）。
  - kiz が作った Lightsail の kiz server には、Lightsail の画面のブラウザの SSH と Lightsail の標準の鍵では入れません（この 2 つを閉じています）。入れるのは、ふだんの鍵と予備の鍵だけです。
  - ふだんの鍵をなくしたら、予備の鍵で入り、新しい鍵に替えます。下のコマンドの `<ユーザー>` は kiz server に入るユーザーです（kiz が作った Lightsail の kiz server では `ubuntu`）。下のコマンドは、`~/.ssh/config` を読まずに、PC から kiz server の 22 番へ直接入ります（22 番以外のポートや踏み台を通す kiz server では、そのままでは使えません）。
    1. 新しい PC から入るときは、kiz server を作った人に、その PC の IP を SSH の許可に足してもらいます（kiz が作った Lightsail の kiz server には、許可した IP からしか SSH で入れません。PC の IP は、PC で `curl -s https://checkip.amazonaws.com` を実行すると出ます）。
    2. PC で `(mkdir -p ~/.ssh && chmod 700 ~/.ssh && rm -f ~/.ssh/kiz-restore && umask 077 && trap 'rm -f ~/.ssh/kiz-restore' INT HUP TERM && cat > ~/.ssh/kiz-restore)` を実行し、道具から予備の秘密鍵を貼り付けて、Enter と Ctrl-D を押します（ほかの人が読めるファイルの鍵を ssh は使わないので、自分だけが読めるファイルに作り直します。貼り付けの前に空の行を入れないでください。最後の Enter が無いと、ssh は鍵を読めません。貼り付けの途中で Ctrl-C で止めたときや、ターミナルを閉じたときは、`trap` が途中までのファイルを消します）。
    3. PC で `ssh-keygen -t ed25519` を実行して新しい鍵を作り（`~/.ssh/id_ed25519` が既にあれば、上書きせずにそれを使います）、PC で `ssh -F none -o IdentityAgent=none -o PreferredAuthentications=publickey -i ~/.ssh/kiz-restore <ユーザー>@<kiz server の IP> 'echo >> ~/.ssh/authorized_keys && cat >> ~/.ssh/authorized_keys' < ~/.ssh/id_ed25519.pub` を実行して足します（`-F none` と `IdentityAgent=none`：`~/.ssh/config` と ssh-agent の鍵を使わず、予備の鍵だけで入るため）。
    4. PC で `ssh -F none -o IdentityAgent=none -o PreferredAuthentications=publickey -i ~/.ssh/id_ed25519 <ユーザー>@<kiz server の IP>` を実行して、新しい鍵だけで入れることを確かめてから、kiz server の `~/.ssh/authorized_keys` から、なくした鍵の行を消します（kiz が作った Lightsail の kiz server では、最初の鍵は最後が `kiz-dev` の行です）。
    5. PC で `rm ~/.ssh/kiz-restore` を実行します。
  - 年に数回、予備の鍵で入れるかを確かめてください。上の 2. のとおりに予備の秘密鍵を戻し（`<ユーザー>` も上のとおり）、PC で `(trap 'rm -f ~/.ssh/kiz-restore' EXIT INT HUP TERM; ssh -o ConnectTimeout=15 -F none -o IdentityAgent=none -o PreferredAuthentications=publickey -i ~/.ssh/kiz-restore <ユーザー>@<kiz server の IP> true && echo OK)` を実行します。`OK` と出れば入れます（`-F none` と `IdentityAgent=none` が無いと、ふだんの鍵で入れてしまい、予備の鍵が使えなくても気づけません。`trap` は、入れなかったときも、Ctrl-C で止めたときも、ターミナルを閉じたときも、予備の秘密鍵を PC から消します）。

## kiz が作るもの

Zabbix の中で kiz が作るものは、名前が `KIZ` か `kiz-` で始まります。kiz はこれらだけを作り直し、人が手で作った設定には触れません。

## 更新

1. `./kiz update --dry-run` で、`./kiz update` で変わること（kiz の新しい変更と、部品の版）を確かめる。何も変えません。`--notify` を付けると Teams などにも送るので、kiz server の cron で毎日実行すると便利です
2. 検証用の kiz server があれば、先にそこで `./kiz update` を実行して確かめる
3. 本番の kiz server で `./kiz update` を実行する

Wazuh のメジャーバージョンを上げる手順（証明書と設定の引き継ぎ）は、まだ自動化していません。

## 既知の制限（v0.1）

- 本番の Ubuntu 26.04 での起動試験はまだです。
- ダッシュボードの共有（`./kiz share`）は、実際の Cloudflare での確認がまだです。
- 検査（`./kiz scan`）は手動です。定期実行は PC やサーバの cron で設定します（上の「定期実行」）。
- 対象サーバの kiz agent が見つけた秘密の値、時間切れで調べられなかったアプリ、読めなかったファイルは、まだダッシュボードと通知に出ません（次の版）。`./kiz scan` が出すのは、kiz agent が動いていない・探せなかった台だけです。
- 対象サーバの kiz agent は、x86_64 の Ubuntu で確かめました。arm64 の台は、実機ではまだです。
- kiz server 自身の検査（`./kiz scan kiz-server`）は、アプリの中に開けない `.env` という名前のフォルダがあると、止まります。

## 開発

kiz を開発する人向けの説明は [docs/development.md](docs/development.md) にあります。

## ライセンス

kiz は [GNU Affero General Public License v3.0](LICENSE) 以降（AGPL-3.0-or-later）です。

kiz は、下のソフトとデータを**改変せず、配布もせず**に使います。各ソフトは、インストールのときに公式のイメージや公式のリポジトリから取得します（Wazuh の Docker 構成は `vendor/` に取得し、コミットしません）。kiz とのやりとりは API、ネットワーク、コマンドの呼び出しだけで、kiz のコードには含まれません。

| 使っているもの | ライセンス | 取得元 |
|---|---|---|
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
