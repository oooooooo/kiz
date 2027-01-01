# kiz の開発

kiz を開発する人向けの文書です。kiz を使う人向けの説明は [README.md](../README.md) にあります。AI に開発させるときの決まりは [AGENTS.md](../AGENTS.md)、コードレビューの観点は [code-review.md](code-review.md) です。

## 開発のコマンド

開発のコマンドは `./dev` です（`./dev` だけで一覧が出ます）。開発は Linux（WSL2 を含む）だけで行います（決めたことの 44.。macOS は TODO.md の 4.）。kiz を使うためのコマンド（インストール、検査、通知、kiz server の操作）は `./kiz` です。利用者に `./dev` を使わせません。

```bash
brew install betterleaks lefthook shellcheck node pnpm awscli   # 初回だけ（betterleaks と shellcheck は versions.env の版のときだけ使い、違う版なら Docker の固定した版を使う）
./dev hooks                        # 初回だけ：秘密の値を含むコミットとプッシュを止める git のフックを入れる（lefthook.yml）
./dev test                         # 単体テスト（Python と画面の JavaScript。外部ライブラリ不要）、shellcheck、秘密の値と脆弱性の検査
./dev ci [<ブランチ>]              # コミットした状態を一時フォルダにまっさらに複製して ./dev test（GitHub の CI も、PR と main への push ごとにこれを流す）
./dev weekly install               # 初回だけ：./dev weekly を毎週月曜 0:00 に動かす systemd の利用者のタイマー（止めるのは ./dev weekly uninstall）
./dev weekly                       # GitHub の main に前の回から入った変更の fuzz とミューテーション（下の「週に 1 回の fuzz とミューテーション」）
./dev fuzz [--all] [--keep]        # fuzz：kiz-core の外からの入力を読む入口に、壊れた入力を大量に試す（./dev weekly が変わった入口だけに流す）
./dev mutate                                  # origin/main から変えた関数（bash は行）だけを壊し、テストが気づかない所を出す
./dev mutate kiz-core/kiz_core/<ファイル>.py   # ミューテーション：コードを少しずつ壊し、テストが気づかない所を出す
./dev mutate [--slow] scripts/<ファイル>       # シェルのスクリプトのミューテーション
./dev leaks                        # 秘密の値の検査だけ（全コミットを検査）。--staged はコミットする前の変更だけ
./dev vulns                        # kiz 自身の脆弱性の検査だけ（開発用 EC2 か、Docker のあるこの PC で。本番には送らない）
./dev ec2 start | stop | status | ssh | tunnel | update | allow-agent   # 開発用 EC2（最初の start が、yes と打つと作る）
./dev lightsail deploy | allow-ip               # 本番の kiz server（下の「本番の kiz server」）
```

- GitHub の CI（`.github/workflows/ci.yml`）は、PR と main への push ごとに `./dev ci` を流します。検査は `./dev` にだけ書き、CI には書きません。マージの前に、CI が通ったことを確かめます。手元で同じ検査をするのが `./dev ci <ブランチ>` です（終了コードが 0 であることを確かめます）。複製で調べるので、コミットしていない変更や、手元だけにある古い `main` のブランチで通ることはありません。`./dev ci` はブランチのコードを開発者の権限で動かすので、他人の PR はコードを読んでから実行します（TODO.md の 7.）。レビューは、新しい Claude か codex（`codex exec … </dev/null`）に頼みます。
- `./dev test` の Python の単体テストは、テストのクラスごとに別のプロセスにして、CPU の数だけ同時に動かします（`kiz-core/tests/parallel.py`。2026-12-27 に、この PC（CPU 28 個、メモリ 15 GB）で約 5 分半）。通らなかったクラスの出力だけを出します。1 つずつ動かすときは `KIZ_TEST_JOBS=1 ./dev test` です。
  - 前回の時間（`kiz-core/tests/durations.json`）の長いものから流します。記録に無いものは平均の時間として扱います。テストを足したり大きく変えたりしたら、`cd kiz-core && python3 -m tests.parallel --store-durations` で書き直してコミットします（全部が通ったときだけ書きます）。
  - 起動したままのコンテナ（`docker run -d`、`docker compose up`）を使うクラスは、同時に 8 個まで流します（`KIZ_TEST_CONTAINERS` で変える）。どのクラスかは、`parallel.py` がクラスのソース（それが使う同じモジュールの関数やクラス、継いだクラスも）の言葉から見つけるので、印は要りません。シェルのスクリプトの中や、別のモジュールの関数の中で docker を呼ぶ書き方は見つけられません。8 個は流す単位の数で、1 つが 2 つ以上のコンテナを起動することもあります。テストごとにコンテナを起動するクラスは `PARALLEL_EACH_TEST = True` で、テスト 1 件ずつ別のプロセスにします（付け忘れても遅くなるだけ）。
  - 空きメモリが 3 GB（`KIZ_TEST_MEMORY_FLOOR_MB`）を切っている間は、次を始めません（何も動いていないときは 1 つ始める）。メモリを使い切って WSL ごと落ちたため。空きは、PC 全体の空き（MemAvailable）と、自分にかかるメモリの上限（cgroup の `memory.max`）までの残りの、小さいほうです（`kiz-core/tests/machine.py`）。
  - テストが作るコンテナとネットワークには、どの実行が作ったかのラベル（`kiz.test-run`）を付けます（`kiz-core/tests/containers.py`）。途中で止めると（Ctrl+C、`kill`）、その実行のコンテナを消してから終わります。強制終了で消せなかったものは、次の `./dev test` が始めに消します。新しいテストで `docker run -d` を呼ぶときは、`tests/test_step_ca.py` の `docker()` か `containers.labelled()` を通します。
  - テストは、ほかのクラスと同時に動いても壊れないように書きます（決まった名前のファイルやポートを使わず、一時フォルダの中だけを使う）。
- 3 種類のテストを足しています（2026-12-18 に利用者が決めた。道具は開発者のテストだけで使い、`versions.env` の版を uv で取る。kiz server には入れない）。
  - **PBT（性質のテスト）**：`kiz-core/pbt/`。「どんな入力でも、これが成り立つ」を書き、Hypothesis が入力を作って確かめる。`./dev test` が毎回流す（uv が無いと飛ばし、`./dev ci` は止まる）。`./dev ci` では、毎回同じ入力にする（たまたまマージが止まらないように）。
  - **fuzz**：`kiz-core/fuzz/fuzz_<名前>.py` の `one(data)` に、Atheris が壊れた入力を大量に渡す。入口は 10 個（対象サーバの値の入り口、Wazuh の警告の行、kiz agent のファイルの組み直し、ダッシュボードの共有の合図、Alertmanager の知らせ、`config/kiz.toml`、CrowdSec の行の値の確かめ・ホスト名の比べ・`ossec.conf` の区間、`./kiz scan` の CrowdSec の確かめ）。シェルの関数の入口（`fuzz_crowdsec_*.py`）は、関数を bash で動かし（`fuzz/shell.py`）、受け付けたものが決まりを守るかを確かめる。Atheris は Python だけを見るので bash の分岐はたどらず、始めの入力（本物の形）を変えて試す。入口が動かすシェルのスクリプトは `REACHES` に書き、そのスクリプトを変えると `./dev weekly` がその入口を流す。`./dev fuzz` は、この作業用のフォルダの `origin/main`（GitHub の main を最後に取ってきたもの。無ければ `main`、それも無ければ全部の入口）からの変更が届く入口だけを 1 分ずつ流す（入口の import をたどって決める。fuzz の道具自体か Atheris の版が変わったときは全部）。新しい道を通った入力は `kiz-core/fuzz/corpus/<名前>/` に残してコミットする（`./dev fuzz --keep`）。入口を壊した入力は、直したあと `kiz-core/fuzz/crashes/<名前>/` に残し、毎回の `./dev test`（`tests/test_fuzz_corpus.py`）が Atheris なしで流し直す。Atheris の配布物は Linux の x86_64 だけなので、Mac では `./dev fuzz` が動かない。
  - **ミューテーション**：`./dev mutate <ファイル>`。mutmut がファイルを少しずつ壊し、そのファイルを import するテストを流す。この作業用のフォルダの写しで動くので、手元は変わらない（mutmut の結果だけを、手元の `mutants/<モジュール>/` に残す。git には入れない。`KIZ_MUTATE_CACHE` で場所を変えられる）。残した結果があると、mutmut は変わった関数だけを流し直す（mutmut の README の「Between runs, mutmut only re-tests mutants in functions whose source changed」）。テストのファイルか、mutmut・pytest・Python の版、選んだテストが変わると、残した結果は使わず、初めから流す。ファイルを付けない `./dev mutate` は、origin/main からの差分にある `kiz_core/` のファイルと `scripts/` の bash のスクリプトを順に流し、変わった関数（bash は変わった行）の壊し方だけを流して出す。変わった関数の名前を mutmut に渡すので、mutmut が壊す前に流すテストも、その関数を通るものだけになる。流すテストには `kiz-core/pbt/` の PBT も入る（PBT だけが気づく壊し方を、気づかれないと数えないため）。変わった関数の、テストが気づかない壊し方と、どのテストも通らない壊し方を、どう壊したかと一緒に全部出し、1 つでもあれば終了コード 3。確かめられなかったファイルと、mutmut が確かめ終えなかった壊し方があれば 1。`./dev weekly` は、前の回が確かめた main からの差分でこれを流し、手元の `mutants/` の結果を使う。測った時間（2026-12-20、この PC、ほかの計測と同時）：`wazuh_retention.py` は、残した結果が無いと 249 秒、同じファイルをもう一度で 165 秒、関数を 1 つ変えて `./dev mutate` で 74 秒。テストでは、関数の既定の引数（`__defaults__`）を書き換えず、変えたい値を、使う場所に引数で渡す（`dashboard/server.py` の `Source(…, findings_dir=…)`、`wazuh.run(…, send_timeout=…)`）（mutmut の下の関数は、本物の関数を自分の既定の引数で呼ぶ代わりの関数なので、書き換えが効かず、テストが失敗するか、待つ時間が長くなる。`kiz-core/tests/test_mutation_run.py` の `TestsMutmutCanRunTest` が止める）。
  - **シェルのミューテーション**：`./dev mutate scripts/<ファイル>`。universalmutator が、kiz の規則（`kiz-core/mutation/bash.rules`：`==` を `!=` に、`return 1` を `return 0` に、行の頭のコマンドを実行しない、など）で 1 か所ずつ壊した版を作り、壊した版ごとに、そのスクリプトを `setUp` などで使うテストのクラス（偽物を書くだけのものは除く。そのクラスを継いだクラスも）と、そのスクリプトの名前を書いたテストの関数（そのスクリプトを `source` するスクリプトの名前を書いたものも）と、そのスクリプトを `REACHES` に書いた fuzz の入口のテストを流す。コメントだけを変えた版と、`bash -n` が読めない版は流さずに数える。`--slow` は、スクリプトの名前を書いたテストのファイルを丸ごと流す（コンテナを起動するテストを含み、1 つの版に 10 分ほど）。気づかれなかった壊し方を、関数の名前と行の番号と一緒に出す。
- **週に 1 回の fuzz とミューテーション**（決めたことの 89.）：`./dev ci` は fuzz とミューテーションを流さず、`./dev weekly` が、開発の PC で週に 1 回流します。
  - `git fetch origin` で GitHub の main を取り、まっさらな複製で、前の回が確かめた main（`~/.local/state/kiz-dev/weekly-base`。最初の回は 7 日前の main）からの変更が届く fuzz の入口を 1 分ずつと、変えた関数（bash は行）のミューテーションを流します。片方が何かを見つけても、もう片方も流します。
  - 報告は `~/.local/state/kiz-dev/weekly/<日付>-<コミット>.txt` です（調べたコミットと、道具の出力の全部）。入口を壊した入力も、そのフォルダに残します。終了コードは、何も見つからなければ 0、テストが気づかない壊し方だけなら 3、fuzz の入口が壊れたか確かめられなかったものがあれば 1 です。1 のときは、確かめた main を進めず、次の回に同じ週をもう一度確かめます。
  - 何かを見つけたら、GitHub の issue を 1 つ作ります（`gh issue create`、ラベル `weekly-check`。ラベルが無ければ作る）。題は日付・調べた範囲・数、本文は、気づかれない壊し方ごとのファイル・関数・行・どう壊したかと、壊れた fuzz の入口ごとの場所・例外の種類・入力を残した PC の場所です。本文だけで直せるように書き、報告のファイルの場所も書きます。fuzz の入力そのものと例外のメッセージ（入力が入る）は書きません。GitHub の上限（65,536 文字）を超える分は、数と報告の場所だけを書きます。何も見つからなかったときと、確かめを始められなかったとき（fetch の失敗など）は作りません。
  - `gh` が issue を作れないとき（オフライン、ログインしていない）は、確かめた main を進めず（次の回にもう一度確かめて作る）、終了コード 1 で、手で作るコマンドを出します。本文は報告の隣（`<報告>.issue.md`）に残します。
  - 次の Claude Code の会話は、開いている `weekly-check` の issue を確かめ、利用者に聞いてから直します（AGENTS.md）。
  - タイマーは `./dev weekly install` で入れます（作業用のフォルダの主のチェックアウトで。worktree では断ります）。入れたときのシェルの `PATH` で動きます（uv や pnpm の場所を変えたら入れ直す）。次に動く時刻は `systemctl --user list-timers kiz-dev-weekly.timer`、前の回のログは `journalctl --user -u kiz-dev-weekly.service` で見ます。
  - `./dev test`・`./dev ci`・`./dev fuzz`・`./dev mutate`・`./dev weekly` は、1 台の PC で 1 つずつ動きます（別の作業用コピーから始めても同じ）。あとから始めたほうが「waiting」と出して待ちます（同時に動くと、PC が重くなり、テストが時間切れで落ちるため）。
  - ミューテーションは、同時に 8 個まで、低い優先度（`nice`）で流します。空きメモリが 3 GB を切っていると、ファイルごとに始める前に 30 分まで待ち、それでも足りなければ「not checked」と出して失敗にします。
- 画面は `kiz-core/kiz_core/dashboard/static/` の HTML と素の JavaScript です（フレームワークもビルドもなし）。検索の解釈、版の比べ方、URL、ポートのまとめ方は DOM を触らない `search.js` に分けてあり、`node --test kiz-core/tests/js/*.test.cjs` で試します（Node.js 18 以上、npm のパッケージは不要）。
- 秘密の値の検査は Betterleaks です（`.betterleaks.toml`。kiz が対象のアプリを調べるときの `config/betterleaks.toml` とは別のもの）。標準のルールに、Teams / Slack の Webhook URL と `KIZ_*_PASSWORD` などの書き込みを加えています。テストに書く偽の URL は `https://example.invalid/` にします（検査から外してあります）。Zabbix の初期パスワード `zabbix` も、公開されている値なので外しています。
- git のフック（`lefthook.yml`、Lefthook 2.2.2 以上）：コミットの前に、コミットする変更を Betterleaks で調べ、秘密の値が入っていそうな名前のファイル（`.env`、`config/kiz.toml`、`id_rsa` などの秘密鍵、`*.pem`・`*.key`、`.aws/` の中、`.npmrc`・`.netrc`）を止めます。名前で止めるのは、Betterleaks が知らない形の鍵と、大きすぎて調べないファイルも止めるためです（`*.example` と `*.pub` は通します）。プッシュの前には、全部のコミットを調べます。コミットの前とプッシュの前には、Trivy で kiz のファイル（依存、Dockerfile、compose。コミットする内容か、プッシュする最後のコミット）の HIGH・CRITICAL も調べます（`./dev vulns --staged`、`./dev vulns --head`。イメージは `./dev test` が調べます）。Trivy は `versions.env` の版と同じものがあればそれを、なければイメージを使います。Betterleaks を入れていない PC では、`versions.env` の版のイメージ（Docker）で調べます。`./dev test` は、フックが入っていなければそう言います。フックは手元の助けで、守りの本体はマージの前の `./dev ci` です（`git commit --no-verify`、`LEFTHOOK=0`、`lefthook-local.yml` で飛ばせ、cherry-pick、rebase、merge のコミットでは pre-commit が動きません）。あわせて、コミットする変更に自分のメールアドレス（`git config user.email`。GitHub の noreply のアドレスは除く）と、`git config --add kiz.private <言葉>` で足した言葉（会社の名前など）が入っていたら止めます。どちらも git の設定から読むので、リポジトリには書きません。
- `.env`、`config/kiz.toml`、`vendor/` はコミットしません（`.gitignore`）。

## 開発環境

開発の PC はディスクが足りないので、スタックは開発用 EC2 で動かします（`./dev ec2 start`。毎晩 21:00 JST に自動で停止）。

画面は 3 つとも http です。127.0.0.1 だけで待ち受け、外からは SSH のトンネル（暗号化される）で開くためです。Wazuh の画面は、公式の設定（`vendor/`）を `./kiz` が毎回写し、`server.ssl.enabled` だけを `false` にした `compose/wazuh-dashboard.generated.yml` を使います（公式のファイルは変えません。Wazuh の indexer への通信は TLS のまま）。TLS を外すと、悪いサイトがブラウザを手元の画面に向けさせる攻撃（DNS rebinding）を証明書で止められなくなるので、Wazuh の画面の前に Caddy の門番（`wazuh-web-guard`、`compose/wazuh-guard/Caddyfile`）を置き、宛先（`Host`）が localhost・127.0.0.1・::1 でない要求を 421 で断ります（ダッシュボードと同じ決まり）。

Wazuh の 3 つのパスワード（`KIZ_WAZUH_ADMIN_PASSWORD`、`KIZ_WAZUH_KIBANASERVER_PASSWORD`、`KIZ_WAZUH_API_PASSWORD`）は、`scripts/install-wazuh-passwords.sh` が `.env` に作り、indexer の 2 人は indexer のセキュリティの REST API で（admin の証明書、値は標準入力）、API の `wazuh-wui` は manager が起動のたびに環境変数から設定します。公式の `internal_users.yml` を読み込み直す方法（`securityadmin.sh`）は、画面で人が足した利用者を消すので使いません。Wazuh の画面は、公式の `wazuh.yml`（初期のパスワードが書いてある）を使わず、最初の起動のときに自分の volume へ API の設定を書きます。
indexer の admin のパスワードは、どのコンテナの環境変数にも入れません（公式の起動の手順は `sed` の引数と `filebeat.yml` に平文で書くため）。manager には Compose の secret（`/run/secrets`、root だけが読める）で渡し、公式の起動の手順のフック（`/entrypoint-scripts`）に置いた `compose/wazuh-manager/kiz-indexer-password.sh` が、起動のたびに Filebeat と Wazuh の keystore へ標準入力で入れます。`filebeat.yml` は公式の手順が起動のたびに作り直すので、起動のあとから直す方法は使えません。

Linux（WSL2 など）でディスクとメモリが足りるなら、手元で `./kiz install` して開発してもかまいません（`./dev vulns` も、開発用 EC2 が止まっていれば手元の Docker で検査します）。
そのときは、本番の `ssh kiz`（手元の 5490・5491・5492 を使う）とぶつけないよう、手元の kiz の `.env` で画面のポートを開発用 EC2 のトンネルと同じ 15490 番台にし、`./kiz update` で反映します。

```bash
KIZ_DASHBOARD_PORT=15490
KIZ_ZABBIX_WEB_PORT=15491
KIZ_WAZUH_WEB_PORT=15492
```

### 開発用 EC2 で kiz server を動かす

この PC（開発する PC）には `.env` と `.kiz-server` を置きません。`.env` があると、この PC が kiz server と見なされ、`./kiz scan <対象>` を断ります。`.kiz-server` があると、`./kiz scan` が開発用 EC2 ではなく、そこに書いた kiz server につなぎます。

1. **この PC で**、起動し、コードを送り、ログインします。`update` は、コードを送ったあとで開発用 EC2 の `./kiz update` を実行します。まだ kiz server を入れていないときは、`update` はコードを送るだけで止まり、2 の手順を出します。
   - `start` は、SSH の許可をこの PC の今の IP に替えます。
   - 開発用 EC2 がまだ無いときは、`start` が、どのアカウント（`~/.aws` の `AWS_PROFILE`、なければ `default`）とリージョン（東京）に、何を作るかを出し、`yes` と打ったときだけ作ります。アカウントかリージョンが違っていたら、`yes` と打たずに止めます。
   - `update` は `.env`・`config/kiz.toml`・`vendor/` を送りも消しもしません。

   ```bash
   ./dev ec2 start
   ./dev ec2 update
   ./dev ec2 ssh
   ```

2. **開発用 EC2 で**、kiz server を入れます。Teams の URL を聞かれたら、テスト用のフロー（`TEAMS_SEC_URL`）の URL を貼ります。`./kiz install` の最後（8/8）に出る `./kiz agent-key --print wazuh kiz-server | sudo env WAZUH_VERSION=… bash scripts/wazuh-agent-setup.sh` の行も実行し、開発用 EC2 自身に Wazuh エージェント（`kiz-server`）を入れます。

   ```bash
   cd ~/kiz && ./kiz install
   ./kiz notify set-teams-url    # install で Teams の URL を飛ばしたとき
   ```

3. **この PC で**、画面を開きます（<http://localhost:15490>）。`./kiz install` の最後に出る `ssh -L … ubuntu@172.31.…` の行は VPC の中の住所なので、この PC からはつながりません。

   ```bash
   ./dev ec2 tunnel
   ```

4. 対象サーバをつなぎます（例：`app01`）。1・2 を飛ばして 3 から始めても、app01 が開発用 EC2 に届かなければ、`./kiz scan app01` が 1・2 のコマンドを手順に入れて出します。
   1. **app01 で**、インターネットに出るときの IP を調べます。開発用 EC2 には、接続がこの IP から届きます。

      ```bash
      curl -s https://checkip.amazonaws.com
      ```

   2. **この PC で**、その IP（/32）だけに、Wazuh の 1514/tcp と Zabbix の 10051/tcp を開けます。`./kiz` は AWS に書かないので、開発者が `./dev` で開けます。

      ```bash
      ./dev ec2 allow-agent <1 で出た IP> app01
      ```

   3. **この PC で** `./kiz scan app01` を実行します。足りないエージェントを入れる行が出ます。
   4. **app01 で**、出た行を 1 行ずつ実行します。どちらの行も、sudo のパスワードのあとで鍵を聞いて止まります。止まってから、**この PC で** Wazuh の行（`Wazuh key:`）には `./kiz agent-key --copy wazuh app01`、Zabbix の行（`Agent key:`）には `./kiz agent-key --copy` を実行し、app01 に貼り付けます（先に鍵をコピーすると、行をコピーしたときに鍵がクリップボードから消えます）。鍵は 180 秒でクリップボードから消えます。
   5. **この PC で** `./kiz scan` を実行し、app01 の行に問題が出ていないことを確かめます。Zabbix が最初のデータを受け取るまで、1〜2 分かかります。

5. コードを変えたら、**この PC で** `./dev ec2 update` を実行します。このコマンドは、コードを開発用 EC2 に送り、開発用 EC2 で `./kiz update` を実行します。
6. 終わったら、**この PC で** `./dev ec2 stop` を実行します（止めている間はディスクだけが課金されます）。毎晩 21:00 JST にも自動で止まります。

開発用 EC2 の IP は変わりません。`./dev ec2 start` が、開発用 EC2 に固定の IP（Elastic IP、タグ `Name=kiz-dev`）を 1 つ付けるからです。固定の IP は、止めている間も 1 時間 0.005 USD かかります。対象の IP が変わったときは、4 の 1・2 からやり直します（`allow-agent` は、その対象の前の IP の許可を外します）。

固定の IP をやめるときは、開発用 EC2 を止めてから、AWS のコンソールか `aws ec2 release-address` で、タグ `Name=kiz-dev` の Elastic IP を解放します（`./dev` には、解放するコマンドはありません）。

`./dev ec2` が使うのは、kiz が作ったもの（タグ `Name=kiz-dev` と `managed-by=kiz` があり、インスタンスとセキュリティグループはデフォルトの VPC にある）だけです。同じアカウントで誰かが `kiz-dev` という名前のインスタンスを作っても、`./dev ec2` はそのインスタンスに固定の IP を付けず、SSH も開けません（そのインスタンスの ID を警告で出します）。kiz のタグを持つものが 2 つ以上あるときや、固定の IP がほかのインスタンスに付いているときは、`./dev ec2` は何も変えずに止まり、調べるコマンドを出します。AWS の利用者には `ec2:DescribeVpcs` の権限も要ります。

まっさらにやり直すときは、**開発用 EC2 で** `./kiz uninstall` を実行し、最後に出る行で、各対象と開発用 EC2 自身のエージェントを消し、`rm -f ~/kiz/.env ~/kiz/config/kiz.toml` で `.env` を消します。そのあと 2 からやり直します。

### 開発用 EC2 の決まり

- 開発用 EC2 のダッシュボードは `./dev ec2 tunnel` で開きます（<http://localhost:15490>。本番の `ssh kiz` が使う 5490 とぶつけないため）。開発用 EC2 は認証なしで、トンネル経由でだけ見ます（ダッシュボードの共有は使いません）。
- `./kiz scan` は、`.kiz-server`（または環境変数 `KIZ_SERVER`）がなく、開発用 EC2 が動いていれば、開発用 EC2 につなぎます。結果は、`.kiz-server` → 開発用 EC2 → この PC の順に、見つかった送り先へ送ります。対象で実行する 1 行の Wazuh の manager の住所も、同じ順で決めます。
- 対象のエージェントを開発用 EC2 につなぐときは、セキュリティグループに「対象の外向きの IP（/32）から 1514/tcp（Wazuh）と 10051/tcp（Zabbix）」だけを `./dev ec2 allow-agent <IP> <名前>` で足します（`./kiz` は AWS に書かないので、足しません）。
- 対象のエージェントは、入れたときの住所を使い続けます。開発用 EC2 の固定の IP を付ける前（2026-11-15 より前）に入れたエージェントは、古い住所に送っています。この PC で `./kiz scan <対象>` を実行し、出た 1 行を対象でもう一度実行すると、どちらのエージェントも今の住所に向け直します。どちらの行も鍵を毎回聞くので、行が鍵を聞いて止まってから、この PC で `./kiz agent-key --copy wazuh <対象>`（Wazuh）か `./kiz agent-key --copy`（Zabbix）を実行して貼り付けます。Zabbix が台を「届いていない」と見なすまでは、Zabbix の行が出ないことがあります。そのときは、少し待ってから `./kiz scan <対象>` をもう一度実行します。
- 実機での確認は開発用 EC2（Zabbix 8.0.0、Wazuh 4.14.10）で行っています。本番の Ubuntu 26.04 での起動試験はまだです。

## 本番の kiz server（Lightsail）

本番の kiz server は、`infra/` の CDK（TypeScript）で Lightsail に作ります。`./kiz` は AWS に書き込みません。決めたことは [decisions.md](decisions.md)、理由は [decision-reasons.md](decision-reasons.md) の 44〜57 です。

```bash
./dev lightsail deploy [--size 8|16|32] [--snapshots on|off]   # 作る（標準は 8 GB・月 44 USD、スナップショットあり）
./dev lightsail allow-ip list                     # SSH を許す IP と、エージェントを受ける対象サーバ
./dev lightsail allow-ip add|remove ssh|agent <ip|me>
```

- 使う AWS のプロファイルは `AWS_PROFILE`、リージョンは `KIZ_PROD_REGION`（標準は ap-northeast-1）です。はじめて作るときは、この PC の公開の IP からだけ SSH を許し、`~/.ssh/id_ed25519.pub`（`KIZ_PUBLIC_KEY_FILE`）と予備の鍵 `~/.ssh/kiz-backup.pub`（`KIZ_BACKUP_KEY_FILE`）を足します。予備の鍵は、はじめに PC で作り、秘密鍵を PC の外に移します（下の「予備の鍵」）。終わると、`~/.ssh/config` に書く内容が出ます。
- どの操作も、アカウント、リージョン、料金と `cdk diff` を見せ、`yes` と入力したときだけ反映します。インスタンスを作り直す変更と、スタックから外す変更は断ります（データが消えるため）。大きさと鍵は作るときだけ決まります。
- `cdk bootstrap` は要りません（`LegacyStackSynthesizer`。テンプレートが小さく、アセットが無いので、CLI が開発者の認証でそのまま送る。`BootstraplessSynthesizer` は bootstrap のロールを使うので使えない）。アカウントに S3 のバケットや管理者のロールを残しません。
- インスタンスと固定 IP は、スタックを消しても残ります（Retain）。スタックには削除の保護を付けています。自動のスナップショット（毎日 03:00 JST、直近の 7 日分を残す）は標準で撮り、`--snapshots off` で止められます。料金は保存した分に 1 GB あたり月 0.05 USD です。
- 許す IP の一覧は、PC のファイルではなく、CloudFormation のスタックのパラメータにあります。別の PC から `deploy` しても、許可は消えません。
- SSH でログインできるのは、許した IP から、開発者の鍵と予備の鍵でだけです（このスタックが作ったインスタンスの場合。決めたことの 48 より前に作ったものには、起動スクリプトが効いていないので、`./dev lightsail` は作り直すよう断ります）。Lightsail の画面のブラウザの SSH、Lightsail の標準の鍵、パスワード、root では入れません（決めたことの 47、48）。PC の IP が変わったら、AWS の認証のある PC で `./dev lightsail allow-ip add ssh me` を実行します。開発者の鍵をなくしたら、[guide.md](guide.md) の「秘密の値の扱い」の手順で、予備の秘密鍵で入り、新しい鍵に替えます（新しい PC なら、先に AWS の認証のある PC で、その PC の IP を `./dev lightsail allow-ip add ssh <IP>` で許します）。予備の秘密鍵は、使ったら PC の外に戻します（`~/.ssh/kiz-backup` か、guide.md の手順で戻した `~/.ssh/kiz-restore` が PC に残っていると、`./dev lightsail deploy` は新しく作るのを断ります）。両方の鍵をなくしたときに入り直す方法は、まだありません（TODO.md の 4.）。Lightsail の画面でスナップショットから作ったインスタンスは、このスタックの外にでき、固定 IP、ファイアウォール（Lightsail の標準は 22 番を誰にでも開ける）、`./dev lightsail allow-ip` が効きません。
- ダッシュボードを見る人（guide.md の「ダッシュボードを SSH で見せる」）の IP も、`./dev lightsail allow-ip add ssh <見る人の IP>` で足します。見る人の鍵は `kiz-view` にだけ置きます（決めたことの 48）。
- CDK、Node.js（`infra/.node-version`）、pnpm（`packageManager`）の版は固定しています。pnpm は、出てから 14 日たっていない版を入れません（`infra/pnpm-workspace.yaml`）。

### 予備の鍵

予備の鍵の作り方、置き場所（パスフレーズ付きで Bitwarden などに置き、Notion や Evernote には置かない）、使い方は、利用者と同じです（guide.md の「[秘密の値の扱い](guide.md#秘密の値の扱い)」）。`./dev lightsail deploy` は、作るときに `~/.ssh/kiz-backup.pub` を `authorized_keys` に入れるので、guide.md の「足す」手順は要りません。秘密鍵 `~/.ssh/kiz-backup` が PC に残っていると、作るのを断ります。

Mac で Docker を動かすときのコンテナ実行環境（商用でも無料のもの。開発者の `./dev` を macOS に対応するとき〈TODO.md の 4.〉のためのメモ）：

| 環境 | おすすめ | ライセンス | メモ |
| --- | --- | --- | --- |
| Mac | **Colima** ＋ Homebrew の docker と docker-compose | MIT / Apache 2.0（無料） | 中身は本番と同じ Docker Engine なので、挙動の差が出にくい |
| Mac、画面が欲しい場合 | Rancher Desktop（dockerd モード） | Apache 2.0（無料） | |

使うイメージはすべて arm64 版があるので、Apple Silicon でも動きます。

```bash
brew install colima docker docker-compose
mkdir -p ~/.docker/cli-plugins
ln -sfn "$(brew --prefix)/opt/docker-compose/bin/docker-compose" ~/.docker/cli-plugins/docker-compose
colima start --cpu 4 --memory 8 --disk 60 --vm-type vz
docker compose version    # v2.24.4 以上であること
```

## 部品の版を上げる

部品の版は `versions.env` に固定しています。利用者は `./kiz update` で、kiz の新しい版と一緒に受け取ります。

1. `./dev outdated` で、`versions.env` のすべての版（開発の道具の zizmor・Bandit・git filter-repo も）より新しい安定版を確かめる。確かめられなかった部品と、どこからも確かめていない `versions.env` の行は、名前を出して終了コード 1 で終わる（kiz server の `./kiz update --dry-run` も、開発の道具を除いて同じものを出す）
2. `versions.env` の版を変え、開発用 EC2 で `./kiz update` を実行して確かめる。kiz server の部品のイメージ（`*_IMAGE`）は、タグと digest を 1 行に書く（`<名前>:<タグ>@sha256:<multi-arch の index の digest>`。digest は `docker buildx imagetools inspect <名前>:<タグ>` の `Digest:`）。Zabbix と Wazuh のイメージのタグは、`ZABBIX_VERSION`（`ubuntu-` を付ける）と `WAZUH_VERSION` に合わせる。合わないと `./kiz` は何も起動しない
   - `WAZUH_VERSION` を上げたら、ダッシュボードの「侵入の疑い」と「Wazuh のアラートの一部を送れていないか、残せていない」のカードにある Wazuh の画面の URL（`runbook.wazuh_events`）を、ログインしていないブラウザの新しいタブで開く。ログインのあとに、その時刻の範囲（`_g`）と、そのレベル（`_q` の `rule.level`）で絞った、台の名前・レベル・内容・送り元の IP の一覧が出ることを確かめる。Wazuh 4.14 の Threat Hunting の画面は、新しいタブで開くと、URL の時刻だけを残し、検索の文（`_a`）とフィルタ（`_g` の `filters`）を空にしたので、Discover（`/app/data-explorer/discover`）を使っている。開かなければ、その版の wazuh/wazuh-dashboard（OpenSearch Dashboards のフォーク）の `src/plugins/data_explorer` と `src/plugins/discover` を読んで直す
3. コミットして公開する

## 中身

### 通知の 2 つの経路

| 経路 | 使われる場面 | 仕組み |
| --- | --- | --- |
| 通常 | Zabbix のトリガー（しきい値、取り込んだ検知結果） | Zabbix の Webhook メディアタイプ（`KIZ: <通知先名>`）。再通知、復旧の通知、確認済みの記録は Zabbix が行う |
| 予備（直接） | 生存通知、自己チェックの失敗、緊急の侵入検知 | kiz-core から直接送る。Zabbix が止まっていても届く |

秘密の値（URL や鍵）は、Zabbix ではシークレットマクロ（`{$KIZ_<通知先>_<項目>}`）に保存し、通知の設定画面には表示されません。

### 新しい通知先の種類を作る

`kiz-core/kiz_core/notify/` に `Channel` のサブクラスを 1 つ書き、`notify/__init__.py` に登録します。
1 つのクラスに「直接送る処理（Python）」と「Zabbix 用のスクリプト（JavaScript）」の両方を書くので、2 つの経路で内容がずれません。
SMS（Twilio など）、Opsgenie、メールなどはこの方法で追加できます。

### kiz が Zabbix に作るもの

Zabbix の中で kiz が管理するものは、すべて `KIZ:` と空白 1 つで始まる名前か、`Managed by kiz` の印か、`kiz-notify` ユーザー、`KIZ notify` と `KIZ/Linux` のグループです。
`bootstrap` はこれらだけを作り直し、人が手で作った設定には触れません。

### 秘密の値をコンテナに渡す方法

`.env` は丸ごとコンテナに渡しません。各コンテナが受け取るのは、必要な値だけです。

- **kiz-core（常駐）：** `config/kiz.toml` で `${VAR}` として参照している通知先の値だけを受け取ります。`./kiz` を実行するたびに、`compose/notify.generated.yml` を自動で作り直します。
- **kiz-bootstrap（設定の投入時だけ動く一時コンテナ）：** Zabbix の管理者パスワードを受け取るのは、このコンテナだけです。処理が終わると、すぐに削除されます。
- **DB のパスワード：** Zabbix と PostgreSQL のコンテナだけが受け取ります。
- `.env` はシェルのスクリプトとしては読み込まず、Docker Compose の `--env-file` でデータとして読み込みます。スクリプトが `.env` を書き換えるときは `scripts/lib/env.sh` の `env_set` を使います。

### kiz-core のイメージ（distroless）

kiz-core のイメージにはシェルがありません（`kiz-core/Dockerfile`）。`./kiz exec kiz-core sh` や `--entrypoint rm` は使えないので、中を調べるときは Python を使います。

```shell
./kiz exec kiz-core python -c 'import os; print(os.listdir("/var/lib/kiz"))'
```

- 標準ライブラリのモジュールを新しく使うときは、組み立てで `kiz_core.image_check` が通ることを確かめます（`./kiz update`）。共有ライブラリが要る拡張モジュール（`sqlite3`、`ctypes`、`readline` など）は入っていません。要るときは、`Dockerfile` の `packages` にその Debian のパッケージを足します。
- 土台（`versions.env` の `DISTROLESS_IMAGE`）には版の名前のタグが無いので、digest で固定しています。新しくするときは、2 週間以上前に出た digest を選びます。

### ダッシュボードが読むもの

データは Zabbix の API と、`./kiz scan` の結果（kiz server の `/var/lib/kiz/findings/`）から読み取ります。ダッシュボードは読み取り専用の API トークン（`./kiz install` と `./kiz update` が作成）だけを使い、Admin のパスワードは持ちません。

### Wazuh のアラートの流れ

```text
Wazuh（alerts.json）→ wazuh-forward（読み取り専用）→ Zabbix「KIZ Wazuh alerts」→ ダッシュボード
```

- `wazuh-forward` コンテナは、Wazuh のログを読み取り専用で見るだけです。ポートも Docker の操作権限も持ちません。Zabbix は、このコンテナからの値だけを受け付けます。
- 設定の検査（Wazuh の SCA。CIS ベンチマークの不合格など）は、侵入の跡ではないので送りません（`wazuh.NOT_INTRUSION`）。エージェントの `df` によるディスクの満杯（ルールの仲間 `low_diskspace`）は、kiz server 自身のエージェント（`kiz-server`）のものだけを送りません。kiz server のディスクは Linux のテンプレートがディスクごとに見ていますが、Wazuh のエージェントだけを入れた対象サーバには、ほかにディスクを見るものがないためです。
- 初めて起動したときは、それまでのアラートは送りません。

### kiz server 自身の監視

- CPU、メモリ、ディスク、ネットワークは `zabbix-agent` コンテナが集めます。`zabbix-agent` コンテナは、ホストのプロセス一覧とファイルシステム（読み取り専用）を見られます。Docker の操作権限（docker.sock）は渡していません。
- 部品の停止は、Zabbix サーバ、PostgreSQL、Zabbix の画面、Wazuh（manager、API、indexer、dashboard、filebeat）、kiz-core、ダッシュボード、Wazuh のアラートの転送を見ます（`zabbix/selfmon.py`）。
- Zabbix 自体の停止は、kiz-core が 5 分ごとに Zabbix を確認し、2 回続けて失敗したら Zabbix を通らずに直接通知します。
- Wazuh の manager はコンテナの中しか見えないため、ホストへの SSH ログイン、sudo、`/etc` や `.env` の書き換えは、ホストに入れる Wazuh エージェント（`kiz-server`）で見ます。
- kiz server の見ないディスク（`zabbix/selfmon.py` の `HOST_MACROS`）：`/hostfs` の外と、満杯のまま増えない読み取り専用のディスク（WSL2 のカーネルのヘッダとツール、WSLg、ドライバ）。決まりを変えると、次のディスクの発見（1 時間ごと）で反映されます。active 型のエージェントには、Zabbix の「今すぐ実行」が使えません。
- Rust 版の coreutils（uutils。Ubuntu 25.10 以降の標準）のサーバでは、Wazuh の rootcheck の「改ざんされたコマンド」の検査を止めます。ls や cat などがすべて 1 つのプログラムで、検査の目印の文字列を含むため、誤検知になるからです。ほかのサーバではそのままです。

## 貢献

貢献（プルリクエスト）は AGPL-3.0-or-later で受け付けます。CLA はありません。著作権は書いた人に残ります。新しいソフトやデータを使うときは、[licenses.md](licenses.md) の表に足します。
