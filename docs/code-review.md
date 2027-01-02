# コードレビュー

kiz のコードを変えて「できた」と報告する前と、コードレビューをするときに読む。
AGENTS.md の「ルール（守ること）」を前提にする。

- 見落としの種類が新しく見つかったら、この文書の「レビューの観点」に足す（探し方の `grep` も）。
- 括弧の中の `grep` は、怪しい箇所を探すためのもの。当たった行に正しいコードも混じる。**0 件でも、安全の証明にはならない。**
- `grep -r` で `__pycache__` の `.pyc` も当たるときは、`--include='*.py'` などで絞る。

## 「できた」と報告する前に（インストール、更新、安全に関わる変更）

単体テストが通っても、書いた本人の思い込みはテストにも入る。報告の前に次を確かめる。

- **失敗したとき：** コマンドの 1 つ 1 つが失敗したとき、Ctrl+C で止めたときに、秘密の情報の入った一時ファイル、書きかけのファイル、root が持つフォルダが残らないか。
- **中途半端な状態：** 前提の 1 つ 1 つが「ない」「古い」「入れ元が違う（OS のパッケージか、配布元のパッケージか）」「あるが動いていない」「権限がない」のときに、正しく案内するか。
- **あとの手順が必要とするもの：** 道具、プラグイン、版、権限、カーネルの設定を、前提の確認（`scripts/preflight.sh`）がすべて調べているか。
- **環境の違い：** Docker Compose の変数の展開（`${V?}` と `${V:?}`）、Docker が作るフォルダの持ち主、WSL2、`/` のマウントの共有の設定、uid が 1000 でない利用者。
- **外して直すとき：** 何かを外して直すときは、条件つきで残せないかを先に探す。失うものがあれば、利用者に伝える。
- **同じ処理をする既存のコード：** 既存のコードを探し、そこにある守り（`trap` での後始末など）を写す。
- **コマンドの引数：** 引数なし、正しい値、設定していない値、知らない値を試す。
- **実機で通す：** 変えた利用者のコマンド（`./kiz install`、`./kiz update` など）を、はじめて・再実行・途中で失敗したあとの再実行で、最後まで通す。画面と通知まで確かめる。
- **Fake で確かめられないことを分ける：** テストの `FakeZabbix` や `FakeAPI` は、件数の上限、時間の経過、本物の API の細かい動きを再現しない。そこに頼る変更は、本物の Zabbix で確かめる。例：`FakeZabbix` は何でも受け付けたが、本物の Zabbix 8.0 は active 型のエージェントの発見の「今すぐ実行」（`task.create`）を断った。
- **公式の起動の手順が、起動のたびに作り直すファイルがある。** 例：Wazuh の manager は `filebeat.yml` を毎回イメージから写す（`PERMANENT_DATA_EXCP`）。起動のあとに直しても、再起動で元に戻る。直すなら起動の手順の中（フック）で直し、再起動のあとも確かめる（2026-11-11）。
- **スタブは、本物の返事を見てから書く。** 例：OpenSearch のセキュリティの API は、利用者の `hash` を空の文字で返す。hash を比べる実装は、hash を返すスタブでは通ったが、本物では何もしなかった（2026-11-11）。
- **下の「レビューの観点」で、変えたファイルを見直す。** 探し方の `grep` も実行する。
- **別の目でレビューする：** codex にレビューしてもらう（`codex exec … </dev/null`）。この文書を読ませる。
- **セキュリティのレビューを、PR を作る前にする：** 対象サーバで root で動くスクリプト、ポートを開ける部品、証明書や合図、利用者がコピーするコマンドを変えたときは、codex（`codex exec -s read-only …`）と、この会話を見ていない Claude の 2 つに、下の「セキュリティのレビューの頼み方」で頼む。2026-12-14、マージしたあとにこの 2 つが 8 件を見つけた。それまでのレビューは「テストの抜け」と「不具合」を聞いていて、「誰が何をできるか」を聞いていなかった。

## レビューの観点（よくある見落とし）

2026-11 の codex のレビューで見つかり、Claude が見落とした種類。

### シェル

- **値をコマンドの文字列に埋め込むときは、必ず引用する。** ssh や sudo で別のマシンで動くコマンド、`bash -c`、画面に出す「コピーして実行するコマンド」が対象。シェルは `printf '%q'`、Python は `shlex.quote()`。ほかのマシンのシェルが読むもの（ssh のコマンドと、そこで実行するよう画面に出すコマンド）は `kiz_remote_quote`（`scripts/lib/remote-quote.sh`）：`printf '%q'` の `$'…'` は dash が読めない。空白、`;`、`'`、タブを含む値で、dash でも試す。（`grep -nE 'ssh .*"[^"]*\$|bash -c|sudo env|"cd \$' kiz scripts/*.sh`、`grep -rn --include='*.py' '"cmd": f"' kiz-core/kiz_core`）
- **引用しても、値がオプションとして読まれることがある。** `-` で始まる値（例：`-oProxyCommand=…`）は、`ssh` などに引数の前に `--` を置くか、`-` で始まる値を断る。
- **`a && b || true` の `|| true` は、前の全体にかかる。** `(a && b) || true` でも直らない。失敗を許す処理だけを `a && (b || true)` のように囲む。Dockerfile の `RUN` も同じ。（`grep -n '|| true' -r kiz scripts kiz-core/Dockerfile`）
- **コマンドの置き換え `$(cmd)` は、cmd の失敗を隠すことがある。** `echo "X=$(cmd)"`、`local x="$(cmd)"`、引数の中の `$(cmd)`、プロセス置換 `< <(cmd)` が対象。値をいったん変数に取り、終了の状態と空でないことを確かめてから使う。（`grep -nE '< <\(|local .*\$\(|if .*\$\(' kiz scripts/*.sh scripts/lib/*.sh`）
- **`set -o pipefail` のもとでは、何も見つけなかった `grep` が、パイプ全体を失敗にする。** `x="$(… | grep … | …)"` が失敗すると、`set -e` でスクリプトが何も言わずに終わる。「見つからない」（終了の状態 1）は許し、`grep` 自体のエラー（2）は許さない。その「何もない」場合（はじめてのインストールなど）をテストする。
- **ファイルに追記する前に、末尾が改行で終わっていることを保証する。** 改行がないと、前の行の値（パスワードなど）につながる。
- **秘密の情報のファイルを書き換えるときは、一時ファイルに書いてから `mv` で置き換える。一時ファイルは `trap … EXIT` で必ず消す。** `.env` は共通の `env_set`（`scripts/lib/env.sh`）だけで変える。（`grep -nE 'mktemp|trap|mv ' scripts/lib/*.sh scripts/install*.sh scripts/notify-set-teams-url.sh scripts/share.sh`）
- **`stty -echo` のあとは、`trap` で端末の設定を必ず戻す。** Ctrl+D（EOF）や `set -e` での終了も含む。
- **ほかのコマンドの出力を読むときは、ありうる形をすべてテストに入れる。** 例：`docker ps` は、続いたポートを `0.0.0.0:1514-1515->1514-1515/tcp` と範囲で出す。`ss` は `[::]:8080`、`*:8080`、`127.0.0.53%lo:53` とも出す。
- **ファイルの名前は、UTF-8 とは限らない。** UTF-8 のロケールの bash の `read` は、壊れた文字の直後の改行や NUL を飲み込み、2 つの名前を 1 つにつなげる。名前の一覧は NUL で区切り、`LC_ALL=C read -r -d ''` で読む。JSON や画面に出す名前だけを、UTF-8 に置き換える（読むときは元のバイトを使う）。
- **PC 側のスクリプトは、macOS の Bash 3.2 でも動くか。** `set -u` で空の配列を `"${a[@]}"` と展開すると止まる。
- **`docker` が手元の Docker とは限らない。** `DOCKER_HOST` や Docker の context が別のマシン（本番など）を指していると、build と検査がそこで動き、コードがそこへ送られる。bind mount の `$PWD` も、そのマシンのフォルダを読む。コードを扱う開発用のコマンドは、Docker と同じ順（`DOCKER_CONTEXT`、`DOCKER_HOST`、今の context）で接続先を求め、`unix://` かを確かめる（2026-11-11 の codex のレビュー）。（`grep -nE 'docker|self-scan' dev`）
- **`docker build` は、buildx の無い Docker（Ubuntu の `docker.io`）では古いビルダーで動き、Dockerfile のヒアドキュメント（`RUN … <<'SH'`）を実行せずに進む。** kiz-core のイメージは python の無いものになり、Dockerfile の `image_check` で止まる。Compose は buildx が無くても BuildKit で作るので、イメージは Compose で作る（2026-11-27、開発用 EC2 の `./kiz self-scan`）。替え玉の docker では分からないので、buildx の無い Docker で実際に作る。（`grep -rnE 'docker build|buildx' kiz dev scripts/*.sh`）
- **消すコマンドの範囲を確かめる。** `docker image prune` などはホスト全体が対象で、kiz 以外のものも消す。

### 状態と再実行

- **「できた」の判定は、目印のファイル 1 つではなく、全部そろったか（空でないか）で行う。** 途中で止まった状態から、再実行で直るかを試す。
- **取得・生成は一時の場所で完成させてから、本来の場所に置く。** 対象は git clone、キャッシュ、鍵、証明書。途中で止まっても、中途半端なものを本物と見なさないため。
- **「消してから作る」更新は、作る途中の失敗で空になる。** 作ってから古いものを消すか、照合して更新する。外で先に変わるもの（API のトークンの作り直しなど）は、手元の保存が失敗したときの状態も考える。（`grep -rn --include='*.py' '\.delete' kiz-core/kiz_core`）
- **設定の確認（`check-config`）は、使うときと同じ厳しさで行う。** 確認を通った設定で、起動が失敗しないこと（時間帯、時刻、URL の形）。
- **検査結果を置き換えるときは、今回調べた範囲だけを置き換える。** 一部のアプリやリージョンだけを調べたときに、調べていないものの結果を消さない。（`grep -nE 'with_history|_notify_new|findings.save' kiz-core/kiz_core/__main__.py`）
- **同じ対象への処理が同時に 2 つ動いても壊れないか。** 決まった名前の一時ファイル、読んでから書くまでの間の取りこぼし、スレッドで共有する変数（ダッシュボードの HTTP サーバは複数のスレッドで動く）。`mv` での置き換えだけでは、この競合を防げない。（`grep -nE 'with_suffix|scanned_info|GENERATED|env_set\(' kiz-core/kiz_core/findings/__init__.py kiz-core/kiz_core/zabbix/dashuser.py kiz-core/kiz_core/dashboard/collect.py kiz scripts/lib/env.sh`）

### 守りと持ち主の印（2026-11-15 の Claude のレビュー）

- **守りは、確かめる値が無いときに止まる側に倒す。** 例：対象で実行する行は、ホスト名が空のときに確かめずに通り、PC でも動いた。値が無い・`localhost` のような誰にでも当てはまる値は「確かめられない」として止め、どうすれば値が入るかを出す。（`grep -nE '\[\[ -n "\$[a-z_]+" \]\] \|\| exit 0' scripts/*.sh`）
- **kiz のものかどうかは、kiz だけが書く印で決める。** 公式の入れ方も書く値（Wazuh の `agent_name`）や、人も使えるもの（kiz のホストグループ）だけで決めると、利用者のものを書き換える・消す。（`grep -nE 'agent_name|LINUX_HOSTGROUP' scripts/agent-remove.sh kiz-core/kiz_core/zabbix/bootstrap.py`）
- **前に置いた秘密の値があることを理由に、聞き直すのをやめない。** 例：対象に古い鍵のファイルがあると、行は鍵を聞かず、新しい kiz server に登録されないまま「動いている」と出した。
- **テストの Fake は、本物と同じく、頼んだ項目だけを返す（`output`、`filter`、`select*`）。** 何でも返す Fake では、頼み忘れた項目のせいで本物の画面が空になる不具合が、テストを通る。

### 外から届くデータ

- **消す処理は、リンクと差し替えでよそを消さないか。** 調べてから消すまでの間に、フォルダをリンクに差し替えられると、今日のファイルなど別のものを消す。フォルダは `O_NOFOLLOW` で開き、開いたフォルダを通して消す（`os.unlink(name, dir_fd=…)`）。名前は、その道具が付ける形（連番の付いた形も）だけを消す（2026-11-11 の codex のレビュー）。（`grep -rnE --include='*.py' 'unlink|rmtree|rmdir' kiz-core/kiz_core`）

- **外から届く tar や JSON が指すパスは、作業フォルダの外を読み書きしないか。展開する量に上限があるか。** 理由：検査する対象サーバが乗っ取られているかもしれず、ファイル名やリンクを信用できない。（`grep -nE 'tar -xf|extractall|entry.get\("file"' kiz scripts/scan-host.sh kiz-core/kiz_core/__main__.py kiz-core/kiz_core/findings/docker.py`）
- **対象から届いたものを読む部品（Trivy など）と、kiz-core が、書き込める volume を共有しないか。** 細工したロックファイルで検査の部品を乗っ取られると、kiz-core が書き込む・消す場所にリンクを置かれる。kiz-core が書くものは検査の部品に読み取り専用で渡し、検査の結果は別の volume にして kiz-core は読むだけにする。読むときも、フォルダごとに `O_NOFOLLOW` で開く（2026-11-27 の codex のレビュー、`kiz-agent-scan`）。（`grep -nE 'kiz-agent-scan-(in|out)' compose.yaml`、`grep -nE 'O_NOFOLLOW|dir_fd' kiz-core/kiz_core/agent_apps.py`）
- **取得する件数・ページ数・送り直しを待つ数の上限を超えても、黙って取りこぼさないか。** 欠けた範囲が分かるようにする。上限より少ないテストだけでは分からない。（`grep -nE 'page_size|limit|20000|5000' scripts/update-dry-run.sh kiz-core/kiz_core/dashboard/collect.py kiz-core/kiz_core/wazuh.py`）

### 「分からない」と「問題なし」を混ぜない

- **HTTP 200 でも、一部が失敗していることがある。** OpenSearch の ISM（`add`、`change_policy`）は、200 のまま `failures` と `failed_indices` を返す。応答の中身まで確かめ、想定した失敗（すでに別の方針がある）だけを許す。途中で止まった変更は、次の実行が仕上げる（設定が同じでも、毎回照らし合わせる）（2026-11-11 の codex のレビュー）。（`grep -nE 'need |no_failures' scripts/update-wazuh-retention.sh`）

- **取得、検査、接続の失敗を、「問題なし」や「空」として保存・表示しない。** 前の結果を残し、「確かめられなかった」と出す。画面でも、取得に失敗したときに古い「対応が必要なことはありません」を残さない。（`grep -nE 'except|return \[\]|return \{\}|continue|pass' kiz-core/kiz_core/findings/*.py`、`grep -nE 'catch|\.catch|setInterval' kiz-core/kiz_core/dashboard/static/*.html kiz-core/kiz_core/dashboard/static/*.js`）
- **検出結果を除外するときは、代わりの検査が同じ問題を確実に拾うか確かめる。** 例：カーネルの脆弱性を除外し、代わりに「新しいカーネルが入っている」ときの再起動待ちだけを見ると、まだ直していないカーネルが出なくなる。（`grep -nE 'continue|KERNEL|NOT_INTRUSION' kiz-core/kiz_core/findings/build.py kiz-core/kiz_core/wazuh.py`）
- **通知は、届いた通知先だけを「通知済み」にする。** 送る前に状態を進めない。送れなかった通知、一部の通知先だけに届いた通知、再起動の前に送れなかった通知が、あとで送られること。（`grep -nE 'dispatch|findings.save|_save\(|pending =|alerted =' kiz-core/kiz_core/__main__.py kiz-core/kiz_core/wazuh.py kiz-core/kiz_core/serve.py`）

### 時間の経過

- **期限の残りの日数と重要度は、日付が変わったら更新する。** 検査したときの値を保存して、そのまま出さない。古い検査結果を、今の結果として出さない。（`grep -nE 'level_for|"days"|collected' kiz-core/kiz_core/findings/eol.py kiz-core/kiz_core/findings/build.py kiz-core/kiz_core/dashboard/collect.py`）
- **時間で消える警告は、入力が止まった場合と、別の重要度の入力が続いた場合を試す。** 重要度と、根拠に出す文が一致するか。「30 分で消える」は、式に `30m` があることではなく、入力のないまま 31 分たたせて確かめる。（`grep -nE 'WINDOW|def expression|last\(|max\(|nodata\(' kiz-core/kiz_core/zabbix/wazuhmon.py`）

### 同じ意味のものは揃える

- **同じ意味の対応表が複数あるときは、1 つの表から作るか、すべてを揃える。** 例：Python と Zabbix の JS、画面と通知の重要度。重要度は AGENTS.md の「重要度」の表と照合する（今は `events.ZABBIX_TO_KIZ` が 1 つの表）。種類・アイコン・検索の別名の表も、変えるときは表ごとに探す。（`grep -rnE --include='*.py' 'ZABBIX_TO_KIZ|KIZ_TO_ZABBIX|KIZ_SEV|3: "(high|warning)"' kiz-core/kiz_core`）
- **同じ設定を複数の経路で使うときは、対応表だけでなく、条件の組み合わせと元に戻るときの動きも揃える。** 例：通知のルールの「カテゴリ」を、直接の通知は見て、Zabbix の通知は見ない。（`grep -nE 'route.category|route.severity|def matches|def route_actions' kiz-core/kiz_core/router.py kiz-core/kiz_core/zabbix/bootstrap.py`）
- **識別子が衝突しないか。** 台の ID と finding の ID は衝突させない（名前だけ、フォルダ名（basename）だけ、台を見ない集計は、別のものを混ぜる）。一方、まとめるための `key` は、台をまたいでわざと共有する（`build.py` の `key`）。
- **まとめたり絞り込んだりした対象と、根拠・手順・コピーするコマンドの対象を一致させる。** 例：コマンドの文字列に対象の名前が入っているかで選ぶと、引用符が付いた名前を見落とす。手順を配列の位置でまとめると、違う意味の手順を混ぜる。（`grep -nE 'keepLines|_merge_steps|_steps_all' kiz-core/kiz_core/dashboard/collect.py kiz-core/kiz_core/dashboard/static/index.html`）
- **版は、その製品の規則で比べる。** epoch（`1:1.0`）、配布元の修正番号、プレリリース（`1.2.0-rc1`）を、ただの数の並びとして比べない。（`grep -nE 'def _fixed_for|def _ver_key|fixed.split|cands|_ver_key\(' kiz-core/kiz_core/findings/build.py`）
- **設定で変えられる値（ポートなど）を変えたとき、その値を使う監視と案内も変わるか。**
- **「全部確かめた」と出す前に、本当に全部を確かめたか。** 確かめていないものがあれば、そう出す。

### 画面に出すコマンド

- **直すコマンドは、対象の管理の方法に合い、値がすべて埋まり、実際にその問題を直すか。** 例：yarn や pnpm のアプリに `npm install`、Poetry に `pip install` を出さない。`<新しい版>` のような埋めていない値を、そのままコピーするコマンドに残さない。（`grep -nE 'npm install|pip install|<new-runtime>|<新しい版>|nc -vz' kiz-core/kiz_core/findings/build.py kiz-core/kiz_core/dashboard/runbook.py`）

### 秘密の情報

- **例外のメッセージや応答の本文に、秘密の情報が混じる。** 例：URL を含む `ValueError`、HTTP のエラーの本文。ログと画面に出すのは、状態のコードと、安全な理由だけ。例外がどこに出ていくか（ログ、画面、通知、トレースバック）まで追う。（`grep -nE 'except|log\.(error|warning|exception)|str\(e\)|\{e\}' kiz-core/kiz_core/notify/*.py kiz-core/kiz_core/router.py kiz-core/kiz_core/zabbix/api.py kiz-core/kiz_core/dashboard/server.py`）
- **秘密の情報が、画面に出すものだけでなく、集める・送る・一時的に置く内容にも混じらないか。** 例：アプリのコードを集めるときに、`.env` などの秘密のファイルも集めてしまう。結果を伏せ字にしても、集めた時点で秘密は手元にある。（`grep -nE 'work/src|--redact|--exclude ./src' scripts/scan-host.sh kiz`）
- **秘密の情報の一時ファイルは、同期とバックアップの対象から外す。** rsync の除外と `.gitignore` に `.env.*` を入れる。

### Zabbix のオブジェクトの持ち主

- **書き換え・削除の前に、必ず持ち主を確かめる。** kiz のものと見なすのは、名前が `KIZ:` と空白 1 つで始まるもの（ホスト、テンプレート、アクション、通知の媒体）と、説明に `Managed by kiz` があるもの。名前が同じでも、人が作ったものかもしれない。組み込みのもの（「Zabbix server」のホストなど）と、kiz が決まった名前で作るユーザー・ロールも、印を確かめてから変える。（`grep -nE 'api\.call\("[^"]+\.(update[a-z]*|create[a-z]*|delete[a-z]*|generate)"' kiz-core/kiz_core/zabbix/*.py`）

### セキュリティのレビューの頼み方（2026-12-14）

- 範囲（ファイル）と、既知の弱点を渡し、「既知のものは、書いたより悪いときだけ挙げる」と頼む。
- 守る側の言葉で頼む：「自分たちのコードの、守るためのレビュー。安全な動きを書く」。攻撃の手順の言葉で頼むと、codex は断る（2026-12-14、「This content was flagged for possible cybersecurity risk」）。
- 挙げてもらう観点：root のスクリプトが書く・使うフォルダの持ち主とリンク、ファイルの権限、値がシェルのコマンドと環境変数に入る道、TLS の確かめ、合図の扱い、systemd のユニットの守り、各コンテナが届くネットワークとポート、1 台の値が別の台の値に数えられる道、`.env` の秘密が出る道、本当の問題が隠れる道。それに、本物の環境で違う動き（ほかの OS、IPv6、プロキシ、古い版からの上げ方、2 回目の実行、途中の失敗）と、テストは通るのに本物で壊れているもの。
- 指摘ごとに「ファイル:行、何がいけないか、具体的な場面、重さ、どう確かめたか（読んだ行、実行したコマンド）」を求め、確かめられなかったものはそう書かせる。返ってきた指摘は、Claude が行を読み、できればテストで再現してから扱う（例：vmalert が規則全体を止める、という指摘は、vmalert-tool では再現せず、ラベルが知らせに漏れることが分かった）。

### 2026-12-14 の見落とし（対象サーバの Collector の行と、値の入り口）

- **スクリプトが変えた状態は、ファイルだけでなく、止めたサービスとタイマーも、どの終わり方でも元に戻す。** 例：行がファイルを入れ替える前に取り直しのタイマーを止め、途中で止まると止めたままにした（証明書が 7 日で切れる）。（`grep -nE 'systemctl (stop|disable)' scripts/*.sh` で当たった行ごとに、`trap` の後始末が戻すか）
- **同じ人が書き換えられる 2 つ（プログラムと、そのハッシュの一覧）を、片方でもう片方を確かめない。** 確かめる値は、kiz が固定した値（`versions.env`）にする。root が使うものは、使う前に root だけの場所に写してから確かめる。（`grep -nE 'sha256sum (--quiet )?-c|\.sha256' scripts/*.sh`）
- **送り手が省ける・足せるもの（HTTP の見出し、値のラベル）は、敵の手にあると思って扱う。** 見出しが無いことを「数えない」にしない。規則は kiz が読むラベルだけを残す（`sum by (…)`）。（`grep -nE 'headers.get|without \(' kiz-core/kiz_core/*.py compose/vmalert/rules.yml`）
- **名前の住所は、1 つ目だけでなく、届くものを使う。** kiz server はポートを IPv4 で出すので、IPv4 の住所を先に使う。（`grep -nE "getent ahosts|NR == 1" scripts/*.sh`）
- **「できた」「送っている」は、その結果を見てから出す。** 動いていることだけで「送っている」と出さない。（`grep -nE 'runs and|sends to' scripts/*.sh`）
- **利用者が見る文（対象サーバで出す文、カード）に、`./dev` を出さない。**（`grep -n '\./dev' scripts/*agent-setup.sh kiz-core/kiz_core/**/*.py`）

### 似た道具で起きた脆弱性（2026-11-08 に調べた）

Wazuh、Zabbix、Trivy などの kiz が使う道具と、似た道具（Tailscale、Netdata、Grafana、Fleet、Teleport、Uptime Kuma、TruffleHog）の脆弱性から、kiz で同じことを起こさないための観点。
版の範囲は出典ごとに違うことがあるので、版を上げるときは GitHub の advisory で確かめる。

- **初期のパスワードを持つのは、管理者だけではない。** 公式の設定には、画面にログインして読めるデモの利用者（Wazuh の indexer の `kibanaro`、`readall` など）もいる。公開されている初期のパスワードで実際にログインを試して確かめる（2026-11-11 の codex のレビュー）。
- **TLS を外すと、DNS rebinding の守りも外れる。** 証明書の名前の違いでブラウザが止めていた要求が通るようになる。http にする画面は、`Host` を確かめる門番を前に置く（2026-11-11 に Wazuh の画面で見つけた）。
- **`127.0.0.1` で待ち受けるものも、ブラウザから届く。** 悪いサイトを開いたブラウザが、DNS の名前を `127.0.0.1` に付け替えて（DNS rebinding）、手元の画面や API を読み書きする。`Host` の値が `127.0.0.1`、`localhost` と決めた名前のどれかでなければ断る。書き込む操作は、さらに `Origin` も確かめる。
  例：Tailscale の Windows 版は、手元の API で `Host` を確かめず、悪いサイトから設定を書き換えられた（[CVE-2022-41924](https://nvd.nist.gov/vuln/detail/CVE-2022-41924)）。（`grep -nE 'def do_|headers\.get\("Host"|Origin' kiz-core/kiz_core/dashboard/server.py`）
- **届いたデータを、コードやオブジェクトとして読まない。** JSON は、決めた項目だけを、ただの文字と数として取り出す。`eval`、`exec`、`pickle`、`yaml.load`、`object_hook` で型を作る読み方をしない。
  例：Wazuh の API は、届いた JSON から例外のオブジェクトを作る処理で、任意の Python を動かされた。乗っ取られたエージェントから届くこともあった（[CVE-2025-24016](https://github.com/wazuh/wazuh/security/advisories/GHSA-hcrc-79hj-m3qh)）。（`grep -rnE --include='*.py' 'eval\(|exec\(|pickle|yaml\.load\(|object_hook|__import__' kiz-core/kiz_core`）
- **登録した台からのデータも、長さと形を確かめてから使う。登録を誰でもできると、壊れたデータを誰でも送れる。** 1 つの壊れた行で、取り込み全体を止めない。止まったら、そのことに気づく（最後に取り込んだ時刻が古くなったら「対応」に出す）。
  例：Wazuh は、パスワードなしで登録した台が送った長い文字で manager の解析が落ち、アラートの処理が黙って止まった。画面には古いデータが出続けた（[CVE-2026-34150](https://github.com/wazuh/wazuh/security/advisories/GHSA-rvr9-89q8-w883)。4.14.5 で直った）。登録した台 1 台で、全台の通信を受ける部分を落とせた（[CVE-2026-44251](https://github.com/wazuh/wazuh/security/advisories/GHSA-jv5r-5p7c-g9fq)）。（`grep -nE 'json\.loads|except|continue' kiz-core/kiz_core/wazuh.py`）
- **シェルを通さなくても、値が引数として読まれる（引数の注入）。** 対象サーバから届いた値（パス、名前、IP アドレス、イメージの名前）をコマンドに渡すときは、形を許可の一覧で確かめ、`-` で始まる値を断るか、前に `--` を置く。
  例：Zabbix エージェント 2 の smartctl の部品は、受け取った値で smartctl に別の引数を足された（[CVE-2025-27233](https://support.zabbix.com/browse/ZBX-26987)）。Wazuh の active response は、届いた IP アドレスで root のコマンドを動かされた（[CVE-2023-50260](https://neodyme.io/en/advisories/cve-2023-50260)）。（`grep -rnE --include='*.py' 'subprocess|shell=True|os\.system|Popen' kiz-core/kiz_core`、`grep -nE 'docker run .*"\$ref"|trivy image' kiz scripts/*.sh`。kiz agent ができたら Go の `exec.Command` も）
- **root で動くものは、呼ぶコマンドを絶対パスで書き、環境変数を引き継がない。** `PATH`、`LD_PRELOAD`、`LD_LIBRARY_PATH`、`HOME` は、呼んだ人のものを使わず、決めた値にする。kiz agent（Wazuh のエージェントが root で呼ぶ）と、利用者が sudo で実行するスクリプトが対象。
  例：Netdata の root で動く補助のコマンドは、呼んだ人の `PATH` でコマンドを探し、一般の利用者に root を取られた（[CVE-2024-32019](https://github.com/netdata/netdata/security/advisories/GHSA-pmhq-4cxq-wj93)）。（`grep -nE '^(export )?PATH=|env -i' scripts/*.sh`）
- **検査の道具に、手元の認証を自動で使わせない。** 対象サーバから届いたイメージの名前は、攻撃者が決められる。Trivy は、悪いレジストリを検査すると、AWS などの手元の認証を、そのレジストリに渡すことがあった（[CVE-2024-35192](https://github.com/advisories/GHSA-xcq4-m2r3-cmrj)。0.51.2 で直った）。
  検査のコンテナに認証のファイルと環境変数を渡さない。kiz server が EC2 なら、コンテナから EC2 のメタデータ（IMDS）の認証に届かないことも確かめる。（`grep -nE 'docker run' kiz scripts/*.sh`、`grep -nE 'AWS_|\.aws' kiz scripts/*.sh`）
- **タグは書き換えられる。** GitHub Actions は、タグではなくコミットのハッシュで固定する。取ってくる実行ファイル（Trivy、Betterleaks、kiz agent）は、ハッシュか署名で確かめる。
  例：tj-actions/changed-files は、ほぼすべてのタグを悪いコミットに付け替えられ、CI の秘密が漏れた（[CVE-2025-30066](https://nvd.nist.gov/vuln/detail/CVE-2025-30066)）。Trivy 自身も 0.69.4〜0.69.6 が改ざんされた（CVE-2026-33634）。（`grep -nE 'uses: ' .github/workflows/*.yml`、`grep -nE 'curl|wget|releases/download' kiz scripts/*.sh`）
- **署名と認証は、すべての項目を確かめ、確かめる前のデータを使わない。** 署名を確かめてから中身を読む。署名した一覧の版、期限、ファイルの名前が、今入れるものと合うかも確かめる（古い正しい版に戻されないため）。利用者の手元にある値（cookie など）を、確かめずに信じない。
  例：Zabbix は、cookie の中の値を確かめずに SAML のログインを通した（[CVE-2022-23131](https://nvd.nist.gov/vuln/detail/CVE-2022-23131)）。Fleet は SAML の応答の確かめが足りず、管理者を作られた（[CVE-2025-27509](https://github.com/fleetdm/fleet/security/advisories/GHSA-52jx-g6m5-h735)）。Teleport は SSH の認証を回り込まれた（[CVE-2025-49825](https://github.com/gravitational/teleport/security/advisories/GHSA-8cqv-pj7f-pwpc)）。（`grep -rnE 'verify|signature|SHA256SUMS' kiz scripts`）
- **kiz が取りに行く URL は、`https` だけにし、行き先を決めておく。** 設定やデータから来た URL に `file://` などを許すと、手元のファイルを読まれる。
  例：Uptime Kuma は、監視の URL に `file:///` を入れると、手元のデータベースや設定を読めた（[CVE-2024-56331](https://github.com/louislam/uptime-kuma/security/advisories/GHSA-2qgm-m29m-cj2h)）。（`grep -rnE --include='*.py' 'urlopen|Request\(' kiz-core/kiz_core`）
- **URL のパスを、そのままファイルのパスにしない。** ダッシュボードは、決めた名前の URL だけに決めたファイルを返す。
  例：Grafana は、部品の静的なファイルを返す URL で `../` を通し、サーバの任意のファイルを読ませた（[CVE-2021-43798](https://nvd.nist.gov/vuln/detail/CVE-2021-43798)）。（`grep -nE 'STATIC|read_bytes|open\(' kiz-core/kiz_core/dashboard/server.py`）
- **秘密の値の検査の道具に、見つけた値を確かめさせない（外へ送らせない）。** 見つけた鍵が本物かを確かめる機能は、検査したデータが決めた先へ通信を起こす。
  例：TruffleHog は、細工したデータを検査すると、攻撃者が決めた先へ要求を送った（[CVE-2024-43379](https://nvd.nist.gov/vuln/detail/CVE-2024-43379)）。Betterleaks はネットワークを切って動かす（`unshare -n`）。（`grep -nE 'betterleaks' kiz scripts/*.sh`。どの呼び出しにも `--network none` があること）
- **使う道具の版を上げ続ける。版を上げるときは、その道具の advisory を読む。** kiz が待ち受けに出す部品（Wazuh の 1514、Zabbix の 10051）と、kiz-core が呼ぶ API（Zabbix、Wazuh の manager）は、過去に何度も遠くから攻撃できる脆弱性が出ている（例：Zabbix の API の SQL の注入 [CVE-2024-42327](https://support.zabbix.com/browse/ZBX-25623)）。
  kiz-core が使う API の利用者には、要る権限だけを与える。（`grep -nE 'VERSION=|_IMAGE=' versions.env`）
