# 決めたことの経緯（理由と根拠）

[decisions.md](decisions.md) の決めたことごとの理由と、実機で確かめたこと。番号と見出しは decisions.md と同じ。
決めたことを足すときは、決めたことを decisions.md に、理由をこの文書に書く。

## 全体の形（2026-11-08）

- **kiz は SSH しない、sudo しない**：kiz の売り。kiz server が乗っ取られても、対象サーバへログインする鍵が無い
- **kiz CLI（`./kiz`）は kiz server の上だけで動く**：動く場所が 1 つなら、案内も守りも 1 つで済む
- **対象サーバでは、Go のバイナリ 1 つの kiz agent を、root で動いている Wazuh のエージェントが決まった時刻に呼ぶ（方針 A）**：sudo を使わずに全部を集める方法は無い。すでに root で動く Wazuh に任せれば、kiz は sudoers に何も書かずに済む
- **kiz agent が重い処理（ロックファイル、Betterleaks）をするときは、フォルダの持ち主の権限に下げ、ネットワークを切る**：信用できないファイルを root で読まない。秘密の値を外へ送らないことを、ネットワークを切ることで保証する
- **台は Wazuh の仕組みで、台ごとの鍵で登録する（方針 B）**：新しいポートを作らない。結果の保存先の台を、データの中の名前ではなく Wazuh が本人確認した台で決められる
- **kiz server が配る設定（`agent.remote_conf`）を、対象サーバは受け付けない**：受け付けると、kiz server から対象サーバのどのファイルでも root で読ませられることを、実機で確かめた
- **AWS は kiz agent 専用の、読み取りだけの権限で読む（人の `~/.aws` は使わない）**：人の鍵はふつう書き込みもでき、kiz agent が乗っ取られるとその人の権限で AWS を操作される
- **秘密の値の検査は Betterleaks（gitleaks はやめる）**：gitleaks の元の作者たちが作り直したもの（MIT）。見つけた値を確かめる機能（validation）は、値を外へ送る

## kiz agent と登録（2026-11-08）

- **1. 形と配り方**：`verify_sha256` で全部を守れ、対象サーバに道具が要らない。Go は標準ライブラリだけで HTTPS、JSON、署名の確認を書け、依存が少ない
- **2. 署名の鍵**：RHEL 8 の OpenSSL 1.1.1 でも `openssl dgst -verify` で確かめられ、対象サーバに道具を足さない
- **版の上げ方**：自動で入れ替えると、kiz server が乗っ取られたときに全台で root のスクリプトを動かせる
- **改ざん**：kiz server がハッシュを聞いても、改ざんされた kiz agent は正しいハッシュを答えられる
- **3. 登録**：共有のパスワードは 1 台から漏れると誰でも登録できる。鍵をコマンドの引数や環境変数に入れると、シェルの履歴と `ps` に出る
- **4. 台の鍵が漏れたとき**：第三者がしたかもしれないので、気づけるようにする
- **5. 人が入れた Wazuh のエージェント**：kiz server が乗っ取られても、人が入れたエージェントを消させない

## AWS（2026-11-08）

- **7. AWS を読むとき**：`ReadOnlyAccess` は S3 の中身まで読めて広すぎる。料金が増えると使ってもらえない
- **8. AWS の料金**：Cost Explorer の API は呼び出しごとに有料（1 回 0.01 USD）。AWS Budgets は「予算の監視と通知は無料」（<https://aws.amazon.com/aws-cost-management/aws-budgets/pricing/>）。CloudWatch の API は月 100 万回まで無料で、`GetMetricData` などの 3 つだけがいつも有料（<https://aws.amazon.com/cloudwatch/pricing/>）。`GetMetricStatistics` はこの無料の枠に数える（<https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/cloudwatch_billing.html>）。アカウントで月 100 万回を超えると有料になるので、「無料」は kiz の分がその枠に収まるという意味。請求の値は us-east-1 にあり、1 日に数回更新される（<https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/monitor_estimated_charges_with_cloudwatch.html>）。2026-11-28 の時点で、予算を API で読むことが無料か、サービスごとの値の欄の名前は、文書で確かめられなかった（値が月の初めからの合計であることと、IAM の操作の名前は、codex が AWS の文書から示した）。作る前に、テスト用の AWS アカウントで確かめる

## データの扱い（2026-11-08）

- **10. 名前で除く**：`.env.prd` のように本番の値を置く名前があり、中を調べる。ほかに決まって秘密を置く名前は、利用者が足す。名前だけにするのは、Betterleaks の正規表現、find、root で動く 1 行に入るため（パターンは誤って広く除きうる） Betterleaks は、その名前のフォルダの中も読まないので、kiz agent はそのようなフォルダを「読めなかったもの」として送る（2026-11-19 のレビュー）
- **11. 届くデータの形**：Wazuh は 66,000 バイト以上の行を記録なしで捨てる（実機で確かめた）。欠けたまとまりで入れ替えると、問題が消えて見える
- **12. 届いた・検査できた・判定できた**：1 回だけの失敗は再起動などで起きる。「分からない」を「問題なし」と混ぜない
- **13. Wazuh に溜まる量**：Wazuh は古いファイルを消さず、ディスクが溜まり続ける。検索まで 1 年にすると、8 GB のプランでディスクとメモリが足りない。圧縮ファイルは小さく、侵入にあとで気づいたときにさかのぼれる
- **17. 確かめ直し**：新しいポートを開けない。乗っ取られた kiz server ができるのは、検査を早めることだけ
- **18. 秘密の値の結果で送る項目**：伏せ字の値でも、値の一部が漏れる。鍵なしのハッシュは、短い値や形の決まった値なら、kiz server で総当たりして値に戻せる。128 ビットで足りることと、鍵をつなげるより HMAC がよいことは codex に確かめた（2026-11-18）
- **19. 届くデータの上限**：対象サーバが乗っ取られているかもしれず、届いたデータを信じない

## kiz server の作り方（2026-11-11）

- **44. 配り方とマシン**：利用者が覚えるのは kiz server の上の `./kiz` だけにする。AWS に書き込むのは開発者のコマンドだけにする。開発を Linux だけにしたのは（2026-12-25）、持ち主も開発者も Linux（WSL2）を使い、`./dev` を変えるたびに Mac で `./dev ci mac` を手で流す手間が、試用には見合わないため（2026-11-25 に作って main に入らなかったブランチ `chore/linux-only-and-freezes` の中身を、利用者が確かめ直した）
- **PC から画面を開く**：PC に要るのは ssh だけ。接続先が増えても `Host` を足すだけで済む
- **46. 本番の大きさ**：測った値（全部のコンテナで約 3.0 GB、Trivy の最大 1.3 GB）で収まる。メモリが足りなくなったとき、Linux は監視ではなく検査を先に止める。100 台で足りるかは開発用 EC2（t3.large）で測る
- **47. 許す IP**：PC のファイルに置くと、ファイルの無い PC から deploy したときに許可が全部消える。ブラウザの SSH は、許した IP とは別の経路から 22 番に届くので、2026-11-20 にやめた。IP が変わったら、AWS の認証のある PC から `./dev lightsail allow-ip add ssh me` で足す。EC2 と SSM の案（22 番を閉じる）は、費用と IAM の管理が増えるので選ばなかった（2026-11-20。codex と比べた）
- **48. SSH の鍵**：kiz は sudo しない。標準の鍵の秘密鍵を取れるのは、もともとインスタンスを操作できる人だけ。ただ、標準の鍵とブラウザの SSH（Lightsail の CA が署名した証明書。`/etc/ssh/lightsail_instance_ca.pub`）があると、PC の AWS の認証が盗まれただけで、開発者の SSH の鍵なしに入れる。2026-11-20 にやめた。sshd は最初に読んだ値を使うので、設定は `sshd_config.d/00-kiz.conf` に置き、`sshd_config` の Lightsail の行より先に読ませる。Ubuntu 24.04 の sshd で、標準の鍵、Lightsail の CA の証明書（CA の鍵のファイルが残っていても）、root が断られ、開発者の鍵だけが入れることを確かめた（2026-11-20。本物の Lightsail ではまだ）。2026-11-21 に、予備の鍵でも入れること（同じ Ubuntu 24.04 の sshd）を確かめた。予備の鍵は、AWS が勧める戻し方（ブラウザの SSH で鍵を足す、スナップショットから新しい鍵で作る）が使えない・手間が多いため（2026-11-21。スナップショットから作ると、スタックの外にでき、22 番が誰にでも開き、固定 IP も付かない）。2026-11-24 に、Ubuntu 24.04 の sshd（OpenSSH 9.6p1）で、`kiz-view` が張れるのは 127.0.0.1:5490 へのトンネル（`-L`、`-D`）だけで、5491、`localhost:5490` という宛先、`-R`、コマンド、PTY、sftp、scp は断られ、`ubuntu` は今までどおり使え、見る人の鍵では `ubuntu` に入れないことを確かめた（本物の Lightsail ではまだ）。`PermitOpen` は宛先の文字をそのまま照らすので、見る人は `127.0.0.1:5490` と書く。`sshd_config.d` の `Match` は、そのファイルの中だけにかかる。`MaxSessions 0` でコマンドとログインのセッションを開かせず、トンネルだけを残す（`ForceCommand` は、そのうえでの念のため）。SSH を使える人に `./kiz share` ではなくこちらで見せるのは、Cloudflare のアカウントが要らず、画面の中身が Cloudflare を通らないため
- **49. `cdk bootstrap` しない**：アカウントに S3 のバケットと管理者のロールを残さない（`BootstraplessSynthesizer` は bootstrap のロールを使う）
- **50. 大きくする・スナップショット**：Lightsail はその場で大きくできず、スナップショットから作り直す。壊れたときに、監視の記録と `.env` を失わない
- **51. Wazuh の indexer のヒープ**：自動で増やすと、ほかの部品のメモリが足りなくなる
- **52. 画面のポート**：前の 8090・8080・8443 は別の用途で登録・多用されている番号。本番の `ssh kiz` と開発用のトンネルをぶつけない
- **53. ローカルの kiz server**：ローカルは `./kiz install` だけで済み、作るものが無い。ポートを 1549x にすれば本番とぶつからない

## Wazuh の守り（2026-11-11）

- **54. Wazuh の画面は http、前に Caddy の門番**：127.0.0.1 だけで待ち受け、SSH のトンネルが暗号化するので、証明書の警告は要らない。TLS を外すと DNS rebinding を証明書で止められなくなるので、門番で断る。PC にルート CA を入れる方法は、kiz server が乗っ取られるとその PC のあらゆるサイトを偽れるので使わない
- **55. Wazuh の初期のパスワードを使わない**：初期のパスワードは公開されている。デモの利用者も画面にログインして読める。`securityadmin.sh` で読み込み直すと、人が足した利用者を消す
- **56. indexer のパスワードを環境変数に入れない**：公式の起動の手順は、環境変数の値を `sed` の引数と `filebeat.yml` に平文で書く。`filebeat.yml` は起動のたびに作り直されるので、あとから直す方法は使えない
- **57. kiz のコンテナは書き込めない root のファイルシステムで動かす**：乗っ取られても、自分のコードを書き換えたり、volume の外にファイルを残したりできない。公式のコンテナ（Wazuh、Zabbix）は起動のたびに色々な場所へ書くので対象にしない
- **58. 共有は Cloudflare**：kiz server のポートを開けずに済み、部品が 1 つになり、passkey が標準で使える。Access のアプリを作り忘れると公開されてしまうので、ダッシュボードでも 2 重に確かめる。中身が Cloudflare を通ることは利用者が受け入れた（いちばんの危険は Cloudflare のアカウントとトークンを守れるかなので、案内に書く）
- **59. kiz-core のイメージは distroless**：乗っ取られても、中にシェルも `apt` も `curl` も無いので次の手を打ちにくい（57. と合わせて効く）。Google の distroless の Python は 3.13 なので 2 段にした。組み立てるたびに Debian の修正を取り込む形（`apt-get upgrade`）は、修正済みのパッケージを土台の上に写して保ち、その記録も写して脆弱性の検査に見えるようにした。公式のイメージ（Wazuh、Zabbix、Caddy）は改変しない決まりなので対象にしない。cloudflared は元からシェルが無い
- **60. OS の設定の不備は、kiz が選んだ項目だけを「対応」のカードにする**：基準の項目は多く（Ubuntu 24.04 で 279、そのうち 121 が不合格）、全部を出すと大事なものが埋もれる。脆弱性と同じ形なら新しく覚えることがない。1 枚にまとめる（B）と、カードの中の読み方が変わる。台帳だけ（C）と新しいタブ（D）は、開かないと気づけない
- **61. 「対応」の地図（1 マス = 1 台）をやめ、「問題の多い場所」の表にする**：マスには色とアイコン 1 つしか出ず、台の名前と中身はマウスを載せないと分からない（スマホでは出ない）。1 台に脆弱性 40 件と EoL 1 件があってもマスは 1 つで、どこから手を付けるかが決まらない。GitHub の Security overview や Snyk の一覧と同じ、名前と件数を読める形にした
- **62. 対象のコマンドは `./kiz scan` の 1 つにする**：足す・確かめる・確かめ直すが 1 つのコマンドで済み、覚えるものが減る。kiz がエージェントを入れるには SSH と sudo が要り、「kiz は SSH しない、sudo しない」に反する
  検査したものだけを置き換える（2026-11-15）：PC に覚えたフォルダの一覧は、2 台目の PC の古い一覧で、1 台目が足したアプリの問題を黙って消した。一覧を kiz server に置くと、乗っ取られた kiz server が、PC に SSH で読む場所（`/` など）を決めさせられる。ほかの道具も、範囲ごとに置き換える（GitHub の依存関係の送信は correlator ごと、DefectDojo の再取り込みは Test とサービスごと、Dependency-Track はプロジェクトと版ごと、Snyk はロックファイルごと、Trivy Operator は持ち主のオブジェクトごと）。範囲が消えたことに自分で気づけるのは、本物を見ている道具だけ（Snyk のリポジトリ、Trivy Operator の Kubernetes）で、kiz では kiz agent にあたる
- **63. `./kiz` の表示は英語**：利用者の決定
- **64. エージェントの版は、対象サーバで 1 行を実行して上げる**：開発用 EC2 で確かめた（Wazuh 4.14.9）。manager が `agent_upgrade -F -v <古い版>` を送ると、エージェントは古い版（4.14.8）に下がった。乗っ取られた kiz server が、脆弱性のある古い版を全部の対象サーバに root で入れられる。エージェントには、古い版だけを断る設定がない。リモートアップグレードは版の固定（`apt-mark hold`）も外した。リモートアップグレードを断る設定は、`agent.remote_conf=0` があるので kiz server から戻せない
- **65. `./kiz scan <対象>` は、足りないエージェント（Wazuh、Zabbix）を足す手順を出し、台帳は台ごとに「監視」を出す**：エージェントの登録漏れに気づける。鍵の無い自動登録は、届く人なら偽の台を足し、ほかの台の値を偽れた。鍵を 1 行に入れると画面と履歴に残る。PC から対象に鍵のファイルを書くと、AGENTS.md の「対象に入れるのは、利用者が対象で実行したときだけ」に反する（利用者の指摘）。対象の行を PC で実行してしまい、PC にエージェントが入った（2026-11-14）。開発用 EC2 で、鍵の無い登録が断られることを確かめた（「connection type "unencrypted" is not allowed for autoregistration」）。当時、鍵は全部の台で 1 つで、1 台の root を取られると、ほかの台の値を偽れた（今は台ごとの鍵。決めたことの 70.）

## 最初の版の kiz agent（2026-11-15）

- **66. bash のスクリプト 1 つ、syscollector を使う**：SSH をやめる（kiz の売り）のに、作る量を減らす。OS のパッケージのデータベースを毎日送ると、100 台で 1 日約 2 GB が indexer と日ごとのファイルに残る。届いた tar の展開は、リンク、FIFO、gzip 爆弾を防ぎにくい。syscollector はもともと root で 1 時間ごとに集めている。1 行は PC の kiz のリポジトリから作るので、kiz server からは中身を変えられない（kiz server から受け取るのは、`config/kiz.toml` の除くファイルの名前だけ。名前の形を 1 行と対象サーバで確かめる）。前の `--secrets` はアプリのコードを kiz server へ写していた（今は警告だけで、何も送らない）。イメージの名前は対象サーバが決めるので、kiz server が取りに行くレジストリを `config/kiz.toml` の `[images] registries` で絞る
  - 2026-11-18、秘密の値の検査を対象サーバで：値を kiz server へ写さずに済む。Betterleaks を kiz server から配らないのは、kiz server が乗っ取られても、台で root として動くものを変えられないため。開発用 EC2（Wazuh 4.14.9）で、command wodle の 1 行 30 KB、オブジェクトの配列、1 回 12 MB が欠けずに届くこと、Wazuh の時間切れでは止まる前の行だけが届くことを確かめた。Betterleaks 1.9.0 は `gitleaks:allow` のコメントと、読むフォルダの `.gitleaksignore`・`.betterleaksignore` で値を隠すので、前者は `--ignore-gitleaks-allow` で断り、後者があるアプリは「結果を隠すファイルがある」と送る
- **67. 写しから読む**：manager の `/var/ossec/queue` には、manager を操作するソケット（台の登録、イベントの投入、active response）がある。読み取り専用のマウントでも、ソケットへの接続は止まらない。manager の API は秘密が 1 つ増える
- **68. 毎日全部**：対象サーバは、kiz server が受け取ったかを知らない。ハッシュだけにすると、manager が止まった日の分や、kiz server が写しを失ったときに、最大 7 日「確かめられなかった」が続く。ロックファイルを縮めたものは小さい（100 台で量を測る）
- **69. パスワード、`force` を切る、承認待ち**：当時の登録はパスワードなしで、`force` が既定で有効だったので、届く人なら誰でも、ほかの台の名前で登録し直して偽の結果を送れた（2026-11-16 に登録の受け付けを閉じた）。SSH をやめると、届いた結果だけが判定の材料になる。共有のパスワードでは、これから足す名前を先に取られるのと、取り違えて別の台で 1 行を実行するのを防げないので、ホスト名で承認する。`force` を切ると、作り直した台が同じ名前で登録できないので、`./kiz remove` が登録を消す

## Zabbix の台ごとの鍵（2026-11-21）

- **70. 元の鍵から台ごとの鍵を計算する、自動登録をやめる**：全部の台で 1 つの鍵だと、1 台の root を取った人が、その鍵でほかの台の名前で値を送れ、架空の台も登録できる。台ごとの乱数の鍵（案 A）は、kiz の秘密の情報を `.env` の外にも置くことになり、kiz server を作り直すときに残し忘れると、全部の台で行を実行し直すことになる。共通の鍵で登録してから切り替える案（案 B）は、kiz が対象に SSH しないので切り替えた鍵を届けられず、利用者が 1 台につき 2 回、行を実行することになり、そのあいだは偽れる。案 C の欠点（元の鍵が漏れると全部の台の鍵が漏れる）は、元の鍵が kiz server にしかなく、kiz server を取られれば案 A でも Zabbix のデータベースから全部の鍵が漏れるので、ほとんど変わらない（利用者が 2026-11-21 に選んだ）。bootstrap は、鍵だけで受ける台の鍵を変えない：台ごとの鍵の印（タグ）は Zabbix の画面でだれでも消せるので、印で判断すると、消しただけで共通の鍵に戻される（作る前の確認で挙がった）

## イメージの固定（2026-11-21）

- **71. タグと digest を 1 行に**：タグは、レジストリの持ち主か、その権限を盗んだ人が、あとから別のイメージに付け替えられる（Trivy の 0.69.4〜0.69.6 は付け替えられた。CVE-2026-33634）。付け替えられたイメージは、`./kiz update` のときに kiz server で動き、データベースのパスワード、Wazuh の鍵、トンネルのトークンを読める。版と digest を別のキーにする案（案 B）は、版だけを上げて digest を直し忘れると、Docker が digest のほうの古いイメージを黙って動かし、`versions.env` も画面も新しい版に見える（利用者が 2026-11-21 に案 A を選んだ）
  - 2026-11-16、台ごとの鍵にした（3.）：kiz は、自分が作った台（manager の `kiz-keyed` に ID を残す）にだけ鍵を渡し、kiz が作っていない同じ名前の登録は消して作り直すので、名前を先に取られても、その鍵ではつながらない。開発用 EC2（Wazuh 4.14.9）で、manager の `manage_agents -a any -n <名前>` が台を作り、`-j -e <ID>` が鍵（`<ID> <名前> any <64 桁の 16 進>` の base64）を返すこと、authd が動いていても `remote_enrollment` を切っても作れることを確かめた。鍵を `manage_agents -i <鍵>` で入れないのは、引数が `ps` に出るため
  - 2026-11-16、1515 を閉じた（3.）：manager の公式の設定の `<auth>` に `remote_enrollment` を `no`、`force` を切って足した写しを、`./kiz` が作って manager に渡す（公式の起動の手順が、コンテナを起動するたびに `/wazuh-config-mount` から写すので、写しのハッシュをラベルにして、変わったらコンテナを作り直す）。開発用 EC2 で、`remote_enrollment` が `no` だと authd が 1515 を待ち受けないこと、ポートを公開したままだと docker-proxy がホストの 1515 を待ち受け続けること（だから ports からも外す）、`manage_agents -a` は authd の手元のソケットで作れることを確かめた。それまでの登録は、だれが登録したか分からないので、閉じたことを確かめてから 1 回だけ消す（閉じる前に消すと、エージェントがすぐに登録し直す）。そのあとに人が足した登録は、AGENTS.md の「人が作ったものは消さない」に合わせて名前を出すだけにする（利用者の決定）。2026-11-16 に開発用 EC2 で、この版の `./kiz update` が manager を作り直したあと、authd が「Port 1515 was set as disabled」と出し、ホストの 1515 が待ち受けを止め、kiz が鍵を作った 2 台（kiz server 自身と対象サーバ 1 台）が 1514 でつながったままのことを確かめた（鍵は manager の `manage_agents -a` で作り、`client.keys` に書く）

## ダッシュボードの言語（2026-11-22）

- **72. 日本語と英語、kiz.toml と画面の両方で選ぶ**：kiz server を英語で使う人もいる。既定を kiz server ごとに決め（チームの言語）、見る人が自分で替えられる。ダッシュボードに `kiz.toml` を渡さず、`./kiz` が `lang` と `timezone` だけを生成ファイル（`compose/notify.generated.yml`）で渡す：部品ごとに要るものだけを渡す決まりに合い、値が変わると `./kiz update` がダッシュボードを作り直す。Zabbix への問い合わせは言語によらず 1 回で、答えを見る人の言語に替える（言語ごとに問い合わせると、30 秒ごとの読み込みで Zabbix の負荷が倍になる）。wazuh-forward の理由は英語の文のまま Zabbix に残し、ダッシュボードが kiz の知っている文だけを訳す（形を変えると、古い版が残した値を読めない。理由に入る台の名前は kiz が使える文字（英数字と `._-`）だけにしてあるので、台の名前で文の形が崩れて訳せなくなることはない）。

## 通知の文（2026-11-19）

- **73. 英語のまま、日本語は補足だけ**：Teams に「Event: 1040」とだけ届き、何の警告かは Zabbix か Wazuh で調べないと分からなかった（番号は Zabbix の内部の ID で、Wazuh の警告の中身は通知に渡していなかった）。Zabbix と Wazuh の文は検索すれば分かる。数が多く増え続けるので、kiz が全部を日本語にしても追いつかない。kiz が知っていること（次にやること、「解消」は新しい警告が 30 分来なかっただけで直ったとは限らないこと）だけを日本語で足す。

## Docker のファイル（2026-11-27）

- **74.** 調べた道具に、Dockerfile や compose のファイル全体を中央に送るものはなかった。Trivy の client/server は、設定の不備の検査を client に置き、その理由を「機微な情報を含みうるファイルを server に送ることになる」と書く（<https://trivy.dev/docs/dev/references/modes/client-server/>）。Docker Scout は手元の解析では PURL とレイヤーの digest だけを送る（<https://docs.docker.com/scout/deep-dive/data-handling/>）。Anchore、Sysdig、Prisma は手元で作った SBOM だけを送る。Renovate は Dockerfile の `FROM`・`COPY --from` と compose の `image:` だけを読む（<https://docs.renovatebot.com/modules/manager/dockerfile/>）。ベースイメージの EoL と脆弱性の判定には、イメージの参照で足りる。案 A（全体を送る）は秘密の値が kiz server に届き、案 B（送らない）はベースイメージを判定できない。

## AWS の権限（2026-11-28）

- **76.** 利用者のふだんのプロファイル（案 A）は、設定を足さずに使えるが、kiz のコードか PC が乗っ取られると、その利用者の権限（書き込みも）で AWS を変えられ、kiz が読んだ記録も利用者の操作と混ざる。kiz server に認証を置く（案 C）と、kiz server が乗っ取られたときに認証が漏れ、「AWS の認証を写さない」とも食い違う。`~/.aws` の `kiz-reader` のプロファイル（案 B）は、認証を `~/.aws` に置いたまま、読むことしかできない。利用者が間違えて広いプロファイルを渡すことがあるので、読む前に確かめる。名前（`assumed-role/kiz-reader/…`）では、同じ名前の広いロールと見分けられないので、シミュレーターで操作ごとに確かめる。STS が返す ARN にはロールのパスが無いので、`kiz-reader` のパスを変えても合うように、`iam:GetRole` で本当の ARN を引く。シミュレーターは、セッションのポリシーと資源の側のポリシーを見ない（<https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html>）。PC が乗っ取られると、元のプロファイル（利用者の権限）も使われうる。B が守るのは、kiz のコードが AWS で使う権限だけ。

## 脆弱性を見つけて直す流れ（2026-11-28）

- **78.** OS のパッケージの脆弱性は、利用者が PC で検査したときだけ判定していた。新しい脆弱性が公開されても、パッケージが変わらない台は「問題なし」に見えた。カーネルのパッケージは、`KERNEL` の形に当たる名前（`linux-image-…` など）を飛ばしていた（`findings/build.py`。再起動待ちだけを出す）。Wazuh の manager の一覧（syscollector）には元のパッケージの版が無く、Ubuntu と Debian では Trivy は元のパッケージの版で判定する（開発用 EC2 の `dpkg-query` で、696 個のうち 14 個が違った：`util-linux`、`lvm2`、`bpftool` など）。Wazuh の判定をカードにすると、重要度の基準が Trivy と食い違う。今の通知は、カードが新しく出たか重要度が上がったときだけで、同じパッケージに CVE が足されても知らせなかった
- **79.** codex が、Trivy、Grype、OSV-Scanner、Vuls、Dependabot、Renovate、Snyk、Nessus、Qualys、InsightVM、AWS Inspector などを調べ、直すのに役立つ順に並べた。a〜c があると、見つける → 直す → 確かめる が kiz の中で回る。d の KEV は CC0、EPSS は無料の公開のデータ
- **80.** 利用者は「脆弱性を見つけて直すのに役立つことが第一で、ディスクとメモリは二の次」とした。Wazuh の脆弱性の検査は、78. の判定を比べる相手になる。検索の画面は、侵入の疑いを 90 日さかのぼって画面で検索できる、ただ 1 つの手段（日ごとのファイルは 1 年残るが、検索の画面は無い）
- **81.** ZAP の公式の説明では、baseline は「実際の攻撃はせず、長くても数分」だが、既定で 1 分リンクをたどるので、状態を変える GET を踏むことがある（<https://www.zaproxy.org/docs/docker/baseline-scan/>）。kiz server から HTTP で調べると、登録された URL で社内の宛先に行かされうる。Semgrep の公式の規則のライセンス（Semgrep Rules License v1.0）は「自分の社内の業務のため」だけで、配ることとサービスとして使わせることを認めない（<https://semgrep.dev/legal/rules-license/>）。Opengrep の規則は 2025-11-28 に更新が止まり、Commons Clause が付く。2026-11-28 に GitHub で、`qodana/opengrep-sast-rules`（GitLab の規則の分かれ。MIT と LGPL-3.0、`jetbrains/` だけ Commons Clause）、`trailofbits/semgrep-rules`（AGPL-3.0）、`elttam/semgrep-rules`（MIT）を確かめた。AikidoSec の規則は 2 つだけでアプリのコードの規則ではなく、0xdea は C/C++ だけ。Brakeman のライセンスはオープンソースではない

## 対象サーバへの作業（2026-11-28）

- **75.** sudo（2026-12-28）：パスワードを聞く台の多くは、sudoers の `listpw` の既定（any）のため、パスワードなしでは `sudo -l` で設定を読めない。「入力の記録を確かめるまでパスワードも送らない」とすると、そうした台の多くに入れられない。sudo はパスワードを認証の入力として読み、コマンドの入力としては記録しない：`Defaults log_input` の台（sudo 1.9.15p5）で、パスワードの行に続けて鍵の行を送ると、`/var/log/sudo-io/…/stdin` には鍵の行だけが残り、パスワードはどのファイルにも無かった（2026-12-28 に試した）。記録されるのはコマンドが読む入力なので、台の鍵は、root の処理が `sudo -l -U` で記録しないと確かめてから送る。`requiretty` の台では、sudo がパスワードを読む前に断るので、パスワードを聞く前に止められる。kiz が作っていない登録（2026-12-28）：`./kiz scan` が勝手に消すと、人が使っている登録と鍵を失う。今ある `./kiz agent-key --copy wazuh <対象>` で足り、オプションを増やさない（鍵がクリップボードに 3 分残ることは、利用者が受け入れた）。

- **75.** sudo の無い台（2026-12-29）：共用のレンタルサーバには `sudo` が無く、`./kiz scan` のたびに、足りない 5 つのエージェントの注意、「sudo が許されていない」の ERROR、そこでは動かない 4 行を出し、アプリを検査して保存したのに 1 で終わっていた。「sudo が無い」とだけ出しても、利用者には何が困るのかが分からない（利用者の指摘）。何を確かめ、何を見張れないかを出すと、そのままにするか、sudo の使えるサーバに移すかを決められる。毎回確かめるのは、台ごとに覚えると、sudo が入ったあとも入れないままになるため。

- **75.** ホストの鍵（2026-12-29）：ssh の yes/no の問いは、多くの人が読まずに yes と答えるので、確かめにならない（利用者の指摘）。`accept-new` は新しい鍵を記録し、変わった鍵を断るので、すり替えと作り直したサーバのときだけ止まる（`man ssh_config`）。最初の接続で偽の鍵を記録する危うさ（codex の High）は、既知の限界として受け入れ、台は信頼できるネットワークから足すよう案内する。kiz server から `ssh-keyscan` で照らす案は採らなかった：kiz server は対象に SSH しない（75.）を崩し、対象の近くでのすり替えには気づけない。

## kiz server の見張り（2026-11-28）

- **77.** 毎朝の生存通知だけでは、kiz server のマシンごと止まったことに気づくまで最長で約 1 日かかり、その間は新しい脆弱性と侵入の疑いの知らせも届かない。対象の kiz agent に見張らせると、Teams の URL を全部の対象サーバに置き、知らせも台の数だけ重なる。別のマシンの Gatus・Uptime Kuma は、守るマシンが 1 台増える。healthchecks.io は外のアカウントが要る。Cloudflare の Workers は、kiz server と一緒に止まらず、守るマシンが無く、無料のプランに収まる（要求は 1 日 100,000、KV の書き込みは 1 日 1,000、Cron Trigger は 5 つまで、1 回の CPU は 10 ms。<https://developers.cloudflare.com/workers/platform/limits/>、<https://developers.cloudflare.com/kv/platform/limits/>）。UptimeFlare は外からつなぐ形だけで、kiz-core の停止に気づけない。送る形を持つもの（cloudflare-worker-deadman-switch、Uptime Scarecrow）は、ライセンスが無いか、有料のプランが要る。10 分は利用者が選んだ（15 分より早く気づける。KV の値がほかの場所から読めるまでには 60 秒以上かかることがあり（<https://developers.cloudflare.com/kv/concepts/how-kv-works/>）、定期実行が 5 分ごとなので、知らせが出るのは止まってから 10〜15 分ほどになる。誤った知らせが出ないかは、作るときに確かめる）。

## 監視の作り直し（2026-12-02）

比べたもの、kiz server の部品ごとの実測は [monitoring-tools.md](monitoring-tools.md)。codex にも、Zabbix を OTLP に替える案（Collector と VictoriaMetrics、Collector と Prometheus、Wazuh の送り道を使う案）を比べさせた。

- **82.** 利用者は「Zabbix にこだわらない。業界標準なのは重要」とした。OTLP は OpenTelemetry の標準の形式で、送る道具と溜める道具を替えられる。資源のためではない：2026-11-28 の開発用 EC2 の実測で、Zabbix 一式は 519 MiB と 318 MiB、100 台での VictoriaMetrics・vmalert・受け口の見積もりは 250〜500 MiB（未実測）。VictoriaMetrics を Prometheus より選んだのは、同じ量を少ないディスクとメモリで溜め、OTLP を受け、vmalert が VictoriaLogs の判定にも使えるため（どちらも Apache-2.0）。Collector の Core 版は v0.166.0 で 46.7 MB で、`hostmetrics` を含む（`hostmetrics` の値は beta。<https://github.com/open-telemetry/opentelemetry-collector-releases/releases/tag/v0.166.0>、<https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/receiver/hostmetricsreceiver/README.md>）。VictoriaMetrics の無償版には mTLS の受け口が無いので、前に受け口を置く（<https://docs.victoriametrics.com/victoriametrics/vmauth/#mtls-protection>）。APM は症状（遅い、エラー）を出せるが、ディスクが一杯になる予測は出せず、eBPF のために対象サーバで root か `CAP_BPF` が要る。利用者は「APM は後から。小さく始める」とした（<https://opentelemetry.io/blog/2026/obi-v1-release/>）
- **83.** 利用者は「Wazuh は手段。脆弱性検知が目的」とした。kiz の脆弱性のカードは Trivy が作り、Wazuh の脆弱性の検査は使っていないのに、実測でディスクを 13.4 GiB 使う。Wazuh の indexer、画面、門番でメモリは約 1.9 GiB。Falco（Apache-2.0）はプロセス、ファイル、通信を見るが、ログは読まないので、SSH の総当たりなどのログからの攻撃は CrowdSec（MIT）で見つける（<https://docs.crowdsec.net/docs/intro>）。VictoriaLogs（Apache-2.0）は OTLP のログを受け、vmalert が LogsQL の規則で判定する（<https://docs.victoriametrics.com/victorialogs/vmalert/>）。kiz agent の送り道を OTLP にまとめると、台ごとの確かめが 1 つの仕組みになる。Vector は Collector と役割が同じなので使わない。AIDE は、Falco が止まっていたあいだの変更を見つけるだけなので、小さく始めるうちは入れない
  - 2026-12-05 の決め直し：利用者は「目的は、問題を検知し、次にやることを簡単にわかる仕組み」とし、Falco と CrowdSec よりよい方法がなければ、Zabbix を先に替え、Wazuh は比べてから決める案を選んだ。Zabbix と Wazuh は kiz の最初のコミット（2026-11-06「one-command security monitoring (Wazuh + Zabbix + Trivy)」）からの前提で、OpenTelemetry と比べた記録は 2026-12-02 より前に無い。Wazuh の重さの多くは indexer と画面にあるが、kiz-core が Wazuh から読むのは manager の `alerts.json` だけ（`kiz_core/wazuh.py`、`kiz_core/sca.py`。indexer は自己監視の `zabbix/selfmon.py` と保存の期間の ISM だけ。Wazuh の画面（52. の 5492）は indexer を使う）。indexer と画面を止めて manager だけにしても、manager は `alerts.json` に書き続けた（2026-12-05、開発用 EC2。filebeat は indexer につなげずに失敗を繰り返す）。Falco と CrowdSec の代わりは、公式の文書、README、LICENSE、GitHub のリリースで確かめた（2026-12-05）。Tetragon は観察とブロックの両方をし（「runtime security enforcement and observability tool」）、入れたままでは `process_exec` と `process_exit` だけを出し、規則（TracingPolicy）は例から自分で作る（<https://tetragon.io/docs/overview/>、<https://tetragon.io/docs/policy-library/>）。Tracee は最新の安定版が v0.24.1（2025-11-19）で 2026 年のリリースが無く、入れたままの規則に SSH の総当たりと利用者の追加が無い（<https://github.com/aquasecurity/tracee/releases>）。Kunai は Sysmon のようにできごとを出すだけで、コミュニティの規則は kunai-v0.5 までしか無い（最新は v0.6.2。<https://github.com/kunai-project/kunai>、<https://github.com/kunai-project/community-rules>）。LAUREL は auditd の記録を JSON にするだけで、知らせる規則を持たない（<https://github.com/threathunters-io/laurel>）。osquery は状態を SQL で調べる道具で、packs は「not maintained」の例（<https://github.com/osquery/osquery/blob/master/packs/README.md>）。Fail2ban と SSHGuard は既定でファイアウォールを変えるが、Fail2ban の `action.d/dummy.conf` と SSHGuard の null backend （「doesn't actually block」）で、ブロックせずに動かせる（<https://github.com/fail2ban/fail2ban>、<https://www.sshguard.net/docs/sshguard-setup.html>）。ブロックせずに使える Fail2ban と SSHGuard は、ログからの検知で CrowdSec と同じ役になる。利用者は、実機では Falco、CrowdSec、Wazuh manager だけを測る案を選んだ（測った結果は [monitoring-tools.md](monitoring-tools.md) の「侵入の検知の実測（2026-12-05、開発用 EC2）」）
  - 2026-12-12 の決め直し：利用者は「Wazuh を外すことで、機能が足りなくなることは困る」とした。2 台（Wazuh あり・なし）で比べると、Falco と CrowdSec は 10 の場面のうち「総当たりのあとの成功したログイン」だけを知らせず、ふだんの運用の約 62 時間の雑音は Wazuh の 322 件に対して Falco 13 件、CrowdSec 0 件だった（[monitoring-tools.md](monitoring-tools.md) の「Wazuh あり・なしの 2 台での実測（調整したあと、2026-12-05〜12-12）」）。それでも Wazuh を外すと、Wazuh にしか無い 8 つ（結び付けの規則 40112 と 40501、ファイルの持ち主・権限・sha256、MITRE ATT&CK、kiz agent を動かして運ぶこと、送ってきた台の確かめ、OS の設定の検査、台帳の「監視」の Wazuh の行）を失うか作り直すことになる。kiz-core は manager が書く警告のファイルだけを読む（`kiz_core/wazuh.py`、`kiz_core/sca.py`）ので、indexer と画面を外しても、結び付けの規則、kiz agent の行と送ってきた台の確かめ（Wazuh の登録の鍵）、OS の設定の検査、台帳の「監視」（`./kiz scan` の `monitoring.json`）は残る。ファイルの持ち主・権限・sha256 と MITRE ATT&CK は警告のファイルに残るが、kiz は今それをカードに出さない（`wazuh.parse` は重さ、台、規則、説明、パス、送り元だけを送る）ので、Wazuh の画面が無くなると見る場所が無くなる。CrowdSec は、Wazuh が知らせなかった手元のアドレスからの総当たりを知らせ、雑音が 0 件だったので足す。Falco は、Wazuh がカードにしないコンテナの中のシェルを知らせるが、利用者は、今の機能を減らさない案（Wazuh を減らして CrowdSec を足す）を選んだ
  - 2026-12-13 の決め直し：利用者は「目的はセキュリティ情報を逃さず、修正して、安全な運用をすること」とし、Falco だけが出す情報があるなら Falco も入れる案を選んだ。2026-12-05 の 2 台での計測で、Falco だけが知らせたのは、コンテナの中のシェル（Wazuh は調整の前は知らせず、調整の後も重さ 3 でカードにならない）、コンテナの中の `/etc/shadow` の読み取り、コンテナの中に外からファイルを取ってくる道具の起動。2026-12-10〜12 の約 62 時間では、自動の更新が `/etc/shadow` を読んだことを Falco が 2 件知らせ、Wazuh の警告に `shadow` を含むものは 0 件だった。Falco の知らせには、実行したコマンドの全体、親のプロセスの連なり、ログインした利用者、コンテナの名前とイメージが入る。規則を 7 つに絞った Falco の雑音は約 62 時間で 13 件（どれも自動の更新のとき）、メモリは 59〜62 MiB（[monitoring-tools.md](monitoring-tools.md)）
  - 2026-12-19 の CrowdSec の入れ方（決めを変えたのではなく、入れ方の決め）：
    - 規則とデータは固定する。CrowdSec の `cscli` は hub（規則の一覧）を GitHub のブランチから取り、規則が読むデータのファイル（`hub-data.crowdsec.net`）は版を持たない。前もって置いたデータのファイルも、古ければ取り直して上書きした（テスト用のコンテナで確かめた）。そこで、規則は crowdsecurity/hub の、データは crowdsecurity/sec-lists の、どちらも 2 週間より前のコミットのファイルを取り、sha256 で確かめ、hub の一覧を空（`{}`）にして置く。CrowdSec は hub の一覧に無い規則を「手元の規則」として読む。
    - 攻撃元の国と AS の地図（GeoIP）は入れない。CrowdSec の地図（MaxMind の GeoLite2）は利用者の登録が要り、古い版は 30 日で消える。代わりの DB-IP Lite は毎月作られ、今月と先月の分しか取れない（2026-12 と 2026-11 は取れ、2026-10 は 404）。毎月の違いは、無作為の IPv4 の 20 万件で、国が 0.45%、AS が 0.38% だった。固定できないので、利用者は入れない案を選んだ。Wazuh は国を kiz server の側（Filebeat）で足している。kiz server の側で足すのは後でよい。
    - SSH は journal の root の行（`_UID=0`）を読む。CrowdSec は journalctl を `--follow -n 0` で動かし、絞り込みをそのあとに足す。Ubuntu 24.04（systemd 255）では、`SYSLOG_IDENTIFIER=sshd-session` で絞ると、続けて書かれた 12 行のうち最後の 1 行しか渡さなかった（絞り込みなしは 12 行、1 秒に 1 行なら絞り込みありでも 12 行。テスト用のコンテナで、journal をメモリに置いてもディスクに置いても同じ）。`_UID=0` は 12 行とも渡し、root でない利用者が `logger -t sshd-session` で書いた偽の行（どの IP の名でも書ける）は渡さなかった。SSH の行は CrowdSec の sshd の parser（`sshd` と `sshd-session`）が選ぶ。
    - CrowdSec は root でない利用者 `kiz-crowdsec` で、どのファイルも読めるが書けるのは自分のフォルダだけ、ネットワークなしで動かす（2026-12-19 のレビュー：攻撃者の書いた行を読むので、穴があっても root にならない）。CrowdSec は、自分が持ち主のプラグインだけを動かす（`pkg/csplugin`）ので、通知のプラグインは `kiz-crowdsec` のもの。
    - 手元のアドレスからの行を捨てる `crowdsecurity/whitelists` は入れない。83. で CrowdSec を足した理由の 1 つが、Wazuh が知らせなかった手元のアドレスからの SSH の総当たりだから。
- **84.** CrowdSec は既定で、攻撃元の IP、検知の名前、時刻を中央の API に送る（ログそのものは送らない。<https://doc.crowdsec.net/docs/v1.5.0/faq>）。kiz は、集めたものを外に出さない
- **85.** 規格の項目と検知の結果を結び付ける表は、規格が変わるたびに直す必要がある。レポートは見るだけの情報で、kiz の目的（問題と次にやること）に入らない。利用者は「いらない」とした
- **86.** 台ごとのトークン（Bearer）は作りが簡単だが、盗まれるとその台になりすませ、トークンが PC を通る。mTLS は鍵が通信路に流れないが、証明書の失効と更新を作る必要があった。利用者は「自動で更新できるなら、その欠点は解決する」とした。step-ca の `step ca renew --daemon` は、今の証明書で mTLS をつないで期限の 2/3 の前に取り直し、期限の短い証明書と、更新を断ることで止める形（passive revocation）を標準で持つ（<https://smallstep.com/docs/step-ca/renewal>）。Collector は `reload_interval` で証明書を読み直す（<https://github.com/open-telemetry/opentelemetry-collector/blob/main/config/configtls/README.md>）。Python の標準ライブラリには X.509 の署名が無いので、CA は kiz-core で作らない。取り直しは、利用者が certbot と同じ形を選んだ。step-ca の公式の手順も、systemd のタイマーと `step certificate needs-renewal` で、期限が近いときだけ取り直す形を勧める（<https://sources.debian.org/src/golang-github-smallstep-certificates/0.29.0-1/systemd/README.md>）。常に動くプロセスは、落ちるとそれきり更新されない。タイマーは、落ちても次の回にまた動く。タイマーが止まっても期限が切れるまで気づかないことを防ぐため、受け口が期限の近い台を知らせる
  - 2026-12-13：最初の証明書の渡し方を、PC が SSH で入れる形（75.。まだ無い）から、Zabbix・Wazuh と同じ「対象で 1 行を実行し、合図を貼る」形に決め直した。75. を先に作ると、Zabbix と Wazuh の入れ方も作り直す大きな作業が先に入り、Collector で監視できるのが遅れるため。合図が対象の鍵に結び付かない弱点は、codex と新しい Claude のレビューが挙げた。CA の方針は、provisioner に書いたものを standalone の step-ca 0.30.2 が読まず（kiz-otlp の証明書も出た）、CA 全体の方針で断れた（"dns name "kiz-otlp" not allowed"）。root の鍵を CA の volume から消しても、CA は発行も取り直しも続けた（どれも 2026-12-13 に手元の step-ca で確かめた）。
  - 2026-12-13（対象サーバの 1 行を作ったとき）：取り直しは、残りが 5 日を切ったとき（7 日のうち 2 日を過ぎたら）にした。決めたときの例の「残りが 1/3」（約 2.3 日）より早く取り直すので、取り直せない日が 5 日続くまで切れない。`step ca renew --expires-in` は、証明書の長さより長い値を断る（7 日より短い証明書で取り直しが止まる）ので、`step certificate needs-renewal --expires-in 120h` で決めてから `step ca renew --force --out` で取り直す。取り直した証明書は横に書いてから名前を替え（`step ca renew` はその場で書き換える）、取り直したら Collector を起動し直す（`reload_interval` は 10 分の予備）。合図は `STEP_TOKEN` の環境変数で step に渡す（`--token` はプロセスの一覧に出る）。いずれも本物の step 0.31.0 と step-ca 0.30.2 で確かめた。
- **87.** Grafana はグラフを見る画面で、次にやることは出せず、使うには PromQL と Grafana の操作を知る必要がある（AGENTS.md の「道具を知らなくても使える」と食い違う）。VictoriaMetrics と VictoriaLogs には判定の機能が無く、vmalert が規則を回す（<https://docs.victoriametrics.com/victorialogs/vmalert/>）。Alertmanager を使わないと、まとめ、抑制、一時的に止める仕組みを kiz-core で作る必要がある。今それを担うのは Zabbix。利用者は Alertmanager を選んだ
- **88.** 利用者は「まず 10 台くらいで始める。100 台は後で。増えたらスペックを増やす案内をすればよい」とした。2026-12-02 に開発用 EC2 で、100 台分の負荷をかけて測ると、kiz server のふだんのメモリは 1 GiB 未満だった（[monitoring-tools.md](monitoring-tools.md) の「実測（2026-12-02）」）。2 GB（月 12 USD）でも足りるが、余りが 0.7 GiB ほどで、kiz-core のイメージを作るときと Trivy の検査が重なると足りなくなるおそれがある。利用者は、余裕のある 4 GB を選んだ。Lightsail は動いたまま大きさを変えられないので、大きくするにはスナップショットから作り直す（<https://docs.aws.amazon.com/lightsail/latest/userguide/how-to-create-larger-instance-from-snapshot-using-console.html>）

## 開発の確かめ（2026-12-29）

- **89.** `./dev ci` は 1 回に約 70 分かかり、そのうちテストは 6 分半〜8 分で、残りは fuzz とミューテーションだった。利用者は「開発速度が遅くなっています」とし、「今は beta で非公開なので、週一でいい。リリースしたらマージ時に戻します」とした。2027-01-01 に、公開したあとも週に 1 回のままにすると決め直した（マージを待つ時間が約 60 分延びるため）。変更ごとに短く流し、長いものは決まった時刻にまとめて流すのは、ClusterFuzzLite の分け方（<https://google.github.io/clusterfuzzlite/running-clusterfuzzlite/>：PR ごとの code-change と、スケジュールの batch）と同じ。差分だけのミューテーションは、cargo-mutants の `--in-diff`（<https://mutants.rs/in-diff.html>）と同じく、前の回が確かめた main からの差分にする。ほかの重い実行と同時に動くと、テストが時間切れで落ちることがあった（2026-12-20 の `./dev mutate` と `./dev ci`。TODO.md）ので、`./dev ci` と `./dev weekly` は互いを待つ。見つけたものの伝え方は、Slack ではなく、GitHub の issue にした（2026-12-29 に利用者が決めた）。issue は直すまで開いたまま残り、直す会話がそのまま読めるため。

## 侵入の疑いのカード（2027-01-02）

- **90.** インターネットに SSH を開いたサーバでは、レベル 10 の総当たりの警告が 1 日に約 2,000 件届き、High の侵入の疑いが 4 日間開いたままになり、そのあいだ通知は最初の 1 回だけだった（本番の記録を数えた）。分けるのは、SSH の失敗だけで出る Wazuh の規則（5703、5705、5712、5719、5720、5763）、`sshd` の行で出た 2502・5551・40111、CrowdSec の `ssh-` の規則。2502・5551 は `sudo` や `su` の失敗でも出て、それはサーバの中にいる人の失敗なので分けない。「30 分で消える」は、`max()` が新しい値が来たときにしか計算し直されず、次の警告が来るまで消えなかった。`nodata()` を足すと、Zabbix は 30 秒ごとに計算し直す（使い捨ての Zabbix 8.0 で、窓を 30 秒にして確かめた。前の版から更新しても、開いたままの問題が消え、次の警告でまた開いた）。カードの手順は、本物の sshd（Ubuntu 24.04、Debian 12、Rocky 9）で、鍵では入れ、パスワードでは断られることを確かめた。
- **91.** 台数が増えると、更新のたびに全部の台から High が来て、本物の侵入の通知を読み飛ばしやすくなる。ログインした人の書き換えも除く案は、盗んだ鍵でログインした攻撃者に気づけなくなるので選ばなかった。見分けるのは、親のプログラムの実体のパス（Falco の `proc.aexepath`）：プログラムの名前、ファイルの名前、コンテナの中の `/usr/bin/dpkg` は、攻撃者が選べる。Falco 0.45.2 で Ubuntu 24.04 のパッケージを入れると、`/etc` に書いたプログラムから `dpkg` までは 4 段以内、利用者を足すプログラムからは 5 段のことがあった（`postfix` など）ので、7 段まで見る。manager 4.14.10 の `wazuh-logtest` で、`dpkg` の下の書き込みはレベル 3、人・偽物・コンテナ・ほかの規則はレベル 10 だった（2027-01-02）。

## 根拠：実機で確かめたこと（2026-11-08、Wazuh 4.14.9）

| 確かめたこと | 結果 | 決めたことへの影響 |
| --- | --- | --- |
| syscollector のパッケージ | Ubuntu と Rocky Linux 9 で、組み直すと Trivy の判定が本物の一覧と全件一致 | OS のパッケージは kiz agent で集めない |
| command wodle の 1 行の上限 | 66,000 バイト以上の行は記録なしで捨てられる | 11. の 32 KB と番号・ハッシュ |
| 時間切れ（`timeout`） | それまでの行は届き、そのあとは止められる | 最後に「終わった」の行を出す（12.） |
| `verify_sha256` | ハッシュが合わなければ動かない | 改ざんの守りに使う |
| 権限を下げる、ネットワークを切る | `unshare -n setpriv` で利用者 1000 になり、ネットワークも使えない | 方針 A |
| 配る設定（agent.conf） | 標準では root しか読めないファイルを読ませて送らせられた | `agent.remote_conf=0` |
| active response（2027-01-02、Wazuh v4.14.10 のソース `src/os_execd/config.c`・`src/client-agent/receiver.c`。実機では試していない） | 標準では有効で、`agent.remote_conf=0` でも命令は届く。`<disabled>` は `ossec.conf` の最初の値が使われる | 先頭に `<disabled>yes</disabled>` のブロックを書く |
| syscollector から組み直した `/var/lib/dpkg/status`（2026-11-15、この PC の Ubuntu 24.04、Trivy 0.76.1） | 本物の status と、パッケージ 1006 件（ソースのパッケージ名と版まで）、脆弱性の全部が一致。`/etc/os-release` と `/etc/lsb-release` が無いと、Trivy は OS を見分けず何も出さない（どちらも本物を写して試した） | 66.：Debian 系は status を組み直す。os-release と lsb-release は syscollector の OS の情報から作る |
| syscollector から作った SBOM（2026-11-15、Rocky Linux 9.4 のコンテナに Wazuh のエージェント 4.14.9、Trivy 0.76.1） | rpm の行は、版に epoch が付き（`1:3.0.7-27.el9`）、ソースのパッケージ名が無い（`source` は空白 1 つ）。名前、epoch、版、arch から CycloneDX（`pkg:rpm/rocky/<名前>@<版>?arch=…&epoch=…&distro=rocky-9.4` と、OS の部品）を作り、`trivy sbom` にかけると、本物の rpm のデータベースの `trivy rootfs` と脆弱性 446 件（修正版のある High 228、Critical 1）が一致。違いは署名の鍵の `gpg-pubkey` の 2 行だけ | 66.：RPM 系は SBOM |
| command wodle の JSON の行（2026-11-15、開発用 EC2 の manager 4.14.9 と、コンテナのエージェント） | 行の JSON はすべて `data` の下に入り、行に `agent`・`location`・`rule`・`decoder` を書いても、アラートの台・場所・規則は変わらない。場所は `command_<tag>`、規則の `<location>->command_kiz-agent$</location>` で wodle の行だけを拾え、同じ形の行をログのファイルに書くと別の規則になった。`no_full_log` で `full_log` が消える。JSON の数は文字列で届く（`1` が `"1"`） | 32. の A で足りる。66. |
| kiz の規則とスタブの経路（2026-11-16、開発用 EC2 の manager 4.14.9 と、使い捨てのエージェントのコンテナ 4.14.9） | `<location type="pcre2">^\([A-Za-z0-9._-]+\) any->command_kiz-agent$</location>` は読み込まれ、wodle の行だけに当たった。`x->command_kiz-agent` という名前のログのファイルと、ふつうのログのファイルに書いた同じ形の行は、親の「偽の行」の規則に当たった（末尾だけの照合では、名前の細工で wodle の行になる）。子の規則のグループは自分のブロックのものだけ（`"groups":["kiz_agent"]`）。1 回の実行の 300 行はすべて届いた。時間切れのときは、それまでの行は届き、そのあとの行は届かなかった。manager の共有の設定が変わると、エージェントは読み込み直し（`Agent is reloading due to shared configuration changes`）、`run_on_start` の wodle がもう一度動いた。`<interval>1d</interval>` と `<time>` は `wazuh-modulesd -t` を通った（時刻どおりに動くかは見ていない）。規則の番号が重なると、manager は警告を出して最初の規則だけを使い、起動は止まらない。`filebeat.yml` には `processors:` が無い。起動の手順は `/wazuh-config-mount/*` を起動のたびに `/var/ossec` に写す。kiz-server に kiz agent を入れると、「終わった」の行が 1 分以内に規則 100500 のアラートになり、wazuh-forward の保存先に残り、indexer には入らなかった（Filebeat はアラートの先頭を正規表現で照らす。ほかのアラートは入り続けた）。対象が送る JSON に `"groups":["kiz_agent"]` を入れられるので、グループの文字列だけで落とすと偽の行も indexer から消える。2026-11-17：止まっているサービスへの `docker compose exec` は終了コード 1（grep の「見つからない」と同じ）なので、grep の答えを文字で出させて読む。Zabbix 8.0 は、作ったばかりのトラッパーの項目への値を 1 分ほど断る（設定の読み込みの間隔）。`type=1` と `event_name` `{ITEM.VALUE1}` のトリガーは、値ごとに、その値を題にした問題を作った。`find(…,,"like","KIZ: ")=1` は「OK」の値でも真になった（期間を空にした書き方）。`last(…)<>"OK"` は「OK」の値で、その項目の問題をすべて閉じた（期間のある関数は新しい値でしか計算し直さないので、1 日で閉じる形には使えない） | 13.、14.、17.、19.、32. の A、66. |
| kiz の行を indexer に入れない（同じ日、同じ EC2） | 規則のアラートは、そのままだと indexer に入る。manager の Filebeat に `drop_event`（`message` が `"groups":["<kiz のグループ>"]` を含む）を足すと、`alerts.json` には届き続け、indexer には入らなかった。ほかのアラートは入り続けた。対象サーバの文字の `"` はアラートの中で `\"` になるので、この形は本物の規則の欄にしか出ない。Filebeat を止めると、s6 は manager のコンテナごと止める作りなので、設定を変えたらコンテナを起動し直す | 13. |
| syscollector の写し（2026-11-15、この PC の manager） | manager のイメージの Python（sqlite3）で、ネットワークなし・wazuh の利用者・書き込めないファイルシステム・権限なしの使い捨てのコンテナが、読み取り専用でつないだ volume から `global.db` と `001.db` の写しを 0.4 秒で作れた。写しから、パッケージ、同期の記録、台の名前とつながりの状態を読めた | 67. |
