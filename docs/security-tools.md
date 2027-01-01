# セキュリティの道具：入れたもの、入れないもの

無料で、機能の制限がなく、自分のサーバで動かせる道具を、kiz に入れるかどうかで見直した（2026-11-14）。
判断の基準は AGENTS.md の目的：**問題が早く見つかり、次の一手が早く決まるか。** 道具を知らない人が使えること、問題は種類ごとに 1 行にまとまること、部品を増やさないこと。

同じ道具をもう一度検討するときは、まずここを読む。事情が変わったら（例：kiz agent ができた）、この文書を直す。

## 入れたもの

| 道具 | どこで | 役目 |
| --- | --- | --- |
| Wazuh | kiz server、対象サーバ | 侵入検知、ファイルの監視、rootkit の検査、CIS の基準の検査 |
| Falco | 対象サーバ | 実行時の侵入の疑い：コンテナの中のシェル、`/etc/shadow` の読み取り、`/etc` への書き込みなど、kiz が選んだ 6 つの規則だけ（[decisions.md](decisions.md) の 83.） |
| CrowdSec | 対象サーバ（x86_64） | SSH のパスワードの総当たりと、Web のサーバへの探り。見つけるだけで、ブロック（bouncer）はしない。攻撃元の情報を CrowdSec の中央の API に送らない（[decisions.md](decisions.md) の 83. と 84.） |
| Trivy | kiz server | 脆弱性、Docker の設定の不備 |
| Betterleaks | kiz server、CI、開発の PC（コミットとプッシュの前。Lefthook） | 秘密の値 |
| zizmor | CI、`./dev test` | GitHub Actions の設定の穴（`./kiz update` は GitHub から取ったコードを動かす）。CI では、固定した action の版の既知の脆弱性と、固定したコミットがその action のリポジトリにあるかも、GitHub に問い合わせて調べる |
| Bandit | CI、`./dev test` | kiz-core（Python）の危ない書き方 |

## これから（TODO.md）

| 道具 | 条件 |
| --- | --- |
| OpenSSF Scorecard | 公開したので、次に試す（[TODO.md](../TODO.md) の 7） |
| osquery | kiz agent を作るとき、中で使うかを考える |

## 入れないもの

### もうある機能と重なる

| 道具 | 重なる相手 |
| --- | --- |
| AIDE | Wazuh のファイルの監視。AIDE は定期実行（ふつう 1 日 1 回）で、結果はそのサーバに残り、OS の更新のたびに基準を作り直す。Wazuh はすぐ届き、kiz server に集まる。AIDE が勝るのは、基準を別の場所に置けば侵入者が書き換えられない点 |
| OSSEC | Wazuh は OSSEC から分かれたもの |
| RKHunter、chkrootkit | Wazuh の rootcheck |
| OpenSCAP、Lynis | Wazuh の CIS の基準の検査（SCA）。足りないのは道具ではなく、結果を「対応」に出すこと（TODO.md の 5） |
| Syft | 部品表（SBOM）は Trivy が作れる |
| Gitleaks、Secretlint | Betterleaks に 1 本化した（2026-11） |
| Fail2ban | kiz server の SSH は、Lightsail のファイアウォールで許した IP だけ。対象は CrowdSec |
| Tetragon、Tracee | Falco と同じ、実行時の検知（比べた結果は [decision-reasons.md](decision-reasons.md) の 83.） |

### 結果が 2 重になる

| 道具 | 理由 |
| --- | --- |
| Grype、OSV-Scanner、OWASP Dependency-Check、OWASP dep-scan | Trivy と同じ脆弱性を別の名前で出すので、突き合わせが要り、「種類ごとに 1 行」が崩れる。Trivy は改ざんされた版が出たことがある（0.69.4〜0.69.6）が、対策は 2 本目の検査ではなく、版と digest の固定 |
| Checkov | Docker と compose の設定は Trivy が見ている |

### kiz の作りに合わない

| 道具 | 理由 |
| --- | --- |
| Suricata、Zeek、Snort | 通信を写して流す場所が要る。「対象サーバのエージェントが kiz server へ送る」作りに合わず、重い。利用者がもう使っているなら、そのログを Wazuh のエージェントに読ませれば kiz に出せる |
| OWASP ZAP、OpenVAS、Nmap、John the Ripper、MITRE Caldera | 外から攻めて試す道具。kiz の検査は対象に書き込まず、読むだけ |
| Velociraptor | 侵入された後の調査の道具。kiz は気づいて次の一手を出すまで |
| Wireshark、tcpdump | 人が調べるときの道具 |
| YARA | 規則を選び、育てる人が要る |

### kiz 自身の役目と重なる

| 道具 | 理由 |
| --- | --- |
| OWASP Dependency-Track、DefectDojo、Security Onion | 結果を集めて管理する画面。入れると、利用者が見る画面が 2 つになる |
| MISP、OpenCTI、Sigma | 脅威の情報を扱う専門の人のための基盤。kiz の利用者は道具を知らない人 |

### 利用者のアプリのコードの検査

| 道具 | 理由 |
| --- | --- |
| Opengrep、Semgrep、gosec（利用者のアプリ向け） | 誤検知が多く、「やること」を 1 行で言えない。kiz はソースコードを集めない（ロックファイルと版ファイルだけ） |

## 入れるかを決めるときに見ること

- **もうある道具でできないか。** Wazuh と Trivy は、使っていない機能が多い。
- **常駐するか。** 常駐する部品は、8 GB のメモリと、自己監視の対象を増やす。
- **結果を「種類ごとに 1 行」と「コピーできるコマンド」にできるか。** できないものは、見るだけの情報になる。
- **ライセンス。** 入れたら [licenses.md](licenses.md) の表に足す。改変したイメージを作らない。
