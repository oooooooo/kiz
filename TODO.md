# TODO

上ほど優先度が高い。終わったら消す。直していない弱点は、ここにも issue にも書かない（[AGENTS.md](AGENTS.md) の「まだ無いもの」）。

「凍結」は、使う人が出るまで進めないもの。作り始める前に利用者に聞く。

## 0. コードレビューで見つかった問題を直す

見方は [docs/code-review.md](docs/code-review.md)。

- [ ] 一部だけ失敗した検査を「確かめられなかった」と出し、「問題なし」と混ぜない
- [ ] 期限の残りの日数と重要度を、検査をしない日も更新する
- [ ] 画面で台やアプリに絞り込んだとき、コピーするコマンドも絞り込む
- [ ] カードの手順の、利用者が書き換える値（`NEW_VERSION`、`KIZ_SERVER` など）を、kiz が知っていれば埋める
- [ ] 別のサーバや別の AWS アカウントの、同じ名前のアプリとリソースを、別のものとして扱う
- [ ] 版の比較で、epoch（`1:1.0`）とプレリリース（`1.2.0-rc1`）を正しく扱う

## 0.5 脆弱性を見つけて直す流れ（docs/decisions.md の 78.〜81.）

- [ ] kiz agent の OS のパッケージの検査を、Debian 系のほか（rpm）に広げる
- [ ] 直したことの確かめ、その台で入れられる修正、KEV と EPSS
- [ ] PC からの証明書とヘッダの確かめ、ソースコードの調べ

## 1. 対象は kiz agent（入れるのは PC の `./kiz scan`）、AWS は PC の `./kiz scan --aws`

- [ ] `./kiz scan <対象>` が、Wazuh エージェントと kiz agent のほかのエージェントも入れる（docs/decisions.md の 75.）
- [ ] `./kiz remove <対象>`（台を外す）、`./kiz scan --targets <ファイル>`、`--add-folder`
- [ ] `./kiz scan --aws` が、読む前にプロファイルの権限を確かめる（docs/decisions.md の 76.）
- [ ] 検査の定期実行と、失敗の通知

## 2. Zabbix・Wazuh・Trivy を知らなくても使える

- [ ] 画面と手順から、道具と内部の名前をなくす
- [ ] 通知先をコマンドで足す

## 3. 導入の前に必ず要るもの

- [ ] ダッシュボードの利用者ごとのログインと権限
- [ ] バックアップと復元
- [ ] 監査ログ
- [ ] （凍結）プロキシの内側と閉じたネットワーク、Windows Server、FreeBSD

## 4. kiz server の作り方（docs/decisions.md の 44〜57）

- [ ] 開発者の `./dev` を macOS でも動かす
- [ ] オンプレ向けの文書

## 5. 問題を早く見つけ、早く直す

- [ ] kiz server そのものが止まったことを、外から知らせる（docs/decisions.md の 77.）
- [ ] OS の設定の不備の項目を増やす（docs/decisions.md の 60.、`kiz_core/sca.py`）
- [ ] 計画メンテナンスの時間帯
- [ ] URL の外からの監視
- [ ] クラウドの範囲を広げる（Azure、Google Cloud、AWS の設定ミス）
- [ ] （凍結）複数台をまとめて直す、チケットとの連携、月次の報告書、MCP サーバ

## 6. 大きな構成の変更

- [ ] 監視を作り直す（docs/decisions.md の 82.〜88.）：Zabbix を OpenTelemetry と VictoriaMetrics に替え、Wazuh を減らす
- [ ] （凍結）複数の組織や拠点を、1 つの画面でまとめて見る

## 6.5 テストの抜け

- [ ] `./dev mutate` がテストの気づかない壊し方として出したものに、テストを足す
- [ ] 外からの入力を読む関数のうち、fuzz の入口が無いものに足す

## 7. 公開のあと

- [ ] 動作を保証する OS と版の一覧
- [ ] リリースの決まり（版の付け方、署名、変更の履歴）
- [ ] OpenSSF Scorecard でリポジトリの守りを採点する
- [ ] 他人の PR の `./dev ci` を、開発の PC では囲い（サンドボックス）の中で流す
- [ ] （凍結）ダッシュボードの共有（`./kiz share`）を広げる、英語の README

## 8. ダッシュボードを英語にも移す（docs/decisions.md の 72.）

- [ ] （凍結）画面（`index.html`、`search.js`）、カードの文（`runbook.py`、`findings/build.py`）、Zabbix のトリガーの説明を移す
- [ ] 移し終えたら、`<html lang>` を見る人の言語にする
