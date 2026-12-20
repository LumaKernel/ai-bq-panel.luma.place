# ai-bq-panel

https://ai-bq-panel.luma.place/

BigQuery を AI エージェント (ブラウザ操作) から少ないトークンで叩くための静的ページ。サーバーなし。

- ログイン: ID = 既定 project (空なら key の `project_id`)、PW = service account key JSON (生 or base64)
- 鍵はタブの sessionStorage のみ。ブラウザ内で RS256 JWT を署名し `*.googleapis.com` を直接呼ぶ (CSP で他への通信を禁止)
- 認証: self-signed JWT → 401 なら OAuth token 交換にフォールバック
- URL 実行: `#k=<セッション鍵>&q=<コマンド>`。`k` はログイン後のステータス行に表示 (他サイトからのリンク経由の実行を防ぐ)
- 出力は TSV + `# rows=… job=…` のメタ行。コマンド一覧は `help`

コマンドを追加するときは `app.js` の `dispatch()` と `helpText()` を両方更新する。
