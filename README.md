# ai-bq-panel

https://ai-bq-panel.luma.place/

BigQuery を AI エージェント (ブラウザ操作) から少ないトークンで叩くための静的ページ。サーバーなし。

- ログイン: ID = 既定 project (空なら key から導出)、PW = service account key JSON (生 or base64) か短縮形
- 短縮形 `bq1.<b64u(p||q)>.<b64u(kid)>.<name@project>` (~390字): RSA の素因数 p,q だけ持ち、n,d,dp,dq,qi はブラウザで復元 (`key.js`)。ログイン画面の「JSON→短縮形」かログイン後の `compact` コマンドで得る
- 鍵はタブの sessionStorage のみ。ブラウザ内で RS256 JWT を署名し `*.googleapis.com` を直接呼ぶ (CSP で他への通信を禁止)
- 認証: self-signed JWT → 401 なら OAuth token 交換にフォールバック
- URL 実行: `#k=<セッション鍵>&q=<コマンド>`。`k` はログイン後のステータス行に表示 (他サイトからのリンク経由の実行を防ぐ)
- 出力は TSV + `# rows=… job=…` のメタ行。コマンド一覧は `help`
- 課金ガード: `gb` 欄 (既定 10) が 1 クエリの `maximumBytesBilled`。超えるクエリは課金前にエラー。空で無制限
- 必要な IAM: プロジェクトに `roles/bigquery.jobUser` (ジョブ作成はプロジェクト権限)。データ権限はデータセット単位で付与
  - `usage` (自分のジョブ履歴 JOBS_BY_USER の集計) には `bigquery.jobs.list` が要る → `roles/bigquery.user`

## key.js CLI

```sh
./key.js                      # ヘルプ
./key.js compact sa.json      # → bq1.…
./key.js expand 'bq1.…'       # → SA key JSON (PEM 再生成)
./key.js info sa.json         # 秘密を出さずに email/kid/project/鍵長
```

テスト: `bun test` (key.js の短縮・復元・署名検証)

コマンドを追加するときは `app.js` の `dispatch()` と `helpText()` を両方更新する。
