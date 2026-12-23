# X Worker

単体で完結するX用Cloudflare Workerです。追加のサーバーは不要で、
このWorkerだけで動きます。

仕組み: Workerのオリジン自体が x.com として振る舞います。
api.x.com や abs.twimg.com などの関連ホストは
`/__proxy/<ホスト名>/...` 経由で中継し、HTML/CSS/プレイリスト内の
URLと、ページ内の fetch / XHR / WebSocket / Worker の通信先を
すべてこのオリジンに書き換えます。ブラウザがX側のホストへ
直接つなぐことはありません。中継を許可するドメインは
x.com / twitter.com / twimg.com / t.co とそのサブドメインだけです。

## デプロイ方法A: Wrangler

1. Node.jsを入れて、このフォルダで `npx wrangler login`
2. `npx wrangler deploy`
3. 表示された `https://px.<あなたのサブドメイン>.workers.dev/` を開く

## デプロイ方法B: Cloudflareダッシュボード

1. Cloudflareダッシュボード → Workers & Pages → Create → Worker
2. 既定のコードを消して `worker.js` の中身を貼り付け、Deploy
3. Settings → Placement でリージョンを東京（aws:ap-northeast-1）に設定

## 注意

- Worker名（サブドメイン）にサービス名そのものを入れると
  BANされる可能性があるという指摘があるため、既定の名前は
  `px` にしています。変える場合もサービス名を含まない名前が無難です。
- 入口に認証はありません。URLを知っている人は誰でも使えるので、
  URLの共有範囲に注意してください。ログインした場合はその
  ブラウザにセッションCookieが保存されるため、他人と共有する
  URLではログインしないでください。
- Cloudflare Workers無料枠は1日100,000リクエストまでです。
  Xのページ表示やタイムラインの読み込みはリクエスト数が多いため、
  多人数で共有すると上限に達することがあります。
- ログイン、投稿、DM、検索、動画再生などがすべて正常に動くかは
  未確認です。X側の仕様変更や、データセンターIPからのアクセスに
  対する制限・追加認証（CAPTCHA等）で弾かれる可能性があります。
  アカウントに制限がかかるリスクもゼロではないので、
  利用は自己責任でお願いします。
- 動作確認用に `/__health` が `{"status":"ok"}` を返します。
