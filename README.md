# 西螺記帳系統（採鮮農產行）

- `driver.html` 司機端、`boss.html` 老闆端、`index.html` 入口
- `setup/line-auth-worker.js` LINE 身分驗證服務（Cloudflare Worker）
- `setup/firestore.rules` Firestore 安全規則

`FIREBASE_CONFIG` 為 `null` 時為本機模式（資料僅存於該裝置）。
