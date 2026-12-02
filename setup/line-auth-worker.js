// 西螺記帳系統｜LINE 身分驗證服務（Cloudflare Worker）
// 作用：驗證 LINE 登入憑證 → 簽發 Firebase 登入憑證
// 需設定的變數（Settings → Variables and Secrets）：
//   LINE_CHANNEL_ID            LINE 登入頻道的 Channel ID
//   BOSS_LINE_IDS              老闆的 LINE 識別碼（U 開頭，多人以逗號分隔）
//   ALLOW_ORIGIN               https://gary1233-he.github.io
//   FIREBASE_SERVICE_ACCOUNT   Firebase 服務帳戶金鑰 JSON 全文（類型請選 Secret）

const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const enc = (obj) => b64u(new TextEncoder().encode(JSON.stringify(obj)));

async function signCustomToken(sa, uid, claims) {
  const now = Math.floor(Date.now() / 1000);
  const body = enc({ alg: 'RS256', typ: 'JWT' }) + '.' + enc({
    iss: sa.client_email, sub: sa.client_email,
    aud: 'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit',
    iat: now, exp: now + 3600, uid, claims,
  });
  const pem = sa.private_key.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const der = Uint8Array.from(atob(pem), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey('pkcs8', der, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(body));
  return body + '.' + b64u(sig);
}

export default {
  async fetch(req, env) {
    const cors = {
      'Access-Control-Allow-Origin': env.ALLOW_ORIGIN || '*',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Access-Control-Allow-Methods': 'POST,OPTIONS',
    };
    const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { ...cors, 'Content-Type': 'application/json' } });
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
    if (req.method !== 'POST') return json({ error: 'method' }, 405);
    try {
      const { idToken } = await req.json();
      if (!idToken) return json({ error: 'no token' }, 400);
      const v = await fetch('https://api.line.me/oauth2/v2.1/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ id_token: idToken, client_id: env.LINE_CHANNEL_ID }),
      });
      const p = await v.json();
      if (!v.ok || !p.sub) return json({ error: 'LINE 驗證失敗' }, 401);
      const boss = (env.BOSS_LINE_IDS || '').split(',').map((s) => s.trim()).filter(Boolean).includes(p.sub);
      const token = await signCustomToken(JSON.parse(env.FIREBASE_SERVICE_ACCOUNT), 'line:' + p.sub, { boss });
      return json({ token });
    } catch (e) {
      return json({ error: String(e && e.message || e) }, 500);
    }
  },
};
