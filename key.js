// SA 鍵の読み込みと短縮形。
// 短縮形: "bq1.<b64u(p||q)>.<b64u(kid bytes)>.<email>"  (~400文字)
//   RSA 秘密鍵は素因数 p,q と e=65537 から n,d,dp,dq,qi を復元できるので p,q だけ持つ。
//   email の ".iam.gserviceaccount.com" は省略可。kid は空でも可 (その場合 OAuth 交換で動く)。
// 変更時の注意: 形式を変えるなら prefix を bq2 にして bq1 の読み込みは残す (保存済みパスワードが壊れるため)。key.test.js も更新。

const PREFIX = 'bq1';
const E = 65537n;
const SA_SUFFIX = '.iam.gserviceaccount.com';
const ALG = Object.freeze({ name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' });

export const b64u = (bytes) => btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(''))
  .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
export const unb64u = (s) => Uint8Array.from(atob(s.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0));

const toBig = (bytes) => bytes.reduce((acc, b) => (acc << 8n) | BigInt(b), 0n);
const fromBig = (n) => {
  const hex = n.toString(16);
  const h = hex.length % 2 ? `0${hex}` : hex;
  return Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
};
const mod = (a, m) => ((a % m) + m) % m;
const modInv = (a, m) => {
  const go = (r0, r1, s0, s1) => (r1 === 0n ? (r0 === 1n ? mod(s0, m) : null) : go(r1, r0 - (r0 / r1) * r1, s1, s0 - (r0 / r1) * s1));
  const v = go(mod(a, m), m, 1n, 0n);
  if (v === null) throw new Error('逆元が存在しない (鍵が壊れている)');
  return v;
};

export const jwkFromPQ = (pBytes, qBytes) => {
  const p = toBig(pBytes);
  const q = toBig(qBytes);
  const d = modInv(E, (p - 1n) * (q - 1n));
  const enc = (x) => b64u(fromBig(x));
  return Object.freeze({
    kty: 'RSA', alg: 'RS256', e: enc(E), n: enc(p * q), d: enc(d), p: enc(p), q: enc(q),
    dp: enc(d % (p - 1n)), dq: enc(d % (q - 1n)), qi: enc(modInv(q, p)),
  });
};

const expandEmail = (e) => (e.includes('@') && !e.split('@')[1].includes('.') ? `${e}${SA_SUFFIX}` : e);
const shortEmail = (e) => (e.endsWith(SA_SUFFIX) ? e.slice(0, -SA_SUFFIX.length) : e);
// name@<project>.iam.gserviceaccount.com のときだけ project を導出できる
export const projectOfEmail = (e) => /@([^.]+)\.iam\.gserviceaccount\.com$/.exec(e)?.[1];

const pemToDer = (pem) => unb64u(pem.replace(/-----[^-]+-----|\s+/g, '').replaceAll('+', '-').replaceAll('/', '_'));

const parseCompact = (s) => {
  const [prefix, pq, kidB64, ...rest] = s.split('.');
  const email = expandEmail(rest.join('.'));
  if (prefix !== PREFIX || !pq || !email.includes('@')) throw new Error('短縮鍵の形式が不正');
  const bytes = unb64u(pq);
  if (bytes.length % 2) throw new Error('短縮鍵の p||q 長が奇数');
  const half = bytes.length / 2;
  const kid = kidB64 ? Array.from(unb64u(kidB64), (b) => b.toString(16).padStart(2, '0')).join('') : undefined;
  return Object.freeze({
    email, kid, project: projectOfEmail(email), jwk: jwkFromPQ(bytes.slice(0, half), bytes.slice(half)),
  });
};

const parseJson = async (text) => {
  const k = JSON.parse(text);
  if (typeof k !== 'object' || k === null || k.type !== 'service_account'
    || typeof k.private_key !== 'string' || typeof k.client_email !== 'string') {
    throw new Error('service account key JSON ではない');
  }
  const key = await crypto.subtle.importKey('pkcs8', pemToDer(k.private_key), ALG, true, ['sign']);
  const { kty, e, n, d, p, q, dp, dq, qi } = await crypto.subtle.exportKey('jwk', key);
  return Object.freeze({
    email: k.client_email, kid: k.private_key_id, project: k.project_id,
    jwk: Object.freeze({ kty, alg: 'RS256', e, n, d, p, q, dp, dq, qi }),
  });
};

// PW 欄の値 → { email, kid, project, jwk }。生JSON / base64(JSON) / 短縮形 を受け付ける
export const parseKey = async (pw) => {
  const t = pw.replace(/\s+/g, ' ').trim();
  if (t.startsWith(`${PREFIX}.`)) return parseCompact(t.replaceAll(' ', ''));
  return parseJson(t.startsWith('{') ? t : new TextDecoder().decode(unb64u(t.replaceAll(' ', ''))));
};

export const toCompact = (k) => {
  const p = unb64u(k.jwk.p);
  const q = unb64u(k.jwk.q);
  const len = Math.max(p.length, q.length);
  const pad = (b) => Uint8Array.from([...new Uint8Array(len - b.length), ...b]);
  const kid = k.kid && /^([0-9a-f]{2})+$/i.test(k.kid) ? b64u(Uint8Array.from(k.kid.match(/../g), (x) => parseInt(x, 16))) : '';
  return `${PREFIX}.${b64u(Uint8Array.from([...pad(p), ...pad(q)]))}.${kid}.${shortEmail(k.email)}`;
};

export const importSigningKey = (jwk) => crypto.subtle.importKey('jwk', jwk, ALG, false, ['sign']);
