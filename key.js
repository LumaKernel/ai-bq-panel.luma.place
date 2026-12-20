#!/usr/bin/env bun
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

// 短縮形 → 完全な SA key JSON (private_key は PKCS#8 PEM で再生成)
export const toSaJson = async (k) => {
  const key = await crypto.subtle.importKey('jwk', { ...k.jwk, ext: true }, ALG, true, ['sign']);
  const der = new Uint8Array(await crypto.subtle.exportKey('pkcs8', key));
  const b64 = btoa(Array.from(der, (b) => String.fromCharCode(b)).join('')).match(/.{1,64}/g).join('\n');
  return JSON.stringify({
    type: 'service_account', project_id: k.project, private_key_id: k.kid,
    private_key: `-----BEGIN PRIVATE KEY-----\n${b64}\n-----END PRIVATE KEY-----\n`,
    client_email: k.email, token_uri: 'https://oauth2.googleapis.com/token',
  }, null, 2);
};

// ---------- CLI (bun ./key.js / node ./key.js)。ブラウザでは import.meta.main が無いので実行されない
const HELP = `usage: ./key.js <command> [input]
  compact <sa.json|->   SA key JSON (生/base64) → 短縮形 bq1.… (~400字) を出力
  expand  <bq1.…|file|->  短縮形 → SA key JSON を出力 (秘密鍵を含むので扱い注意)
  info    <input|->     秘密を出さずに email / kid / project / 鍵長 を表示
  help                  このヘルプ
input: ファイルパス、"-" で stdin、または値そのもの`;

const readInput = async (arg) => {
  if (arg === undefined) throw new Error('input が無い (help 参照)');
  if (arg === '-') {
    const chunks = [];
    for await (const c of process.stdin) chunks.push(c);
    return Buffer.concat(chunks).toString('utf8');
  }
  if (arg.startsWith('bq1.') || arg.trim().startsWith('{')) return arg;
  const { readFile } = await import('node:fs/promises');
  return readFile(arg, 'utf8');
};

const cli = async ([cmd, arg]) => {
  switch (cmd) {
    case undefined: case 'help': case '-h': case '--help':
      return HELP;
    case 'compact': return toCompact(await parseKey(await readInput(arg)));
    case 'expand': return toSaJson(await parseKey(await readInput(arg)));
    case 'info': {
      const k = await parseKey(await readInput(arg));
      return JSON.stringify({ email: k.email, kid: k.kid, project: k.project, bits: unb64u(k.jwk.n).length * 8, compactLength: toCompact(k).length });
    }
    default: throw new Error(`unknown command: ${cmd}\n\n${HELP}`);
  }
};

if (import.meta.main) {
  cli(process.argv.slice(2)).then(
    (out) => { console.log(out); },
    (e) => { console.error(e instanceof Error ? e.message : String(e)); process.exitCode = 1; },
  );
}
