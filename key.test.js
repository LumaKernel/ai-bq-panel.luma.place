// bun test
import { expect, test } from 'bun:test';
import { importSigningKey, parseKey, toCompact } from './key.js';

const ALG = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };

const fakeSaJson = async () => {
  const pair = await crypto.subtle.generateKey({ ...ALG, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ['sign', 'verify']);
  const der = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const b64 = btoa(String.fromCharCode(...der)).match(/.{1,64}/g).join('\n');
  const json = JSON.stringify({
    type: 'service_account', project_id: 'my-proj', private_key_id: '0123456789abcdef0123456789abcdef01234567',
    private_key: `-----BEGIN PRIVATE KEY-----\n${b64}\n-----END PRIVATE KEY-----\n`,
    client_email: 'reader@my-proj.iam.gserviceaccount.com',
  }, null, 2);
  return { json, publicKey: pair.publicKey };
};

test('JSON → 短縮形 (<1KB) → 復元した鍵の署名が元の公開鍵で検証できる', async () => {
  const { json, publicKey } = await fakeSaJson();
  const compact = toCompact(await parseKey(json));
  expect(compact.length).toBeLessThan(1024);
  expect(compact).toStartWith('bq1.');
  expect(compact).toEndWith('.reader@my-proj');

  const k = await parseKey(compact);
  expect({ email: k.email, kid: k.kid, project: k.project }).toEqual({
    email: 'reader@my-proj.iam.gserviceaccount.com', kid: '0123456789abcdef0123456789abcdef01234567', project: 'my-proj',
  });
  const msg = new TextEncoder().encode('hello');
  const sig = await crypto.subtle.sign(ALG, await importSigningKey(k.jwk), msg);
  expect(await crypto.subtle.verify(ALG, publicKey, sig, msg)).toBe(true);
});

test('改行入りペースト / base64(JSON) / 短縮形の再短縮が同じ結果', async () => {
  const { json } = await fakeSaJson();
  const compact = toCompact(await parseKey(json));
  expect(toCompact(await parseKey(btoa(json)))).toBe(compact);
  expect(toCompact(await parseKey(compact))).toBe(compact);
  expect(toCompact(await parseKey(`${compact.slice(0, 50)}\n${compact.slice(50)}`))).toBe(compact);
});

test('project を導出できない email (default compute SA) はそのまま保持', async () => {
  const { json } = await fakeSaJson();
  const k = await parseKey(json.replace('reader@my-proj.iam.gserviceaccount.com', '123-compute@developer.gserviceaccount.com'));
  const back = await parseKey(toCompact(k));
  expect(back.email).toBe('123-compute@developer.gserviceaccount.com');
  expect(back.project).toBeUndefined();
});
