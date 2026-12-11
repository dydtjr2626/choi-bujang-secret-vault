// 11단계: 임시 키와 가짜 DB로 서명 검사를 흉내 낸다. 실제 DB·계정·기기 키를 쓰지 않는다.
//   node scripts/signature-rehearsal.mjs
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { bodyHash, checkDevice, signingText } from '../src/device-api.mjs';

export async function signatureRehearsal() {
  const userId = '00000000-0000-4000-8000-0000000000a0';
  const sessionId = '00000000-0000-4000-8000-0000000000c1';
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const used = new Set();
  const rows = {
    app_sessions: { device_id: 'a'.repeat(16), public_key: publicKey.export({ format: 'jwk' }),
      expires_at: new Date(Date.now() + 60000).toISOString() },
    devices: { approved: true },
  };
  const db = { from: table => {
    const query = { select: () => query, eq: () => query, maybeSingle: async () => ({ data: rows[table], error: null }),
      insert: async ({ nonce }) => (used.has(nonce) ? { error: { code: '23505' } } : (used.add(nonce), { error: null })) };
    return query;
  } };
  const request = (path, body) => {
    const time = String(Date.now());
    const nonce = randomBytes(18).toString('base64url');
    const text = signingText({ method: 'PUT', path, time, nonce, hash: bodyHash({ body }) });
    const signature = sign('sha256', Buffer.from(text), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
    return { method: 'PUT', url: path, body, headers: { 'x-app-session': sessionId, 'x-app-time': time,
      'x-app-nonce': nonce, 'x-app-signature': signature } };
  };
  const ask = async input => (await checkDevice(input, { userId }, { db }))?.[1] ?? '허용';
  const path = '/api/notes/00000000-0000-4000-8000-000000000001';
  const good = request(path, { body: '원래 내용' });
  return {
    signed: await ask(good),
    replay: await ask(good),
    unsigned: await ask({ ...good, headers: {} }),
    path: await ask({ ...request(path, { body: '원래 내용' }), url: path.replace(/1$/u, '2') }),
    body: await ask({ ...request(path, { body: '원래 내용' }), body: { body: '바뀐 내용' } }),
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.stdout.write(`${JSON.stringify(await signatureRehearsal(), null, 2)}\n`);
}
