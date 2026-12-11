// 화면 코드(public/device.js)가 만든 서명을 서버 코드가 그대로 받아들이는지 확인한다.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import * as client from '../public/device.js';
import { handleDevice, withDevice } from '../src/device-api.mjs';

const APP = new URL(JSON.parse(await readFile(new URL('../aleph.config.json', import.meta.url), 'utf8')).publicAppUrl);
const sha = value => createHash('sha256').update(value).digest();

test('11단계: 화면이 서명한 요청은 서버를 통과하고, 보내는 길에 바뀌면 거부된다', async () => {
  const tables = { devices: [], app_sessions: [], used_nonces: [] };
  const from = name => {
    const filters = [];
    const found = () => tables[name].filter(row => filters.every(([k, v]) => row[k] === v));
    const query = { select: () => query, eq: (k, v) => { filters.push([k, v]); return query; },
      maybeSingle: async () => ({ data: found()[0] ?? null, error: null }),
      insert: async row => { tables[name].push({ ...row }); return { error: null }; },
      then: (resolve, reject) => Promise.resolve({ data: found(), error: null }).then(resolve, reject) };
    return query;
  };
  const deps = { challengeKey: 'test-only', db: { from }, verify: async () => ({ userId: '00000000-0000-4000-8000-0000000000a0' }) };
  const run = async (handler, request) => {
    const out = {};
    const response = { setHeader() {}, status(code) { out.status = code; return { json(value) { out.body = value; } }; } };
    await handler({ query: {}, headers: {}, ...request }, response, deps);
    return out;
  };
  const api = async (path, options = {}) => {
    const out = await run(handleDevice, { method: options.method ?? 'GET', url: path, body: options.body && JSON.parse(options.body) });
    if (out.status >= 400) throw new Error(out.body.error);
    return out.body;
  };

  const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const rawId = randomBytes(32);
  Object.defineProperty(globalThis, 'location', { configurable: true, value: { origin: APP.origin } });
  Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { credentials: {
    create: async () => ({ rawId, response: { getPublicKey: () => pair.publicKey.export({ format: 'der', type: 'spki' }) } }),
    get: async ({ publicKey }) => {
      const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', origin: APP.origin,
        challenge: Buffer.from(publicKey.challenge).toString('base64url') }));
      const authenticatorData = Buffer.concat([sha(APP.hostname), Buffer.from([5, 0, 0, 0, 1])]);
      return { rawId, response: { clientDataJSON, authenticatorData,
        signature: sign('sha256', Buffer.concat([authenticatorData, sha(clientDataJSON)]), pair.privateKey) } };
    },
  } } });

  assert.deepEqual(await client.signedHeaders('GET', '/api/notes'), {}); // 확인 전에는 서명하지 않는다.
  await client.register(api, 'learner');
  await assert.rejects(client.open(api), /DEVICE_NOT_APPROVED/u);
  tables.devices[0].approved = true; // 운영자 승인
  await client.open(api);

  const guard = withDevice(async (_request, response) => response.status(200).json({ ok: true }));
  const send = async (method, path, body, serverBody = body && JSON.parse(body), url = path) => {
    const headers = Object.fromEntries(Object.entries(await client.signedHeaders(method, path, body))
      .map(([k, v]) => [k.toLowerCase(), v]));
    return (await run(guard, { method, url, headers, body: serverBody })).status;
  };
  const body = JSON.stringify({ title: '가', body: '나\n다' });
  assert.equal(await send('GET', '/api/notes'), 200);
  assert.equal(await send('GET', '/api/notes', undefined, {}), 200);
  assert.equal(await send('POST', '/api/notes', body), 200);
  assert.equal(await send('PUT', '/api/notes/1', body, { body: '나\n다', title: '가' }), 200); // 열쇠 순서는 상관없다.
  assert.equal(await send('PUT', '/api/notes/1', body, { title: '가', body: '바뀜' }), 403);
  assert.equal(await send('PUT', '/api/notes/1', body, undefined, '/api/notes/2'), 403);
  client.lock();
  assert.deepEqual(await client.signedHeaders('GET', '/api/notes'), {});
});
