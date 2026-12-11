import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { bodyHash, canonical, handleDevice, signingText, withDevice } from '../src/device-api.mjs';
import { signatureRehearsal } from '../scripts/signature-rehearsal.mjs';

const APP = new URL(JSON.parse(await readFile(new URL('../aleph.config.json', import.meta.url), 'utf8')).publicAppUrl);
const A = '00000000-0000-4000-8000-0000000000a0';
const B = '00000000-0000-4000-8000-0000000000b0';
const sha = value => createHash('sha256').update(value).digest();
const b64 = value => Buffer.from(value).toString('base64url');

function fakeDeps() {
  const tables = { devices: [], app_sessions: [], used_nonces: [] };
  const from = name => {
    const filters = [];
    const found = () => tables[name].filter(row => filters.every(([k, v]) => row[k] === v));
    const query = {
      select: () => query,
      eq: (k, v) => { filters.push([k, v]); return query; },
      maybeSingle: async () => ({ data: found()[0] ?? null, error: null }),
      insert: async row => {
        if (name === 'used_nonces' && tables[name].some(r => r.session_id === row.session_id && r.nonce === row.nonce)) {
          return { error: { code: '23505' } };
        }
        tables[name].push({ ...row });
        return { error: null };
      },
      then: (resolve, reject) => Promise.resolve({ data: found(), error: null }).then(resolve, reject),
    };
    return query;
  };
  return { tables, challengeKey: 'test-only', db: { from },
    verify: async token => ({ 'Bearer a': { userId: A }, 'Bearer b': { userId: B } })[token] ?? null };
}

async function call(handler, deps, { method = 'GET', url = '/api/device', token = 'a', body, headers = {} } = {}) {
  const out = {};
  const response = { setHeader() {}, status(code) { out.status = code; return { json(value) { out.body = value; } }; } };
  await handler({ method, url, body, query: {}, headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers } }, response, deps);
  return out;
}

// 인증기(Windows Hello 등)를 흉내 낸다. alg: 'ec' 또는 'rsa'
function authenticator(alg = 'ec') {
  const pair = alg === 'ec' ? generateKeyPairSync('ec', { namedCurve: 'P-256' }) : generateKeyPairSync('rsa', { modulusLength: 2048 });
  const credentialId = b64(randomBytes(32));
  return {
    register: { action: 'register', credentialId, publicKey: b64(pair.publicKey.export({ format: 'der', type: 'spki' })) },
    assert(challenge, sessionKey, { flags = 0x05, origin = APP.origin } = {}) {
      const client = Buffer.from(JSON.stringify({ type: 'webauthn.get', origin,
        challenge: b64(sha(`${challenge}.${canonical(sessionKey)}`)) }));
      const auth = Buffer.concat([sha(APP.hostname), Buffer.from([flags, 0, 0, 0, 1])]);
      return { action: 'open', credentialId, challenge, sessionKey, clientDataJSON: b64(client),
        authenticatorData: b64(auth), signature: b64(sign('sha256', Buffer.concat([auth, sha(client)]), pair.privateKey)) };
    },
  };
}

const appKey = () => {
  const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { crv, kty, x, y } = pair.publicKey.export({ format: 'jwk' });
  return { privateKey: pair.privateKey, jwk: { crv, kty, x, y } };
};

function signed(sessionId, key, { method = 'PUT', url = '/api/notes/1', body = { body: '원래' }, time = Date.now() } = {}) {
  const nonce = b64(randomBytes(18));
  const text = signingText({ method, path: url, time: String(time), nonce, hash: bodyHash({ body }) });
  return { method, url, body, headers: { 'x-app-session': sessionId, 'x-app-time': String(time), 'x-app-nonce': nonce,
    'x-app-signature': b64(sign('sha256', Buffer.from(text), { key: key.privateKey, dsaEncoding: 'ieee-p1363' })) } };
}

async function openSession(deps, device, key = appKey()) {
  const { body } = await call(handleDevice, deps);
  const opened = await call(handleDevice, deps, { method: 'POST', body: device.assert(body.challenge, key.jwk) });
  return { opened, key };
}

const protectedHandler = withDevice(async (_request, response) => response.status(200).json({ ok: true }));

test('11단계: 새 기기는 승인 대기이고, 요청 본문의 approved 로는 승인되지 않는다', async () => {
  const deps = fakeDeps();
  const device = authenticator();
  const added = await call(handleDevice, deps, { method: 'POST', body: { ...device.register, approved: true } });
  assert.equal(added.status, 201);
  assert.equal(added.body.approved, false);
  assert.match(added.body.deviceId, /^[0-9a-f]{16}$/u);
  const { opened } = await openSession(deps, device);
  assert.deepEqual([opened.status, opened.body.error], [403, 'DEVICE_NOT_APPROVED']);
  assert.equal(deps.tables.app_sessions.length, 0);
});

test('11단계: 승인된 기기만 앱 세션을 열고, 서명한 요청이 통과한다(EC·RSA)', async () => {
  for (const alg of ['ec', 'rsa']) {
    const deps = fakeDeps();
    const device = authenticator(alg);
    await call(handleDevice, deps, { method: 'POST', body: device.register });
    deps.tables.devices[0].approved = true;
    const { opened, key } = await openSession(deps, device);
    assert.equal(opened.status, 200);
    assert.equal((await call(protectedHandler, deps, signed(opened.body.sessionId, key))).status, 200);
  }
});

test('11단계: 서명 없음·경로·본문·메서드 변경·재전송·시간 초과·남의 세션·승인 취소는 거부', async () => {
  const deps = fakeDeps();
  const device = authenticator();
  await call(handleDevice, deps, { method: 'POST', body: device.register });
  deps.tables.devices[0].approved = true;
  const { opened, key } = await openSession(deps, device);
  const id = opened.body.sessionId;
  const why = async request => (await call(protectedHandler, deps, request)).body.error;
  const good = () => signed(id, key);

  assert.equal(await why({ method: 'GET', url: '/api/notes', headers: {} }), 'DEVICE_SIGNATURE_REQUIRED');
  assert.equal(await why({ ...good(), url: '/api/notes/2' }), 'SIGNATURE_MISMATCH');
  assert.equal(await why({ ...good(), body: { body: '바뀜' } }), 'SIGNATURE_MISMATCH');
  assert.equal(await why({ ...good(), method: 'DELETE' }), 'SIGNATURE_MISMATCH');
  assert.equal(await why(signed(id, appKey())), 'SIGNATURE_MISMATCH');
  assert.equal(await why(signed(id, key, { time: Date.now() - 5 * 60 * 1000 })), 'SIGNATURE_EXPIRED');
  assert.equal(await why({ ...good(), token: 'b' }), 'APP_SESSION_INVALID');
  const once = good();
  assert.equal((await call(protectedHandler, deps, once)).status, 200);
  assert.equal(await why(once), 'SIGNATURE_REPLAYED');
  deps.tables.devices[0].approved = false;
  assert.equal(await why(good()), 'DEVICE_NOT_APPROVED');
});

test('11단계: PIN 확인이 없거나 다른 사이트·다른 세션 키로 만든 확인은 거부', async () => {
  const deps = fakeDeps();
  const device = authenticator();
  await call(handleDevice, deps, { method: 'POST', body: device.register });
  deps.tables.devices[0].approved = true;
  const challenge = (await call(handleDevice, deps)).body.challenge;
  const key = appKey();
  for (const body of [
    device.assert(challenge, key.jwk, { flags: 0x01 }),
    device.assert(challenge, key.jwk, { origin: 'https://evil.example' }),
    { ...device.assert(challenge, key.jwk), sessionKey: appKey().jwk },
    { ...device.assert(challenge, key.jwk), challenge: `${challenge}x` },
  ]) {
    assert.equal((await call(handleDevice, deps, { method: 'POST', body })).status, 403);
  }
  assert.equal(deps.tables.app_sessions.length, 0);
});

test('11단계: 로그인 없이는 401, 모든 보호 자료 함수에 서명 검사가 붙어 있다', async () => {
  const deps = fakeDeps();
  assert.equal((await call(handleDevice, deps, { token: null })).status, 401);
  for (const file of ['notes.js', 'notes/[id].js', 'notes/[id]/restore.js', 'notices.js', 'notices/[id].js']) {
    const source = await readFile(new URL(`../api/${file}`, import.meta.url), 'utf8');
    assert.match(source, /export default withDevice\(handle\w+\);/u, file);
  }
  assert.deepEqual(await signatureRehearsal(), { signed: '허용', replay: 'SIGNATURE_REPLAYED',
    unsigned: 'DEVICE_SIGNATURE_REQUIRED', path: 'SIGNATURE_MISMATCH', body: 'SIGNATURE_MISMATCH' });
});

test('같은 확인 챌린지로는 앱 세션을 한 번만 연다', async () => {
  const deps = fakeDeps();
  const device = authenticator();
  await call(handleDevice, deps, { method: 'POST', body: device.register });
  deps.tables.devices[0].approved = true;
  const challenge = (await call(handleDevice, deps)).body.challenge;
  const body = device.assert(challenge, appKey().jwk);
  assert.equal((await call(handleDevice, deps, { method: 'POST', body })).status, 200);
  const again = await call(handleDevice, deps, { method: 'POST', body });
  assert.deepEqual([again.status, again.body.error], [403, 'CHALLENGE_INVALID']);
  assert.equal(deps.tables.app_sessions.length, 1);
});

test('세션을 만드는 사이에 승인이 회수되면 세션 번호를 주지 않는다', async () => {
  const deps = fakeDeps();
  const device = authenticator();
  await call(handleDevice, deps, { method: 'POST', body: device.register });
  deps.tables.devices[0].approved = true;
  const challenge = (await call(handleDevice, deps)).body.challenge;
  const push = deps.tables.app_sessions.push.bind(deps.tables.app_sessions);
  deps.tables.app_sessions.push = row => { deps.tables.devices[0].approved = false; return push(row); };
  const out = await call(handleDevice, deps, { method: 'POST', body: device.assert(challenge, appKey().jwk) });
  assert.deepEqual([out.status, out.body.error, out.body.sessionId], [403, 'DEVICE_NOT_APPROVED', undefined]);
});
