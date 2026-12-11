import assert from 'node:assert/strict';
import { test } from 'node:test';
import { withDevice } from '../src/device-api.mjs';
import { handleWarRoom, virtualRuns } from '../src/war-room-api.mjs';

const A = '00000000-0000-4000-8000-0000000000a0';

function fake(tables) {
  const from = name => {
    const query = { select: () => query, eq: () => query, order: () => query, limit: () => query,
      insert: async row => { (tables[name] ??= []).push(row); return { error: null }; },
      maybeSingle: async () => ({ data: null, error: null }),
      then: (resolve, reject) => Promise.resolve(tables[name]
        ? { data: tables[name], error: null } : { data: null, error: { code: 'PGRST205' } }).then(resolve, reject) };
    return query;
  };
  return { db: { from }, verify: async token => (token === 'Bearer a' ? { userId: A } : null) };
}

async function call(handler, deps, request) {
  const out = { headers: {} };
  const response = { setHeader: (k, v) => { out.headers[k.toLowerCase()] = v; },
    status(code) { out.status = code; return { json(value) { out.body = value; } }; } };
  await handler({ method: 'GET', url: '/api/war-room', query: {}, headers: {}, ...request }, response, deps);
  return out;
}

test('12단계: 가상 사건은 지금 판정기·탐지의 실제 값이고 모두 기대와 같다', async () => {
  const runs = await virtualRuns();
  assert.equal(runs.length, 6);
  for (const run of runs) assert.equal(run.actual, run.expected, run.label);
});

test('12단계: 작전실은 로그인과 서명이 필요하고, 읽지 못한 값은 0으로 꾸미지 않으며 본문을 싣지 않는다', async () => {
  const deps = fake({ devices: [{ approved: true }, { approved: false }],
    note_audit: [{ action: 'insert' }, { action: 'restore' }] });
  assert.equal((await call(handleWarRoom, deps, {})).status, 401);
  const unsigned = await call(withDevice(handleWarRoom), deps, { headers: { authorization: 'Bearer a' } });
  assert.deepEqual([unsigned.status, unsigned.body.error], [403, 'DEVICE_SIGNATURE_REQUIRED']);
  const out = await call(handleWarRoom, deps, { headers: { authorization: 'Bearer a' } });
  assert.equal(out.status, 200);
  assert.deepEqual(out.body.devices, { approved: 1, pending: 1 });
  assert.equal(out.body.recovery.backups, null);
  assert.deepEqual(out.body.recovery.audit, { insert: 1, update: 0, delete: 0, restore: 1 });
  assert.doesNotMatch(JSON.stringify(out.body), /"(title|body)"/u);
});

test('12단계: 로그인한 요청은 요청 ID와 가린 경로로 기록하고, 익명 요청은 저장하지 않는다', async () => {
  const tables = {};
  const deps = fake(tables);
  const handler = withDevice(async (_request, response) => response.status(401).json({ error: 'UNAUTHORIZED' }));
  const url = '/api/notes/00000000-0000-4000-8000-0000000000b1';
  const anonymous = await call(handler, deps, { url });
  assert.match(anonymous.headers['x-request-id'], /^[0-9a-f-]{36}$/u);
  assert.equal(tables.war_log, undefined);
  const denied = await call(handler, deps, { url, headers: { authorization: 'Bearer a' } });
  assert.equal(denied.status, 403);
  assert.deepEqual([tables.war_log[0].route, tables.war_log[0].status, tables.war_log[0].request_id],
    ['/api/notes/:id', 403, denied.headers['x-request-id']]);
});

test('서명 뒤 질의문 id 로 다른 자료를 고르면 거부한다', async () => {
  const handler = withDevice(async (_request, response) => response.status(200).json({}));
  const rows = { app_sessions: [{ device_id: 'a'.repeat(16), expires_at: new Date(Date.now() + 60000).toISOString() }],
    devices: [{ approved: true }] };
  const deps = fake(rows);
  deps.db = { from: name => { const q = { select: () => q, eq: () => q, insert: async () => ({ error: null }),
    maybeSingle: async () => ({ data: rows[name]?.[0] ?? null, error: null }) }; return q; } };
  const out = await call(handler, deps, { url: '/api/notes/aaa?id=bbb', query: { id: 'bbb' }, headers: {
    authorization: 'Bearer a', 'x-app-session': '00000000-0000-4000-8000-0000000000c1',
    'x-app-time': String(Date.now()), 'x-app-nonce': 'n'.repeat(24), 'x-app-signature': 'AAAA' } });
  assert.deepEqual([out.status, out.body.error], [403, 'SIGNATURE_MISMATCH']);
});

test('신원 확인이 처음에 실패하면 두 번째 성공으로 서명 검사를 건너뛰지 못한다', async () => {
  let calls = 0;
  const deps = fake({});
  deps.verify = async () => { calls += 1; if (calls === 1) throw new Error('temporary'); return { userId: A }; };
  const handler = withDevice(async (request, response, inner) => {
    const who = await inner.verify('Bearer a');
    return response.status(who ? 200 : 401).json({});
  });
  assert.equal((await call(handler, deps, { url: '/api/notes' })).status, 401);
  assert.equal(calls, 1);
});

test('서버 기록의 경로는 형식과 관계없이 ID를 가린다', async () => {
  const tables = {};
  await call(withDevice(async () => {}), fake(tables), { url: '/api/notices/secret-name-1', headers: { authorization: 'Bearer a' } });
  assert.equal(tables.war_log[0].route, '/api/notices/:id');
});
