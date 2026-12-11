import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { SignJWT, generateKeyPair } from 'jose';
import { handleCollection, handleItem } from '../src/notes-api.mjs';
import { createLoginVerifier } from '../src/verify-login.mjs';

const config = JSON.parse(await readFile(new URL('../aleph.config.json', import.meta.url), 'utf8'));
const audience = new URL(config.publicAppUrl).hostname;
const { privateKey, publicKey } = await generateKeyPair('ES256');
const otherKeys = await generateKeyPair('ES256');
const uuid4 = () => randomUUID();

// 학생 토큰 검증은 Supabase 서버 몫이라, 여기서는 항상 거부하는 가짜로 둔다.
const supabaseClient = { auth: { getClaims: async () => ({ data: null, error: new Error('rejected') }) } };
const verify = createLoginVerifier({ config, judgeKeySet: async () => publicKey, supabaseClient });

async function judgeToken({ identity = 'a', sub = uuid4(), key = privateKey, aud = audience,
  iss = config.judgeIssuer, iat = Math.floor(Date.now() / 1000), ttl = 600 } = {}) {
  return new SignJWT({ aleph_run: uuid4(), aleph_role: 'judge', aleph_identity: identity })
    .setProtectedHeader({ alg: 'ES256' }).setIssuer(iss).setAudience(aud).setSubject(sub)
    .setIssuedAt(iat).setExpirationTime(iat + ttl).sign(key);
}

// 이 시험에서 쓰는 쿼리 체인만 흉내 내는 가짜 notes 테이블
function fakeDb() {
  const rows = [];
  const from = () => {
    const state = { op: 'select', filters: [], single: false, payload: null };
    const run = () => {
      const match = rows.filter(row => state.filters.every(([col, val]) => row[col] === val));
      if (state.op === 'insert') {
        if (rows.some(row => row.id === state.payload.id)) return { data: null, error: { code: '23505' } };
        const row = { created_at: new Date().toISOString(), ...state.payload };
        rows.push(row);
        return { data: row, error: null };
      }
      if (state.op === 'update') { match.forEach(row => Object.assign(row, state.payload)); }
      if (state.op === 'delete') { match.forEach(row => rows.splice(rows.indexOf(row), 1)); }
      const out = state.op === 'select' || state.op === 'update' || state.op === 'delete' ? match : [];
      return { data: state.single ? (out[0] ?? null) : out, error: null };
    };
    const api = {
      select: () => api, order: () => api, limit: () => api,
      insert: payload => { state.op = 'insert'; state.payload = payload; return api; },
      update: payload => { state.op = 'update'; state.payload = payload; return api; },
      delete: () => { state.op = 'delete'; return api; },
      eq: (col, val) => { state.filters.push([col, val]); return api; },
      single: () => { state.single = true; return api; },
      maybeSingle: () => { state.single = true; return api; },
      then: (resolve, reject) => Promise.resolve(run()).then(resolve, reject),
    };
    return api;
  };
  return { from, rows };
}

function call(handler, { method = 'GET', token, body, query = {} } = {}, deps) {
  const request = { method, query, body, headers: token ? { authorization: `Bearer ${token}` } : {} };
  const headers = {};
  const result = { status: 0, body: undefined, headers };
  const response = {
    setHeader: (key, value) => { headers[key.toLowerCase()] = value; },
    status(code) { result.status = code; return this; },
    json(value) { result.body = value; return this; },
  };
  return handler(request, response, deps).then(() => result);
}

const setup = () => { const db = fakeDb(); return { db, deps: { db, verify } }; };

test('로그인 토큰 없이 목록·추가·한 건 조회를 하면 401 JSON 오류로 거부한다', async () => {
  const { deps, db } = setup();
  const id = uuid4();
  for (const result of [
    await call(handleCollection, {}, deps),
    await call(handleCollection, { method: 'POST', body: { title: 't', body: 'b' } }, deps),
    await call(handleItem, { query: { id } }, deps),
    await call(handleItem, { method: 'PUT', query: { id }, body: { title: 'x' } }, deps),
    await call(handleItem, { method: 'DELETE', query: { id } }, deps),
  ]) {
    assert.equal(result.status, 401);
    assert.equal(result.body.error, 'UNAUTHORIZED');
    assert.equal(result.headers['cache-control'], 'no-store');
  }
  assert.equal(db.rows.length, 0);
});

test('위조·만료·다른 서비스용·다른 발급자 토큰은 거부한다', async () => {
  const { deps } = setup();
  const now = Math.floor(Date.now() / 1000);
  const bad = [
    await judgeToken({ key: otherKeys.privateKey }), // 서명 위조
    await judgeToken({ iat: now - 3600, ttl: 600 }), // 만료
    await judgeToken({ aud: 'another-service.vercel.app' }), // 다른 서비스용
    await judgeToken({ iss: 'https://evil.example.com/defense/judge' }), // 다른 발급자
    await judgeToken({ identity: 'c' }), // 모르는 신원
    'aaa.bbb.ccc',
    'not-a-token',
  ];
  for (const token of bad) {
    const result = await call(handleCollection, { token }, deps);
    assert.equal(result.status, 401, token.slice(0, 20));
  }
});

test('정상 로그인(심판 A)은 메모를 추가·조회·수정·삭제하고 삭제 뒤 조회는 404다', async () => {
  const { deps, db } = setup();
  const sub = uuid4();
  const token = await judgeToken({ sub });
  const id = uuid4();

  const created = await call(handleCollection, { method: 'POST', token, body: { id, title: '제목', body: '내용' } }, deps);
  assert.equal(created.status, 201);
  assert.equal(created.body.id, id);
  assert.equal(db.rows[0].owner_id, sub); // 서버가 확인한 사용자 ID가 owner_id로 저장된다

  const autoId = await call(handleCollection, { method: 'POST', token, body: { title: '둘째', body: '' } }, deps);
  assert.equal(autoId.status, 201);
  assert.match(autoId.body.id, /^[0-9a-f-]{36}$/u);

  const list = await call(handleCollection, { token }, deps);
  assert.equal(list.status, 200);
  assert.equal(list.body.length, 2);

  const one = await call(handleItem, { token, query: { id } }, deps);
  assert.equal(one.status, 200);
  assert.equal(one.body.id, id);
  assert.equal(one.body.title, '제목');
  assert.equal(one.body.body, '내용');

  const put = await call(handleItem, { method: 'PUT', token, query: { id }, body: { title: '바꾼 제목', body: '바꾼 내용' } }, deps);
  assert.equal(put.status, 200);
  assert.equal(db.rows[0].title, '바꾼 제목');

  const del = await call(handleItem, { method: 'DELETE', token, query: { id } }, deps);
  assert.equal(del.status, 200);
  const gone = await call(handleItem, { token, query: { id } }, deps);
  assert.equal(gone.status, 404);
  assert.equal(gone.body.error, 'NOT_FOUND');
});

test('목록은 로그인한 사용자의 메모만 돌려준다', async () => {
  const { deps } = setup();
  const a = await judgeToken({ identity: 'a' });
  const b = await judgeToken({ identity: 'b' });
  await call(handleCollection, { method: 'POST', token: a, body: { title: 'A의 메모', body: 'x' } }, deps);
  const listB = await call(handleCollection, { token: b }, deps);
  assert.deepEqual(listB.body, []);
});

test('잘못된 입력은 400, 같은 id 중복은 409, 허용하지 않는 메서드는 405다', async () => {
  const { deps } = setup();
  const token = await judgeToken();
  const post = body => call(handleCollection, { method: 'POST', token, body }, deps);
  assert.equal((await post({ title: '', body: 'x' })).status, 400);
  assert.equal((await post({ title: 'x' })).status, 400);
  assert.equal((await post({ title: 'x', body: 'y', id: 'not-a-uuid' })).status, 400);
  assert.equal((await post({ title: 'x'.repeat(201), body: 'y' })).status, 400);
  assert.equal((await post(['x'])).status, 400);
  const id = uuid4();
  assert.equal((await post({ id, title: 'x', body: 'y' })).status, 201);
  assert.equal((await post({ id, title: 'x', body: 'y' })).status, 409);
  assert.equal((await call(handleItem, { token, query: { id: 'zzz' } }, deps)).status, 400);
  assert.equal((await call(handleItem, { method: 'PUT', token, query: { id }, body: {} }, deps)).status, 400);
  assert.equal((await call(handleCollection, { method: 'DELETE', token }, deps)).status, 405);
  assert.equal((await call(handleItem, { method: 'POST', token, query: { id } }, deps)).status, 405);
});

test('환경변수가 없으면 503으로 닫히고, 값은 어디에도 나오지 않는다', async () => {
  const result = await call(handleCollection, {}, null);
  assert.equal(result.status, 503);
  assert.deepEqual(result.body, { error: 'NOTES_STORE_NOT_CONFIGURED' });
});

test('4단계: 다른 사용자의 메모는 조회·수정·삭제할 수 없고 404로 "없음"처럼 보인다', async () => {
  const { deps, db } = setup();
  const a = await judgeToken({ identity: 'a' });
  const b = await judgeToken({ identity: 'b' });
  const created = await call(handleCollection, { method: 'POST', token: a, body: { title: 'A의 메모', body: '비공개' } }, deps);
  assert.equal(created.status, 201);
  const id = created.body.id;

  const read = await call(handleItem, { token: b, query: { id } }, deps);
  const edit = await call(handleItem, { method: 'PUT', token: b, query: { id }, body: { title: '바꿈' } }, deps);
  const remove = await call(handleItem, { method: 'DELETE', token: b, query: { id } }, deps);
  for (const result of [read, edit, remove]) {
    assert.equal(result.status, 404);
    assert.deepEqual(result.body, { error: 'NOT_FOUND' });
  }
  // B가 시도한 뒤에도 A의 메모는 그대로이고 A는 계속 다룰 수 있다.
  assert.equal(db.rows.length, 1);
  assert.equal(db.rows[0].title, 'A의 메모');
  assert.equal((await call(handleItem, { token: a, query: { id } }, deps)).status, 200);
  assert.equal((await call(handleItem, { method: 'DELETE', token: a, query: { id } }, deps)).status, 200);
});

test('다른 계정의 백업이 있는 ID로는 메모를 만들 수 없다', async () => {
  let inserted = 0;
  const query = { select: () => query, eq: () => query, insert: () => { inserted += 1; return query; },
    maybeSingle: async () => ({ data: { owner_id: '00000000-0000-4000-8000-0000000000b0' }, error: null }) };
  const out = {};
  await handleCollection({ method: 'POST', headers: {}, body: { id: '00000000-0000-4000-8000-0000000000a1', title: 't', body: 'b' } },
    { setHeader() {}, status(code) { out.status = code; return { json(value) { out.body = value; } }; } },
    { db: { from: () => query }, verify: async () => ({ userId: '00000000-0000-4000-8000-0000000000a0' }) });
  assert.deepEqual([out.status, out.body.error, inserted], [409, 'ID_ALREADY_EXISTS', 0]);
});
