import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { handleCollection } from '../src/notes-api.mjs';
import { createLoginLimiters, handleSession } from '../src/session-api.mjs';
import { ACCESS_COOKIE, REFRESH_COOKIE, bearerFrom } from '../src/session-cookie.mjs';

// 가짜 Supabase Auth: 비밀번호 'right-password'만 통과, 토큰 'at-1'/'rt-1'만 유효.
function fakeAuth(log = []) {
  const session = { access_token: 'at-1', refresh_token: 'rt-1', expires_in: 3600 };
  const user = { id: '11111111-1111-4111-8111-111111111111', email: 'a@example.test' };
  return () => ({ auth: {
    signInWithPassword: async ({ password }) => (password === 'right-password'
      ? { data: { session, user }, error: null }
      : { data: { session: null, user: null }, error: { code: 'invalid_credentials', status: 400 } }),
    getUser: async token => ({ data: { user: token === 'at-1' ? user : null } }),
    refreshSession: async ({ refresh_token: token }) => (token === 'rt-1'
      ? { data: { session: { ...session, access_token: 'at-2' }, user } } : { data: { session: null, user: null } }),
    admin: { signOut: async (token, scope) => { log.push(['signOut', token, scope]); return { error: null }; } },
  } });
}

function call(handler, { method = 'GET', headers = {}, body } = {}, ...rest) {
  const request = { method, headers, body, query: {} };
  const result = { status: 0, body: undefined, headers: {} };
  const response = {
    setHeader: (key, value) => { result.headers[key.toLowerCase()] = value; },
    status(code) { result.status = code; return this; },
    json(value) { result.body = value; return this; },
  };
  return handler(request, response, ...rest).then(() => result);
}

const app = { 'x-vault-request': '1', 'sec-fetch-site': 'same-origin' };
const deps = (log) => ({ newAuthClient: fakeAuth(log) });

test('5단계: 로그인 성공 시 토큰은 본문이 아니라 HttpOnly·Secure·SameSite=Strict 쿠키로만 내려간다', async () => {
  const result = await call(handleSession, { method: 'POST', headers: app,
    body: { email: 'a@example.test', password: 'right-password' } }, deps(), createLoginLimiters());
  assert.equal(result.status, 200);
  assert.deepEqual(result.body, { email: 'a@example.test' });
  assert.ok(!JSON.stringify(result.body).includes('at-1'));
  const cookies = result.headers['set-cookie'];
  assert.equal(cookies.length, 2);
  for (const cookie of cookies) {
    assert.match(cookie, /^__Host-/u);
    for (const flag of ['HttpOnly', 'Secure', 'SameSite=Strict', 'Path=/']) assert.ok(cookie.includes(flag), flag);
  }
});

test('5단계: 틀린 비밀번호는 401, 같은 곳에서 5번 틀리면 429로 잠시 막는다', async () => {
  const limiter = createLoginLimiters();
  const wrong = () => call(handleSession, { method: 'POST', headers: { ...app, 'x-forwarded-for': '203.0.113.9' },
    body: { email: 'a@example.test', password: 'nope' } }, deps(), limiter);
  for (let i = 0; i < 5; i += 1) assert.equal((await wrong()).status, 401);
  const blocked = await wrong();
  assert.equal(blocked.status, 429);
  assert.ok(Number(blocked.headers['retry-after']) > 0);
});

test('5단계: 전용 머리글이 없거나 다른 사이트에서 온 요청은 403(CSRF 방어)', async () => {
  const body = { email: 'a@example.test', password: 'right-password' };
  for (const headers of [{}, { 'x-vault-request': '1', 'sec-fetch-site': 'cross-site' }]) {
    const result = await call(handleSession, { method: 'POST', headers, body }, deps(), createLoginLimiters());
    assert.equal(result.status, 403);
    assert.deepEqual(result.body, { error: 'CSRF_CHECK_FAILED' });
  }
  // 쿠키만 있고 전용 머리글이 없으면 메모 API도 토큰을 쓰지 않는다.
  assert.equal(bearerFrom({ headers: { cookie: `${ACCESS_COOKIE}=at-1` } }), undefined);
  assert.equal(bearerFrom({ headers: { ...app, cookie: `${ACCESS_COOKIE}=at-1` } }), 'Bearer at-1');
  assert.equal(bearerFrom({ headers: { authorization: 'Bearer judge', cookie: `${ACCESS_COOKIE}=at-1` } }), 'Bearer judge');
});

test('5단계: 로그인 확인은 만료된 접근 토큰을 refresh 쿠키로 갱신하고, 로그아웃은 세션을 무효화한다', async () => {
  const renewed = await call(handleSession, { headers: { ...app, cookie: `${ACCESS_COOKIE}=old; ${REFRESH_COOKIE}=rt-1` } }, deps());
  assert.equal(renewed.status, 200);
  assert.ok(renewed.headers['set-cookie'][0].startsWith(`${ACCESS_COOKIE}=at-2;`));

  const none = await call(handleSession, { headers: app }, deps());
  assert.equal(none.status, 401);

  const log = [];
  const out = await call(handleSession, { method: 'DELETE', headers: { ...app, cookie: `${ACCESS_COOKIE}=at-1` } }, deps(log));
  assert.equal(out.status, 200);
  assert.deepEqual(log, [['signOut', 'at-1', 'local']]);
  for (const cookie of out.headers['set-cookie']) assert.match(cookie, /Max-Age=0$/u);
});

test('5단계: 쿠키 인증도 메모 API의 토큰 검증을 그대로 거친다', async () => {
  const seen = [];
  const verify = async header => { seen.push(header); return null; };
  const result = await call(handleCollection, { headers: { ...app, cookie: `${ACCESS_COOKIE}=forged` } }, { db: {}, verify });
  assert.equal(result.status, 401);
  assert.deepEqual(seen, ['Bearer forged']);
});

test('5단계: 화면 코드에 Supabase 주소·공개 키·라이브러리가 없다', async () => {
  const files = ['public/index.html', 'public/app.js', 'public/app.css'];
  for (const file of files) {
    const text = await readFile(new URL(`../${file}`, import.meta.url), 'utf8');
    assert.doesNotMatch(text, /sb_publishable_|sb_secret_|supabase\.co|eyJhbGci|vendor\/supabase/iu, file);
  }
});

test('5단계: IP를 바꿔 가며 한 계정을 노려도 15분에 10번 틀리면 그 계정은 맞는 비밀번호로도 잠시 429', async () => {
  const limiters = createLoginLimiters();
  const attempt = (n, password) => call(handleSession, { method: 'POST',
    headers: { ...app, 'x-forwarded-for': `198.51.100.${n}` },
    body: { email: 'A@Example.test', password } }, deps(), limiters);
  for (let i = 0; i < 10; i += 1) assert.equal((await attempt(i, 'nope')).status, 401);
  const locked = await attempt(50, 'right-password');
  assert.equal(locked.status, 429);
  assert.equal(locked.headers['set-cookie'], undefined);
  // 다른 계정은 영향을 받지 않는다.
  const other = await call(handleSession, { method: 'POST', headers: { ...app, 'x-forwarded-for': '198.51.100.99' },
    body: { email: 'b@example.test', password: 'right-password' } }, deps(), limiters);
  assert.equal(other.status, 200);
});

test('5단계: 잠금은 시간이 지나면 풀린다', async () => {
  let clock = 0;
  const limiters = createLoginLimiters(() => clock);
  const attempt = (n, password) => call(handleSession, { method: 'POST',
    headers: { ...app, 'x-forwarded-for': `192.0.2.${n}` },
    body: { email: 'a@example.test', password } }, deps(), limiters);
  for (let i = 0; i < 10; i += 1) await attempt(i, 'nope');
  assert.equal((await attempt(20, 'right-password')).status, 429);
  clock += 15 * 60 * 1000 + 1;
  assert.equal((await attempt(21, 'right-password')).status, 200);
});
