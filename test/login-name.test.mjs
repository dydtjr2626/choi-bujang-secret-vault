import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createLoginLimiters, handleSession } from '../src/session-api.mjs';

function setup() {
  const user = { id: 'u1', email: 'learner@example.test', app_metadata: {}, user_metadata: { display_name: '가짜이름' } };
  const signedOut = [];
  const auth = {
    signInWithPassword: async ({ password }) => (password === 'ok'
      ? { data: { user: structuredClone(user), session: { access_token: 't', refresh_token: 'r', expires_in: 3600 } }, error: null }
      : { data: null, error: { code: 'invalid_credentials' } }),
    admin: {
      updateUserById: async (_id, { app_metadata: meta }) => { Object.assign(user.app_metadata, meta); return {}; },
      signOut: async token => { signedOut.push(token); return {}; },
    },
  };
  const xdr = { isBlocked: () => 0, failure: async () => ({}), success: async () => {} };
  const deps = { newAuthClient: () => ({ auth }), xdr, xdrSinks: [] };
  const limiters = createLoginLimiters();
  const login = async (name, password = 'ok') => {
    const out = { cookies: null };
    const response = { setHeader: (k, v) => { if (k === 'Set-Cookie') out.cookies = v; },
      status(code) { out.status = code; return { json(value) { out.body = value; } }; } };
    await handleSession({ method: 'POST', headers: { 'x-vault-request': '1' },
      body: { email: user.email, password, name } }, response, deps, limiters);
    return out;
  };
  return { user, signedOut, login };
}

test('로그인 이름: 첫 로그인에 등록하고 이후에는 이름이 같아야 한다', async () => {
  const { user, signedOut, login } = setup();
  const first = await login('  연습   학생 ');
  assert.deepEqual([first.status, first.body.name], [200, '연습 학생']);
  assert.equal(user.app_metadata.display_name, '연습 학생');
  assert.equal((await login('연습 학생')).status, 200);
  for (const wrong of ['다른 사람', '', '가짜이름']) {
    const out = await login(wrong);
    assert.deepEqual([out.status, out.body.error, out.cookies], [401, 'INVALID_CREDENTIALS', null]);
  }
  assert.equal(signedOut.length, 3);
  assert.equal((await login('연습 학생', 'bad')).status, 401);
});

test('로그인 이름: 20자를 넘거나 제어 문자가 있으면 400', async () => {
  const { login } = setup();
  assert.equal((await login('가'.repeat(21))).status, 400);
  assert.equal((await login('가\u0000나')).status, 400);
});

test('같은 계정의 동시 로그인 시도는 하나만 비밀번호를 확인한다', async () => {
  const { login } = setup();
  const [first, second] = await Promise.all([login('연습 학생', 'bad'), login('연습 학생', 'bad')]);
  assert.deepEqual([first.status, second.status].sort(), [401, 429]);
  assert.equal((await login('연습 학생')).status, 200);
});
