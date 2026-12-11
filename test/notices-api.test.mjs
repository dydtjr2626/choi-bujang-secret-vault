import assert from 'node:assert/strict';
import { test } from 'node:test';
import { handleNotice, handleNotices } from '../src/notices-api.mjs';

const deps = { verify: async token => (token === 'Bearer student' ? { userId: 'student' } : null) };
async function call(handler, method, { token, id, body } = {}) {
  const out = {};
  const response = { setHeader() {}, status(code) { out.status = code; return { json(value) { out.body = value; } }; } };
  await handler({ method, headers: token ? { authorization: `Bearer ${token}` } : {}, query: { id }, body }, response, deps);
  return out;
}

test('8단계 공지: 로그인한 사람은 읽고, 자원 ID는 notice: 로 시작한다', async () => {
  const list = await call(handleNotices, 'GET', { token: 'student' });
  assert.equal(list.status, 200);
  assert.ok(list.body.every(item => item.resourceId === `notice:${item.id}`));
  assert.equal((await call(handleNotice, 'GET', { token: 'student', id: 'notice-1' })).status, 200);
  assert.equal((await call(handleNotice, 'GET', { token: 'student', id: 'teacher-1' })).status, 404);
});

test('8단계 공지: 로그인 없이는 401, 학생의 쓰기는 role 을 지어내도 403', async () => {
  for (const method of ['GET', 'PUT']) assert.equal((await call(handleNotice, method, { id: 'notice-1' })).status, 401);
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
    const out = await call(handleNotice, method, { token: 'student', id: 'notice-1', body: { role: 'teacher', title: 'x' } });
    assert.deepEqual([out.status, out.body.error], [403, 'FORBIDDEN_ZONE'], method);
    assert.equal((await call(handleNotices, method, { token: 'student' })).status, 403, method);
  }
});
