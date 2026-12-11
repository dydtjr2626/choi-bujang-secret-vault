import assert from 'node:assert/strict';
import { test } from 'node:test';
import { contentHash, handleRestore } from '../src/restore-api.mjs';

const A = '00000000-0000-4000-8000-0000000000a0';
const B = '00000000-0000-4000-8000-0000000000b0';
const NOTE = '00000000-0000-4000-8000-0000000000b1'; // 시험용 가짜 DB의 B 메모
const OTHER = '00000000-0000-4000-8000-0000000000b2';

// 메모·사본·감사 표를 흉내 내는 작은 가짜 DB.
function fakeDb() {
  const row = (id, owner, title, body) => ({ id, owner_id: owner, title, body, created_at: '2026-12-01T00:00:00Z' });
  const tables = {
    notes: [row(NOTE, B, '원본', '원래 내용'), row(OTHER, B, '다른 메모', '그대로')],
    note_backups: [{ note_id: NOTE, owner_id: B, title: '원본', body: '원래 내용',
      content_sha256: contentHash('원본', '원래 내용'), created_at: '2026-12-01T00:00:00Z' }],
    note_audit: [{ action: 'insert', note_id: NOTE }],
  };
  const from = name => {
    const filters = []; let mode = 'select'; let values;
    const match = () => tables[name].filter(item => filters.every(([k, v]) => item[k] === v));
    const run = () => {
      if (mode === 'insert') { const item = { ...values }; tables[name].push(item); return { data: item, error: null }; }
      const found = match()[0] ?? null;
      if (mode === 'update' && found) Object.assign(found, values);
      return { data: found && { ...found }, error: null };
    };
    const query = {
      select: () => query, eq: (k, v) => { filters.push([k, v]); return query; },
      update: v => { mode = 'update'; values = v; return query; }, insert: v => { mode = 'insert'; values = v; return query; },
      maybeSingle: async () => run(), single: async () => run(), then: (resolve, reject) => Promise.resolve(run()).then(resolve, reject),
    };
    return query;
  };
  return { tables, from, deps: { db: { from }, verify: async token => ({ 'Bearer a': { userId: A }, 'Bearer b': { userId: B } })[token] ?? null } };
}

async function restore(db, token, id = NOTE, method = 'POST', body) {
  const out = {};
  const response = { setHeader() {}, status(code) { out.status = code; return { json(value) { out.body = value; } }; } };
  await handleRestore({ method, headers: token ? { authorization: `Bearer ${token}` } : {}, query: { id }, body }, response, db.deps);
  return out;
}

test('10단계: 변조한 B 메모 한 건만 사본과 같은 ID·소유자·해시로 돌아오고 감사 기록이 늘어난다', async () => {
  const db = fakeDb();
  Object.assign(db.tables.notes[0], { title: '변조', body: '바뀐 내용' });
  const out = await restore(db, 'b', NOTE, 'POST', { title: '요청이 정한 값', owner_id: A });
  assert.equal(out.status, 200);
  assert.deepEqual([out.body.id, out.body.title, out.body.body], [NOTE, '원본', '원래 내용']);
  assert.equal(out.body.contentSha256, contentHash('원본', '원래 내용'));
  assert.deepEqual(out.body.verified, { id: true, ownerId: true, contentSha256: true });
  assert.equal(db.tables.notes[0].owner_id, B);
  assert.equal(db.tables.notes[1].body, '그대로');
  assert.deepEqual(db.tables.note_audit.map(a => a.action), ['insert', 'restore']);
});

test('10단계: 삭제된 메모도 같은 ID로 되살린다', async () => {
  const db = fakeDb();
  db.tables.notes.splice(0, 1);
  assert.equal((await restore(db, 'b')).status, 200);
  const back = db.tables.notes.find(n => n.id === NOTE);
  assert.deepEqual([back.owner_id, back.body], [B, '원래 내용']);
});

test('10단계: 로그인 없음·남의 메모·깨진 사본·GET은 아무것도 바꾸지 않는다', async () => {
  const db = fakeDb();
  db.tables.notes[0].body = '바뀐 내용';
  assert.equal((await restore(db, null)).status, 401);
  assert.equal((await restore(db, 'a')).status, 404);
  assert.equal((await restore(db, 'b', NOTE, 'GET')).status, 405);
  assert.equal((await restore(db, 'b', 'x')).status, 400);
  db.tables.note_backups[0].body = '사본까지 바뀜';
  assert.equal((await restore(db, 'b')).body.error, 'BACKUP_HASH_MISMATCH');
  assert.equal(db.tables.notes[0].body, '바뀐 내용');
  assert.equal(db.tables.note_audit.length, 1);
});

test('10단계: 복구 뒤 소유자나 내용이 사본과 다르면 성공이라고 답하지 않는다', async () => {
  for (const [change, key] of [[{ owner_id: A }, 'ownerId'], [{ body: '끼어든 변조' }, 'contentSha256']]) {
    const db = fakeDb();
    const from = db.deps.db.from;
    // 쓰기 직후 누군가 메모를 다시 바꾼 상황을 흉내 낸다.
    db.deps.db.from = name => {
      if (name === 'note_audit') return from(name);
      const query = from(name);
      const update = query.update;
      query.update = values => { const next = update(values); const done = next.maybeSingle;
        next.maybeSingle = async () => { const result = await done(); Object.assign(db.tables.notes[0], change); return result; };
        return next; };
      return query;
    };
    const out = await restore(db, 'b');
    assert.equal(out.status, 409);
    assert.equal(out.body.error, 'RESTORE_NOT_VERIFIED');
    assert.equal(out.body.verified[key], false);
  }
});
