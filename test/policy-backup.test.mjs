import assert from 'node:assert/strict';
import { appendFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { currentPolicy, differences, loadVerified, rehearse, restorePolicy, snapshot, testCopy } from '../scripts/policy-backup.mjs';

test('10단계 정책: 저장한 사본은 해시가 맞고 지금 정책과 같다', async () => {
  const { files } = await loadVerified();
  assert.deepEqual(differences(files, await currentPolicy()), []);
});

test('10단계 정책: 사본이 없거나 바뀌었으면 복원을 중단한다', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'policy-test-'));
  try {
    await assert.rejects(loadVerified(dir));
    await snapshot(dir);
    await appendFile(join(dir, 'decider.mjs'), '// 몰래 추가\n');
    await assert.rejects(loadVerified(dir), /해시 불일치/u);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('10단계 정책: 시험 사본의 한 줄 변조를 보여 주고 되돌린다', async () => {
  const lines = [];
  assert.equal(await rehearse(line => lines.push(line)), 1);
  const text = lines.join('\n');
  assert.match(text, /침공 뒤: 공지 수정 allow/u);
  assert.match(text, /복원 뒤: 공지 수정 deny · 내 메모 읽기 allow/u);
  assert.match(text, /B의 A 메모 요청 거부\(404\) · A 본인 요청 허용\(200\)/u);
});

test('10단계 정책: 미리 보기는 바꾸지 않고, 검증에 실패하면 --apply 여도 복원하지 않는다', async () => {
  const base = await mkdtemp(join(tmpdir(), 'policy-restore-'));
  const copy = join(base, 'snapshot');
  const target = join(base, 'target');
  try {
    await snapshot(copy);
    await testCopy(target);
    await appendFile(join(target, 'decider.mjs'), '// 침공\n');
    assert.equal((await restorePolicy(target, { from: copy })).applied, false);
    await appendFile(join(copy, 'access-policy.sql'), '-- 사본 훼손\n');
    await assert.rejects(restorePolicy(target, { from: copy, apply: true }), /해시 불일치/u);
    await assert.rejects(restorePolicy(target, { from: join(base, 'none'), apply: true }), /사본이 없습니다/u);
    await snapshot(copy);
    assert.equal((await restorePolicy(target, { from: copy, apply: true })).applied, true);
    assert.equal((await restorePolicy(target, { from: copy })).changes, 0);
    await assert.rejects(restorePolicy('.', { from: copy, apply: true }), /실제 정책/u);
  } finally { await rm(base, { recursive: true, force: true }); }
});
