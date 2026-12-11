import assert from 'node:assert/strict';
import { appendFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { currentPolicy, differences, loadVerified, rehearse, snapshot } from '../scripts/policy-backup.mjs';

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
});
