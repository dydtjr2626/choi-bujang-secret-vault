import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { detect } from '../src/detect.mjs';

const START = Date.UTC(2026, 9, 1);
const read = (ms, sub = 'a', method = 'GET') => ({ at: new Date(START + ms).toISOString(), method, identity: { sub } });
const many = (count, stepMs, sub) => Array.from({ length: count }, (_, i) => read(i * stepMs, sub));
const flagged = subject => ({ action: 'propose_revocation', reasonCode: 'burst_read', subject });
const observe = { action: 'observe' };

test('9단계 경계: 10분(600초) 안 121건은 의심, 120건·600초를 넘긴 121건은 정상', () => {
  assert.deepEqual(detect(many(121, 5000, 'a')), flagged('a'));           // 정확히 600초
  assert.deepEqual(detect(many(120, 1000, 'a')), observe);
  assert.deepEqual(detect([...many(120, 1000, 'a'), read(600_001)]), observe);
});

test('9단계: GET 만 세고, 사용자를 섞지 않고, 순서가 뒤섞여도 같은 답', () => {
  assert.deepEqual(detect(many(300, 100, 'a').map(e => ({ ...e, method: 'POST' }))), observe);
  assert.deepEqual(detect([...many(120, 100, 'a'), ...many(120, 100, 'b')]), observe);
  assert.deepEqual(detect([...many(200, 100, 'a')].reverse()), flagged('a'));
  // 둘 다 넘으면 먼저 넘은 사용자를 제안한다.
  assert.deepEqual(detect([...many(130, 2000, 'late'), ...many(130, 100, 'early')]), flagged('early'));
});

test('9단계: 늦게 시작한 폭주도 어느 10분 구간이든 찾고, 망가진 사건은 세지 않는다', () => {
  const calm = many(50, 60_000, 'a');
  const burst = Array.from({ length: 121 }, (_, i) => read(7_200_000 + i * 1000));
  assert.deepEqual(detect([...calm, ...burst]), flagged('a'));
  const broken = [null, {}, { at: 'x', method: 'GET', identity: { sub: 'a' } }, { ...read(0), identity: {} }];
  assert.deepEqual(detect([...broken, ...many(120, 100, 'a')]), observe);
  assert.throws(() => detect(null), /invalid_detection_events/u);
});

test('9단계 성질: 무작위 사건에서 하나씩 세는 단순 계산과 같은 답', () => {
  let seed = 9;
  const random = () => { seed = (Math.imul(seed, 48271) >>> 0) % 2147483647; return seed / 2147483647; };
  for (let run = 0; run < 300; run += 1) {
    const span = 200_000 + Math.floor(random() * 1_500_000);
    const events = Array.from({ length: 100 + Math.floor(random() * 120) }, () => read(Math.floor(random() * span)));
    const times = events.map(e => Date.parse(e.at));
    const expected = times.some(start => times.filter(t => t >= start && t - start <= 600_000).length > 120);
    assert.equal(detect(events).action === 'propose_revocation', expected, `run ${run}`);
  }
});

test('9단계: 사건의 세 값 밖은 읽지 않는다', async () => {
  const seen = new Set();
  const watch = value => new Proxy(value, { get(target, key) { seen.add(key); return target[key]; } });
  detect(many(5, 10, 'a').map(e => watch({ ...e, identity: watch(e.identity) })));
  assert.deepEqual([...seen].sort(), ['at', 'identity', 'method', 'sub']);
  const source = await readFile(new URL('../src/detect.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /\.(device|network|region|geo|token)\b|console\./u);
});
