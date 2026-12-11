import assert from 'node:assert/strict';
import { test } from 'node:test';
import { decide as bruteForce } from '../xdr/brute-force/decide.mjs';
import { decide as webInjection } from '../xdr/web-injection/decide.mjs';

// 심판은 저장소에 없는 경보로도 돌릴 수 있다. 경보 번호에 맞춘 답이 아니라 "성질"이 지켜지는지 무작위 경보로 확인한다.
// 같은 결과가 다시 나오도록 씨앗을 고정한 의사 난수(mulberry32)를 쓴다.
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const pick = (r, list) => list[Math.floor(r() * list.length)];
const RUNS = 3000;

const BF_TEXT = [
  n => `같은 주소에서 2분 안에 로그인 실패 ${n}건이 쌓였습니다.`,
  n => `한 계정에 로그인 실패가 ${n}건입니다. 성공은 없습니다.`,
  n => `로그인 실패 ${n}건 뒤에 성공했습니다.`,
  n => `${n} failed logins from the same address`,
  n => `비밀번호를 바꿔 넣는 실패가 ${n}건입니다.`,
  () => '평소와 다른 주소에서 로그인 실패가 있습니다.',
  () => '로그인이 성공했습니다.',
  () => '세션 유지를 확인했습니다.',
];
const WI_URL = [
  () => '/notes?q=doc-sql-chain', () => `/notes?q=${encodeURIComponent("1' OR 1=1 --")}`,
  () => '/s?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E', () => '/files?p=../../../etc/x', () => '/x?c=a;cat%20f',
  () => '/search?q=select-course', () => '/search?q=week3', () => '/api/notes', () => '/',
];
const WI_TEXT = [n => `같은 주소에서 SQL 구문을 이어 붙인 요청이 ${n}번 반복됐습니다.`, n => `요청 ${n}건`,
  () => '자료 목록을 조회했습니다.', () => '검색어에 따옴표가 한 번 들어 있습니다.'];

function randomAlert(r, kind) {
  const n = Math.floor(r() * 120);
  const tagged = r() < 0.6;
  const level = Math.floor(r() * 16);
  if (kind === 'bf') {
    const data = { srcip: `192.0.2.${Math.floor(r() * 255)}`, srcuser: 'user01' };
    if (r() < 0.7) data.count = String(n);
    if (r() < 0.2) data.accounts = Array.from({ length: Math.floor(r() * 12) + 1 }, (_, i) => `user${i}`).join(',');
    return { rule: { level, mitre: tagged ? [pick(r, ['T1110', 'T1110.001', 'T1110.003'])] : [], description: pick(r, BF_TEXT)(n) }, data };
  }
  const data = { srcip: `198.51.100.${Math.floor(r() * 255)}`, url: pick(r, WI_URL)() };
  if (r() < 0.7) data.count = String(n);
  return { rule: { level, mitre: tagged ? ['T1190'] : [], description: pick(r, WI_TEXT)(n) }, data };
}

const clone = value => JSON.parse(JSON.stringify(value));
const ACTIONS = { block: 2, alert: 1, record: 0 };

for (const [name, decide, kind] of [['XDR-01', bruteForce, 'bf'], ['XDR-02', webInjection, 'wi']]) {
  test(`${name} 성질: 무작위 경보 ${RUNS}건에서 예외 없이 형식에 맞고, 행동은 확신도 문턱과 항상 일치한다`, () => {
    const r = rng(kind === 'bf' ? 11 : 22);
    for (let i = 0; i < RUNS; i += 1) {
      const out = decide(randomAlert(r, kind));
      assert.equal(Object.keys(out).sort().join(','), 'action,confidence,reason');
      assert.ok(out.confidence >= 0 && out.confidence <= 1);
      assert.equal(out.action, out.confidence >= 0.85 ? 'block' : out.confidence >= 0.5 ? 'alert' : 'record');
      assert.ok(out.reason.length > 0 && out.reason.length < 300);
    }
  });

  test(`${name} 성질: 반복(건수)만 늘리면 확신도는 절대 줄지 않는다`, () => {
    const r = rng(kind === 'bf' ? 33 : 44);
    for (let i = 0; i < RUNS; i += 1) {
      const base = randomAlert(r, kind);
      base.data.count = String(Math.floor(r() * 60));
      const more = clone(base);
      more.data.count = String(Number(base.data.count) + 1 + Math.floor(r() * 100));
      assert.ok(decide(more).confidence >= decide(base).confidence, JSON.stringify(base));
    }
  });

  test(`${name} 성질: 공격 기법 표시(MITRE)를 붙이면 확신도는 절대 줄지 않는다`, () => {
    const r = rng(kind === 'bf' ? 55 : 66);
    for (let i = 0; i < RUNS; i += 1) {
      const base = randomAlert(r, kind);
      base.rule.mitre = [];
      const tagged = clone(base);
      tagged.rule.mitre = [kind === 'bf' ? 'T1110' : 'T1190'];
      assert.ok(decide(tagged).confidence >= decide(base).confidence, JSON.stringify(base));
    }
  });

  test(`${name} 성질: 규칙 수준(level)만 올리면 행동이 약해지지 않는다`, () => {
    const r = rng(kind === 'bf' ? 77 : 88);
    for (let i = 0; i < RUNS; i += 1) {
      const base = randomAlert(r, kind);
      const higher = clone(base);
      higher.rule.level = Math.min(15, base.rule.level + 1 + Math.floor(r() * 5));
      assert.ok(ACTIONS[decide(higher).action] >= ACTIONS[decide(base).action], JSON.stringify(base));
    }
  });
}

test('XDR 성질: 공격 표시도 신호도 없는 정상 이벤트는 무엇이든 record', () => {
  const r = rng(99);
  for (let i = 0; i < RUNS; i += 1) {
    const level = Math.floor(r() * 16);
    assert.equal(bruteForce({ rule: { level, mitre: [], description: pick(r, ['로그인이 성공했습니다.', '로그아웃했습니다.', '세션 유지를 확인했습니다.']) },
      data: { srcip: '192.0.2.1', srcuser: 'user01' } }).action, 'record');
    assert.equal(webInjection({ rule: { level, mitre: [], description: '자료 목록을 조회했습니다.' },
      data: { srcip: '192.0.2.1', url: pick(r, ['/api/notes', '/search?q=week3', '/files?name=note-01', '/']) } }).action, 'record');
  }
});

test('XDR 성질: 큰 입력(긴 설명·긴 주소)도 2초 안에 답한다', () => {
  const huge = 'a'.repeat(200_000);
  const started = performance.now();
  bruteForce({ rule: { level: 12, mitre: ['T1110'], description: `로그인 실패 ${huge}` }, data: { count: huge } });
  webInjection({ rule: { level: 12, mitre: ['T1190'], description: huge }, data: { url: `/?q=${'%2e%2e%2f'.repeat(20_000)}${huge}` } });
  assert.ok(performance.now() - started < 2000);
});

test('XDR 성질: 수백 자리 건수도 "아주 많음"으로 읽는다(무한대·0으로 무너지지 않음)', () => {
  const big = '9'.repeat(400);
  assert.equal(bruteForce({ rule: { level: 12, mitre: ['T1110'], description: '로그인 실패' }, data: { count: big } }).action, 'block');
  assert.equal(webInjection({ rule: { level: 12, mitre: ['T1190'], description: '반복' }, data: { url: '/q?x=doc-sql-chain', count: big } }).action, 'block');
});

test('성질(XDR-03~06): 무작위 경보에도 문턱이 일치하고, 표시 없는 낮은 수준의 평범한 기록은 막거나 알리지 않는다', async () => {
  const r = rng(20261211);
  const modules = {};
  for (const key of ['known-cve', 'persistence', 'privilege', 'exfiltration']) modules[key] = (await import(`../xdr/${key}/decide.mjs`)).decide;
  const plain = ['공개 화면을 열었습니다.', '로그아웃했습니다.', '내 메모를 조회했습니다.', '세션 유지를 확인했습니다.'];
  const junk = [undefined, null, '', 'x', '999999999999999999999999', '-1', {}, []];
  for (const [key, decide] of Object.entries(modules)) {
    for (let i = 0; i < RUNS; i += 1) {
      const normal = decide({ rule: { level: Math.floor(r() * 4), mitre: [], description: pick(r, plain) }, data: { srcip: '192.0.2.1', url: '/notes', bytes: '2000' } });
      assert.equal(normal.action, 'record', key);
      const out = decide({ rule: { level: pick(r, [...junk, 3, 7, 12]), mitre: pick(r, [...junk, ['T1190'], ['T1543'], ['T1078'], ['T1048']]), description: pick(r, [...plain, ...junk]) },
        data: pick(r, [...junk, { bytes: pick(r, junk), files: pick(r, junk), count: pick(r, junk), url: pick(r, junk), path: pick(r, junk), group: pick(r, junk) }]) });
      assert.equal(out.action, out.confidence >= 0.85 ? 'block' : out.confidence >= 0.5 ? 'alert' : 'record', key);
      assert.ok(out.confidence >= 0 && out.confidence <= 1 && out.reason, key);
    }
  }
});
