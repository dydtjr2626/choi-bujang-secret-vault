import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { fixtureRequests } from '../scripts/fixture-7.mjs';
import { decide, RULE_IDS } from '../src/decider.mjs';

const { normal } = fixtureRequests();
const CONTRACT = ['schema', 'requestId', 'classId', 'projectId', 'subjectId', 'deviceId', 'service', 'method', 'path', 'route',
  'queryLength', 'querySha256', 'at', 'policyRevision', 'deviceRegistered', 'stepUp', 'recentEvents', 'signals'];

const shape = (request, response) => {
  assert.deepEqual(Object.keys(response).sort(), ['decision', 'reasonCode', 'requestId', 'ruleIds', 'schema']);
  assert.equal(response.requestId, request?.requestId);
  assert.ok(response.ruleIds.length > 0 && response.ruleIds.every(id => RULE_IDS.includes(id)));
};

test('6단계: 등록 기기는 허용, 미등록 기기는 device_not_registered 로 거부', async () => {
  const allowed = await decide(normal);
  shape(normal, allowed);
  assert.equal(allowed.decision, 'allow');
  const request = { ...normal, deviceRegistered: false };
  const denied = await decide(request);
  shape(request, denied);
  assert.equal(denied.decision, 'deny');
  assert.equal(denied.reasonCode, 'device_not_registered');
});

test('6단계: 비슷해 보이는 값·빠진 값·잘못된 기기 ID·위조 항목은 모두 거부', async () => {
  const { deviceRegistered, ...missing } = normal;
  const cases = [missing, null, undefined, {},
    ...['true', 1, {}, [], null].map(value => ({ ...normal, deviceRegistered: value })),
    ...['', 'A'.repeat(16), 'a'.repeat(15), 'z'.repeat(16), null].map(deviceId => ({ ...normal, deviceId })),
    { ...missing, device: { registered: true }, identity: { role: 'admin' }, role: 'admin' }];
  for (const request of cases) {
    const response = await decide(request);
    shape(request, response);
    assert.equal(response.decision, 'deny', JSON.stringify(request));
  }
});

test('6단계: 판정기는 계약에 있는 요청 이름만 읽는다', async () => {
  const read = new Set();
  await decide(new Proxy({ ...normal }, { get(target, key) { read.add(key); return target[key]; } }));
  for (const key of read) assert.ok(typeof key !== 'string' || CONTRACT.includes(key), String(key));
  const source = await readFile(new URL('../src/decider.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /request\??\.(device|identity|geo|role)\b/u);
});

const { suspicious } = fixtureRequests();
const calm = { source: 'judge_fixture', region: 'local', network: 'usual', hour: 14 };
const verified = { verified: true, authAgeSeconds: 60 };
const decision = async patch => (await decide({ ...normal, ...patch })).decision;

test('7단계: 지역 급변·평소와 다른 시각·낯선 네트워크·대량 행동·위험 신호는 다시 확인', async () => {
  const cases = {
    지역: { signals: { ...calm, region: 'foreign' } },
    새벽: { signals: { ...calm, hour: 3 } },
    심야: { signals: { ...calm, hour: 23 } },
    네트워크: { signals: { ...calm, network: 'unusual' }, method: 'PUT', route: 'PUT /notes/:id', recentEvents: [{ kind: 'write', ageSeconds: 30, count: 80 }] },
    위험신호: { recentEvents: [{ kind: 'risk_signal', ageSeconds: 60, count: 1 }] },
    복합: suspicious,
  };
  for (const [name, patch] of Object.entries(cases)) {
    const request = { ...normal, ...patch };
    const response = await decide(request);
    shape(request, response);
    assert.equal(response.decision, 'step_up', name);
    assert.equal(response.reasonCode, 'step_up_required', name);
    assert.equal(await decision({ ...patch, stepUp: verified }), 'allow', `${name}: 다시 확인한 뒤`);
  }
});

test('7단계: 정상 접속은 허용하고, 값이 없거나 출처가 불명확하면 지어내지 않는다', async () => {
  for (const patch of [{}, { signals: { ...calm, hour: 6 } }, { signals: { ...calm, hour: 22 } },
    { signals: { source: 'none', region: 'unknown', network: 'unknown', hour: 3 } },
    { signals: { source: 'client_header', region: 'foreign', network: 'unusual', hour: 3 } },
    { signals: undefined, recentEvents: undefined },
    { recentEvents: [{ kind: 'read', ageSeconds: 30, count: 3 }, { kind: 'risk_signal', ageSeconds: 99999, count: 5 }] }]) {
    assert.equal(await decision(patch), 'allow', JSON.stringify(patch));
  }
});

test('7단계: 오래됐거나 어설픈 재확인은 인정하지 않고, 미등록 기기는 재확인해도 거부', async () => {
  for (const stepUp of [{ verified: true, authAgeSeconds: 901 }, { verified: true, authAgeSeconds: null },
    { verified: 'true', authAgeSeconds: 10 }, { verified: false, authAgeSeconds: null }, undefined]) {
    assert.equal(await decision({ signals: suspicious.signals, stepUp }), 'step_up', JSON.stringify(stepUp));
  }
  assert.equal(await decision({ signals: suspicious.signals, stepUp: verified, deviceRegistered: false }), 'deny');
});

test('7단계 성질: 이상 신호를 더해도 판정이 느슨해지지 않고, 이상 신호만으로는 영구 거부하지 않는다', async () => {
  const rank = { allow: 0, step_up: 1, deny: 2 };
  const parts = [{ region: 'foreign' }, { network: 'unusual' }, { hour: 2 }];
  for (let mask = 0; mask < 8; mask += 1) {
    const signals = parts.reduce((acc, part, i) => (mask & (1 << i) ? { ...acc, ...part } : acc), calm);
    const base = await decision({ signals });
    assert.notEqual(base, 'deny');
    for (const part of parts) assert.ok(rank[await decision({ signals: { ...signals, ...part } })] >= rank[base]);
  }
});

const ask = async (service, method, path, route = path.replace(/\/[^/]+$/u, '/:id')) =>
  (await decide({ ...normal, service, method, path, route: `${method} ${route}` })).decision;

test('8단계: 구역 표에 있는 요청만 허용하고 나머지는 모두 거부', async () => {
  for (const method of ['GET', 'PUT', 'DELETE']) assert.equal(await ask('notes', method, '/notes/demo'), 'allow', method);
  assert.equal(await ask('notes', 'GET', '/api/notes/not-a-uuid', '/api/notes/:id'), 'allow');
  assert.equal(await ask('notices', 'GET', '/notices', '/notices'), 'allow');
  assert.equal(await ask('notes', 'POST', '/notes/demo/restore', '/notes/:id/restore'), 'allow');
  assert.equal(await ask('notes', 'GET', '/notes/demo/restore', '/notes/:id/restore'), 'deny');
  assert.equal(await ask('notices', 'GET', '/notices/notice-1'), 'allow');
  assert.equal(await ask('notes', 'GET', '/notes', '/notes'), 'deny', '전체 목록');
  assert.equal(await ask('notes', 'POST', '/notes', '/notes'), 'deny', '목록 경로 쓰기');
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
    assert.equal(await ask('notices', method, '/notices/notice-1'), 'deny', `공지 ${method}`);
    assert.equal(await ask('notices', method, '/notices', '/notices'), 'deny', `공지 ${method}`);
  }
  for (const method of ['GET', 'PUT']) {
    assert.equal(await ask('notes', method, '/teacher/materials/1', '/teacher/materials/:id'), 'deny');
    assert.equal(await ask('teacher', method, '/notes/demo'), 'deny', '다른 서비스');
  }
});

test('8단계: 경로 속임수와 어긋난 요청은 거부', async () => {
  for (const path of ['/notes/..', '/notes/a/b', '/notes/', '/notes/a%2f..%2fteacher', '/notes/demo?all=1', '/teacher/demo']) {
    assert.equal(await ask('notes', 'GET', path, '/notes/:id'), 'deny', path);
  }
  assert.equal(await decision({ method: 'DELETE' }), 'deny', '동작과 route 불일치');
  assert.equal(await decision({ route: undefined }), 'deny');
  const refusedZone = await decide({ ...suspicious, path: '/notes', route: 'GET /notes' });
  assert.deepEqual([refusedZone.decision, refusedZone.ruleIds], ['deny', ['zone_route']], '닫힌 구역은 재확인으로 열리지 않음');
});
