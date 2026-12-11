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
