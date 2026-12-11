// 12단계: 탈환 작전실. 판정기 규칙·탐지·회수·복구의 실제 값을 요약한다. 메모 제목과 본문은 읽지 않는다.
import { readFileSync } from 'node:fs';
import { RULE_IDS, decide } from './decider.mjs';
import { detect } from './detect.mjs';
import { bearerFrom } from './session-cookie.mjs';
import { runtimeDeps, send } from './notes-api.mjs';
import { fixtureRequests } from '../scripts/fixture-7.mjs';

const policy = JSON.parse(readFileSync(new URL('../backup/policy/manifest.json', import.meta.url), 'utf8'));

// 반 엔진이 보내는 모양의 가상 요청을 지금 배포된 판정기·탐지 함수에 직접 넣는다. 실제 접속 기록이 아니다.
export async function virtualRuns() {
  const { normal, suspicious } = fixtureRequests();
  const reads = count => Array.from({ length: count }, (_, i) => ({
    at: new Date(Date.UTC(2026, 9, 1) + i * 1000).toISOString(), method: 'GET', identity: { sub: 'learner_fixture' } }));
  const judged = async (stage, label, expected, request) => ({ stage, label, expected, actual: (await decide(request)).decision });
  return [
    await judged(6, '등록 기기의 요청', 'allow', normal),
    await judged(6, '미등록 기기의 요청', 'deny', { ...normal, deviceRegistered: false }),
    await judged(7, '평소와 다른 접속', 'step_up', suspicious),
    await judged(8, '구역 밖(메모 목록) 조회', 'deny', { ...normal, path: '/notes', route: 'GET /notes' }),
    { stage: 9, label: '10분에 121건 조회', expected: 'propose_revocation', actual: detect(reads(121)).action },
    { stage: 9, label: '10분에 120건 조회', expected: 'observe', actual: detect(reads(120)).action },
  ];
}

export async function handleWarRoom(request, response, deps = runtimeDeps()) {
  if (request.method !== 'GET') {
    response.setHeader('Allow', 'GET');
    return send(response, 405, { error: 'METHOD_NOT_ALLOWED' });
  }
  if (!deps) return send(response, 503, { error: 'NOTES_STORE_NOT_CONFIGURED' });
  let identity = null;
  try { identity = await deps.verify(bearerFrom(request)); } catch { identity = null; }
  if (!identity) return send(response, 401, { error: 'UNAUTHORIZED' });
  const owner = identity.userId;
  // 읽지 못한 값은 0으로 꾸미지 않고 null(화면에는 "확인 못 함")로 둔다.
  const rows = async query => { try { const { data, error } = await query; return error ? null : data; } catch { return null; } };
  const devices = await rows(deps.db.from('devices').select('approved').eq('owner_id', owner));
  const backups = await rows(deps.db.from('note_backups').select('note_id').eq('owner_id', owner));
  const audit = await rows(deps.db.from('note_audit').select('action').eq('owner_id', owner));
  const log = await rows(deps.db.from('war_log').select('at, request_id, method, route, status, reason')
    .eq('owner_id', owner).order('at', { ascending: false }).limit(60));
  const count = (list, test) => (list ? list.filter(test).length : null);
  return send(response, 200, {
    checkedAt: new Date().toISOString(),
    commit: (process.env.VERCEL_GIT_COMMIT_SHA ?? '').slice(0, 12) || null,
    rules: RULE_IDS,
    virtual: await virtualRuns(),
    devices: { approved: count(devices, d => d.approved === true), pending: count(devices, d => d.approved !== true) },
    recovery: { policyVersion: policy.version, backups: backups ? backups.length : null,
      audit: audit ? Object.fromEntries(['insert', 'update', 'delete', 'restore']
        .map(action => [action, count(audit, row => row.action === action)])) : null },
    log,
  });
}
