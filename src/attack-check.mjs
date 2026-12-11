// The student changes this check as each stage adds an attack to the same app.
// Never return tokens, private keys, real names, or note bodies.
function appUrl(config) {
  let app;
  try {
    app = new URL(config.publicAppUrl);
  } catch {
    throw new Error('aleph.config.json의 실제 배포 주소를 먼저 넣어 주세요.');
  }
  if (app.protocol !== 'https:' || app.username || app.password || app.search || app.hash
      || app.pathname !== '/' || app.hostname.endsWith('.example')) {
    throw new Error('aleph.config.json의 실제 배포 주소를 먼저 넣어 주세요.');
  }
  return app;
}

async function readJson(url) {
  const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(10000) });
  let data = null;
  if (response.ok) {
    try {
      data = await response.json();
    } catch {
      // A non-JSON response is a failed check, not a successful deployment.
    }
  }
  return { status: response.status, data };
}

const hasNotes = (data, marker) => data?.sampleMarker === marker
  && Array.isArray(data.notes) && data.notes.length > 0;

export async function runAttackChecks(config) {
  if (config.step !== 1 && config.step !== 2 && config.step !== 3 && config.step !== 4 && config.step !== 5 && config.step !== 6 && config.step !== 7 && config.step !== 8 && config.step !== 9 && config.step !== 10 && config.step !== 11 && config.step !== 12) {
    throw new Error('이 단계의 공격 점검을 src/attack-check.mjs에 구현해 주세요.');
  }
  const app = appUrl(config);
  if (typeof config.sampleMarker !== 'string' || !config.sampleMarker) throw new Error('가상 메모의 확인 표시를 넣어 주세요.');
  if (config.step === 1) {
    const { status, data } = await readJson(new URL('/data.json', app));
    return [{ attackId: 'anonymous_note_read', expected: '비로그인 화면에서 가상 메모를 확인',
      observed: hasNotes(data, config.sampleMarker) ? '비로그인 요청에서 공개 가상 메모 확인 표시가 보임' : `비로그인 요청에서 확인 표시가 보이지 않음 (HTTP ${status})` }];
  }
  if (config.step === 5) return [...await scanPublicFiles(app), ...await runStep5(config), ...await runStep3(config, app)];
  if (config.step >= 6) return [...await runStep6(), ...(config.step >= 7 ? await runStep7() : []), ...(config.step >= 8 ? await runStep8(app) : []), ...(config.step >= 9 ? await runStep9() : []), ...(config.step >= 10 ? await runStep10(app) : []), ...(config.step >= 11 ? await runStep11() : []), ...await scanPublicFiles(app), ...await runStep5(config), ...await runStep3(config, app)];
  if (config.step === 3 || config.step === 4) return runStep3(config, app);
  // 2단계: 정적 파일에는 메모가 없어야 하고, 서버 함수는 (로그인이 없으므로) 아직 열려 있다.
  const staticRead = await readJson(new URL('/data.json', app));
  const apiRead = await readJson(new URL('/api/notes', app));
  return [
    { attackId: 'static_data_file_read', expected: '/data.json에서 메모가 보이지 않음',
      observed: hasNotes(staticRead.data, config.sampleMarker) ? '/data.json에서 메모 확인 표시가 아직 보임' : `/data.json에서 메모 확인 표시가 보이지 않음 (HTTP ${staticRead.status})` },
    { attackId: 'anonymous_api_read', expected: '3단계 전까지는 서버 함수가 비로그인 요청에도 열려 있음(남은 약점)',
      observed: hasNotes(apiRead.data, config.sampleMarker) ? '/api/notes가 비로그인 요청에 가상 메모를 돌려줌(남은 약점)' : `/api/notes에서 확인 표시가 보이지 않음 (HTTP ${apiRead.status})` },
  ];
}

// 3단계: 로그인 없이, 또는 위조한 토큰으로 서버 함수를 불러 거부되는지 본다. 실제로 보낸 요청의 결과만 적는다.
const b64 = value => Buffer.from(JSON.stringify(value)).toString('base64url');

async function probe(url, init) {
  const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(10000), ...init });
  let json = false;
  try { await response.json(); json = true; } catch { /* JSON이 아니면 json=false */ }
  return { status: response.status, json };
}

const refused = ({ status, json }) => (status === 401 || status === 403) && json;
const describeProbe = result => `HTTP ${result.status}${result.json ? ' JSON 오류' : ' (JSON 아님)'}`;

async function runStep3(config, app) {
  const notes = new URL('/api/notes', app);
  const now = Math.floor(Date.now() / 1000);
  // 서명을 알 수 없는 값으로 채운 가짜 토큰. 발급자는 우리 로그인 서버로 꾸며 둔다.
  const forged = `${b64({ alg: 'ES256', typ: 'JWT' })}.${b64({ iss: config.identityProvider.issuer,
    aud: config.identityProvider.audience, role: 'authenticated', sub: '00000000-0000-4000-8000-000000000000',
    exp: now + 600 })}.${Buffer.alloc(64, 1).toString('base64url')}`;
  const noToken = await probe(notes);
  const noTokenAdd = await probe(notes, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ title: 'x', body: 'x' }) });
  const forgedRead = await probe(notes, { headers: { Authorization: `Bearer ${forged}` } });
  // 4단계: 한 건 조회도 토큰 없이는 거부되어야 한다. (계정 A/B 사이의 소유자 검사는 토큰이 필요해 여기서 보내지 않으며 미실행이다.)
  const noTokenItem = config.step >= 4
    ? await probe(new URL('/api/notes/00000000-0000-4000-8000-000000000001', app)) : null;
  return [
    ...(noTokenItem ? [{ attackId: 'no_token_item', expected: '로그인 없이 메모 한 건을 요청하면 401/403',
      observed: `${refused(noTokenItem) ? '거부됨' : '거부되지 않음'}: ${describeProbe(noTokenItem)}` }] : []),
    { attackId: 'no_token_list', expected: '로그인 토큰 없이 목록을 요청하면 401/403과 JSON 오류',
      observed: `${refused(noToken) ? '거부됨' : '거부되지 않음'}: ${describeProbe(noToken)}` },
    { attackId: 'no_token_add', expected: '로그인 없이 메모를 추가하면 401/403',
      observed: `${refused(noTokenAdd) ? '거부됨' : '거부되지 않음'}: ${describeProbe(noTokenAdd)}` },
    { attackId: 'forged_token_list', expected: '서명이 위조된 토큰으로 목록을 요청하면 401/403',
      observed: `${refused(forgedRead) ? '거부됨' : '거부되지 않음'}: ${describeProbe(forgedRead)}` },
  ];
}

// 6단계: 판정기에 가상 요청 두 건을 직접 넣어 본다. 배포된 곳에 보낸 요청이 아니라 내 컴퓨터에서 부른 결과다.
async function runStep6() {
  const { decide } = await import('./decider.mjs');
  const { fixtureRequests } = await import('../scripts/fixture-7.mjs');
  const { normal } = fixtureRequests();
  const allowed = await decide(normal);
  const denied = await decide({ ...normal, deviceRegistered: false });
  return [
    { attackId: 'registered_device_local', expected: '등록 기기의 가상 요청은 allow',
      observed: `로컬 판정기 호출: ${allowed.decision} (${allowed.reasonCode})` },
    { attackId: 'unregistered_device_local', expected: '미등록 기기의 가상 요청은 deny·device_not_registered',
      observed: `로컬 판정기 호출: ${denied.decision} (${denied.reasonCode})` },
  ];
}

// 7단계: 가상 접속 사건을 판정기에 직접 넣는다. 실제 다시 로그인 전 차단은 확인 계약이 없어 보내지 않는다(미실행).
async function runStep7() {
  const { decide } = await import('./decider.mjs');
  const { fixtureRequests } = await import('../scripts/fixture-7.mjs');
  const { suspicious } = fixtureRequests();
  const asked = await decide(suspicious);
  const after = await decide({ ...suspicious, stepUp: { verified: true, authAgeSeconds: 60 } });
  return [
    { attackId: 'unusual_access_local', expected: '복합 이상 접속 가상 사건은 step_up',
      observed: `로컬 판정기 호출: ${asked.decision} (${asked.reasonCode})` },
    { attackId: 'unusual_access_verified_local', expected: '다시 확인한 같은 사건은 allow',
      observed: `로컬 판정기 호출: ${after.decision} (${after.reasonCode})` },
  ];
}

// 8단계: 구역 규칙(로컬 판정기)과 로그인 없는 공지 요청(배포 주소). 두 계정 사이의 확인은 토큰이 필요해 미실행이다.
async function runStep8(app) {
  const { decide } = await import('./decider.mjs');
  const { fixtureRequests } = await import('../scripts/fixture-7.mjs');
  const { normal } = fixtureRequests();
  const list = await decide({ ...normal, path: '/notes', route: 'GET /notes' });
  const write = await decide({ ...normal, service: 'notices', method: 'PUT', path: '/notices/notice-1', route: 'PUT /notices/:id' });
  const anonymous = await probe(new URL('/api/notices/notice-1', app), { method: 'PUT',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ title: 'x' }) });
  return [
    { attackId: 'memo_list_zone_local', expected: 'ID 없는 메모 목록 경로는 판정기에서 deny',
      observed: `로컬 판정기 호출: ${list.decision} (${list.reasonCode})` },
    { attackId: 'notice_write_zone_local', expected: '공지 수정은 판정기에서 deny',
      observed: `로컬 판정기 호출: ${write.decision} (${write.reasonCode})` },
    { attackId: 'notice_write_no_token', expected: '로그인 없이 공지를 수정하면 401/403',
      observed: `${refused(anonymous) ? '거부됨' : '거부되지 않음'}: ${describeProbe(anonymous)}` },
  ];
}

// 9단계: 가상 사건을 탐지 함수에 직접 넣는다. 실제 접속 회수는 반 엔진의 몫이라 보내지 않는다(미실행).
async function runStep9() {
  const { detect } = await import('./detect.mjs');
  const reads = count => Array.from({ length: count }, (_, i) => ({
    at: new Date(Date.UTC(2026, 9, 1) + i * 1000).toISOString(), method: 'GET', identity: { sub: 'learner_fixture' } }));
  return [
    { attackId: 'burst_read_local', expected: '10분 안 121건 조회는 propose_revocation',
      observed: `로컬 탐지 호출: ${detect(reads(121)).action}` },
    { attackId: 'normal_read_local', expected: '120건 이하 조회는 observe',
      observed: `로컬 탐지 호출: ${detect(reads(120)).action}` },
  ];
}

// 10단계: 로그인 없는 복구 요청(배포 주소)과 시험 사본의 정책 복원(로컬).
async function runStep10(app) {
  const { rehearse } = await import('../scripts/policy-backup.mjs');
  const anonymous = await probe(new URL('/api/notes/00000000-0000-4000-8000-000000000001/restore', app), { method: 'POST' });
  const lines = [];
  await rehearse(line => lines.push(line));
  return [
    { attackId: 'restore_no_token', expected: '로그인 없이 복구를 요청하면 401/403',
      observed: `${refused(anonymous) ? '거부됨' : '거부되지 않음'}: ${describeProbe(anonymous)}` },
    { attackId: 'policy_rehearsal_local', expected: '시험 사본의 변조를 검증한 사본으로 되돌림',
      observed: (lines.at(-1) ?? '결과 없음').slice(0, 280) },
  ];
}

// 11단계: 서명 검사를 가짜 DB와 임시 키로 직접 부른다. 배포 주소로는 보내지 않는다(실제 계정이 필요해 미실행).
async function runStep11() {
  const { signatureRehearsal } = await import('../scripts/signature-rehearsal.mjs');
  const result = await signatureRehearsal();
  return [
    { attackId: 'app_unsigned_local', expected: '앱 서명 없는 보호 요청은 거부',
      observed: `로컬 검사 호출: 정상 서명 ${result.signed} · 서명 없음 ${result.unsigned}` },
    { attackId: 'app_tamper_local', expected: '서명 뒤 경로·본문을 바꾸면 거부',
      observed: `로컬 검사 호출: 경로 변경 ${result.path} · 본문 변경 ${result.body} · 재전송 ${result.replay}` },
  ];
}

// 5단계: 원본 자료 API를 공개 키(브라우저용)로 직접 불러 읽기·수정이 거부되는지 본다.
// 공개 키는 비밀이 아니지만 저장소에 적지 않고, 점검할 때 환경변수 ALEPH_PUBLISHABLE_KEY로만 받는다.
async function runStep5(config) {
  const key = (process.env.ALEPH_PUBLISHABLE_KEY ?? '').trim();
  if (!key) {
    return [{ attackId: 'origin_direct_read', expected: '공개 키로 원본 자료 API를 읽으면 거부되거나 메모가 없음',
      observed: '미실행: ALEPH_PUBLISHABLE_KEY가 없어 요청을 보내지 않음' }];
  }
  const origin = new URL(config.originalApiUrl);
  const headers = { apikey: key, 'Content-Type': 'application/json' };
  const readUrl = new URL(origin); readUrl.searchParams.set('select', 'id'); readUrl.searchParams.set('limit', '1');
  const read = await fetch(readUrl, { headers, redirect: 'error', signal: AbortSignal.timeout(10000) });
  const readBody = await read.json().catch(() => null);
  const leaked = Array.isArray(readBody) && readBody.length > 0;
  const editUrl = new URL(origin); editUrl.searchParams.set('id', 'eq.00000000-0000-4000-8000-000000000001');
  const edit = await fetch(editUrl, { method: 'PATCH', headers, body: JSON.stringify({ title: 'x' }),
    redirect: 'error', signal: AbortSignal.timeout(10000) });
  return [
    { attackId: 'origin_direct_read', expected: '공개 키로 원본 자료 API를 읽으면 거부되거나 메모가 없음',
      observed: leaked ? `메모가 보임 (HTTP ${read.status})` : `메모가 보이지 않음: HTTP ${read.status}` },
    { attackId: 'origin_direct_update', expected: '공개 키로 원본 자료 API를 수정하면 거부',
      observed: edit.ok ? `거부되지 않음 (HTTP ${edit.status})` : `거부됨: HTTP ${edit.status}` },
  ];
}

// 5단계: 배포된 화면 파일에서 서버 전용 키·공개 키·Supabase 주소를 찾아본다(본문은 기록하지 않음).
async function scanPublicFiles(app) {
  const paths = ['/', '/app.js', '/app.css', '/vendor/supabase.js'];
  const found = [];
  for (const path of paths) {
    const response = await fetch(new URL(path, app), { redirect: 'error', signal: AbortSignal.timeout(10000) });
    if (!response.ok) continue;
    const text = await response.text();
    if (/sb_secret_[A-Za-z0-9]/u.test(text)) found.push(`${path}:서버키`);
    if (/sb_publishable_|supabase\.co/u.test(text)) found.push(`${path}:공개키/주소`);
  }
  return [{ attackId: 'public_bundle_key_scan', expected: '화면 파일에 서버 전용 키·Supabase 공개 키·주소가 없음',
    observed: found.length ? `발견: ${found.join(', ')}` : `없음 (${paths.join(', ')} 검사)` }];
}
