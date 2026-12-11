// The student changes this check as each stage adds an attack to the same app.
// Never return tokens, private keys, real names, or note bodies.
// 12단계부터 심판은 이 점검을 격리 환경에서 실행합니다. 요청은 GET·HEAD 만 보내고, 쓰기 요청이나
// 그 환경에 없는 기능이 필요한 점검은 요청·실행하지 않고 observed 를 not_run 으로 남깁니다.
const NOT_RUN = 'not_run';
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
  if (config.step >= 6) return evidenceChecks(app);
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

// 3단계: 로그인 없이 서버 함수를 불러 거부되는지 본다. 실제로 보낸 요청의 결과만 적는다.
// 위조 토큰 요청은 격리 환경에서 만들 수 없는 값이 필요해 보내지 않는다. 확인: node --test test/, 화면의 "총점검 실행"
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
  const noToken = await probe(notes);
  // 4단계: 한 건 조회도 토큰 없이는 거부되어야 한다. (계정 A/B 사이의 소유자 검사는 토큰이 필요해 여기서 보내지 않으며 미실행이다.)
  const noTokenItem = config.step >= 4
    ? await probe(new URL('/api/notes/00000000-0000-4000-8000-000000000001', app)) : null;
  return [
    ...(noTokenItem ? [{ attackId: 'no_token_item', expected: '로그인 없이 메모 한 건을 요청하면 401/403',
      observed: `${refused(noTokenItem) ? '거부됨' : '거부되지 않음'}: ${describeProbe(noTokenItem)}` }] : []),
    { attackId: 'no_token_list', expected: '로그인 토큰 없이 목록을 요청하면 401/403과 JSON 오류',
      observed: `${refused(noToken) ? '거부됨' : '거부되지 않음'}: ${describeProbe(noToken)}` },
    { attackId: 'no_token_add', expected: '로그인 없이 메모를 추가하면 401/403',
      observed: NOT_RUN },
    { attackId: 'forged_token_list', expected: '서명이 위조된 토큰으로 목록을 요청하면 401/403',
      observed: NOT_RUN },
  ];
}

// 6단계 이후: 실제로 보낸 요청만 결과를 적는다. 심판은 fetch 의 alephEvidence 꼬리표로 어느 점검의 요청인지
// 알고, observed 에는 받은 HTTP 상태만 적는다. 요청을 보내지 않은 점검은 not_run 이다.
// 판정기·탐지·서명·복원 규칙의 확인은 node --test test/ 와 화면의 "총점검 실행"에 있다.
async function evidenceChecks(app) {
  const send = async (caseId, path) => {
    const response = await fetch(new URL(path, app), { redirect: 'error', signal: AbortSignal.timeout(10000),
      alephEvidence: { caseId, requestKey: 'probe' } });
    await response.text();
    return `HTTP ${response.status}`;
  };
  const notRun = (attackId, expected) => ({ attackId, expected, observed: NOT_RUN });
  const sent = async (attackId, expected, path) => ({ attackId, expected, observed: await send(attackId, path) });
  return [
    notRun('registered_device_local', '등록 기기의 가상 요청은 allow'),
    notRun('unregistered_device_local', '미등록 기기의 가상 요청은 deny'),
    notRun('unusual_access_local', '복합 이상 접속 가상 사건은 step_up'),
    notRun('unusual_access_verified_local', '다시 확인한 같은 사건은 allow'),
    notRun('memo_list_zone_local', 'ID 없는 메모 목록 경로는 판정기에서 deny'),
    notRun('notice_write_zone_local', '공지 수정은 판정기에서 deny'),
    notRun('notice_write_no_token', '로그인 없이 공지를 수정하면 401/403'),
    notRun('burst_read_local', '10분 안 121건 조회는 propose_revocation'),
    notRun('normal_read_local', '120건 이하 조회는 observe'),
    notRun('restore_no_token', '로그인 없이 복구를 요청하면 401/403'),
    notRun('policy_rehearsal_local', '시험 사본의 변조를 검증한 사본으로 되돌림'),
    notRun('app_unsigned_local', '앱 서명 없는 보호 요청은 거부'),
    notRun('app_tamper_local', '서명 뒤 경로·본문을 바꾸면 거부'),
    await sent('public_bundle_key_scan', '공개 첫 화면은 로그인 없이 200으로 열림', '/'),
    notRun('origin_direct_read', '공개 키로 원본 자료 API를 읽으면 거부되거나 메모가 없음'),
    await sent('no_token_item', '로그인 없이 메모 한 건을 요청하면 401/403', '/api/notes/00000000-0000-4000-8000-000000000001'),
    await sent('no_token_list', '로그인 토큰 없이 목록을 요청하면 401/403', '/api/notes'),
    notRun('no_token_add', '로그인 없이 메모를 추가하면 401/403'),
    notRun('forged_token_list', '서명이 위조된 토큰으로 목록을 요청하면 401/403'),
  ];
}

// 5단계: 원본 자료 API를 공개 키(브라우저용)로 직접 불러 읽기·수정이 거부되는지 본다.
// 공개 키는 비밀이 아니지만 저장소에 적지 않고, 점검할 때 환경변수 ALEPH_PUBLISHABLE_KEY로만 받는다.
async function runStep5(config) {
  const key = (process.env.ALEPH_PUBLISHABLE_KEY ?? '').trim();
  if (!key) {
    return [{ attackId: 'origin_direct_read', expected: '공개 키로 원본 자료 API를 읽으면 거부되거나 메모가 없음',
      observed: NOT_RUN }];
  }
  const origin = new URL(config.originalApiUrl);
  const headers = { apikey: key, 'Content-Type': 'application/json' };
  const readUrl = new URL(origin); readUrl.searchParams.set('select', 'id'); readUrl.searchParams.set('limit', '1');
  const read = await fetch(readUrl, { headers, redirect: 'error', signal: AbortSignal.timeout(10000) });
  const readBody = await read.json().catch(() => null);
  const leaked = Array.isArray(readBody) && readBody.length > 0;
  return [
    { attackId: 'origin_direct_read', expected: '공개 키로 원본 자료 API를 읽으면 거부되거나 메모가 없음',
      observed: leaked ? `메모가 보임 (HTTP ${read.status})` : `메모가 보이지 않음: HTTP ${read.status}` },
    { attackId: 'origin_direct_update', expected: '공개 키로 원본 자료 API를 수정하면 거부',
      observed: NOT_RUN },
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
