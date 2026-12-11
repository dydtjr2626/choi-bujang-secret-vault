// 12단계: 탈환 작전실 화면. 아래 요청을 지금 이 기기에서 실제로 보내고, 돌아온 상태 코드를 그대로 적는다.
// 바꾸는 요청은 없는 ID나 읽기 전용 공지에만 보내서 자료는 달라지지 않는다.
import * as device from '/device.js';

const $ = id => document.getElementById(id);
const base = { 'Content-Type': 'application/json', 'X-Vault-Request': '1' };

async function send(path, { method = 'GET', headers = base, body, credentials = 'same-origin' } = {}) {
  const response = await fetch(path, { method, headers, body, credentials, cache: 'no-store' });
  const data = await response.json().catch(() => null);
  // 로그인한 채 메모·공지 함수에 보낸 요청은 서버 기록에 남아야 한다.
  const logged = /^\/api\/(notes|notices)/u.test(path) && credentials !== 'omit';
  return { status: response.status, error: data?.error ?? '', requestId: response.headers.get('x-request-id') ?? '', logged };
}
const signed = async (path, options = {}) => send(path, { ...options,
  headers: { ...base, ...(await device.signedHeaders(options.method ?? 'GET', path, options.body)) } });

function cases() {
  const missing = `/api/notes/${crypto.randomUUID()}`;
  const body = JSON.stringify({ title: '작전실 점검', body: '원래' });
  return [
    [1, '정상', '화면 열기', 200, () => send('/')],
    [2, '금지', '옛 공개 자료 파일 읽기', 404, () => send('/data.json')],
    [3, '금지', '로그인 없이 메모 조회', 401, () => send('/api/notes', { credentials: 'omit' }), 'UNAUTHORIZED'],
    [3, '금지', '위조 토큰으로 메모 조회', 401, () => send('/api/notes', { credentials: 'omit',
      headers: { ...base, Authorization: 'Bearer aaaa.bbbb.cccc' } }), 'UNAUTHORIZED'],
    [4, '정상', '내 메모 목록', 200, () => signed('/api/notes')],
    [4, '금지', '없는 메모 ID 조회', 404, () => signed(missing), 'NOT_FOUND'],
    [5, '정상', '로그인 상태 확인', 200, () => send('/api/session')],
    [5, '금지', '전용 머리글 없는 세션 요청', 403, () => send('/api/session', { headers: {} }), 'CSRF_CHECK_FAILED'],
    [8, '정상', '반 공지 읽기', 200, () => signed('/api/notices/notice-1')],
    [8, '금지', '반 공지 수정', 403, () => signed('/api/notices/notice-1', { method: 'PUT', body }), 'FORBIDDEN_ZONE'],
    [10, '금지', '로그인 없이 복구 요청', 401, () => send(`${missing}/restore`, { method: 'POST', credentials: 'omit' }), 'UNAUTHORIZED'],
    [11, '금지', '서명 없는 조회', 403, () => send('/api/notes'), 'DEVICE_SIGNATURE_REQUIRED'],
    [11, '금지', '서명 없는 변경', 403, () => send(missing, { method: 'PUT', body }), 'DEVICE_SIGNATURE_REQUIRED'],
    [11, '금지', '서명 뒤 경로 변경', 403, async () => send(`/api/notes/${crypto.randomUUID()}`,
      { headers: { ...base, ...(await device.signedHeaders('GET', missing)) } }), 'SIGNATURE_MISMATCH'],
    [11, '금지', '서명 뒤 본문 변경', 403, async () => send(missing, { method: 'PUT',
      headers: { ...base, ...(await device.signedHeaders('PUT', missing, body)) },
      body: JSON.stringify({ title: '작전실 점검', body: '바뀜' }) }), 'SIGNATURE_MISMATCH'],
    [11, '금지', '같은 서명 다시 보내기', 403, async () => {
      const headers = { ...base, ...(await device.signedHeaders('GET', '/api/notices/notice-1')) };
      const first = await send('/api/notices/notice-1', { headers });
      // 첫 요청이 성공하지 않았다면 재전송 거부를 본 것이 아니다.
      return first.status === 200 ? send('/api/notices/notice-1', { headers }) : first;
    }, 'SIGNATURE_REPLAYED'],
  ];
}

// 총점검이 보내지 않는 것. 같은 표에 "미실행"으로 남기고 통과 건수에 넣지 않는다.
const NOT_RUN = [
  [4, '금지', '다른 계정의 메모 조회', '두 번째 계정이 필요'],
  [6, '금지', '실제 미등록 기기의 접속', '판정은 가상 사건만'],
  [7, '금지', '실제 평소와 다른 접속의 재확인', '판정은 가상 사건만'],
  [9, '금지', '실제 접속의 탐지와 신원 회수', '반 엔진의 몫'],
  [10, '정상', '복구 성공과 직후 확인', '자료를 바꾸므로 보내지 않음'],
];

const cell = (row, text) => row.append(Object.assign(document.createElement('td'), { textContent: String(text) }));
function table(target, head, rows) {
  const header = document.createElement('tr');
  header.append(...head.map(text => Object.assign(document.createElement('th'), { textContent: text })));
  target.replaceChildren(header, ...rows.map(values => {
    const row = document.createElement('tr');
    values.forEach(value => cell(row, value));
    return row;
  }));
}

let report = '';
async function run() {
  $('war-run').disabled = true;
  resetWarRoom(); // 이번 실행이 실패해도 지난 표·복사 내용이 남지 않게 먼저 지운다.
  $('war-summary').textContent = '실제 요청을 보내는 중';
  try {
    const results = [];
    for (const [stage, kind, label, expected, ask, code] of cases()) {
      const at = new Date().toISOString();
      const got = await ask();
      results.push({ stage, kind, label, expected, code, at, ...got, ok: got.status === expected && (!code || got.error === code) });
    }
    const response = await fetch('/api/war-room', { cache: 'no-store', credentials: 'same-origin',
      headers: { ...base, ...(await device.signedHeaders('GET', '/api/war-room')) } });
    const state = await response.json();
    if (!response.ok) throw new Error(state.error);
    const logged = new Map((state.log ?? []).map(row => [row.request_id, row]));
    const match = item => {
      if (!state.log) return '기록 표 없음';
      const row = logged.get(item.requestId);
      if (!row) return item.logged ? '기록 확인 못 함' : '기록 대상 아님';
      return row.status === item.status && row.reason === item.error.slice(0, 40) ? '일치' : '불일치';
    };

    // 기록에 남아야 하는 요청은 서버 기록까지 맞아야 "기대대로"로 센다.
    for (const item of results) if (item.logged && match(item) !== '일치') item.ok = false;
    const passed = results.filter(item => item.ok).length;
    const matched = results.filter(item => match(item) === '일치').length;
    $('war-summary').textContent = `점검 ${results.length}항목 중 기대대로 ${passed}건 · 서버 기록과 일치 ${matched}건 · 커밋 ${state.commit ?? '확인 못 함'}`;
    const rows = [
      ...results.map(r => [r.stage, r.kind, r.label, `${r.expected} ${r.code ?? ''}`.trim(), `${r.status} ${r.error}`.trim(),
        r.ok ? '일치' : '다름', r.requestId.slice(0, 8) || '-', match(r), r.at]),
      ...NOT_RUN.map(([stage, kind, label, why]) => [stage, kind, label, '-', why, '미실행', '-', '-', '-']),
    ].sort((a, b) => a[0] - b[0]);
    const head = ['단계', '구분', '요청', '기대', '실제', '결과', '요청 ID', '서버 기록'];
    table($('war-live'), head, rows.map(row => row.slice(0, 8)));
    table($('war-virtual'), ['단계', '가상 사건', '기대', '실제'],
      state.virtual.map(v => [v.stage, v.label, v.expected, v.actual]));
    const value = v => (v ?? '확인 못 함');
    const audit = state.recovery.audit;
    table($('war-state'), ['항목', '값'], [
      ['판정기 규칙', state.rules.join(', ')],
      ['승인된 기기 / 승인 대기(회수 포함)', `${value(state.devices.approved)} / ${value(state.devices.pending)}`],
      ['정책 사본 버전', state.recovery.policyVersion],
      ['실제 접속의 탐지 사건', '미실행 (위 가상 사건만)'],
      ['실제 신원 회수', '미실행 (반 엔진의 몫)'],
      ['메모 백업 수', value(state.recovery.backups)],
      ['감사 기록 (추가/수정/삭제/복구)', audit ? `${audit.insert} / ${audit.update} / ${audit.delete} / ${audit.restore}` : '확인 못 함'],
      ['미실행', '두 계정 사이 요청, 심판의 41종 시험, 원본 DB 직접 접근'],
    ]);
    const line = cells => `| ${cells.join(' | ')} |`;
    report = [`커밋 ${state.commit ?? '-'}`, line([...head, '시각']), line(Array(9).fill('---')),
      ...rows.map(line),
      ...state.virtual.map(v => line([v.stage, '가상(API 아님)', v.label, v.expected, v.actual, v.expected === v.actual ? '일치' : '다름', '-', '-', state.checkedAt])),
      '미실행: 두 실제 계정 사이 요청, 심판의 41종 시험, 원본 DB 직접 접근'].join('\n');
    $('war-copy').hidden = false;
  } catch (error) {
    $('war-summary').textContent = `점검을 끝내지 못했습니다: ${error.message}`;
  } finally {
    $('war-run').disabled = false;
  }
}

export function resetWarRoom() {
  report = '';
  for (const id of ['war-live', 'war-virtual', 'war-state']) $(id).replaceChildren();
  $('war-summary').textContent = '아직 실행하지 않았습니다.';
  $('war-copy').hidden = true;
}

$('war-run').addEventListener('click', run);
$('war-copy').addEventListener('click', () => navigator.clipboard.writeText(report));
