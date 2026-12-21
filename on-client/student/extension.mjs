// 이 파일은 학생이 같은 프로젝트에서 이어서 구현합니다.
// 제공 UI를 받은 것만으로 단계 완료를 인정하지 않습니다.

// ---- 13단계: 로그인 사용자·기기·세션 표시 ----

const DEVICE_STATUS = {
  compliant: '보안 기준 충족',
  noncompliant: '보안 기준 미충족',
  unknown: '확인 불가',
};

const SESSION_STATUS = {
  active: '활성',
  expired: '만료',
  revoked: '철회됨',
  unknown: '확인 불가',
};

// 연결 방식 안내. connected는 실제 연결이라 별도 안내를 붙이지 않는다.
const MODE_NOTICE = {
  demo: '예제 자료',
  disconnected: '연결 없음',
  unknown: '확인 불가',
};

// 정상으로 보이면 안 되는 상태. 색이 아니라 글자로도 구분한다.
const DEVICE_OK = new Set(['compliant']);
const SESSION_OK = new Set(['active']);

function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined && text !== null) element.textContent = String(text);
  if (className) element.className = className;
  return element;
}

// 계약 밖의 값이나 빠진 값은 정상으로 바꾸지 않고 확인 불가로 표시한다.
function deviceLabel(status) {
  return Object.hasOwn(DEVICE_STATUS, status) ? DEVICE_STATUS[status] : DEVICE_STATUS.unknown;
}

function sessionLabel(status) {
  return Object.hasOwn(SESSION_STATUS, status) ? SESSION_STATUS[status] : SESSION_STATUS.unknown;
}

function text(value) {
  return typeof value === 'string' && value.trim() !== '' ? value : '확인 불가';
}

function modeNotice(resource) {
  const mode = resource && typeof resource.mode === 'string' ? resource.mode : 'unknown';
  if (mode === 'connected') return null;
  const message = Object.hasOwn(MODE_NOTICE, mode) ? MODE_NOTICE[mode] : MODE_NOTICE.unknown;
  return node('p', message, 'identity-mode');
}

function row(name, value, warning) {
  const item = node('div', null, warning ? 'identity-row identity-warning' : 'identity-row');
  item.append(node('strong', `${name}: `), node('span', value));
  if (warning) item.append(node('span', ' · 주의 필요', 'identity-flag'));
  return item;
}

// 한 자료(me·devices·sessions)의 loading / error 를 같은 형식으로 보여 준다. ok 이면 null.
function statusBox(name, resource) {
  const status = resource && resource.status;
  if (status === 'ok') return null;
  const box = node('div', null, 'identity-state');
  if (status === 'loading') {
    box.append(node('p', `${name}: 불러오는 중`));
  } else if (status === 'error') {
    const message = resource.error && typeof resource.error.message === 'string' ? resource.error.message : '확인 불가';
    box.append(node('p', `${name}: 연결 실패: ${message}`, 'identity-error'));
  } else {
    box.append(node('p', `${name}: 확인 불가`, 'identity-error'));
  }
  const notice = modeNotice(resource);
  if (notice) box.append(notice);
  return box;
}

function renderMe(me) {
  const section = node('section', null, 'identity-me');
  section.append(node('h3', '현재 로그인'));
  const box = statusBox('로그인 정보', me);
  if (box) {
    section.append(box);
    return section;
  }
  const data = me.data && typeof me.data === 'object' ? me.data : {};
  const user = data.user || {};
  const device = data.device || {};
  const session = data.session || {};
  section.append(row('사용자', text(user.label)));
  const dOk = DEVICE_OK.has(device.status);
  section.append(row('기기', `${text(device.label)} · ${deviceLabel(device.status)}`, !dOk));
  const sOk = SESSION_OK.has(session.status);
  section.append(row('세션', sessionLabel(session.status), !sOk));
  const notice = modeNotice(me);
  if (notice) section.append(notice);
  return section;
}

function renderDeviceList(devices) {
  const section = node('section', null, 'identity-devices');
  section.append(node('h3', '내 기기 목록'));
  const box = statusBox('기기 목록', devices);
  if (box) {
    section.append(box);
    return section;
  }
  const list = Array.isArray(devices.data) ? devices.data : null;
  if (!list) {
    section.append(node('p', '기기 목록: 확인 불가', 'identity-error'));
    return section;
  }
  if (list.length === 0) {
    section.append(node('p', '표시할 기기가 없습니다.'));
  } else {
    const ul = node('ul');
    for (const item of list) {
      const li = node('li', `${text(item && item.label)} · ${deviceLabel(item && item.status)}`);
      if (!DEVICE_OK.has(item && item.status)) li.className = 'identity-warning';
      ul.append(li);
    }
    section.append(ul);
  }
  const notice = modeNotice(devices);
  if (notice) section.append(notice);
  return section;
}

function renderSessionList(sessions) {
  const section = node('section', null, 'identity-sessions');
  section.append(node('h3', '내 세션 목록'));
  const box = statusBox('세션 목록', sessions);
  if (box) {
    section.append(box);
    return section;
  }
  const list = Array.isArray(sessions.data) ? sessions.data : null;
  if (!list) {
    section.append(node('p', '세션 목록: 확인 불가', 'identity-error'));
    return section;
  }
  if (list.length === 0) {
    section.append(node('p', '표시할 세션이 없습니다.'));
  } else {
    const ul = node('ul');
    for (const item of list) {
      const li = node('li', `${text(item && item.id)} · ${sessionLabel(item && item.status)}`);
      if (!SESSION_OK.has(item && item.status)) li.className = 'identity-warning';
      ul.append(li);
    }
    section.append(ul);
  }
  const notice = modeNotice(sessions);
  if (notice) section.append(notice);
  return section;
}

// 호출할 때마다 새 요소를 만들어 돌려주므로, 다시 불러오면 이전 사용자·기기·세션 값이 남지 않는다.
function renderIdentity(input) {
  const { me, devices, sessions } = input || {};
  const root = node('div', null, 'identity-view');
  root.append(renderMe(me), renderDeviceList(devices), renderSessionList(sessions));
  return root;
}

// ---- 14단계: 업무 앱 접근 판정 표시 ----

// 판정 코드 → 한국어 뜻과 설명. 이 네 값 밖의 값은 모두 확인 불가로 처리한다.
const DECISIONS = {
  allow: {
    label: '접근 허용',
    note: '정책상 접근 허용 판정입니다. 실제 앱 접속 성공을 보장하지 않습니다.',
  },
  deny: {
    label: '접근 거부',
    note: '정책상 접근 거부 판정입니다.',
  },
  challenge: {
    label: '추가 확인 필요',
    note: '추가 인증 또는 확인이 필요합니다. 이 앱이 확인 절차를 대신 수행하지 않습니다.',
  },
  unknown: {
    label: '확인 불가',
    note: '판정을 확인할 수 없습니다. 접근이 허용되지 않은 상태로 다루세요.',
  },
};

// 받은 값을 화면에 쓸 짧은 글자로 바꾼다. 길거나 문자열이 아니면 확인 불가로 둔다.
function shortText(value, fallback) {
  if (typeof value !== 'string' || value.trim() === '') return fallback;
  return value.length > 80 ? `${value.slice(0, 80)}…` : value;
}

function decisionRow(name, value) {
  const item = node('div', null, 'decision-row');
  item.append(node('strong', `${name}: `), node('span', value));
  return item;
}

// 업무 앱 한 개에 대한 접근 판정. idle / loading / ok / error 를 구분하고 모든 값은 textContent 로만 넣는다.
function renderDecision(input) {
  const resource = input && typeof input === 'object' ? input : {};
  const root = node('div', null, 'decision-view');
  const appId = typeof resource.appId === 'string' && resource.appId !== '' ? resource.appId : null;

  if (resource.status === 'idle') {
    root.append(node('p', '앱을 골라 접속을 요청하세요', 'decision-idle'));
  } else if (resource.status === 'loading') {
    root.append(node('p', '판정 확인 중', 'decision-loading'));
    if (appId) root.append(decisionRow('업무 앱', appId));
  } else if (resource.status === 'error') {
    const message = resource.error && typeof resource.error.message === 'string' && resource.error.message !== ''
      ? resource.error.message : '확인 불가';
    root.append(node('p', `요청 실패: ${message}`, 'decision-error'));
    root.append(node('p', '이것은 접근 거부 판정이 아닙니다. 요청이 서버에 닿지 않았거나 응답을 확인하지 못한 것입니다.', 'decision-note'));
    if (appId) root.append(decisionRow('업무 앱', appId));
  } else if (resource.status === 'ok') {
    const data = resource.data && typeof resource.data === 'object' ? resource.data : {};
    const code = typeof data.decision === 'string' ? data.decision : '';
    const known = Object.hasOwn(DECISIONS, code);
    const info = known ? DECISIONS[code] : DECISIONS.unknown;
    const shownCode = known ? code : 'unknown';
    root.append(node('p', `${info.label}(${shownCode})`, `decision-result decision-${shownCode}`));
    root.append(node('p', info.note, 'decision-note'));
    if (!known) root.append(decisionRow('받은 값', shortText(code, '없음')));
    root.append(decisionRow('업무 앱', shortText(data.appId, appId || '확인 불가')));
    root.append(decisionRow('판정 이유', shortText(data.reason, '이유 정보 없음')));
    root.append(decisionRow('판정 시각', shortText(data.checkedAt, '시각 확인 불가')));
  } else {
    // 계약에 없는 상태는 허용으로 보이지 않게 확인 불가로 표시한다.
    root.append(node('p', `${DECISIONS.unknown.label}(unknown)`, 'decision-result decision-unknown'));
    root.append(node('p', DECISIONS.unknown.note, 'decision-note'));
  }

  if (resource.status !== 'idle' || typeof resource.mode === 'string') {
    const notice = modeNotice(resource);
    if (notice) root.append(notice);
  }
  return root;
}

// ---- 15단계: 접속 기록·XDR 경보 목록과 상세 ----

const KIND_LABEL = { access: '접속', xdr: 'XDR 경보' };
const ACCESS_STATE_LABEL = { allowed: '허용됨', denied: '거부됨', unknown: '확인 불가' };
const FILTER_ALL = 'all';

function eventTime(at) {
  const ms = Date.parse(at);
  return Number.isNaN(ms) ? null : ms;
}

function formatKst(at) {
  const ms = eventTime(at);
  if (ms === null) return typeof at === 'string' && at !== '' ? at : '시각 확인 불가';
  const kst = new Date(ms).toLocaleString('ko-KR', { timeZone: 'Asia/Seoul', hour12: false });
  return `${kst} (원본 ${at})`;
}

function kindText(kind) {
  return Object.hasOwn(KIND_LABEL, kind) ? `${KIND_LABEL[kind]}(${kind})` : `확인 불가(${shortText(kind, 'unknown')})`;
}

// 상태 한 줄: 한국어 설명과 받은 원래 값. 목록에 없는 값은 정상으로 바꾸지 않고 확인 불가로 둔다.
function accessStateText(value) {
  return Object.hasOwn(ACCESS_STATE_LABEL, value) ? `${ACCESS_STATE_LABEL[value]}(${value})` : `확인 불가(${shortText(value, 'unknown')})`;
}

function deviceStateText(value) {
  return Object.hasOwn(DEVICE_STATUS, value) ? `${DEVICE_STATUS[value]}(${value})` : `확인 불가(${shortText(value, 'unknown')})`;
}

function sessionStateText(value) {
  return Object.hasOwn(SESSION_STATUS, value) ? `${SESSION_STATUS[value]}(${value})` : `확인 불가(${shortText(value, 'unknown')})`;
}

function listOf(value) {
  return Array.isArray(value) ? value : [];
}

function sortedNewestFirst(list) {
  // 받은 배열은 건드리지 않고 복사본만 정렬한다. 시각을 읽을 수 없는 기록은 맨 뒤로 보낸다.
  return list
    .map((item, index) => ({ item, index, ms: eventTime(item && item.at) }))
    .sort((a, b) => {
      if (a.ms === null && b.ms === null) return a.index - b.index;
      if (a.ms === null) return 1;
      if (b.ms === null) return -1;
      return b.ms - a.ms || a.index - b.index;
    })
    .map((entry) => entry.item);
}

function distinctValues(list, pick) {
  const seen = [];
  for (const item of list) {
    const value = pick(item);
    if (typeof value === 'string' && value !== '' && !seen.includes(value)) seen.push(value);
  }
  return seen;
}

function filterSelect(name, entries, onChange) {
  const label = node('label', null, 'event-filter');
  label.append(node('span', name));
  const select = document.createElement('select');
  select.setAttribute('aria-label', name);
  const all = document.createElement('option');
  all.value = FILTER_ALL;
  all.textContent = '전체';
  select.append(all);
  for (const [value, text] of entries) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = text;
    select.append(option);
  }
  select.addEventListener('change', () => onChange(select.value));
  label.append(select);
  return label;
}

function detailView(event) {
  const box = node('div', null, 'event-detail');
  box.setAttribute('data-student-event-detail', String(event.id));
  const state = event.state && typeof event.state === 'object' ? event.state : {};
  box.append(node('h4', `기록 상세: ${text(event.id)}`));
  box.append(row('사건 ID', text(event.id)));
  box.append(row('업무 앱(appId)', typeof event.appId === 'string' && event.appId !== '' ? event.appId : '앱을 확인할 수 없음'));

  box.append(node('h5', '근거(evidence)'));
  const evidence = listOf(event.evidence);
  if (evidence.length === 0) box.append(node('p', '근거 없음'));
  else {
    const ul = node('ul');
    for (const item of evidence) ul.append(node('li', `${text(item && item.id)}: ${text(item && item.text)}`));
    box.append(ul);
  }

  box.append(node('h5', '규칙(rules)'));
  const rules = listOf(event.rules);
  if (rules.length === 0) box.append(node('p', '규칙 없음'));
  else {
    const ul = node('ul');
    for (const item of rules) ul.append(node('li', `${text(item && item.id)}: ${text(item && item.text)}`));
    box.append(ul);
  }

  box.append(node('h5', '상태'));
  box.append(row('접속 상태(state.access)', accessStateText(state.access), state.access !== 'allowed'));
  box.append(row('세션 상태(state.session)', sessionStateText(state.session), !SESSION_OK.has(state.session)));
  box.append(row('기기 상태(state.device)', deviceStateText(state.device), !DEVICE_OK.has(state.device)));
  return box;
}

function eventsView(events) {
  const sorted = sortedNewestFirst(events);
  const view = { kind: FILTER_ALL, app: FILTER_ALL, access: FILTER_ALL, selected: null };
  const root = node('div', null, 'events-view');
  const filters = node('div', null, 'event-filters');
  const summary = node('p', null, 'event-count');
  summary.setAttribute('role', 'status');
  const listBox = node('div', null, 'event-list');

  const draw = () => {
    const shown = sorted.filter((event) => {
      const state = event && event.state && typeof event.state === 'object' ? event.state : {};
      return (view.kind === FILTER_ALL || event.kind === view.kind)
        && (view.app === FILTER_ALL || event.appId === view.app)
        && (view.access === FILTER_ALL || state.access === view.access);
    });
    if (view.selected !== null && !shown.some((event) => event.id === view.selected)) view.selected = null;
    summary.textContent = `${shown.length}건 표시 (전체 ${sorted.length}건)`;
    listBox.replaceChildren();
    if (shown.length === 0) {
      listBox.append(node('p', '선택한 조건에 맞는 기록이 없습니다.', 'event-none'));
      return;
    }
    const ul = node('ul', null, 'event-rows');
    for (const event of shown) {
      const li = node('li', null, 'event-row');
      li.setAttribute('data-student-event-id', String(event.id));
      li.append(node('div', `사건 ID: ${text(event.id)}`, 'event-id'));
      li.append(node('div', `시각: ${formatKst(event.at)}`));
      li.append(node('div', `종류: ${kindText(event.kind)}`));
      li.append(node('div', `앱: ${typeof event.appId === 'string' && event.appId !== '' ? event.appId : '앱을 확인할 수 없음'}`));
      li.append(node('div', `요약: ${text(event.summary)}`));
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = '상세';
      button.setAttribute('aria-label', `${event.id} 상세`);
      button.setAttribute('aria-expanded', String(view.selected === event.id));
      button.addEventListener('click', () => {
        view.selected = view.selected === event.id ? null : event.id;
        draw();
        // 목록을 다시 그리면 눌렀던 버튼도 새로 만들어지므로, 키보드 사용자가 자리를 잃지 않게 같은 버튼으로 포커스를 돌려 준다.
        for (const candidate of listBox.querySelectorAll('button')) {
          if (candidate.getAttribute('aria-label') === `${event.id} 상세`) candidate.focus();
        }
      });
      li.append(button);
      if (view.selected === event.id) li.append(detailView(event));
      ul.append(li);
    }
    listBox.append(ul);
  };

  const kinds = distinctValues(sorted, (e) => e && e.kind).map((v) => [v, kindText(v)]);
  const apps = distinctValues(sorted, (e) => e && e.appId).map((v) => [v, v]);
  const accessValues = ['allowed', 'denied', 'unknown'];
  for (const v of distinctValues(sorted, (e) => e && e.state && e.state.access)) if (!accessValues.includes(v)) accessValues.push(v);
  const accessEntries = accessValues.map((v) => [v, accessStateText(v)]);

  filters.append(
    filterSelect('기록 종류', kinds, (v) => { view.kind = v; draw(); }),
    filterSelect('업무 앱', apps, (v) => { view.app = v; draw(); }),
    filterSelect('접속 상태', accessEntries, (v) => { view.access = v; draw(); }),
  );
  root.append(filters, summary, listBox);
  draw();
  return root;
}

// 호출할 때마다 새 요소와 새 필터·선택 상태를 만든다. 새 자료가 오면 이전 목록과 상세가 남지 않는다.
function renderEvents(input) {
  const resource = input && typeof input === 'object' ? input : {};
  const root = node('div', null, 'events-root');
  if (resource.status === 'loading') {
    root.append(node('p', '기록을 불러오는 중', 'events-loading'));
  } else if (resource.status === 'error') {
    const code = resource.error && typeof resource.error.code === 'string' ? resource.error.code : '';
    const message = resource.error && typeof resource.error.message === 'string' && resource.error.message !== ''
      ? resource.error.message : '확인 불가';
    if (code === 'CONTRACT_MISMATCH') root.append(node('p', `확인 불가: 서버 응답 형식이 계약과 달라 기록을 확인할 수 없습니다. ${message}`, 'events-error'));
    else root.append(node('p', `기록을 불러오지 못했습니다: ${message}`, 'events-error'));
    root.append(node('p', '이것은 기록이 없다는 뜻이 아닙니다.', 'decision-note'));
  } else if (resource.status === 'ok' && Array.isArray(resource.data)) {
    if (resource.data.length === 0) root.append(node('p', '표시할 기록이 없습니다.', 'events-empty'));
    else root.append(eventsView(resource.data.filter((item) => item && typeof item === 'object')));
  } else {
    root.append(node('p', '확인 불가: 기록 상태를 확인할 수 없습니다.', 'events-error'));
  }
  const notice = modeNotice(resource);
  if (notice) root.append(notice);
  return root;
}

export function createStudentView() {
  return {
    renderIdentity,
    renderDecision,
    renderEvents,
    renderStatus() { return '학생 구현 대기: 기기·세션·알림과 연결 점검 상태를 구분하세요.'; },
    renderVulnerabilities() { return '학생 구현 대기: 정확한 설치 버전·OSV 출처·조회 시각·부분 결과·조회 실패를 구분하세요.'; },
    renderAiConnection() { return '학생 구현 대기: 모델 응답 점검과 실제 사건 설명을 구분하고 AI 오류·취소·수동 복구를 안내하세요.'; },
    renderExplanation() { return '학생 구현 대기: 선택한 사건의 근거·규칙·현재 상태와 AI 설명을 연결하세요. 제안은 자동 실행하지 않습니다.'; },
    renderAction() { return '학생 구현 대기: 현재 사건·조치·실제 대상·사람 확인·ACK와 원천 효과·unknown을 구분하세요.'; },
  };
}
