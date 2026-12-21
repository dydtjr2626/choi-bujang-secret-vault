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

  // 이 앱은 조치 요청을 보내지 않는다. 입력에 조치가 있을 때만, 요청 없이 비활성 안내 버튼으로 미지원임을 알린다.
  const actions = listOf(event.supportedActions).filter((a) => typeof a === 'string' && a !== '');
  if (actions.length > 0) {
    box.append(node('h5', '조치'));
    for (const action of actions) {
      const button = document.createElement('button');
      button.type = 'button';
      button.disabled = true;
      button.textContent = `${action} 미지원`;
      box.append(button);
    }
    box.append(node('p', '조치 실행 연결은 준비 중입니다. 이 화면은 조치를 실행하거나 요청하지 않습니다.', 'decision-note'));
  }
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

// ---- 16단계: 알림·기기·세션·진단 상태 ----

const RETRY_GUIDE = '다시 시도는 위쪽 다시 불러오기 버튼을 직접 누르세요. 자동으로 다시 요청하지 않습니다.';

function isTimeout(error) {
  return !!error && typeof error.code === 'string' && error.code.includes('TIMEOUT');
}

// 목록 한 칸(기기·세션)의 loading / error / 빈 목록 / 목록을 서로 다른 문장으로 보여 준다.
function statusSection(title, resource, emptyText, itemText, isOk) {
  const section = node('section', null, 'status-section');
  section.append(node('h3', title));
  const status = resource && resource.status;
  if (status === 'loading') {
    section.append(node('p', `${title}: 불러오는 중`, 'status-loading'));
  } else if (status === 'error') {
    const message = resource.error && typeof resource.error.message === 'string' && resource.error.message !== ''
      ? resource.error.message : '확인 불가';
    const prefix = isTimeout(resource.error) ? `${title}을 불러오지 못했습니다(시간 초과)` : `${title}을 불러오지 못했습니다`;
    section.append(node('p', `${prefix}: ${message}`, 'status-error'));
    section.append(node('p', RETRY_GUIDE, 'decision-note'));
  } else if (status === 'ok' && Array.isArray(resource.data)) {
    if (resource.data.length === 0) {
      section.append(node('p', emptyText, 'status-empty'));
    } else {
      const ul = node('ul');
      for (const item of resource.data) {
        const li = node('li', itemText(item && typeof item === 'object' ? item : {}));
        if (!isOk(item && item.status)) li.className = 'identity-warning';
        ul.append(li);
      }
      section.append(ul);
    }
  } else {
    section.append(node('p', `${title}: 확인 불가`, 'status-error'));
    section.append(node('p', RETRY_GUIDE, 'decision-note'));
  }
  const notice = modeNotice(resource);
  if (notice) section.append(notice);
  return section;
}

function notificationSection(notifications) {
  const section = node('section', null, 'status-section');
  section.append(node('h3', '알림'));
  const list = Array.isArray(notifications) ? notifications : null;
  if (list === null) {
    section.append(node('p', '알림: 확인 불가', 'status-error'));
  } else if (list.length === 0) {
    section.append(node('p', '알림 없음 · 주의할 알림이 없습니다', 'status-empty'));
  } else {
    const ul = node('ul');
    for (const item of list) {
      const n = item && typeof item === 'object' ? item : {};
      ul.append(node('li', `자료(resource): ${text(n.resource)} · 코드(code): ${text(n.code)} · ${text(n.message)}`, 'identity-warning'));
    }
    section.append(ul);
  }
  return section;
}

// 진단 결과에서 정해진 여섯 값만 뽑는다. 다른 값(ai 설정 등)은 화면과 복사 어느 쪽에도 쓰지 않는다.
function safeDiagnostics(data) {
  const d = data && typeof data === 'object' ? data : {};
  const engine = d.engine && typeof d.engine === 'object' ? d.engine : {};
  return [
    ['requestId', shortText(d.requestId, '확인 불가')],
    ['component', shortText(d.component, '확인 불가')],
    ['version', shortText(d.version, '확인 불가')],
    ['checkedAt', shortText(d.checkedAt, '확인 불가')],
    ['engine.mode', shortText(engine.mode, '확인 불가')],
    ['engine.code', shortText(engine.code, '확인 불가')],
  ];
}

function diagnosticsSection(diagnostics, notifications) {
  const section = node('section', null, 'status-section');
  section.append(node('h3', '도움정보(진단)'));
  const status = diagnostics && diagnostics.status;
  let copyText = null;
  if (status === 'ok') {
    const fields = safeDiagnostics(diagnostics.data);
    const dl = node('div', null, 'diag-fields');
    for (const [name, value] of fields) dl.append(row(name, value));
    section.append(dl);
    const alerts = (Array.isArray(notifications) ? notifications : [])
      .map((n) => `알림 ${text(n && n.resource)} ${text(n && n.code)}`);
    copyText = [...fields.map(([name, value]) => `${name}: ${value}`), ...alerts].join('\n');
  } else if (status === 'loading') {
    section.append(node('p', '도움정보 불러오는 중', 'status-loading'));
  } else if (status === 'error') {
    const message = diagnostics.error && typeof diagnostics.error.message === 'string' ? diagnostics.error.message : '확인 불가';
    section.append(node('p', `도움정보를 불러오지 못했습니다: ${message}`, 'status-error'));
    section.append(node('p', RETRY_GUIDE, 'decision-note'));
  } else {
    section.append(node('p', '도움정보를 아직 불러오지 않았습니다. 제공 화면의 「도움정보 불러오기」를 직접 누르세요.', 'status-empty'));
  }

  const button = document.createElement('button');
  button.type = 'button';
  button.textContent = '도움정보 복사';
  const feedback = node('p', null, 'copy-feedback');
  feedback.setAttribute('role', 'status');
  if (copyText === null) {
    button.disabled = true;
    feedback.textContent = '도움정보를 불러온 뒤에 복사할 수 있습니다.';
  } else {
    feedback.textContent = '이 정보는 도움을 요청할 때 쓰도록 복사합니다. 누를 때만 복사하며 어디로도 자동 전송하지 않습니다.';
    // 사용자가 누를 때만 복사한다. 복사 결과는 실제로 확인된 것만 알린다.
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(copyText);
        feedback.textContent = '도움정보를 복사했습니다.';
      } catch {
        feedback.textContent = '복사하지 못했습니다. 브라우저의 클립보드 권한을 확인하세요.';
      }
    });
  }
  section.append(button, feedback);
  return section;
}

// 기기·세션·알림·진단을 한 칸에 모아 보여 준다. 호출마다 새 요소를 만들어 이전 오류 안내가 남지 않는다.
function renderStatus(input) {
  const resource = input && typeof input === 'object' ? input : {};
  const root = node('div', null, 'status-view');
  root.append(
    notificationSection(resource.notifications),
    statusSection('기기 목록', resource.devices, '등록된 기기가 없습니다', (d) => `${text(d.label)} · ${deviceStateText(d.status)}`, (s) => DEVICE_OK.has(s)),
    statusSection('세션', resource.sessions, '현재 연결이 없습니다', (s) => `${text(s.id)} · ${sessionStateText(s.status)}`, (s) => SESSION_OK.has(s)),
    node('p', '세션은 지금 검증된 연결 하나만 표시합니다. 지난 세션 목록이 아닙니다.', 'decision-note'),
    diagnosticsSection(resource.diagnostics, resource.notifications),
  );
  const notice = modeNotice(resource);
  if (notice) root.append(notice);
  return root;
}

// ---- 17단계: AI 연결 점검 결과와 사건 설명 기초 ----

// 오류 코드 → 원인 이름과 사용자가 할 일. 모르는 코드는 확인 불가로 둔다.
const AI_ERROR_GROUPS = [
  { name: '권한 준비 중·확인 불가', guide: '담당자에게 계정 연결과 앱 권한 확인을 요청하세요. 학생 잘못이 아닙니다.',
    codes: ['ON_AI_PROVISIONING_PENDING', 'SUBJECT_SCOPE_UNVERIFIED', 'AI_REQUEST_UNVERIFIED', 'ON_AI_AUTHORIZATION_CHANGED'] },
  { name: '인증 실패', guide: '계정 연결을 다시 확인하고, 그래도 안 되면 담당자에게 확인을 요청하세요.',
    codes: ['WB_CLCO_AUTH_REQUIRED'] },
  { name: '접근 제한', guide: '이용 권한이 제한됐습니다. 담당자에게 확인을 요청하세요.',
    codes: ['WB_CLCO_ACCESS_BLOCKED'] },
  { name: '반 사용량·이용 한도', guide: '담당자에게 사용량과 한도 확인을 요청하세요.',
    codes: ['WB_CLCO_COHORT_BUDGET_EXHAUSTED', 'WB_CLCO_LIMIT_REACHED'] },
  { name: '이용 시간 아님', guide: 'AI 이용 시간을 확인하세요.',
    codes: ['WB_CLCO_SESSION_CLOSED'] },
  { name: '요청 제한·시간 초과·네트워크', guide: '잠시 뒤 직접 다시 점검하세요.',
    codes: ['WB_CLCO_RATE_LIMITED', 'WB_CLCO_TIMEOUT', 'REQUEST_TIMEOUT', 'ENGINE_TIMEOUT', 'TIMEOUT', 'NETWORK_ERROR', 'ENGINE_UNAVAILABLE'] },
  { name: '취소됨', guide: '요청을 취소했습니다. 이전 결과는 현재 결과가 아닙니다.',
    codes: ['WB_CLCO_CANCELLED', 'CANCELLED', 'REQUEST_CANCELLED'] },
  { name: '쓸 수 있는 모델 없음', guide: '담당자에게 모델 허용 설정 확인을 요청하세요.',
    codes: ['ON_AI_MODEL_LIST_EMPTY', 'MODEL_NOT_CONFIGURED'] },
  { name: '응답 형식 확인 불가', guide: '입력 또는 응답의 형식을 확인할 수 없습니다. 기록은 그대로입니다.',
    codes: ['ON_AI_INVALID_INPUT', 'ON_AI_INVALID_OUTPUT'] },
];

const SECRET_LIKE = /(?:Bearer\s+\S+|sk-[A-Za-z0-9_-]{8,}|-----BEGIN [A-Z ]*KEY-----|(?:api[_ -]?key|authorization|password|secret|token)\s*[:=]\s*\S+)/i;

function aiErrorInfo(code) {
  for (const group of AI_ERROR_GROUPS) if (group.codes.includes(code)) return group;
  return { name: '확인 불가', guide: '원인을 확인할 수 없습니다. 담당자에게 확인을 요청하세요.' };
}

// 열쇠나 원문 오류로 보이는 값은 화면에 쓰지 않는다. 안전한 짧은 문장만 그대로 보여 준다.
function safeMessage(message) {
  if (typeof message !== 'string' || message.trim() === '') return '메시지 없음';
  if (SECRET_LIKE.test(message)) return '표시하지 않음';
  return message.length > 200 ? `${message.slice(0, 200)}…` : message;
}

function aiErrorBox(error) {
  const code = error && typeof error.code === 'string' ? error.code : '';
  const info = aiErrorInfo(code);
  const box = node('div', null, 'ai-error');
  box.append(node('p', `점검 실패: ${info.name}`, 'status-error'));
  box.append(row('오류 코드(code)', code && !SECRET_LIKE.test(code) && code.length <= 60 ? code : '확인 불가'));
  box.append(row('메시지(message)', safeMessage(error && error.message)));
  box.append(node('p', info.guide, 'decision-note'));
  return box;
}

// AI 연결 점검 결과. 모델 목록 응답을 사건 설명이 된 것처럼 쓰지 않고, 호출마다 새로 그려 이전 결과를 남기지 않는다.
function renderAiConnection(input) {
  const resource = input && typeof input === 'object' ? input : {};
  const root = node('div', null, 'ai-view');
  if (resource.status === 'loading') {
    root.append(node('p', 'AI 연결 점검 중', 'status-loading'));
    root.append(node('p', '점검 중에는 「AI 연결 점검 취소」로 중단할 수 있습니다. 취소한 뒤 늦게 온 응답은 현재 결과가 아닙니다.', 'decision-note'));
  } else if (resource.status === 'ok' && resource.data && typeof resource.data === 'object') {
    const data = resource.data;
    if (data.audienceAuthorization === 'test') root.append(node('p', '시험 연결 점검(test)', 'ai-result'));
    else if (data.audienceAuthorization === 'verified') root.append(node('p', '앱 권한 확인 후 점검(verified)', 'ai-result'));
    else root.append(node('p', '확인 불가: 점검 결과의 권한 구분을 확인할 수 없습니다', 'status-error'));
    if (data.audienceAuthorization === 'test') root.append(node('p', '시험 연결이며 실제 앱 권한 확인이 아닙니다.', 'decision-note'));
    root.append(row('모델 수(modelCount)', Number.isInteger(data.modelCount) ? String(data.modelCount) : '확인 불가'));
    root.append(row('점검 시각(checkedAt)', shortText(resource.checkedAt, '시각 확인 불가')));
    root.append(node('p', resource.explanationAccepted === true
      ? '사건 설명 결과는 보안 기록에서 따로 확인합니다.'
      : '연결만 점검했습니다. 사건 설명은 아직 실행하지 않았습니다.', 'decision-note'));
  } else if (resource.status === 'error') {
    root.append(aiErrorBox(resource.error));
  } else if (resource.status === 'idle') {
    root.append(node('p', 'AI 연결 점검 전', 'status-empty'));
  } else {
    root.append(node('p', '확인 불가: AI 연결 점검 상태를 확인할 수 없습니다', 'status-error'));
  }
  root.append(node('p', '다시 점검은 「현재 API 연결 점검」 버튼을 직접 눌러야 합니다. 자동으로 다시 점검하지 않습니다.', 'decision-note'));
  // 점검 전(idle)에는 연결 방식이 아직 없으므로 모드 안내를 붙이지 않는다.
  const notice = resource.status === 'idle' && typeof resource.mode !== 'string' ? null : modeNotice(resource);
  if (notice) root.append(notice);
  return root;
}

// ---- 18단계: 근거에 연결된 AI 사건 설명 ----

// 실패 코드별로 "왜 이 설명을 쓸 수 없는지"를 덧붙인다. 모르는 코드는 aiErrorInfo의 안내를 쓴다.
const EXPLANATION_FAILURE_REASON = {
  ON_AI_INVALID_INPUT: '근거 부족: 사건의 근거·규칙을 확인할 수 없어 설명을 만들지 않았습니다.',
  ON_AI_INVALID_OUTPUT: '근거가 맞지 않음: AI 응답의 근거·조치·형식이 맞지 않아 쓸 수 없습니다. 이미 실행했다고 답한 설명도 쓸 수 없습니다.',
};

function explanationFailure(error) {
  const code = error && typeof error.code === 'string' && !SECRET_LIKE.test(error.code) && error.code.length <= 60 ? error.code : '';
  const box = node('div', null, 'explanation-failure');
  box.append(node('p', 'AI 설명 실패', 'status-error'));
  box.append(row('오류 코드(code)', code || '확인 불가'));
  box.append(row('메시지(message)', safeMessage(error && error.message)));
  box.append(node('p', Object.hasOwn(EXPLANATION_FAILURE_REASON, code) ? EXPLANATION_FAILURE_REASON[code] : aiErrorInfo(code).guide, 'decision-note'));
  box.append(node('p', '기록은 그대로입니다. AI 설명 실패는 접속 기록과 업무 앱 판정에 영향을 주지 않습니다.', 'decision-note'));
  return box;
}

// 근거가 현재 기록과 맞지 않을 때. 내용을 지어내거나 일부만 보여 주지 않고 쓸 수 없다고만 알린다.
function explanationRejected(reason) {
  const box = node('div', null, 'explanation-rejected');
  box.append(node('p', '이 AI 설명은 쓸 수 없습니다', 'status-error'));
  box.append(node('p', `까닭: ${reason}`));
  box.append(node('p', '기록은 그대로입니다. 설명 내용은 표시하지 않습니다.', 'decision-note'));
  return box;
}

function unknownStateList(state) {
  const names = [['access', '접속'], ['session', '세션'], ['device', '기기']];
  const known = {
    access: (v) => Object.hasOwn(ACCESS_STATE_LABEL, v) && v !== 'unknown',
    session: (v) => Object.hasOwn(SESSION_STATUS, v) && v !== 'unknown',
    device: (v) => Object.hasOwn(DEVICE_STATUS, v) && v !== 'unknown',
  };
  const lines = [];
  for (const [key, label] of names) {
    const value = state[key];
    if (!known[key](value)) lines.push(`${label}: 확인 불가(${value === 'unknown' ? 'unknown' : shortText(value, 'unknown')})`);
  }
  return lines;
}

function explanationBody(event, data) {
  const body = node('div', null, 'explanation-body');
  body.append(row('사건 ID', event.id));
  body.append(node('h4', 'AI 설명(참고용)'));
  body.append(node('p', data.summary));

  body.append(node('h5', '인용한 근거'));
  const evidenceById = new Map(listOf(event.evidence).map((e) => [e && e.id, e]));
  const ul = node('ul');
  for (const id of data.evidenceIds) ul.append(node('li', `${id} — ${text(evidenceById.get(id) && evidenceById.get(id).text)}`));
  body.append(ul);

  body.append(node('h5', '규칙'));
  const rules = listOf(event.rules);
  if (rules.length === 0) body.append(node('p', '규칙 없음'));
  else {
    const rl = node('ul');
    for (const rule of rules) rl.append(node('li', `${text(rule && rule.id)} — ${text(rule && rule.text)}`));
    body.append(rl);
  }

  const state = event.state && typeof event.state === 'object' ? event.state : {};
  body.append(node('h5', '현재 상태'));
  body.append(row('접속(state.access)', accessStateText(state.access), state.access !== 'allowed'));
  body.append(row('세션(state.session)', sessionStateText(state.session), !SESSION_OK.has(state.session)));
  body.append(row('기기(state.device)', deviceStateText(state.device), !DEVICE_OK.has(state.device)));
  body.append(node('h5', '확인할 수 없는 상태'));
  const unknown = unknownStateList(state);
  if (unknown.length === 0) body.append(node('p', '없음'));
  else {
    const ul2 = node('ul');
    for (const line of unknown) ul2.append(node('li', line, 'identity-warning'));
    body.append(ul2);
    body.append(node('p', '확인할 수 없는 상태는 안전하거나 정상이라는 뜻이 아닙니다.', 'decision-note'));
  }

  body.append(node('h5', 'AI 제안'));
  const proposals = Array.isArray(data.proposals) ? data.proposals : [];
  if (proposals.length === 0) {
    body.append(node('p', listOf(event.supportedActions).length === 0
      ? '연동 시스템이 지원하는 조치가 없어 제안이 없습니다(정상).'
      : 'AI가 제안한 조치가 없습니다.'));
  } else {
    const pl = node('ul');
    for (const p of proposals) {
      const item = p && typeof p === 'object' ? p : {};
      pl.append(node('li', `조치(action): ${text(item.action)} · 이유(reason): ${text(item.reason)} · 사람 확인이 필요하며 실행되지 않았습니다`));
    }
    body.append(pl);
  }
  body.append(node('p', 'AI 설명은 참고 정보입니다. 설명과 제안만으로 보안 조치가 실행되지 않습니다.', 'decision-note'));
  return body;
}

// 호출마다 새로 그리므로 다른 기록을 고르거나 다시 불러오면 이전 설명과 성공 표식이 남지 않는다.
// 성공 표식(data-student-explanation-event)은 근거가 현재 기록과 맞는 성공한 설명에만 붙인다.
function renderExplanation(input) {
  const resource = input && typeof input === 'object' ? input : {};
  const event = resource.event && typeof resource.event === 'object' ? resource.event : null;
  const explanation = resource.explanation && typeof resource.explanation === 'object' ? resource.explanation : {};
  const root = node('div', null, 'explanation-view');
  const eventId = event && typeof event.id === 'string' && event.id !== '' ? event.id : null;

  if (explanation.status === 'error') {
    // 기록을 고르지 않았더라도 실패 이유를 먼저 보여 준다.
    root.append(explanationFailure(explanation.error));
  } else if (eventId === null) {
    root.append(node('p', '보안 기록에서 기록을 먼저 고르세요', 'status-empty'));
  } else if (explanation.status === 'loading') {
    root.append(row('사건 ID', eventId));
    root.append(node('p', 'AI 설명 요청 중', 'status-loading'));
  } else if (explanation.status === 'ok') {
    const data = explanation.data && typeof explanation.data === 'object' ? explanation.data : null;
    const ids = data && Array.isArray(data.evidenceIds) ? data.evidenceIds : null;
    const known = new Set(listOf(event.evidence).map((e) => e && e.id));
    if (data === null || typeof data.summary !== 'string' || data.summary === '') {
      root.append(explanationRejected('설명 요약을 확인할 수 없습니다.'));
    } else if (ids === null || ids.length === 0) {
      root.append(explanationRejected('근거 부족: 설명이 인용한 근거가 없습니다.'));
    } else if (!ids.every((id) => typeof id === 'string' && known.has(id))) {
      root.append(explanationRejected('근거가 맞지 않음: 설명이 인용한 근거 ID가 선택한 기록의 근거에 없습니다.'));
    } else if (data.executed !== false || data.requiresHumanConfirmation !== true) {
      root.append(explanationRejected('이미 실행했다고 답했거나 사람 확인 표시가 없는 설명입니다.'));
    } else {
      root.setAttribute('data-student-explanation-event', eventId);
      root.append(explanationBody(event, data));
      if (typeof resource.checkedAt === 'string' && resource.checkedAt !== '') root.append(row('설명 확인 시각', shortText(resource.checkedAt, '시각 확인 불가')));
    }
  } else {
    root.append(row('사건 ID', eventId));
    root.append(node('p', '이 기록의 AI 설명은 아직 요청하지 않았습니다. 보안 기록에서 AI 설명을 직접 요청하세요.', 'status-empty'));
  }
  const notice = typeof explanation.mode === 'string' ? modeNotice(explanation) : null;
  if (notice) root.append(notice);
  return root;
}

// ---- 19단계: 보안 조치 요청 상태와 실제 결과 구분 ----
// 이 함수는 표시만 한다. 버튼·요청·확인 번호(티켓)는 만들거나 저장하지 않고, 조치 준비·집행·재조회는 제공 화면의 버튼을 쓴다.

const ACTION_STATUS_TEXT = {
  idle: ['아직 미실행(idle)', '조치는 아직 준비되거나 전달되지 않았습니다.'],
  loading: ['조치 준비 또는 결과 조회 중(loading)', '서버 응답을 기다리는 중이며 결과가 아직 확인되지 않았습니다.'],
  prepared: ['준비됨·미실행(prepared)', '사람이 대상과 조치를 확인하고 제공 화면의 집행 버튼을 눌러야 서버에 전달됩니다. 아직 서버에 전달되지 않았습니다.'],
  executing: ['서버에 전달 중(executing)', '요청을 보내는 중이며 결과가 아직 확인되지 않았습니다. 같은 조치를 다시 누르지 마세요.'],
  pending: ['서버 접수·처리 중(pending)', '서버가 요청을 받았다는 응답(ACK)은 효과가 확인됐다는 뜻이 아닙니다. 결과가 아직 확인되지 않았습니다. 제공 화면의 「연동 시스템 결과만 재조회」로 결과만 다시 조회하세요.'],
  succeeded: ['효과 확인(succeeded)', '연동 시스템이 효과를 직접 관측했습니다.'],
  denied: ['거절(denied)', '연동 시스템이 이 조치를 거절했습니다. 효과가 적용되지 않았을 수 있으나 재조회로 결과를 확인하세요.'],
  failed: ['실패(failed)', '연동 시스템이 이 조치를 처리하지 못했습니다.'],
  unknown: ['결과 불명(unknown)', '효과가 있다고도 없다고도 판단하지 마세요. 조치를 다시 보내지 말고 제공 화면의 「연동 시스템 결과만 재조회」로 결과만 다시 조회하세요.'],
  expired: ['확인 기한 지남(expired)', '이번 준비로는 집행할 수 없습니다. 조치를 다시 준비하세요.'],
  error: ['요청 처리 안 됨(error)', '요청이 처리되지 않았습니다. 아래 원인을 확인하세요.'],
};

function safeActionId(value) {
  return typeof value === 'string' && value !== '' && value.length <= 120 && !SECRET_LIKE.test(value) ? value : null;
}

// 입력에 있는 값만 글자로 보여 준다. 없으면 만들어 채우지 않고 줄 자체를 생략한다.
function actionFacts(event, actionId, target, receipt, expiresAt) {
  const facts = [];
  const eventId = event && safeActionId(event.id);
  if (eventId) facts.push(row('사건 ID(event.id)', eventId));
  if (event && Array.isArray(event.evidence)) {
    const ids = event.evidence.map((e) => e && safeActionId(e.id)).filter(Boolean);
    if (ids.length > 0) facts.push(row('근거 ID(evidence)', ids.join(', ')));
  }
  const action = safeActionId(actionId);
  if (action) facts.push(row('조치(actionId)', action));
  if (target && typeof target === 'object') {
    const id = safeActionId(target.id);
    if (id) facts.push(row('실제 대상(target.id)', id));
    if (Number.isSafeInteger(target.generation)) facts.push(row('대상 세대(target.generation)', String(target.generation)));
  }
  if (receipt && typeof receipt === 'object') {
    const request = safeActionId(receipt.requestId);
    const receiptId = safeActionId(receipt.receiptId);
    if (request) facts.push(row('요청 ID(requestId)', request));
    if (receiptId) facts.push(row('영수증 ID(receiptId)', receiptId));
    if (Number.isSafeInteger(receipt.version)) facts.push(row('버전(version)', String(receipt.version)));
  }
  if (typeof expiresAt === 'string' && expiresAt !== '') facts.push(row('사람 확인 기한(confirmationExpiresAt)', shortText(expiresAt, '확인 불가')));
  return facts;
}

// 호출마다 새로 그리므로 새 입력이 오면 이전 대상·요청·결과가 남지 않는다.
function renderAction(input) {
  const s = input && typeof input === 'object' ? input : {};
  const event = s.event && typeof s.event === 'object' ? s.event : null;
  const receipt = s.receipt && typeof s.receipt === 'object' ? s.receipt : null;
  const observation = s.observation && typeof s.observation === 'object' ? s.observation : null;
  let status = Object.hasOwn(ACTION_STATUS_TEXT, s.status) ? s.status : null;
  const root = node('div', null, 'action-view');
  root.setAttribute('data-student-action-state', status || 'unknown');

  // 받은 결과가 현재 사건·조치와 다르면 현재 조치의 결과로 쓰지 않는다.
  let mismatch = false;
  if (receipt) {
    if (receipt.eventId !== undefined && event && receipt.eventId !== event.id) mismatch = true;
    if (receipt.actionId !== undefined && s.actionId !== undefined && s.actionId !== null && receipt.actionId !== s.actionId) mismatch = true;
  }
  // 서버가 효과를 확인했다(effectApplied===true)고 알려 준 succeeded만 효과 확인으로 본다.
  const effectConfirmed = status === 'succeeded' && observation !== null && observation.effectApplied === true
    && typeof observation.observedAt === 'string' && observation.observedAt !== '' && !mismatch;
  if (status === 'succeeded' && !effectConfirmed) status = 'unknown';
  if (mismatch && status !== null && status !== 'idle' && status !== 'error') status = 'unknown';

  if (status === null) {
    root.append(node('p', '조치 상태 확인 불가', 'status-unknown'));
    root.append(node('p', '알 수 없는 상태입니다. 성공이나 효과 없음으로 판단하지 말고 결과만 다시 조회하세요.', 'decision-note'));
    return root;
  }

  const [title, note] = effectConfirmed ? ['효과 확인(succeeded)', '연동 시스템이 효과를 직접 관측했습니다.'] : ACTION_STATUS_TEXT[status];
  root.append(node('p', title, effectConfirmed ? 'status-ok' : (status === 'idle' ? 'status-empty' : 'status-unknown')));
  root.append(node('p', note, 'decision-note'));
  if (mismatch) root.append(node('p', '받은 결과가 현재 사건·조치와 맞지 않아 현재 조치의 결과로 쓰지 않습니다.', 'identity-warning'));

  if (effectConfirmed) {
    root.append(row('관측 시각(observedAt)', shortText(observation.observedAt, '확인 불가')));
    root.append(row('effectApplied', 'true'));
    root.append(row('영수증 ID(receiptId)', (receipt && safeActionId(receipt.receiptId)) || '확인 불가', !(receipt && safeActionId(receipt.receiptId))));
  } else if (observation && status === 'unknown') {
    root.append(node('p', '받은 관측값은 효과 확인 조건을 채우지 못해 결과로 쓰지 않습니다.', 'decision-note'));
  }

  if (status === 'denied' || status === 'failed' || status === 'error') {
    const err = s.error && typeof s.error === 'object' ? s.error : null;
    const code = err && typeof err.code === 'string' && !SECRET_LIKE.test(err.code) && err.code.length <= 60 ? err.code : '';
    if (code) root.append(row('오류 코드(code)', code));
    root.append(row('메시지(message)', safeMessage((err && err.message) || s.message)));
  } else if (status === 'unknown' && s.error && typeof s.error === 'object' && typeof s.error.code === 'string' && !SECRET_LIKE.test(s.error.code)) {
    root.append(row('오류 코드(code)', s.error.code));
  }
  if (receipt && receipt.superseded === true) root.append(node('p', '이전 조회는 최신 결과를 대신하지 않습니다(superseded).', 'decision-note'));

  for (const fact of actionFacts(event, s.actionId, s.target, receipt, s.confirmationExpiresAt)) root.append(fact);

  if (status === 'idle') {
    root.append(node('p', '조치를 실제로 처리하는 연동 시스템 연결이 준비되지 않았고, 지원하는 조치가 없는 기록에는 「조치 준비」 버튼이 나오지 않는 것이 정상입니다.', 'decision-note'));
  }
  root.append(node('p', '조치 준비·집행·재조회는 제공 화면의 버튼으로만 합니다. 이 칸은 상태만 보여 줍니다.', 'decision-note'));

  // 속성은 사건 ID와 요청 ID가 모두 있는, 현재 사건과 맞는 상태에만 붙인다.
  const eventId = event && safeActionId(event.id);
  const requestId = receipt && safeActionId(receipt.requestId);
  if (eventId && requestId && !mismatch && status !== 'idle' && status !== 'error') {
    root.setAttribute('data-student-action-event', eventId);
    root.setAttribute('data-student-action-request', requestId);
  }
  return root;
}

// ---- 20단계: 설치 패키지 버전과 알려진 취약점 조회 결과 ----

const SCAN_STATUS = {
  complete: '모두 조회(complete)',
  partial: '일부 조회 실패(partial)',
  not_checked: '아직 조회 안 함(not_checked)',
  not_configured: '조회 준비 미완료(not_configured)',
  unverifiable: 'lock 파일 확인 불가(unverifiable)',
};
const SCAN_NOTE = {
  complete: '허용된 패키지를 모두 조회했습니다. 조회 결과가 없다는 사실만으로 안전하다고 보장할 수 없습니다.',
  partial: '일부 패키지는 조회하지 못했습니다. 조회하지 못한 패키지는 취약점이 없다는 뜻이 아닙니다. 이미 받은 취약점 ID는 그대로 보여 줍니다.',
  not_checked: '승인된 공개 조회 대상이 없어 조회하지 않았습니다. 취약점이 없다는 뜻이 아닙니다.',
  not_configured: '조회 대상 프로젝트 설정이 필요합니다. 설정은 운영자가 준비하며 학생이 바꾸지 않습니다. 취약점이 없다는 뜻이 아닙니다.',
  unverifiable: 'package-lock.json을 확인할 수 없어 설치 버전을 알 수 없습니다. 취약점이 없다는 뜻이 아닙니다.',
};
const PACKAGE_STATUS = {
  known_vulnerabilities: ['알려진 항목 있음(known_vulnerabilities)', true],
  none_found: ['알려진 항목 없음(none_found) · 조회 범위와 조회 시점에서 알려진 항목이 없다는 뜻이며 안전 보장이 아닙니다', false],
  unverifiable: ['조회 확인 불가(unverifiable)', true],
};

function exactVersion(value) {
  // 범위(^1.2.0, ~1, >=1, *, latest 등)는 설치 버전이 아니므로 표시하지 않는다.
  return typeof value === 'string' && /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/.test(value) ? value : null;
}

function packageRow(pkg) {
  const item = pkg && typeof pkg === 'object' ? pkg : {};
  const name = typeof item.name === 'string' && item.name !== '' && item.name.length <= 214 ? item.name : null;
  const version = exactVersion(item.version);
  const known = Object.hasOwn(PACKAGE_STATUS, item.status) ? item.status : null;
  const vulns = Array.isArray(item.vulnerabilities) ? item.vulnerabilities : [];
  const box = node('li', null, 'package-row');
  if (name !== null) box.setAttribute('data-student-package-name', name);
  if (name !== null && version !== null) box.setAttribute('data-student-package-version', version);
  box.append(node('p', `패키지(name): ${name || '확인 불가'}`));
  box.append(row('설치 버전(version)', version || '확인 불가', version === null));

  let label;
  let warn = false;
  if (known === null) { label = '조회 확인 불가'; warn = true; }
  else if (known === 'unverifiable' && vulns.length > 0) { label = '일부 확인 · 전체 조회 확인 불가(unverifiable)'; warn = true; }
  else [label, warn] = PACKAGE_STATUS[known];
  box.append(row('상태(status)', label, warn));
  box.append(row('출처(source)', shortText(item.source, '확인 불가')));
  box.append(row('조회 시각(checkedAt)', shortText(item.checkedAt, '확인 불가')));

  if (vulns.length > 0) {
    const ul = node('ul');
    for (const v of vulns) {
      const vv = v && typeof v === 'object' ? v : {};
      ul.append(node('li', `${shortText(vv.id, '확인 불가')} · 수정 시각(modified): ${shortText(vv.modified, '확인 불가')}`, 'identity-warning'));
    }
    box.append(node('p', `취약점 ${vulns.length}건`));
    box.append(ul);
  }
  return box;
}

// 호출마다 새로 그리므로 조회 중·오류·다시 조회 때 이전 표가 현재 결과처럼 남지 않는다.
function renderVulnerabilities(input) {
  const resource = input && typeof input === 'object' ? input : {};
  const root = node('div', null, 'vulnerabilities-view');

  if (resource.status === 'idle') {
    root.append(node('p', '조회 전', 'status-empty'));
    root.append(node('p', '설치 패키지 조회는 제공 화면의 「설치 패키지 조회」 버튼을 직접 눌러야 시작됩니다.', 'decision-note'));
  } else if (resource.status === 'loading') {
    root.append(node('p', '조회 중', 'status-loading'));
    root.append(node('p', '취소한 뒤 늦게 온 응답은 현재 결과가 아닙니다. 이전 표는 현재 결과가 아니므로 보여 주지 않습니다.', 'decision-note'));
  } else if (resource.status === 'error') {
    const err = resource.error && typeof resource.error === 'object' ? resource.error : {};
    const code = typeof err.code === 'string' && !SECRET_LIKE.test(err.code) && err.code.length <= 60 ? err.code : '';
    root.append(node('p', '조회 실패', 'status-error'));
    if (code) root.append(row('오류 코드(code)', code));
    root.append(row('메시지(message)', safeMessage(err.message)));
    root.append(node('p', '조회 실패는 취약점이 없다는 뜻이 아닙니다. 이전 결과는 현재 결과가 아닙니다. 다시 조회는 「설치 패키지 조회」 버튼을 직접 눌러야 하며 자동으로 다시 조회하지 않습니다.', 'decision-note'));
  } else if (resource.status === 'ok' && resource.data && typeof resource.data === 'object' && Object.hasOwn(SCAN_STATUS, resource.data.status)) {
    const data = resource.data;
    root.append(row('전체 조회 상태(data.status)', SCAN_STATUS[data.status], data.status !== 'complete'));
    root.append(node('p', SCAN_NOTE[data.status], 'decision-note'));
    if (typeof data.lockfileVersion === 'number' || typeof data.lockfileVersion === 'string') root.append(row('lockfileVersion', String(data.lockfileVersion)));
    if (typeof data.lockfileHash === 'string' && data.lockfileHash !== '') root.append(row('lockfileHash', shortText(data.lockfileHash, '확인 불가')));
    if (typeof data.checkedAt === 'string' && data.checkedAt !== '') root.append(row('조회 시각(checkedAt)', shortText(data.checkedAt, '확인 불가')));
    const packages = Array.isArray(data.packages) ? data.packages : [];
    if (packages.length === 0) {
      root.append(node('p', '표시할 패키지 결과가 없습니다. 조회하지 않았거나 확인할 수 없는 상태이며 취약점이 없다는 뜻이 아닙니다.', 'status-empty'));
    } else {
      const ul = node('ul', null, 'package-list');
      for (const pkg of packages) ul.append(packageRow(pkg));
      root.append(ul);
    }
    root.append(node('p', 'OSV는 알려진 취약점 데이터베이스입니다. 조회 결과가 없다는 사실만으로 패키지나 앱 전체가 안전하다고 보장할 수 없습니다.', 'decision-note'));
  } else {
    root.append(node('p', '확인 불가: 패키지 조회 상태를 확인할 수 없습니다', 'status-unknown'));
    root.append(node('p', '취약점이 없다는 뜻이 아닙니다.', 'decision-note'));
  }
  return root;
}

export function createStudentView() {
  return {
    renderIdentity,
    renderDecision,
    renderEvents,
    renderStatus,
    renderVulnerabilities,
    renderAiConnection,
    renderExplanation,
    renderAction,
  };
}
