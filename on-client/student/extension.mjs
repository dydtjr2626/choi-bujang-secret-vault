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

export function createStudentView() {
  return {
    renderIdentity,
    renderDecision() { return '학생 구현 대기: 서버의 판정과 이유를 연결하세요.'; },
    renderEvents() { return '학생 구현 대기: 본인 접속·XDR 기록을 연결하세요.'; },
    renderStatus() { return '학생 구현 대기: 기기·세션·알림과 연결 점검 상태를 구분하세요.'; },
    renderVulnerabilities() { return '학생 구현 대기: 정확한 설치 버전·OSV 출처·조회 시각·부분 결과·조회 실패를 구분하세요.'; },
    renderAiConnection() { return '학생 구현 대기: 모델 응답 점검과 실제 사건 설명을 구분하고 AI 오류·취소·수동 복구를 안내하세요.'; },
    renderExplanation() { return '학생 구현 대기: 선택한 사건의 근거·규칙·현재 상태와 AI 설명을 연결하세요. 제안은 자동 실행하지 않습니다.'; },
    renderAction() { return '학생 구현 대기: 현재 사건·조치·실제 대상·사람 확인·ACK와 원천 효과·unknown을 구분하세요.'; },
  };
}
