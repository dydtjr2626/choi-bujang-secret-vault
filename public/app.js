// 5단계: 화면은 같은 출처의 서버 함수만 부릅니다. Supabase 주소·공개 키·라이브러리는 이 화면에 없습니다.
// 로그인 토큰은 서버가 HttpOnly 쿠키로만 다루므로, 이 스크립트는 토큰을 읽지도 저장하지도 않습니다.
import * as device from '/device.js';
import { resetWarRoom } from '/war.js';

const $ = id => document.getElementById(id);
let email = '';
let deletedId = '';
if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});

const LOGIN_ERRORS = {
  INVALID_CREDENTIALS: '이름, 이메일 또는 비밀번호가 맞지 않습니다.',
  INVALID_INPUT: '이메일과 비밀번호를 확인해 주세요.',
  EMAIL_NOT_CONFIRMED: '이메일 확인이 아직 끝나지 않았습니다.',
  RATE_LIMITED: '시도가 너무 많습니다. 잠시 뒤에 다시 해 주세요.',
};

function showError(element, message) {
  element.textContent = message ?? '';
  element.hidden = !message;
}

// 서버는 쿠키의 토큰으로 신원을 직접 확인합니다. 화면이 userId나 role을 보내지 않습니다.
// X-Vault-Request 머리글은 같은 출처 화면의 요청이라는 표시입니다(CSRF 방어, 서버가 검사).
async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    cache: 'no-store',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-Vault-Request': '1',
      ...(await device.signedHeaders(options.method ?? 'GET', path, options.body)) },
  });
  const body = await response.json().catch(() => null);
  if (!response.ok) throw new Error(body?.error ?? `HTTP_${response.status}`);
  return body;
}

const ERROR_TEXT = {
  UNAUTHORIZED: '로그인이 필요합니다. 다시 로그인해 주세요.',
  INVALID_INPUT: '제목과 내용을 확인해 주세요.',
  NOT_FOUND: '메모를 찾을 수 없습니다.',
  NOTES_STORE_UNAVAILABLE: '서버에서 자료를 읽을 수 없습니다.',
};
const describe = error => ERROR_TEXT[error.message] ?? '요청을 처리하지 못했습니다.';

const TIME_FORMAT = new Intl.DateTimeFormat('ko-KR', { dateStyle: 'medium', timeStyle: 'short' });
// 작성 시각과, 1분 넘게 뒤에 고쳤다면 수정 시각을 보여 준다. 시각은 서버(DB)가 기록한 값이다.
// 저장한 뒤 내용이 바뀐 적이 있는지(수정·되돌리기). 시각은 서버(DB)가 기록한 값이다.
const isEdited = note => new Date(note.updated_at) - new Date(note.created_at) > 1000;

// 제목 옆 "n개 수정됨"은 이번에 연 화면에서 고친 메모만 센다. 새로고침·로그아웃하면 처음부터 센다.
const editedIds = new Set();

function noteTime(note) {
  const created = new Date(note.created_at);
  if (Number.isNaN(created.getTime())) return null;
  const time = document.createElement('time');
  time.className = 'meta';
  time.dateTime = created.toISOString();
  let text = `작성 ${TIME_FORMAT.format(created)}`;
  const updated = new Date(note.updated_at);
  if (isEdited(note)) text += ` · 수정 ${TIME_FORMAT.format(updated)}`;
  time.textContent = text;
  return time;
}

// 검색은 이미 받은 내 메모를 화면에서만 거른다(서버에 검색어를 보내지 않는다).
function applySearch() {
  const query = $('search').value.trim().toLowerCase();
  let shown = 0;
  let total = 0;
  for (const item of $('notes').querySelectorAll('li:not(.empty)')) {
    total += 1;
    item.hidden = Boolean(query) && !item.dataset.text.includes(query);
    if (!item.hidden) shown += 1;
  }
  $('count').textContent = query ? `${shown}/${total}` : String(total);
  $('notes').hidden = Boolean(query) && total > 0 && shown === 0;
  $('no-match').hidden = !$('notes').hidden;
}

function noteItem(note, index) {
  const item = document.createElement('li');
  const title = document.createElement('strong');
  const number = Object.assign(document.createElement('span'), { className: 'no', textContent: String(index + 1).padStart(2, '0') });
  const body = document.createElement('span');
  item.dataset.text = `${note.title}\n${note.body}`.toLowerCase();
  title.append(number, note.title);
  body.textContent = note.body;
  const actions = document.createElement('div');
  actions.className = 'actions';
  const edit = document.createElement('button');
  edit.type = 'button';
  edit.className = 'secondary';
  edit.textContent = '수정';
  const remove = document.createElement('button');
  remove.type = 'button';
  remove.className = 'danger';
  remove.textContent = '삭제';
  const reset = document.createElement('button');
  reset.type = 'button';
  reset.className = 'secondary';
  reset.textContent = '처음 내용';
  reset.title = '백업에서 처음 저장한 내용으로 되돌립니다';
  reset.addEventListener('click', async () => {
    try { await api(`/api/notes/${note.id}/restore`, { method: 'POST' }); editedIds.add(note.id); await refresh(); }
    catch (error) { showError($('note-error'), describe(error)); }
  });
  actions.append(edit, reset, remove);
  item.append(...[title, noteTime(note), body, actions].filter(Boolean));

  remove.addEventListener('click', async () => {
    // 잘못 누른 삭제를 막는다. 취소하면 아무 요청도 보내지 않는다.
    if (!window.confirm(`"${note.title}" 메모를 정말 삭제할까요?`)) return;
    try {
      await api(`/api/notes/${note.id}`, { method: 'DELETE' });
      deletedId = note.id;
      $('undo').hidden = false;
      await refresh();
    }
    catch (error) { showError($('note-error'), describe(error)); }
  });
  edit.addEventListener('click', () => {
    const form = document.createElement('form');
    const titleInput = document.createElement('input');
    const bodyInput = document.createElement('textarea');
    const save = document.createElement('button');
    const cancel = document.createElement('button');
    titleInput.value = note.title; titleInput.required = true; titleInput.maxLength = 200;
    bodyInput.value = note.body; bodyInput.rows = 3; bodyInput.maxLength = 5000;
    save.type = 'submit'; save.textContent = '저장';
    cancel.type = 'button'; cancel.className = 'secondary'; cancel.textContent = '취소';
    form.append(titleInput, bodyInput, save, cancel);
    item.replaceChildren(form);
    cancel.addEventListener('click', refresh);
    form.addEventListener('submit', async event => {
      event.preventDefault();
      try {
        await api(`/api/notes/${note.id}`, { method: 'PUT',
          body: JSON.stringify({ title: titleInput.value, body: bodyInput.value }) });
        editedIds.add(note.id);
        await refresh();
      } catch (error) { showError($('note-error'), describe(error)); }
    });
  });
  return item;
}

let renewed = false; // 토큰 갱신은 한 번만 시도한다(무한 반복 방지).
async function refresh() {
  try {
    const notes = await api('/api/notes');
    renewed = false;
    showError($('note-error'), '');
    $('notes').replaceChildren(...(notes.length ? notes.map(noteItem) : [Object.assign(document.createElement('li'),
      { className: 'empty', textContent: '아직 메모가 없습니다. 위에서 하나 남겨 보세요.' })]));
    const edited = notes.filter(note => editedIds.has(note.id)).length;
    $('edited').textContent = edited ? `${edited}개 수정됨` : '';
    applySearch();
  } catch (error) {
    if (error.message === 'UNAUTHORIZED' && !renewed) { renewed = true; return checkSession(); }
    if (error.message === 'UNAUTHORIZED') return render(null);
    if (DEVICE_LOCKED.includes(error.message)) return showDevice();
    showError($('note-error'), describe(error));
  }
}

const DEVICE_LOCKED = ['DEVICE_SIGNATURE_REQUIRED', 'APP_SESSION_INVALID', 'DEVICE_NOT_APPROVED', 'SIGNATURE_EXPIRED'];
const DEVICE_TEXT = {
  DEVICE_NOT_APPROVED: '아직 승인되지 않은 기기입니다.',
  DEVICE_PROOF_FAILED: '기기 확인에 실패했습니다.',
  CHALLENGE_INVALID: '확인 시간이 지났습니다. 다시 눌러 주세요.',
  DEVICE_LIMIT: '등록할 수 있는 기기 수를 넘었습니다.',
  DEVICE_STORE_UNAVAILABLE: '서버에서 기기 정보를 읽을 수 없습니다.',
  NotAllowedError: '기기 확인이 취소되었거나 시간이 지났습니다.',
};
const deviceError = error => DEVICE_TEXT[error.message] ?? DEVICE_TEXT[error.name] ?? '기기 확인을 하지 못했습니다.';

// 승인 전에는 자료를 요청하지도 그리지도 않는다.
function closeVault() {
  device.lock();
  resetWarRoom();
  deletedId = '';
  editedIds.clear();
  $('edited').textContent = '';
  $('vault').hidden = true;
  $('undo').hidden = true;
  $('notes').replaceChildren();
}

async function showDevice() {
  closeVault();
  $('device').hidden = false;
  try {
    const { devices } = await api('/api/device');
    const approved = devices.filter(item => item.approved);
    const pending = devices.filter(item => !item.approved).map(item => item.deviceId);
    $('device-open').hidden = !approved.length;
    $('device-register').hidden = false;
    $('device-state').textContent = approved.length
      ? `승인된 기기 ${approved.length}대. 확인하면 자료실이 열립니다.`
      : pending.length ? `승인 대기 중인 기기: ${pending.join(', ')}` : '등록한 기기가 없습니다.';
    showError($('device-error'), '');
  } catch (error) {
    if (error.message === 'UNAUTHORIZED') return render(null);
    showError($('device-error'), deviceError(error));
  }
}

$('device-check').addEventListener('click', showDevice);
$('device-register').addEventListener('click', async () => {
  try { await device.register(api, email); await showDevice(); }
  catch (error) { showError($('device-error'), deviceError(error)); }
});
$('device-open').addEventListener('click', async () => {
  try {
    await device.open(api);
    $('device').hidden = true;
    $('vault').hidden = false;
    await refresh();
  } catch (error) { showError($('device-error'), deviceError(error)); }
});
$('undo-delete').addEventListener('click', async () => {
  try {
    await api(`/api/notes/${deletedId}/restore`, { method: 'POST' });
    $('undo').hidden = true;
    await refresh();
  } catch (error) { showError($('note-error'), describe(error)); }
});

async function render(session) {
  document.body.dataset.state = session ? 'in' : 'out';
  $('loading').hidden = true;
  $('signed-out').hidden = Boolean(session);
  $('signed-in').hidden = !session;
  if (session) {
    email = session.email;
    $('who').textContent = session.name ? `${session.name} 님 로그인 중` : `${session.email} 로그인 중`;
    await showDevice();
  } else {
    closeVault();
    $('search').value = '';
    $('count').textContent = '';
    $('edited').textContent = '';
    $('no-match').hidden = true;
    $('password').value = '';
  }
}

// 서버에 로그인 상태를 묻습니다. 접근 토큰이 끝났으면 서버가 refresh 쿠키로 갱신합니다.
async function checkSession() {
  try { await render(await api('/api/session')); } catch { await render(null); }
}

$('login-form').addEventListener('submit', async event => {
  event.preventDefault();
  showError($('login-error'), '');
  try {
    const session = await api('/api/session', { method: 'POST',
      body: JSON.stringify({ name: $('name').value.trim(), email: $('email').value.trim(), password: $('password').value }) });
    $('password').value = '';
    await render(session);
  } catch (error) {
    showError($('login-error'), LOGIN_ERRORS[error.message] ?? '로그인하지 못했습니다. 잠시 뒤에 다시 해 주세요.');
  }
});

$('logout').addEventListener('click', async () => {
  try { await api('/api/session', { method: 'DELETE' }); } catch { /* 서버가 쿠키를 지우지 못해도 화면은 닫는다 */ }
  await render(null);
});

$('note-form').addEventListener('submit', async event => {
  event.preventDefault();
  try {
    await api('/api/notes', { method: 'POST',
      body: JSON.stringify({ title: $('note-title').value, body: $('note-body').value }) });
    $('note-title').value = '';
    $('note-body').value = '';
    await refresh();
  } catch (error) { showError($('note-error'), describe(error)); }
});

$('search').addEventListener('input', applySearch);
// Ctrl+K(맥은 ⌘K)로 검색칸에 바로 가고, Esc로 지운다.
document.addEventListener('keydown', event => {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k' && !$('signed-in').hidden) {
    event.preventDefault();
    $('search').focus();
  } else if (event.key === 'Escape' && event.target === $('search')) {
    $('search').value = '';
    applySearch();
  }
});

checkSession();
