// 3단계: Supabase Auth 이메일·비밀번호 로그인/로그아웃과 메모 화면.
// 아래 두 값은 브라우저용 공개 값입니다(서버 전용 키가 아닙니다). 서버 전용 키는 이 파일에 없습니다.
const SUPABASE_URL = 'https://imjduvksenpgxoxvcwzj.supabase.co';
const SUPABASE_PUBLISHABLE_KEY = 'sb_publishable_Pf6fto8X-1F6SyUJ4SjyxQ_bk_17Xbq';

const client = window.supabase.createClient(SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY);
const $ = id => document.getElementById(id);

const LOGIN_ERRORS = {
  invalid_credentials: '이메일 또는 비밀번호가 맞지 않습니다.',
  email_not_confirmed: '이메일 확인이 아직 끝나지 않았습니다.',
  over_request_rate_limit: '시도가 너무 많습니다. 잠시 뒤에 다시 해 주세요.',
  over_email_send_rate_limit: '시도가 너무 많습니다. 잠시 뒤에 다시 해 주세요.',
};

function showError(element, message) {
  element.textContent = message ?? '';
  element.hidden = !message;
}

// 서버는 요청 토큰으로 신원을 직접 확인합니다. 화면이 userId나 role을 보내지 않습니다.
async function api(path, options = {}) {
  const { data } = await client.auth.getSession();
  const token = data.session?.access_token;
  const response = await fetch(path, {
    ...options,
    cache: 'no-store',
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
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

function noteItem(note) {
  const item = document.createElement('li');
  const title = document.createElement('strong');
  const body = document.createElement('span');
  title.textContent = note.title;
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
  actions.append(edit, remove);
  item.append(title, body, actions);

  remove.addEventListener('click', async () => {
    try { await api(`/api/notes/${note.id}`, { method: 'DELETE' }); await refresh(); }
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
        await refresh();
      } catch (error) { showError($('note-error'), describe(error)); }
    });
  });
  return item;
}

async function refresh() {
  try {
    const notes = await api('/api/notes');
    showError($('note-error'), '');
    $('notes').replaceChildren(...(notes.length ? notes.map(noteItem) : [Object.assign(document.createElement('li'),
      { className: 'empty', textContent: '아직 꽂힌 메모가 없습니다. 위에서 하나 남겨 보세요.' })]));
  } catch (error) {
    showError($('note-error'), describe(error));
  }
}

async function render(session) {
  document.body.dataset.state = session ? 'in' : 'out';
  $('loading').hidden = true;
  $('signed-out').hidden = Boolean(session);
  $('signed-in').hidden = !session;
  if (session) {
    $('who').textContent = `${session.user.email} 로그인 중`;
    await refresh();
  } else {
    $('notes').replaceChildren();
    $('password').value = '';
  }
}

$('login-form').addEventListener('submit', async event => {
  event.preventDefault();
  showError($('login-error'), '');
  const { error } = await client.auth.signInWithPassword({
    email: $('email').value.trim(), password: $('password').value,
  });
  if (error) showError($('login-error'), LOGIN_ERRORS[error.code] ?? '로그인하지 못했습니다. 입력을 확인해 주세요.');
});

$('logout').addEventListener('click', () => client.auth.signOut());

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

client.auth.onAuthStateChange((_event, session) => { render(session); });
render((await client.auth.getSession()).data.session);
