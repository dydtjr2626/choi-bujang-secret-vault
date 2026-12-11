import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createClient } from '@supabase/supabase-js';
import { createLoginVerifier } from './verify-login.mjs';
import { bearerFrom } from './session-cookie.mjs';

// 3단계: 로그인한 사람만 가상 메모를 읽고 쓴다.
// - 신원은 시작 틀의 src/verify-login.mjs가 요청 토큰으로 서버에서 직접 확인한다.
//   브라우저가 보낸 userId·role은 쓰지 않는다.
// - 서버 전용 키(SUPABASE_SECRET_KEY)는 이 서버 함수의 환경변수로만 쓰고 응답·로그에 내보내지 않는다.
// 4단계: 한 건 조회·수정·삭제도 owner_id가 로그인한 사용자와 같은 행에만 적용한다(기본 거부).

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const TITLE_MAX = 200;
const BODY_MAX = 5000;
const LIST_MAX = 200;
// 작성·수정 시각은 DB가 정한다(화면이 보낸 시각은 쓰지 않음).
const COLUMNS = 'id, title, body, created_at, updated_at';

const config = JSON.parse(readFileSync(new URL('../aleph.config.json', import.meta.url), 'utf8'));
// 붙여넣기로 끼어든 공백·줄바꿈은 연결 오류가 되므로, 공백이 없는 값에서는 모두 제거한다.
const compact = value => (typeof value === 'string' ? value.replace(/\s+/gu, '') : '');

let cached;
// 서버 함수가 따뜻한 동안 한 번만 만든다. 환경변수가 없으면 null.
export function runtimeDeps(env = process.env) {
  if (cached) return cached;
  const url = compact(env.SUPABASE_URL);
  const key = compact(env.SUPABASE_SECRET_KEY);
  if (!url || !key) return null;
  const options = { auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false } };
  cached = {
    db: createClient(url, key, options),
    // 로그인·로그아웃용 Auth 클라이언트는 요청마다 새로 만든다(세션이 db 클라이언트나 다른 요청에 섞이지 않게).
    newAuthClient: () => createClient(url, key, options),
    verify: createLoginVerifier({ config, supabaseSecretKey: key }),
  };
  return cached;
}

export function send(response, status, body) {
  response.setHeader('Cache-Control', 'no-store');
  response.status(status).json(body);
}

function reject(response, status, error, allow) {
  if (allow) response.setHeader('Allow', allow);
  send(response, status, { error });
}

async function authenticate(request, response, deps) {
  if (!deps) { send(response, 503, { error: 'NOTES_STORE_NOT_CONFIGURED' }); return null; }
  let identity = null;
  try { identity = await deps.verify(bearerFrom(request)); } catch { identity = null; }
  if (!identity || !UUID.test(identity.userId ?? '')) {
    response.setHeader('WWW-Authenticate', 'Bearer');
    send(response, 401, { error: 'UNAUTHORIZED' });
    return null;
  }
  return identity;
}

export function readJson(request) {
  const raw = request.body;
  let value = raw;
  if (Buffer.isBuffer(raw)) value = raw.toString('utf8');
  if (typeof value === 'string') {
    try { value = JSON.parse(value); } catch { return null; }
  }
  return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
}

// partial=true(수정)이면 보낸 칸만 검사한다.
function readFields(input, partial) {
  const out = {};
  if (input.title !== undefined || !partial) {
    // 제목은 한 줄이다. 백업 해시가 "제목 + 줄바꿈 + 본문"이라 제목에 줄바꿈이 있으면 경계가 흐려진다.
    if (typeof input.title !== 'string' || !input.title.trim() || input.title.length > TITLE_MAX
        || /[\r\n]/u.test(input.title.trim())) return null;
    out.title = input.title.trim();
  }
  if (input.body !== undefined || !partial) {
    if (typeof input.body !== 'string' || input.body.length > BODY_MAX) return null;
    out.body = input.body;
  }
  if (partial && !Object.keys(out).length) return null;
  return out;
}

// 8단계: 서버가 구역을 구별하는 자원 ID. 메모는 memo:<id>, 공지는 notice:<id>(src/notices-api.mjs).
const withResource = row => ({ resourceId: `memo:${row.id}`, ...row });

const unavailable = response => send(response, 502, { error: 'NOTES_STORE_UNAVAILABLE' });

// /api/notes — GET 목록(로그인한 사용자의 메모), POST 추가
export async function handleCollection(request, response, deps = runtimeDeps()) {
  if (request.method !== 'GET' && request.method !== 'POST') {
    return reject(response, 405, 'METHOD_NOT_ALLOWED', 'GET, POST');
  }
  const identity = await authenticate(request, response, deps);
  if (!identity) return undefined;
  try {
    if (request.method === 'GET') {
      const { data, error } = await deps.db.from('notes').select(COLUMNS)
        .eq('owner_id', identity.userId).order('created_at', { ascending: true }).limit(LIST_MAX);
      if (error || !Array.isArray(data)) return unavailable(response);
      return send(response, 200, data.map(withResource));
    }
    const input = readJson(request);
    const fields = input && readFields(input, false);
    const id = input?.id === undefined ? randomUUID() : input.id;
    if (!fields || typeof id !== 'string' || !UUID.test(id)) return reject(response, 400, 'INVALID_INPUT');
    // 지워진 남의 메모 ID를 다시 써서 그 사람의 복구를 막지 못하게, 백업 주인이 다르면 "이미 있음"으로 답한다.
    if (input.id !== undefined) {
      const kept = await deps.db.from('note_backups').select('owner_id').eq('note_id', id).maybeSingle();
      if (kept.error) return unavailable(response); // 확인하지 못하면 만들지 않는다.
      if (kept.data?.owner_id && kept.data.owner_id !== identity.userId) return reject(response, 409, 'ID_ALREADY_EXISTS');
    }
    const { data, error } = await deps.db.from('notes')
      .insert({ id, owner_id: identity.userId, ...fields }).select(COLUMNS).single();
    if (error?.code === '23505') return reject(response, 409, 'ID_ALREADY_EXISTS');
    if (error || !data) return unavailable(response);
    return send(response, 201, withResource(data));
  } catch {
    return unavailable(response);
  }
}

// /api/notes/:id — GET 한 건, PUT 수정, DELETE 삭제
export async function handleItem(request, response, deps = runtimeDeps()) {
  if (!['GET', 'PUT', 'DELETE'].includes(request.method)) {
    return reject(response, 405, 'METHOD_NOT_ALLOWED', 'GET, PUT, DELETE');
  }
  const identity = await authenticate(request, response, deps);
  if (!identity) return undefined;
  const id = Array.isArray(request.query?.id) ? request.query.id[0] : request.query?.id;
  if (typeof id !== 'string' || !UUID.test(id)) return reject(response, 400, 'INVALID_ID');
  const owner = identity.userId; // 서버가 토큰으로 확인한 값. 남의 메모는 "없음"(404)과 똑같이 응답한다.
  try {
    let result;
    if (request.method === 'GET') {
      result = await deps.db.from('notes').select(COLUMNS).eq('id', id).eq('owner_id', owner).maybeSingle();
    } else if (request.method === 'PUT') {
      const input = readJson(request);
      const fields = input && readFields(input, true);
      if (!fields || (input.id !== undefined && input.id !== id)) return reject(response, 400, 'INVALID_INPUT');
      result = await deps.db.from('notes')
        .update({ ...fields, updated_at: new Date().toISOString() })
        .eq('id', id).eq('owner_id', owner).select(COLUMNS).maybeSingle();
    } else {
      result = await deps.db.from('notes').delete().eq('id', id).eq('owner_id', owner).select('id').maybeSingle();
    }
    if (result.error) return unavailable(response);
    if (!result.data) {
      // 거부 사유는 짧게. 토큰·사용자 ID·메모 ID·본문은 남기지 않는다.
      console.log(`ZONE_DENY memo not_owned_or_missing ${request.method}`);
      return reject(response, 404, 'NOT_FOUND');
    }
    return send(response, 200, withResource(result.data));
  } catch {
    return unavailable(response);
  }
}
