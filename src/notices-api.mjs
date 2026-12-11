import { bearerFrom } from './session-cookie.mjs';
import { runtimeDeps, send } from './notes-api.mjs';

// 8단계: 반 공지 구역. 메모(memo:<id>)와 다른 자원 ID(notice:<id>)를 쓰고, 로그인한 사람은 읽기만 한다.
// 쓰기(POST·PUT·PATCH·DELETE)는 누구에게나 403이다. 이 자료실에는 강사 역할을 확인할 방법이 아직 없어서
// 공지를 고치는 관리 경로는 만들지 않았다. 요청 본문의 role 은 읽지 않는다.
// 공지 본문은 수업용 가상 문장이다.
export const NOTICES = Object.freeze([
  Object.freeze({ id: 'notice-1', title: '반 공지: 가상 자료만 올리기', body: '연습 자료실에는 지어낸 내용만 적습니다.' }),
  Object.freeze({ id: 'notice-2', title: '반 공지: 비밀번호 나누지 않기', body: '계정과 비밀번호는 다른 사람과 함께 쓰지 않습니다.' }),
]);

const withResource = notice => ({ resourceId: `notice:${notice.id}`, ...notice });
const WRITES = ['POST', 'PUT', 'PATCH', 'DELETE'];

function deny(response, status, error, reason, method) {
  // 거부 사유는 짧게. 토큰·사용자 ID·자료 본문은 남기지 않는다.
  console.log(`ZONE_DENY notice ${reason} ${method}`);
  send(response, status, { error });
}

async function handle(request, response, deps, pick) {
  const { method } = request;
  if (method !== 'GET' && !WRITES.includes(method)) {
    response.setHeader('Allow', 'GET');
    return send(response, 405, { error: 'METHOD_NOT_ALLOWED' });
  }
  if (!deps) return send(response, 503, { error: 'NOTES_STORE_NOT_CONFIGURED' });
  let identity = null;
  try { identity = await deps.verify(bearerFrom(request)); } catch { identity = null; }
  if (!identity) {
    response.setHeader('WWW-Authenticate', 'Bearer');
    return send(response, 401, { error: 'UNAUTHORIZED' });
  }
  if (method !== 'GET') return deny(response, 403, 'FORBIDDEN_ZONE', 'read_only', method);
  const found = pick();
  if (!found) return send(response, 404, { error: 'NOT_FOUND' });
  return send(response, 200, found);
}

export const handleNotices = (request, response, deps = runtimeDeps()) =>
  handle(request, response, deps, () => NOTICES.map(withResource));

export const handleNotice = (request, response, deps = runtimeDeps()) => handle(request, response, deps, () => {
  const id = Array.isArray(request.query?.id) ? request.query.id[0] : request.query?.id;
  const notice = NOTICES.find(item => item.id === id);
  return notice ? withResource(notice) : null;
});
