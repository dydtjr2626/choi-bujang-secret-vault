// 5단계: 브라우저의 로그인 토큰은 HttpOnly 쿠키에만 둔다. 화면의 자바스크립트는 토큰을 읽을 수 없다.
// __Host- 접두사: Secure·Path=/·Domain 없음이 강제되어 다른 하위 도메인이 덮어쓸 수 없다.
export const ACCESS_COOKIE = '__Host-vault_at';
export const REFRESH_COOKIE = '__Host-vault_rt';
export const REFRESH_MAX_AGE = 7 * 24 * 60 * 60;
// 쿠키로 인증하는 요청은 이 머리글이 있어야 한다. 다른 사이트의 폼·이미지·링크는 이 머리글을 붙일 수 없고,
// fetch로 붙이려 하면 CORS 사전 요청에서 막히므로 CSRF를 막는다(SameSite=Strict와 이중 방어).
export const CSRF_HEADER = 'x-vault-request';

export function readCookies(request) {
  const header = request.headers?.cookie;
  const out = {};
  if (typeof header !== 'string') return out;
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index < 1) continue;
    const name = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (name && !(name in out)) out[name] = value;
  }
  return out;
}

const cookie = (name, value, maxAge) =>
  `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;

export function sessionCookies(session) {
  const ttl = Math.max(60, Math.min(Number(session.expires_in) || 3600, 3600));
  return [cookie(ACCESS_COOKIE, session.access_token, ttl), cookie(REFRESH_COOKIE, session.refresh_token, REFRESH_MAX_AGE)];
}

export const clearedCookies = () => [cookie(ACCESS_COOKIE, '', 0), cookie(REFRESH_COOKIE, '', 0)];

// 같은 출처의 화면이 보낸 요청인지: 전용 머리글이 있고, 브라우저가 알려 준 출처 정보가 다른 사이트가 아니어야 한다.
export function isSameOriginApp(request) {
  const headers = request.headers ?? {};
  if (headers[CSRF_HEADER] !== '1') return false;
  const site = headers['sec-fetch-site'];
  return site === undefined || site === 'same-origin';
}

// Authorization 머리글(심판·도구)이 있으면 그대로, 없으면 같은 출처 화면의 쿠키 토큰을 쓴다.
export function bearerFrom(request) {
  const header = request.headers?.authorization;
  if (typeof header === 'string' && header.trim()) return header;
  const token = readCookies(request)[ACCESS_COOKIE];
  if (token && isSameOriginApp(request)) return `Bearer ${token}`;
  return undefined;
}
