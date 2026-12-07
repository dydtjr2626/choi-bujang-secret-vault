import { readJson, runtimeDeps, send } from './notes-api.mjs';
import { ACCESS_COOKIE, REFRESH_COOKIE, clearedCookies, isSameOriginApp, readCookies, sessionCookies } from './session-cookie.mjs';

// 5단계: 로그인·로그인 확인·로그아웃을 서버 함수(/api/session)로 옮긴다.
// - 화면 코드에는 Supabase 주소·공개 키·라이브러리가 없다. Supabase Auth는 이 서버 함수만 부른다.
// - 토큰은 응답 본문에 넣지 않고 HttpOnly 쿠키로만 내려 보낸다(화면 스크립트가 토큰을 읽을 수 없음).
// - 로그아웃은 쿠키 삭제에 더해 Supabase에서 그 세션의 refresh 토큰을 무효화한다.

const EMAIL_MAX = 254;
const PASSWORD_MAX = 200;
const FAILURE_LIMIT = 5;
const FAILURE_WINDOW_MS = 10 * 60 * 1000;

// 같은 서버 인스턴스 안에서만 세는 로그인 실패 제한(최선 노력). Supabase Auth 자체 제한과 함께 쓴다.
export function createLoginLimiter({ limit = FAILURE_LIMIT, windowMs = FAILURE_WINDOW_MS, now = Date.now } = {}) {
  const failures = new Map();
  const current = key => {
    const entry = failures.get(key);
    if (entry && entry.resetAt <= now()) { failures.delete(key); return null; }
    return entry ?? null;
  };
  return {
    retryAfter(key) {
      const entry = current(key);
      return entry && entry.count >= limit ? Math.ceil((entry.resetAt - now()) / 1000) : 0;
    },
    fail(key) {
      const entry = current(key) ?? { count: 0, resetAt: now() + windowMs };
      entry.count += 1;
      failures.set(key, entry);
      if (failures.size > 5000) failures.delete(failures.keys().next().value);
    },
    clear(key) { failures.delete(key); },
  };
}

const defaultLimiter = createLoginLimiter();

function clientKey(request) {
  const forwarded = request.headers?.['x-forwarded-for'];
  const ip = typeof forwarded === 'string' ? forwarded.split(',')[0].trim() : '';
  return ip || request.headers?.['x-real-ip'] || 'unknown';
}

const setCookies = (response, cookies) => response.setHeader('Set-Cookie', cookies);
const fail = (response, status, error) => send(response, status, { error });

function readCredentials(request) {
  const input = readJson(request);
  const email = typeof input?.email === 'string' ? input.email.trim() : '';
  const password = typeof input?.password === 'string' ? input.password : '';
  if (!email || email.length > EMAIL_MAX || !/^[^\s@]+@[^\s@]+$/u.test(email)) return null;
  if (!password || password.length > PASSWORD_MAX) return null;
  return { email, password };
}

async function login(request, response, deps, limiter) {
  const key = clientKey(request);
  const wait = limiter.retryAfter(key);
  if (wait > 0) {
    response.setHeader('Retry-After', String(wait));
    return fail(response, 429, 'RATE_LIMITED');
  }
  const credentials = readCredentials(request);
  if (!credentials) return fail(response, 400, 'INVALID_INPUT');
  const { data, error } = await deps.newAuthClient().auth.signInWithPassword(credentials);
  if (error || !data?.session) {
    if (error?.code === 'invalid_credentials') { limiter.fail(key); return fail(response, 401, 'INVALID_CREDENTIALS'); }
    if (error?.code === 'email_not_confirmed') return fail(response, 403, 'EMAIL_NOT_CONFIRMED');
    if (error?.status === 429 || /rate_limit/u.test(error?.code ?? '')) return fail(response, 429, 'RATE_LIMITED');
    if (error?.status === 400) { limiter.fail(key); return fail(response, 401, 'INVALID_CREDENTIALS'); }
    return fail(response, 502, 'AUTH_UNAVAILABLE');
  }
  limiter.clear(key);
  setCookies(response, sessionCookies(data.session));
  return send(response, 200, { email: data.user?.email ?? credentials.email });
}

async function current(request, response, deps) {
  const cookies = readCookies(request);
  const auth = deps.newAuthClient().auth;
  if (cookies[ACCESS_COOKIE]) {
    // getUser는 Auth 서버에 직접 묻기 때문에, 로그아웃으로 끝난 세션의 토큰은 여기서 거부된다.
    const { data } = await auth.getUser(cookies[ACCESS_COOKIE]);
    if (data?.user) return send(response, 200, { email: data.user.email });
  }
  if (cookies[REFRESH_COOKIE]) {
    const { data } = await auth.refreshSession({ refresh_token: cookies[REFRESH_COOKIE] });
    if (data?.session && data.user) {
      setCookies(response, sessionCookies(data.session));
      return send(response, 200, { email: data.user.email });
    }
  }
  if (cookies[ACCESS_COOKIE] || cookies[REFRESH_COOKIE]) setCookies(response, clearedCookies());
  return fail(response, 401, 'UNAUTHORIZED');
}

async function logout(request, response, deps) {
  const cookies = readCookies(request);
  const auth = deps.newAuthClient().auth;
  let access = cookies[ACCESS_COOKIE];
  if (!access && cookies[REFRESH_COOKIE]) {
    const { data } = await auth.refreshSession({ refresh_token: cookies[REFRESH_COOKIE] });
    access = data?.session?.access_token;
  }
  // 'local': 이 기기의 세션만 끝내고 refresh 토큰을 무효화한다. 실패해도 쿠키는 지운다.
  if (access) await auth.admin.signOut(access, 'local').catch(() => null);
  setCookies(response, clearedCookies());
  return send(response, 200, { ok: true });
}

// /api/session — POST 로그인, GET 로그인 확인(필요하면 토큰 갱신), DELETE 로그아웃
export async function handleSession(request, response, deps = runtimeDeps(), limiter = defaultLimiter) {
  if (!['GET', 'POST', 'DELETE'].includes(request.method)) {
    response.setHeader('Allow', 'GET, POST, DELETE');
    return fail(response, 405, 'METHOD_NOT_ALLOWED');
  }
  if (!isSameOriginApp(request)) return fail(response, 403, 'CSRF_CHECK_FAILED');
  if (!deps?.newAuthClient) return fail(response, 503, 'AUTH_NOT_CONFIGURED');
  try {
    if (request.method === 'POST') return await login(request, response, deps, limiter);
    if (request.method === 'GET') return await current(request, response, deps);
    return await logout(request, response, deps);
  } catch {
    return fail(response, 502, 'AUTH_UNAVAILABLE');
  }
}
