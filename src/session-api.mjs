import { createHash } from 'node:crypto';
import { readJson, runtimeDeps, send } from './notes-api.mjs';
import { createXdrBridge, defaultSinks } from './xdr-bridge.mjs';
import { ACCESS_COOKIE, REFRESH_COOKIE, clearedCookies, isSameOriginApp, readCookies, sessionCookies } from './session-cookie.mjs';

// 5단계: 로그인·로그인 확인·로그아웃을 서버 함수(/api/session)로 옮긴다.
// - 화면 코드에는 Supabase 주소·공개 키·라이브러리가 없다. Supabase Auth는 이 서버 함수만 부른다.
// - 토큰은 응답 본문에 넣지 않고 HttpOnly 쿠키로만 내려 보낸다(화면 스크립트가 토큰을 읽을 수 없음).
// - 로그아웃은 쿠키 삭제에 더해 Supabase에서 그 세션의 refresh 토큰을 무효화한다.

const EMAIL_MAX = 254;
const PASSWORD_MAX = 200;
const FAILURE_LIMIT = 5;
const FAILURE_WINDOW_MS = 10 * 60 * 1000;
// 계정 기준 제한: IP를 바꿔 가며 한 계정을 노리는 대입을 막는다. 남이 일부러 틀려 내 계정을 잠그는 일을
// 줄이려고 IP 기준보다 너그럽게(15분에 10번) 두고, 잠금은 시간이 지나면 저절로 풀린다.
const ACCOUNT_FAILURE_LIMIT = 10;
const ACCOUNT_FAILURE_WINDOW_MS = 15 * 60 * 1000;

// 같은 서버 인스턴스 안에서만 세는 로그인 실패 제한(최선 노력). Supabase Auth 자체 제한과 함께 쓴다.
// 오래된 항목부터 지우고 최대 5000개만 기억해 메모리가 무한히 늘지 않게 한다.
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

// IP 기준과 계정(이메일) 기준을 함께 센다. 이메일은 메모리에도 원문 대신 해시로만 둔다.
export function createLoginLimiters(now = Date.now) {
  return {
    ip: createLoginLimiter({ now }),
    account: createLoginLimiter({ limit: ACCOUNT_FAILURE_LIMIT, windowMs: ACCOUNT_FAILURE_WINDOW_MS, now }),
    busy: new Set(), // 지금 비밀번호를 확인 중인 계정
  };
}

const defaultLimiters = createLoginLimiters();
// 실제 로그인 실패를 XDR-01 판단 모듈로 보내는 다리(src/xdr-bridge.mjs). 시험에서는 deps.xdr로 바꿔 끼운다.
const defaultXdr = createXdrBridge();
const accountKey = email => createHash('sha256').update(email.toLowerCase()).digest('hex');

function clientKey(request) {
  const forwarded = request.headers?.['x-forwarded-for'];
  const ip = typeof forwarded === 'string' ? forwarded.split(',')[0].trim() : '';
  return ip || request.headers?.['x-real-ip'] || 'unknown';
}

const setCookies = (response, cookies) => response.setHeader('Set-Cookie', cookies);
const fail = (response, status, error) => send(response, status, { error });

const NAME_MAX = 20;
// 이름은 공백과 한글 자모 표기 차이를 정리해서 비교한다.
const cleanName = value => (typeof value === 'string' ? value.normalize('NFC').trim().replace(/\s+/gu, ' ') : '');
// 등록 이름은 app_metadata 에 둔다. 사용자가 자기 토큰으로 바꿀 수 있는 user_metadata 는 쓰지 않는다.
const registeredName = user => cleanName(user?.app_metadata?.display_name);
const profile = (user, email, name = registeredName(user)) => (name ? { email, name } : { email });

function readCredentials(request) {
  const input = readJson(request);
  const email = typeof input?.email === 'string' ? input.email.trim() : '';
  const password = typeof input?.password === 'string' ? input.password : '';
  if (!email || email.length > EMAIL_MAX || !/^[^\s@]+@[^\s@]+$/u.test(email)) return null;
  if (!password || password.length > PASSWORD_MAX) return null;
  const name = cleanName(input?.name);
  if (name.length > NAME_MAX || /\p{Cc}/u.test(name)) return null;
  return { email, password, name };
}

async function login(request, response, deps, limiters) {
  const ip = clientKey(request);
  const xdr = deps.xdr ?? defaultXdr;
  const sinks = deps.xdrSinks ?? defaultSinks(deps.db);
  const limited = async (wait, account) => {
    // 막힌 뒤에도 계속 오는 시도는 그 자체가 공격 신호라 XDR에 실패로 센다. 응답은 어떤 제한이든 똑같다.
    await xdr.failure(ip, account, sinks);
    response.setHeader('Retry-After', String(wait));
    return fail(response, 429, 'RATE_LIMITED');
  };
  const credentials = readCredentials(request);
  if (!credentials) return fail(response, 400, 'INVALID_INPUT');
  const account = accountKey(credentials.email);
  const xdrWait = xdr.isBlocked(ip);
  if (xdrWait > 0) return limited(xdrWait, account);
  const ipWait = limiters.ip.retryAfter(ip);
  if (ipWait > 0) return limited(ipWait, account);
  const accountWait = limiters.account.retryAfter(account);
  if (accountWait > 0) {
    // 잠긴 계정은 Supabase에 묻지도 않는다(비밀번호가 맞아도 기다려야 함). 응답은 IP 제한과 같아 구분되지 않는다.
    limiters.ip.fail(ip);
    return limited(accountWait, account);
  }
  const wrong = async () => {
    limiters.ip.fail(ip);
    limiters.account.fail(account);
    const { decision } = await xdr.failure(ip, account, sinks);
    // XDR 판단이 block이면 이번 응답부터 막힌 상태로 알린다(다음 시도는 Supabase에 묻지 않음).
    if (decision?.action === 'block') response.setHeader('Retry-After', String(xdr.isBlocked(ip)));
    return fail(response, 401, 'INVALID_CREDENTIALS');
  };
  const { email, password, name } = credentials;
  // 실패가 세어지기 전에 동시에 여러 번 시도하지 못하게, 한 계정은 한 번에 하나만 확인한다.
  if (limiters.busy.has(account)) {
    response.setHeader('Retry-After', '1');
    return fail(response, 429, 'RATE_LIMITED');
  }
  limiters.busy.add(account);
  let attempt;
  try {
    attempt = await deps.newAuthClient().auth.signInWithPassword({ email, password });
  } finally {
    limiters.busy.delete(account);
  }
  const { data, error } = attempt;
  if (error || !data?.session) {
    if (error?.code === 'invalid_credentials') return wrong();
    if (error?.code === 'email_not_confirmed') return fail(response, 403, 'EMAIL_NOT_CONFIRMED');
    if (error?.status === 429 || /rate_limit/u.test(error?.code ?? '')) return fail(response, 429, 'RATE_LIMITED');
    if (error?.status === 400) return wrong();
    return fail(response, 502, 'AUTH_UNAVAILABLE');
  }
  const known = registeredName(data.user);
  if (known && known !== name) {
    // 비밀번호가 맞아도 이름이 다르면 만든 세션을 바로 끝내고, 틀린 로그인과 똑같이 답한다.
    await deps.newAuthClient().auth.admin?.signOut(data.session.access_token, 'local').catch(() => null);
    return wrong();
  }
  if (!known && name && data.user?.id) {
    // 첫 로그인에 적은 이름을 등록한다. 실패해도 로그인은 되고 다음 로그인에 다시 등록한다.
    await deps.newAuthClient().auth.admin?.updateUserById(data.user.id, { app_metadata: { display_name: name } })
      .catch(() => null);
  }
  await xdr.success(ip, account, sinks);
  limiters.ip.clear(ip);
  limiters.account.clear(account);
  setCookies(response, sessionCookies(data.session));
  return send(response, 200, profile(data.user, data.user?.email ?? email, known || name));
}

async function current(request, response, deps) {
  const cookies = readCookies(request);
  const auth = deps.newAuthClient().auth;
  if (cookies[ACCESS_COOKIE]) {
    // getUser는 Auth 서버에 직접 묻기 때문에, 로그아웃으로 끝난 세션의 토큰은 여기서 거부된다.
    const { data } = await auth.getUser(cookies[ACCESS_COOKIE]);
    if (data?.user) return send(response, 200, profile(data.user, data.user.email));
  }
  if (cookies[REFRESH_COOKIE]) {
    const { data } = await auth.refreshSession({ refresh_token: cookies[REFRESH_COOKIE] });
    if (data?.session && data.user) {
      setCookies(response, sessionCookies(data.session));
      return send(response, 200, profile(data.user, data.user.email));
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
export async function handleSession(request, response, deps = runtimeDeps(), limiters = defaultLimiters) {
  if (!['GET', 'POST', 'DELETE'].includes(request.method)) {
    response.setHeader('Allow', 'GET, POST, DELETE');
    return fail(response, 405, 'METHOD_NOT_ALLOWED');
  }
  if (!isSameOriginApp(request)) return fail(response, 403, 'CSRF_CHECK_FAILED');
  if (!deps?.newAuthClient) return fail(response, 503, 'AUTH_NOT_CONFIGURED');
  try {
    if (request.method === 'POST') return await login(request, response, deps, limiters);
    if (request.method === 'GET') return await current(request, response, deps);
    return await logout(request, response, deps);
  } catch {
    return fail(response, 502, 'AUTH_UNAVAILABLE');
  }
}
