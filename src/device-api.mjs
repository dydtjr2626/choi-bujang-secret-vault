// 11단계: 기기 승인과 앱 요청 서명.
// - 기기 개인키는 인증기(Windows Hello·휴대폰·보안키) 안에만 있다. 서버에는 공개키만 둔다.
// - 승인은 운영자가 DB에서 한다. 서버 키에도 승인 권한(update)이 없어 API로는 승인할 수 없다.
// - 승인된 기기가 확인(WebAuthn)하면 짧은 앱 세션을 열고, 보호 요청마다 메서드·경로·본문에 서명한다.
//   세션 개인키는 브라우저 메모리에만 있고 저장하지 않는다(새로고침하면 다시 확인).
import { createHash, createHmac, createPublicKey, randomBytes, randomUUID, timingSafeEqual, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { bearerFrom } from './session-cookie.mjs';
import { readJson, runtimeDeps, send } from './notes-api.mjs';

const config = JSON.parse(readFileSync(new URL('../aleph.config.json', import.meta.url), 'utf8'));
const APP = new URL(config.publicAppUrl);
const SESSION_MS = 30 * 60 * 1000;
const CHALLENGE_MS = 2 * 60 * 1000;
const SKEW_MS = 60 * 1000;
const DEVICE_LIMIT = 5;
const B64 = /^[A-Za-z0-9_-]+$/u;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;

const sha256 = value => createHash('sha256').update(value).digest();
const bytes = (value, max = 4096) => (typeof value === 'string' && value.length <= max && B64.test(value)
  ? Buffer.from(value, 'base64url') : null);

// 열쇠 순서를 정렬한 JSON. 화면(public/device.js)과 같은 규칙이어야 서명이 맞는다.
export function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

export function bodyHash(request) {
  let body = request.body;
  if (Buffer.isBuffer(body)) body = body.toString('utf8');
  if (typeof body === 'string' && body) { try { body = JSON.parse(body); } catch { /* 원문 그대로 해시 */ } }
  // 본문 없는 요청을 서버 실행 환경이 빈 객체로 읽는 경우가 있어, 빈 객체는 "본문 없음"과 같게 본다.
  if (body && typeof body === 'object' && !Object.keys(body).length) body = '';
  const text = body === undefined || body === null || body === '' ? '' : typeof body === 'string' ? body : canonical(body);
  return sha256(text).toString('base64url');
}

export const signingText = ({ method, path, time, nonce, hash }) => [method, path, time, nonce, hash].join('\n');

const macKey = deps => deps.challengeKey ?? sha256(`device-challenge\n${process.env.SUPABASE_SECRET_KEY ?? ''}`);
const mac = (deps, text) => createHmac('sha256', macKey(deps)).update(text).digest('base64url');

function issueChallenge(deps, userId, now) {
  const body = `${randomBytes(18).toString('base64url')}.${now + CHALLENGE_MS}`;
  return `${body}.${mac(deps, `${userId}.${body}`)}`;
}

function challengeValid(deps, userId, token, now) {
  if (typeof token !== 'string' || token.length > 200) return false;
  const [random, expires, tag] = token.split('.');
  if (!tag || !(Number(expires) > now)) return false;
  const want = Buffer.from(mac(deps, `${userId}.${random}.${expires}`));
  const got = Buffer.from(tag);
  return want.length === got.length && timingSafeEqual(want, got);
}

// WebAuthn 확인 서명 검증: 요청 종류·챌린지·출처·사이트·사용자 확인(PIN/지문)·서명을 모두 본다.
export function verifyAssertion({ publicKey, clientDataJSON, authenticatorData, signature, challenge }) {
  try {
    const client = bytes(clientDataJSON);
    const auth = bytes(authenticatorData);
    const proof = bytes(signature);
    if (!client || !auth || !proof || auth.length < 37) return false;
    const data = JSON.parse(client.toString('utf8'));
    if (data.type !== 'webauthn.get' || data.origin !== APP.origin || data.crossOrigin === true) return false;
    if (data.challenge !== challenge) return false;
    if (!auth.subarray(0, 32).equals(sha256(APP.hostname))) return false;
    if ((auth[32] & 0x05) !== 0x05) return false; // 사용자 있음 + 사용자 확인
    const key = createPublicKey({ key: bytes(publicKey), format: 'der', type: 'spki' });
    return verify('sha256', Buffer.concat([auth, sha256(client)]), key, proof);
  } catch { return false; }
}

function usablePublicKey(value) {
  try {
    const key = createPublicKey({ key: bytes(value), format: 'der', type: 'spki' });
    if (key.asymmetricKeyType === 'ec') return key.asymmetricKeyDetails.namedCurve === 'prime256v1';
    return key.asymmetricKeyType === 'rsa' && key.asymmetricKeyDetails.modulusLength >= 2048;
  } catch { return false; }
}

// 보호 요청 검사. 통과하면 null, 아니면 [상태, 사유].
export async function checkDevice(request, identity, deps, now = Date.now()) {
  const headers = request.headers ?? {};
  const [sessionId, time, nonce, signature] = ['x-app-session', 'x-app-time', 'x-app-nonce', 'x-app-signature']
    .map(name => headers[name]);
  if (!sessionId || !time || !nonce || !signature) return [403, 'DEVICE_SIGNATURE_REQUIRED'];
  if (!UUID.test(sessionId) || !/^\d{13}$/u.test(time) || !/^[A-Za-z0-9_-]{16,64}$/u.test(nonce)) {
    return [403, 'SIGNATURE_MISMATCH'];
  }
  if (Math.abs(now - Number(time)) > SKEW_MS) return [403, 'SIGNATURE_EXPIRED'];
  const session = await deps.db.from('app_sessions').select('device_id, public_key, expires_at')
    .eq('session_id', sessionId).eq('owner_id', identity.userId).maybeSingle();
  if (session.error) return [502, 'DEVICE_STORE_UNAVAILABLE'];
  if (!session.data || !(Date.parse(session.data.expires_at) > now)) return [403, 'APP_SESSION_INVALID'];
  const device = await deps.db.from('devices').select('approved')
    .eq('device_id', session.data.device_id).eq('owner_id', identity.userId).maybeSingle();
  if (device.error) return [502, 'DEVICE_STORE_UNAVAILABLE'];
  if (device.data?.approved !== true) return [403, 'DEVICE_NOT_APPROVED'];
  // 서명은 경로를 덮는다. 질의문의 id 로 서명한 것과 다른 자료를 고르지 못하게 한다.
  const picked = request.query?.id;
  if (picked !== undefined && picked !== new URL(request.url, APP).pathname.split('/')[3]) return [403, 'SIGNATURE_MISMATCH'];
  let valid = false;
  try {
    const key = createPublicKey({ key: session.data.public_key, format: 'jwk' });
    const text = signingText({ method: request.method, path: new URL(request.url, APP).pathname,
      time, nonce, hash: bodyHash(request) });
    valid = verify('sha256', Buffer.from(text), { key, dsaEncoding: 'ieee-p1363' }, bytes(signature));
  } catch { valid = false; }
  if (!valid) return [403, 'SIGNATURE_MISMATCH'];
  const used = await deps.db.from('used_nonces').insert({ session_id: sessionId, nonce });
  if (used.error) return used.error.code === '23505' ? [403, 'SIGNATURE_REPLAYED'] : [502, 'DEVICE_STORE_UNAVAILABLE'];
  return null;
}

// 12단계: 가린 서버 기록. 경로의 ID는 :id 로 바꾸고 본문·토큰은 남기지 않는다.
// 로그인하지 않은 요청은 저장하지 않는다(익명 요청으로 DB를 채우지 못하게).
const shape = url => new URL(url ?? '/', APP).pathname.replace(/^(\/api\/(?:notes|notices)\/)[^/]+/u, '$1:id').slice(0, 80);

async function record(deps, row) {
  let timer;
  try {
    await Promise.race([deps.db.from('war_log').insert(row),
      new Promise(done => { timer = setTimeout(done, 1500); })]);
  } catch { /* 기록 표가 없거나 실패해도 판정은 바뀌지 않는다 */ } finally { clearTimeout(timer); }
}

// 보호 자료 함수 앞에 붙인다. 로그인이 없으면 원래 함수가 401을 답한다.
export function withDevice(handler) {
  return async (request, response, deps = runtimeDeps()) => {
    let identity = null;
    try { identity = deps && await deps.verify(bearerFrom(request)); } catch { identity = null; }
    const requestId = randomUUID();
    response.setHeader('X-Request-Id', requestId);
    // 신원은 여기서 한 번만 확인하고 같은 결과를 넘긴다. 두 번째 확인만 성공해 서명 검사를 건너뛰는 일이 없게 한다.
    const checked = deps && { ...deps, verify: async () => identity };
    if (!identity) return handler(request, response, checked);
    const note = (status, reason) => record(deps, { request_id: requestId, owner_id: identity.userId,
      method: String(request.method).slice(0, 10), route: shape(request.url), status, reason: reason.slice(0, 40) });
    let denied;
    try { denied = await checkDevice(request, identity, deps); }
    catch { denied = [502, 'DEVICE_STORE_UNAVAILABLE']; }
    if (denied) {
      console.log(`DEVICE_DENY ${denied[1]} ${request.method} ${requestId}`);
      await note(denied[0], denied[1]);
      return send(response, denied[0], { error: denied[1] });
    }
    // 응답을 잠시 잡아 두었다가 기록한 뒤 보낸다.
    let status = 200;
    let body;
    const held = { setHeader: (name, value) => response.setHeader(name, value),
      status: code => { status = code; return { json: value => { body = value; } }; } };
    await handler(request, held, checked);
    await note(status, typeof body?.error === 'string' ? body.error : '');
    return response.status(status).json(body);
  };
}

// /api/device — GET 내 기기와 챌린지, POST 등록(register)·앱 세션 열기(open)
export async function handleDevice(request, response, deps = runtimeDeps()) {
  if (request.method !== 'GET' && request.method !== 'POST') {
    response.setHeader('Allow', 'GET, POST');
    return send(response, 405, { error: 'METHOD_NOT_ALLOWED' });
  }
  if (!deps) return send(response, 503, { error: 'DEVICE_STORE_UNAVAILABLE' });
  let identity = null;
  try { identity = await deps.verify(bearerFrom(request)); } catch { identity = null; }
  if (!identity) {
    response.setHeader('WWW-Authenticate', 'Bearer');
    return send(response, 401, { error: 'UNAUTHORIZED' });
  }
  const owner = identity.userId;
  const unavailable = () => send(response, 502, { error: 'DEVICE_STORE_UNAVAILABLE' });
  try {
    const mine = await deps.db.from('devices').select('device_id, credential_id, approved').eq('owner_id', owner);
    if (mine.error || !Array.isArray(mine.data)) return unavailable();
    if (request.method === 'GET') {
      return send(response, 200, { challenge: issueChallenge(deps, owner, Date.now()),
        devices: mine.data.map(d => ({ deviceId: d.device_id, credentialId: d.credential_id, approved: d.approved === true })) });
    }
    const input = readJson(request) ?? {};
    const credentialId = bytes(input.credentialId, 1400) ? input.credentialId : null;
    if (!credentialId) return send(response, 400, { error: 'INVALID_INPUT' });
    const found = mine.data.find(d => d.credential_id === credentialId);

    if (input.action === 'register') {
      // 승인 여부는 요청에서 읽지 않는다. 새 기기는 항상 승인 대기다.
      if (found) return send(response, 200, { deviceId: found.device_id, approved: found.approved === true });
      if (!usablePublicKey(input.publicKey)) return send(response, 400, { error: 'INVALID_INPUT' });
      if (mine.data.length >= DEVICE_LIMIT) return send(response, 409, { error: 'DEVICE_LIMIT' });
      const deviceId = sha256(credentialId).toString('hex').slice(0, 16);
      const added = await deps.db.from('devices')
        .insert({ device_id: deviceId, owner_id: owner, credential_id: credentialId, public_key: input.publicKey, approved: false });
      if (added.error) return unavailable();
      return send(response, 201, { deviceId, approved: false });
    }

    if (input.action === 'open') {
      if (!challengeValid(deps, owner, input.challenge, Date.now())) return send(response, 403, { error: 'CHALLENGE_INVALID' });
      if (!found) return send(response, 403, { error: 'DEVICE_NOT_REGISTERED' });
      if (found.approved !== true) return send(response, 403, { error: 'DEVICE_NOT_APPROVED' });
      const { kty, crv, x, y } = input.sessionKey ?? {};
      if (kty !== 'EC' || crv !== 'P-256' || !bytes(x, 64) || !bytes(y, 64)) return send(response, 400, { error: 'INVALID_INPUT' });
      const sessionKey = { crv, kty, x, y };
      const stored = await deps.db.from('devices').select('public_key')
        .eq('device_id', found.device_id).eq('owner_id', owner).maybeSingle();
      if (stored.error || !stored.data) return unavailable();
      // 챌린지에 세션 공개키를 묶는다. 다른 세션 키를 끼워 넣으면 서명이 맞지 않는다.
      const challenge = sha256(`${input.challenge}.${canonical(sessionKey)}`).toString('base64url');
      if (!verifyAssertion({ ...input, publicKey: stored.data.public_key, challenge })) {
        return send(response, 403, { error: 'DEVICE_PROOF_FAILED' });
      }
      // 확인에 쓴 챌린지는 한 번만 받는다. 같은 확인 값을 다시 보내 세션을 더 만들지 못하게 한다.
      const spent = await deps.db.from('used_nonces')
        .insert({ session_id: '00000000-0000-0000-0000-000000000000', nonce: input.challenge.split('.')[0] });
      if (spent.error) {
        return spent.error.code === '23505' ? send(response, 403, { error: 'CHALLENGE_INVALID' }) : unavailable();
      }
      const sessionId = randomUUID();
      const expiresAt = new Date(Date.now() + SESSION_MS).toISOString();
      const opened = await deps.db.from('app_sessions').insert({ session_id: sessionId, owner_id: owner,
        device_id: found.device_id, public_key: sessionKey, expires_at: expiresAt });
      if (opened.error) return unavailable();
      // 세션을 만드는 사이에 승인이 회수됐을 수 있다. 만든 뒤 다시 확인하고, 아니면 세션 번호를 알려 주지 않는다.
      const still = await deps.db.from('devices').select('approved')
        .eq('device_id', found.device_id).eq('owner_id', owner).maybeSingle();
      if (still.error) return unavailable();
      if (still.data?.approved !== true) return send(response, 403, { error: 'DEVICE_NOT_APPROVED' });
      return send(response, 200, { sessionId, expiresAt, deviceId: found.device_id });
    }
    return send(response, 400, { error: 'INVALID_INPUT' });
  } catch {
    return unavailable();
  }
}
