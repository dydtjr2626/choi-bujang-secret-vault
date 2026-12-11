// 11단계: 기기 승인 흐름과 요청 서명(화면 쪽).
// 기기 개인키는 인증기 안에 있고, 세션 서명 키는 이 변수에만 있다. localStorage·IndexedDB·쿠키에 넣지 않는다.
let session = null; // { id, key }

const encoder = new TextEncoder();
const b64 = buffer => btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/u, '');
const unb64 = text => Uint8Array.from(atob(text.replace(/-/gu, '+').replace(/_/gu, '/')), c => c.charCodeAt(0));
const digest = text => crypto.subtle.digest('SHA-256', encoder.encode(text));
const random = size => crypto.getRandomValues(new Uint8Array(size));

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

export const lock = () => { session = null; };

// 보호 요청에 붙일 서명 머리글. 메서드·경로·본문 중 하나라도 바뀌면 서버가 거부한다.
export async function signedHeaders(method, path, body) {
  if (!session) return {};
  const time = String(Date.now());
  const nonce = b64(random(18));
  const hash = b64(await digest(body === undefined ? '' : canonical(JSON.parse(body)).replace(/^\{\}$/u, '')));
  const text = [method, new URL(path, location.origin).pathname, time, nonce, hash].join('\n');
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, session.key, encoder.encode(text));
  return { 'X-App-Session': session.id, 'X-App-Time': time, 'X-App-Nonce': nonce, 'X-App-Signature': b64(signature) };
}

export async function register(api, email) {
  const credential = await navigator.credentials.create({ publicKey: {
    rp: { name: 'BYTE BACK 자료실' },
    user: { id: random(16), name: email, displayName: email },
    challenge: random(32),
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { userVerification: 'required' },
    timeout: 120000,
  } });
  return api('/api/device', { method: 'POST', body: JSON.stringify({ action: 'register',
    credentialId: b64(credential.rawId), publicKey: b64(credential.response.getPublicKey()) }) });
}

export async function open(api) {
  const { challenge, devices } = await api('/api/device');
  const approved = devices.filter(device => device.approved);
  if (!approved.length) throw new Error('DEVICE_NOT_APPROVED');
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const { crv, kty, x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const sessionKey = { crv, kty, x, y };
  const assertion = await navigator.credentials.get({ publicKey: {
    challenge: new Uint8Array(await digest(`${challenge}.${canonical(sessionKey)}`)),
    allowCredentials: approved.map(device => ({ type: 'public-key', id: unb64(device.credentialId) })),
    userVerification: 'required',
    timeout: 120000,
  } });
  const { response } = assertion;
  const opened = await api('/api/device', { method: 'POST', body: JSON.stringify({ action: 'open',
    credentialId: b64(assertion.rawId), challenge, sessionKey,
    clientDataJSON: b64(response.clientDataJSON), authenticatorData: b64(response.authenticatorData),
    signature: b64(response.signature) }) });
  session = { id: opened.sessionId, key: pair.privateKey };
  return opened;
}
