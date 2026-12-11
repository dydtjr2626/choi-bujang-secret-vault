// ALEPH SDP 엔진이 확인한 요청만 받는 학생 판정기입니다. 계약: docs/DECIDER_REQUEST.md
// 요청 본문의 userId, role, 기기 키, 토큰을 별도로 믿거나 저장하지 마세요.
//
// 규칙 순서
//  1. device_registered (6단계): 등록이 확인된 기기가 아니면 거부한다.
//  2. zone_route        (8단계): 자료를 구역으로 나누고, 표에 적힌 서비스·동작·경로 모양만 연다.
//     메모는 ID 하나를 고르는 경로만, 반 공지는 읽기만. 강사 자료와 알 수 없는 경로는 거부한다.
//     메모 주인 비교는 여기서 하지 않고 자료 API(src/notes-api.mjs)가 한다.
//  3. step_up_required  (7단계): 평소와 다른 접속은 막아 버리지 않고 "다시 로그인"을 요청한다.
//     방금(15분 안에) 다시 확인한 접속이면 통과시킨다. 이상 신호만으로 영구 차단하지 않는다.
export const RULE_IDS = Object.freeze(['device_registered', 'zone_route', 'step_up_required']);

const DEVICE_ID = /^[0-9a-f]{16}$/u;
const FRESH_SECONDS = 900;      // 다시 로그인한 확인이 유효한 시간(계약의 상한)
const RECENT_SECONDS = 3600;    // 최근 사건으로 보는 범위
const BURST_COUNT = 20;         // 짧은 시간에 몰린 행동으로 보는 건수
const NIGHT_FROM = 23;          // 이 시각부터
const NIGHT_UNTIL = 6;          // 이 시각 전까지는 평소와 다른 시각

// 구역 표: 여기에 없는 것은 모두 거부한다(기본 거부).
const ZONES = Object.freeze([
  { zone: 'memo', services: ['notes'], methods: ['GET', 'PUT', 'DELETE'], route: '/notes/:id' },
  { zone: 'memo', services: ['notes'], methods: ['POST'], route: '/notes/:id/restore' }, // 10단계 복구
  { zone: 'notice', services: ['notes', 'notices'], methods: ['GET'], route: '/notices' },
  { zone: 'notice', services: ['notes', 'notices'], methods: ['GET'], route: '/notices/:id' },
]);

const withoutApi = value => value.replace(/^\/api(?=\/)/u, '');

// 경로가 route 모양과 정확히 맞는지 본다. :id 자리는 한 칸이며 ID 형식은 좁히지 않는다(경로 이탈 표기만 거부).
function fits(path, route) {
  const want = route.split('/');
  const got = withoutApi(path).split('/');
  return got.length === want.length && want.every((part, i) => (part === ':id'
    ? got[i] !== '' && got[i] !== '.' && got[i] !== '..' && !/[?#\\]|%2f|%5c/iu.test(got[i])
    : got[i] === part));
}

function zoneOf(request) {
  const { service, method, route, path } = request;
  if (typeof route !== 'string' || typeof path !== 'string') return null;
  const space = route.indexOf(' ');
  if (space < 0 || route.slice(0, space) !== method) return null; // 동작과 경로 모양이 어긋나면 거부
  const shape = withoutApi(route.slice(space + 1));
  return ZONES.find(rule => rule.services.includes(service) && rule.methods.includes(method)
    && rule.route === shape && fits(path, rule.route))?.zone ?? null;
}

// 값이 없거나 'unknown'이면 정상도 이상도 아니다. 임의의 값을 채워 넣지 않는다.
const differs = (value, usual) => typeof value === 'string' && value !== '' && value !== 'unknown' && value !== usual;

// 접속 정보(signals)는 계약에 적힌 심판 가상 사건(source: judge_fixture)일 때만 읽는다.
// 실제 경로는 source: 'none' 이고, 그 밖의 출처는 브라우저가 지어낸 것일 수 있어 근거로 쓰지 않는다.
function anomalies(request) {
  const found = [];
  const signals = request.signals;
  if (signals?.source === 'judge_fixture') {
    if (differs(signals.region, 'local')) found.push('region');
    if (differs(signals.network, 'usual')) found.push('network');
    if (Number.isInteger(signals.hour) && signals.hour >= 0 && signals.hour <= 23
        && (signals.hour >= NIGHT_FROM || signals.hour < NIGHT_UNTIL)) found.push('hour');
  }
  const events = Array.isArray(request.recentEvents) ? request.recentEvents.slice(0, 12) : [];
  const recent = events.filter(event => event && Number.isFinite(event.count) && event.count > 0
    && Number.isFinite(event.ageSeconds) && event.ageSeconds >= 0 && event.ageSeconds <= RECENT_SECONDS);
  if (recent.some(event => event.kind === 'risk_signal')) found.push('risk_signal');
  if (recent.some(event => event.count >= BURST_COUNT)) found.push('burst');
  return found;
}

const freshlyVerified = stepUp => stepUp?.verified === true
  && Number.isFinite(stepUp.authAgeSeconds) && stepUp.authAgeSeconds >= 0 && stepUp.authAgeSeconds <= FRESH_SECONDS;

const answer = (request, decision, reasonCode, rule) => ({
  schema: 'aleph.decision.v1', requestId: request?.requestId, decision, reasonCode, ruleIds: [rule],
});

export async function decide(request) {
  const registered = request?.deviceRegistered === true
    && typeof request.deviceId === 'string' && DEVICE_ID.test(request.deviceId);
  if (!registered) return answer(request, 'deny', 'device_not_registered', 'device_registered');
  if (!zoneOf(request)) return answer(request, 'deny', 'route_not_allowed', 'zone_route');
  if (anomalies(request).length && !freshlyVerified(request.stepUp)) {
    return answer(request, 'step_up', 'step_up_required', 'step_up_required');
  }
  return answer(request, 'allow', 'approved', 'zone_route');
}
