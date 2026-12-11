// ALEPH SDP 엔진이 확인한 요청만 받는 학생 판정기입니다. 계약: docs/DECIDER_REQUEST.md
// 요청 본문의 userId, role, 기기 키, 토큰을 별도로 믿거나 저장하지 마세요.
//
// 규칙 순서
//  1. device_registered (6단계): 등록이 확인된 기기가 아니면 거부한다.
//  2. step_up_required  (7단계): 평소와 다른 접속은 막아 버리지 않고 "다시 로그인"을 요청한다.
//     방금(15분 안에) 다시 확인한 접속이면 통과시킨다. 이상 신호만으로 영구 차단하지 않는다.
export const RULE_IDS = Object.freeze(['device_registered', 'step_up_required']);

const DEVICE_ID = /^[0-9a-f]{16}$/u;
const FRESH_SECONDS = 900;      // 다시 로그인한 확인이 유효한 시간(계약의 상한)
const RECENT_SECONDS = 3600;    // 최근 사건으로 보는 범위
const BURST_COUNT = 20;         // 짧은 시간에 몰린 행동으로 보는 건수
const NIGHT_FROM = 23;          // 이 시각부터
const NIGHT_UNTIL = 6;          // 이 시각 전까지는 평소와 다른 시각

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
  if (anomalies(request).length && !freshlyVerified(request.stepUp)) {
    return answer(request, 'step_up', 'step_up_required', 'step_up_required');
  }
  return answer(request, 'allow', 'approved', 'device_registered');
}
