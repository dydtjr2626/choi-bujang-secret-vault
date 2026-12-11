// 9단계 탐지 함수. 계약: docs/DETECT_EVENTS.md
// 반 엔진이 검증한 사건만 전달해야 하며, 브라우저가 보낸 사용자 번호는 받지 않습니다.
// 사건에서 읽는 값은 at(시각)·method(요청 종류)·identity.sub(가명 사용자) 세 개뿐입니다.
//
// 규칙 burst_read: 같은 사용자의 GET 이 어느 10분 구간에서든 120건을 "넘으면" 접속 회수를 제안합니다.
// 여기서는 제안만 합니다. 회수 집행과 기기 권한 변경은 하지 않습니다.
export const LIMIT = 120;
export const WINDOW_MS = 10 * 60 * 1000;

// 사용자별 조회 시각을 모아 시간 순서로 정렬한다. 값이 없거나 형식이 틀린 사건은 세지 않는다.
function readsBySubject(events) {
  const bySubject = new Map();
  for (const event of events) {
    const sub = event?.identity?.sub;
    const at = typeof event?.at === 'string' ? Date.parse(event.at) : NaN;
    if (event?.method !== 'GET' || typeof sub !== 'string' || !sub || !Number.isFinite(at)) continue;
    const times = bySubject.get(sub);
    if (times) times.push(at); else bySubject.set(sub, [at]);
  }
  for (const times of bySubject.values()) times.sort((a, b) => a - b);
  return bySubject;
}

// 가장 먼저 한도를 넘은 사용자와, 그 폭주의 첫 조회·한도를 넘긴 시각을 돌려준다. 없으면 null.
export function findBurst(events) {
  if (!Array.isArray(events)) throw new TypeError('invalid_detection_events');
  let found = null;
  for (const [subject, times] of readsBySubject(events)) {
    for (let end = LIMIT; end < times.length; end += 1) {
      // 121건(end-LIMIT … end)이 10분 안에 들어오면 한도를 넘은 것이다.
      if (times[end] - times[end - LIMIT] > WINDOW_MS) continue;
      if (!found || times[end] < found.detectedAt) {
        found = { subject, firstAt: times[end - LIMIT], detectedAt: times[end] };
      }
      break;
    }
  }
  return found;
}

export function detect(events) {
  const burst = findBurst(events);
  return burst
    ? { action: 'propose_revocation', reasonCode: 'burst_read', subject: burst.subject }
    : { action: 'observe' };
}
