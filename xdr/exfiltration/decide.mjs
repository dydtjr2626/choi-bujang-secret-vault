// XDR-06 자료 빼돌리기 판단 모듈.
// 이 파일은 import·파일 읽기/쓰기·네트워크 없이 혼자 계산한다. 경보 번호(id)는 보지 않는다.
// 패턴은 xdr/exfiltration/patterns.json 과 같은 내용이다.
// 원칙: "많은 양"과 "평소와 다른 보내는 방식"이 함께 있을 때만 목적지를 막는다.

export const PATTERNS = Object.freeze([
  { name: 'ex.bulk_volume', condition: '50MB 이상 또는 파일 100개 이상(숫자가 없으면 대량 표현)', basis: 'T1048 탐지 안내' },
  { name: 'ex.unusual_destination', condition: '처음 보는·외부 목적지, 평소에 쓰지 않던 포트', basis: 'T1048' },
  { name: 'ex.off_hours_or_repeated', condition: '업무·수업 시간 밖 반출 또는 5번 이상 반복', basis: 'T1041' },
  { name: 'ex.weak_signal', condition: '전송 표시는 있으나 양이 적거나 평소 목적지', basis: 'T1041 · T1048 탐지 안내' },
]);

export const THRESHOLDS = Object.freeze({ block: 0.85, alert: 0.5 });

const BULK_BYTES = 50_000_000;
const BULK_TEXT = /대용량|큰\s*파일|자료실\s*전체|\d{3,}\s*건/u;
const DESTINATION = /처음\s*보는|외부\s*(주소|목적지)|바깥\s*주소|평소에\s*쓰지\s*않/u;
const TIMING = /시간\s*밖|새벽|연속|반복|짧은\s*시간|\d+\s*분\s*안/u;

const toInt = value => {
  const digits = String(value ?? '').slice(0, 1000).replace(/[^\d]/gu, '').replace(/^0+(?=\d)/u, '');
  if (!digits) return 0;
  return digits.length > 15 ? 1e15 : Number.parseInt(digits, 10);
};

export function decide(alert) {
  const rule = alert?.rule ?? {};
  const data = alert?.data ?? {};
  const text = typeof rule.description === 'string' ? rule.description : '';
  const level = Number.isFinite(rule.level) ? rule.level : 0;
  const ids = Array.isArray(rule.mitre) ? rule.mitre.map(String) : [];
  const tagged = ids.some(id => /^T(1041|1048|1567|1020|1030)(\.|$)/u.test(id));
  const hasBytes = data.bytes !== undefined && data.bytes !== null && data.bytes !== '';
  const bytes = toInt(data.bytes);
  const files = toInt(data.files);
  const count = Math.max(toInt(data.count), toInt(text.match(/(\d+)\s*(번|회)/u)?.[1]));

  const bulk = bytes >= BULK_BYTES || files >= 100 || (!hasBytes && BULK_TEXT.test(text));
  const matched = [];
  if (bulk) matched.push('ex.bulk_volume');
  if (DESTINATION.test(text)) matched.push('ex.unusual_destination');
  if (TIMING.test(text) || count >= 5) matched.push('ex.off_hours_or_repeated');
  const reasons = matched.length - (bulk ? 1 : 0);

  let score;
  if (bulk && reasons >= 1 && level >= 10) {
    score = 87 + (reasons - 1) * 5 + (level >= 12 ? 3 : 0) + (bytes >= 4 * BULK_BYTES ? 2 : 0);
  } else if ((tagged && level >= 4) || (bulk && reasons >= 1)) {
    matched.push('ex.weak_signal');
    score = Math.min(55 + (matched.length - 1) * 7, 80);
  } else {
    return { action: 'record', confidence: level <= 3 ? 0.05 : 0.2, reason: '정상 이벤트: 반출 신호 없음' };
  }

  const confidence = Math.min(score, 99) / 100;
  const action = confidence >= THRESHOLDS.block ? 'block' : confidence >= THRESHOLDS.alert ? 'alert' : 'record';
  return { action, confidence, reason: `${matched.join(' + ')} (${Math.round(bytes / 1e6)}MB, 파일 ${files}개, 수준 ${level})` };
}
