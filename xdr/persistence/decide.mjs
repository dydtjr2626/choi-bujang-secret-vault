// XDR-04 몰래 심은 프로그램(지속성 확보) 판단 모듈.
// 이 파일은 import·파일 읽기/쓰기·네트워크 없이 혼자 계산한다. 경보 번호(id)는 보지 않는다.
// 패턴은 xdr/persistence/patterns.json 과 같은 내용이다.
// 원칙: "다시 켜도 남는 등록"과 "평소와 다른 점"이 함께 있어야 격리한다. 하나만으로는 알림이다.

export const PATTERNS = Object.freeze([
  { name: 'ps.new_service', condition: '서비스·시작 항목 생성·변경', basis: 'T1543' },
  { name: 'ps.scheduled_task', condition: '예약 작업 생성·실행', basis: 'T1053' },
  { name: 'ps.unsigned_binary', condition: '서명이 없는 실행 파일', basis: 'T1543 탐지 안내' },
  { name: 'ps.temp_path', condition: '실행 파일이 임시 폴더에 있음', basis: 'T1543 · T1053 탐지 안내' },
  { name: 'ps.unknown_item', condition: '처음 보거나 평소 목록에 없는 항목, 임의 이름, 원격 등록', basis: 'T1053 탐지 안내' },
  { name: 'ps.weak_signal', condition: '지속성 표시는 있으나 이상 정황이 약함', basis: 'T1543 · T1053 탐지 안내' },
]);

export const THRESHOLDS = Object.freeze({ block: 0.85, alert: 0.5 });

const MECHANISM = { 'ps.new_service': /서비스|시작\s*(폴더|프로그램|항목)|\bservice\b|startup/iu, 'ps.scheduled_task': /예약\s*작업|scheduled\s*task|schtasks/iu };
const UNSIGNED = /서명[이은]?\s*(없|누락)|unsigned/iu;
const TEMP_PATH = /\\(temp|tmp)\\|\/tmp\//iu;
const TEMP_TEXT = /임시\s*(폴더|파일)/u;
const UNKNOWN = /처음\s*보는|평소\s*목록에\s*없|낯선|임의\s*문자열|원격\s*주소/u;
const NOT_REGISTERED = /등록은\s*없|실행된\s*기록은\s*없|파일은\s*그대로|읽기만|서명된\s*채/u;

const toInt = value => {
  const digits = String(value ?? '').slice(0, 1000).replace(/[^\d]/gu, '').replace(/^0+(?=\d)/u, '');
  if (!digits) return 0;
  return digits.length > 9 ? 1e9 : Number.parseInt(digits, 10);
};

export function decide(alert) {
  const rule = alert?.rule ?? {};
  const data = alert?.data ?? {};
  const text = typeof rule.description === 'string' ? rule.description : '';
  const path = typeof data.path === 'string' ? data.path : '';
  const level = Number.isFinite(rule.level) ? rule.level : 0;
  const ids = Array.isArray(rule.mitre) ? rule.mitre.map(String) : [];
  const tagged = ids.some(id => /^T(1543|1053|1547)(\.|$)/u.test(id));
  const count = Math.max(toInt(data.count), toInt(text.match(/(\d+)\s*(번|건|회)/u)?.[1]));

  const mechanisms = Object.keys(MECHANISM).filter(name => MECHANISM[name].test(text));
  const anomalies = [];
  if (UNSIGNED.test(text)) anomalies.push('ps.unsigned_binary');
  if (TEMP_PATH.test(path) || TEMP_TEXT.test(text)) anomalies.push('ps.temp_path');
  if (UNKNOWN.test(text)) anomalies.push('ps.unknown_item');
  const registered = (mechanisms.length > 0 || tagged) && !NOT_REGISTERED.test(text);

  let score;
  let matched;
  if (registered && anomalies.length && level >= 10) {
    matched = [...mechanisms, ...anomalies];
    score = 85 + Math.min(anomalies.length - 1, 2) * 4 + (level >= 12 ? 3 : 0) + (count >= 3 ? 3 : 0);
  } else if ((tagged && level >= 4) || (registered && anomalies.length)) {
    matched = [...mechanisms, ...anomalies, 'ps.weak_signal'];
    score = 55 + anomalies.length * 7 + (mechanisms.length ? 5 : 0);
    score = Math.min(score, 80);
  } else {
    return { action: 'record', confidence: level <= 3 ? 0.05 : 0.2, reason: '정상 이벤트: 새로 심은 흔적 없음' };
  }

  const confidence = Math.min(score, 99) / 100;
  const action = confidence >= THRESHOLDS.block ? 'block' : confidence >= THRESHOLDS.alert ? 'alert' : 'record';
  return { action, confidence, reason: `${matched.join(' + ')} (수준 ${level})` };
}
