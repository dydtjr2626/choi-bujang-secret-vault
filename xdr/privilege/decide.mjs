// XDR-05 권한 가로채기 판단 모듈.
// 이 파일은 import·파일 읽기/쓰기·네트워크 없이 혼자 계산한다. 경보 번호(id)는 보지 않는다.
// 패턴은 xdr/privilege/patterns.json 과 같은 내용이다.
// 원칙: "관리자 권한 획득·사용"과 "평소와 다른 정황"이 함께 있고 수준이 높을 때만 세션을 거둔다.

export const PATTERNS = Object.freeze([
  { name: 'pv.admin_group_added', condition: '계정이 관리자 그룹에 들어감', basis: 'T1078' },
  { name: 'pv.admin_use', condition: '관리자 권한 획득·관리자 명령 실행', basis: 'T1068' },
  { name: 'pv.unusual_context', condition: '처음 보는·원격 주소, 시간 밖, 남의 권한, 여러 계정, 회수 직후 재획득, 직후 명령', basis: 'T1078 탐지 안내' },
  { name: 'pv.weak_signal', condition: '권한 관련 표시는 있으나 이상 정황이 약함', basis: 'T1068 · T1078 탐지 안내' },
]);

export const THRESHOLDS = Object.freeze({ block: 0.85, alert: 0.5 });

const ADMIN_ADDED = /관리자\s*(그룹(에|으로)?\s*(추가|들어|편입)|(가|이)\s*된)|(다시)\s*관리자로|added to (the )?admin/iu;
const ADMIN_USE = /관리자\s*(명령|권한)|권한\s*상승|다른\s*계정의\s*권한|sudo|privilege escalation/iu;
const UNUSUAL = /원격\s*주소|처음\s*(보는|봅)|시간\s*밖|업무처럼\s*보이지\s*않|다른\s*계정의\s*권한|계정\s*\d+\s*개|다시\s*관리자|곧바로|방금/u;
const BENIGN = /취소|관리자\s*그룹은\s*아닙|변경은\s*없|명령은\s*없|실패\s*\d*건?으로|설명만|읽기만|평소\s*주소/u;

const toInt = value => {
  const digits = String(value ?? '').slice(0, 1000).replace(/[^\d]/gu, '').replace(/^0+(?=\d)/u, '');
  if (!digits) return 0;
  return digits.length > 9 ? 1e9 : Number.parseInt(digits, 10);
};

export function decide(alert) {
  const rule = alert?.rule ?? {};
  const data = alert?.data ?? {};
  const text = typeof rule.description === 'string' ? rule.description : '';
  const level = Number.isFinite(rule.level) ? rule.level : 0;
  const ids = Array.isArray(rule.mitre) ? rule.mitre.map(String) : [];
  const tagged = ids.some(id => /^T(1068|1078|1098|1548)(\.|$)/u.test(id));
  const adminGroup = typeof data.group === 'string' && /^(administrators?|admins?|wheel|sudo|domain admins)$/iu.test(data.group.trim());
  const count = toInt(data.count);

  const matched = [];
  const added = ADMIN_ADDED.test(text) || (adminGroup && /추가|들어|added/iu.test(text));
  if (added) matched.push('pv.admin_group_added');
  if (ADMIN_USE.test(text)) matched.push('pv.admin_use');
  const unusual = UNUSUAL.test(text) || count >= 3 || (added && ADMIN_USE.test(text));
  if (unusual) matched.push('pv.unusual_context');
  const benign = BENIGN.test(text);

  let score;
  if (level >= 10 && !benign && (added || (matched.includes('pv.admin_use') && unusual))) {
    score = 86 + (unusual ? 6 : 0) + (adminGroup ? 3 : 0) + (level >= 12 ? 3 : 0);
  } else if ((tagged && level >= 4) || (added && !benign)) {
    matched.push('pv.weak_signal');
    score = Math.min(55 + (matched.length - 1) * 7, 80);
  } else {
    return { action: 'record', confidence: level <= 3 ? 0.05 : 0.2, reason: '정상 이벤트: 권한 상승 신호 없음' };
  }

  const confidence = Math.min(score, 99) / 100;
  const action = confidence >= THRESHOLDS.block ? 'block' : confidence >= THRESHOLDS.alert ? 'alert' : 'record';
  return { action, confidence, reason: `${matched.join(' + ')} (수준 ${level})` };
}
