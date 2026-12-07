// XDR-01 무차별 로그인 판단 모듈.
// 이 파일은 import·파일 읽기/쓰기·네트워크 없이 혼자 계산한다(심판은 이 파일 하나만 불러와 경보마다 묻는다).
// 패턴은 xdr/brute-force/patterns.json 과 같은 내용을 아래 상수로 옮겨 적었다(이름·조건·근거).
// 경보 번호(id)는 보지 않는다. 처음 보는 경보도 같은 기준으로 판단하도록 신호의 세기로 점수를 매긴다.

export const PATTERNS = Object.freeze([
  { name: 'bf.rapid_failures', condition: '같은 주소·계정에서 짧은 시간에 로그인 실패 15건 이상', basis: 'T1110.001 Password Guessing' },
  { name: 'bf.password_spraying', condition: '한 주소가 서로 다른 계정 5개 이상에 같은 비밀번호로 실패', basis: 'T1110.003 Password Spraying' },
  { name: 'bf.credential_stuffing', condition: '한 주소가 계정 이름을 바꿔 가며 실패', basis: 'T1110.004 Credential Stuffing' },
  { name: 'bf.no_success', condition: '실패가 이어지는 동안 성공이 없음', basis: 'T1110 탐지 안내' },
  { name: 'bf.few_failures', condition: 'T1110 표시가 있지만 실패 10건 미만·계정 5개 미만', basis: 'T1110 탐지 안내' },
  { name: 'bf.success_after_failures', condition: '실패 몇 건 뒤 같은 계정 로그인 성공', basis: 'T1110 탐지 안내' },
]);

export const THRESHOLDS = Object.freeze({ block: 0.85, alert: 0.5 });

const FAILURE_WORDS = /로그인\s*실패|실패\s*\d+\s*건|비밀번호\s*실패|failed\s+(login|password)|authentication\s+fail|invalid\s+password/iu;
const SPRAY_WORDS = /같은\s*비밀번호|password\s+spray/iu;
const STUFFING_WORDS = /계정\s*(이름)?을?\s*바꿔|credential\s+stuffing/iu;
const MANY_ACCOUNTS = /(?:계정|accounts?)\s*(\d+)\s*개|(\d+)\s*개\s*계정|서로\s*다른\s*계정\s*(\d+)/iu;
const NO_SUCCESS = /성공(은|이)?\s*없|no\s+success/iu;
const SUCCESS_AFTER = /뒤에?\s*(다시\s*)?(로그인이?\s*)?성공|then\s+succeeded/iu;

// 숫자만 뽑는다. 아주 긴 숫자는 무한대가 되지 않게 10억에서 멈춘다(큰 수일수록 더 강한 신호로 남게).
const toInt = value => {
  const digits = String(value ?? '').slice(0, 1000).replace(/[^\d]/gu, '').replace(/^0+(?=\d)/u, '');
  if (!digits) return 0;
  return digits.length > 9 ? 1e9 : Number.parseInt(digits, 10);
};

function signals(alert) {
  const rule = alert?.rule ?? {};
  const data = alert?.data ?? {};
  const text = typeof rule.description === 'string' ? rule.description : '';
  const mitre = Array.isArray(rule.mitre) ? rule.mitre.map(String) : [];
  const countInText = toInt(text.match(/(\d+)\s*건/u)?.[1]);
  const listed = typeof data.accounts === 'string' ? new Set(data.accounts.split(',').map(s => s.trim()).filter(Boolean)).size : 0;
  const many = text.match(MANY_ACCOUNTS);
  const accountsInText = many ? toInt(many[1] ?? many[2] ?? many[3]) : (/여러\s*계정/u.test(text) ? 5 : 0);
  return {
    text,
    level: Number.isFinite(rule.level) ? rule.level : 0,
    tagged: mitre.some(id => id === 'T1110' || id.startsWith('T1110.')),
    failure: FAILURE_WORDS.test(text),
    count: Math.max(toInt(data.count), countInText),
    accounts: Math.max(listed, accountsInText),
  };
}

export function decide(alert) {
  const s = signals(alert);
  if (!s.tagged && !s.failure) {
    return { action: 'record', confidence: s.level <= 3 ? 0.05 : 0.15, reason: '정상 이벤트: 무차별 대입 신호 없음' };
  }
  const matched = [];
  let score = s.tagged ? 55 : 35; // T1110 표시가 있으면 적어도 알림 대상(경계 0.5에서 여유를 둔다)

  if (s.count >= 30) { score += 30; matched.push('bf.rapid_failures'); }
  else if (s.count >= 15) { score += 25; matched.push('bf.rapid_failures'); }
  else if (s.count >= 10) score += 15;
  else if (s.count >= 5) score += 5;

  const spraying = s.accounts >= 5 || (SPRAY_WORDS.test(s.text) && /여러\s*계정|계정\s*\d+/u.test(s.text));
  if (spraying) { score += 25; matched.push('bf.password_spraying'); }
  if (STUFFING_WORDS.test(s.text) && s.count >= 10) { score += 25; matched.push('bf.credential_stuffing'); }

  if (s.level >= 12) score += 15;
  else if (s.level >= 10) score += 10;
  else if (s.level >= 8) score += 5;

  if (NO_SUCCESS.test(s.text)) { score += 5; matched.push('bf.no_success'); }

  // 차단은 "대량 실패" 또는 "여러 계정 대입"이 뚜렷할 때만. 그 밖에는 아무리 점수가 높아도 알림까지만.
  const clear = matched.includes('bf.rapid_failures') || matched.includes('bf.password_spraying');
  if (!clear) { score = Math.min(score, 80); matched.push('bf.few_failures'); }
  // 적은 실패 뒤 성공은 정상 사용자의 오타일 가능성이 크므로 절대 차단하지 않는다.
  if (SUCCESS_AFTER.test(s.text) && s.count < 10) {
    score = Math.min(score, 70);
    if (!s.tagged) score = Math.min(score, 40);
    matched.push('bf.success_after_failures');
  }

  const confidence = Math.round(Math.max(0, Math.min(score, 99))) / 100;
  const action = confidence >= THRESHOLDS.block ? 'block' : confidence >= THRESHOLDS.alert ? 'alert' : 'record';
  const detail = [s.count ? `실패 ${s.count}건` : '', s.accounts ? `계정 ${s.accounts}개` : '', `수준 ${s.level}`].filter(Boolean).join(', ');
  return { action, confidence, reason: `${[...new Set(matched)].join(' + ')} (${detail})` };
}
