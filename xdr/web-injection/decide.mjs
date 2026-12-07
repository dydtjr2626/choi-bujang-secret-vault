// XDR-02 웹 주입 판단 모듈.
// 이 파일은 import·파일 읽기/쓰기·네트워크 없이 혼자 계산한다(심판은 이 파일 하나만 불러와 경보마다 묻는다).
// 패턴은 xdr/web-injection/patterns.json 과 같은 내용을 아래 상수로 옮겨 적었다(이름·조건·근거).
// 경보 번호(id)는 보지 않는다. 같은 주소에서 "반복되는 명확한 주입"만 막고, 한 번 섞인 표기는 알림으로 둔다.

export const PATTERNS = Object.freeze([
  { name: 'wi.sql_injection', condition: '요청 인자에 SQL 구문 조각이나 그 문서용 표기', basis: 'T1190 · CAPEC-66' },
  { name: 'wi.script_injection', condition: '요청 인자에 스크립트 삽입 표기', basis: 'T1190 · CAPEC-63' },
  { name: 'wi.path_traversal', condition: '요청 인자에 상위 경로(../) 표기 반복', basis: 'T1190 · CAPEC-126' },
  { name: 'wi.command_injection', condition: '요청 인자에 명령 구분자', basis: 'T1190 · CAPEC-88' },
  { name: 'wi.repeated_from_source', condition: '같은 주소에서 주입 요청 8번 이상 반복', basis: 'T1190 탐지 안내' },
  { name: 'wi.single_occurrence', condition: 'T1190 표시가 있지만 반복 없음', basis: 'T1190 탐지 안내' },
]);

export const THRESHOLDS = Object.freeze({ block: 0.85, alert: 0.5 });

// 실제 주입 형태(디코딩한 요청 주소에서) + 수업용 문서 표기(doc-sql-…, doc-up-repeat 등) + 경보 설명의 뚜렷한 표현.
const KINDS = [
  { name: 'wi.sql_injection',
    url: [/\bunion\b[\s+]+(all[\s+]+)?select\b/iu, /'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+/iu, /'\s*--/u, /;\s*(drop|delete|update|insert)\s/iu, /\b(sleep|benchmark|pg_sleep)\s*\(/iu, /\bdoc-sql-/iu],
    text: /SQL\s*(구문|표식)|데이터베이스\s*조회를\s*이어|sql\s+injection/iu },
  { name: 'wi.script_injection',
    url: [/<\s*script/iu, /javascript\s*:/iu, /\bon(error|load|mouseover)\s*=/iu, /\bdoc-script-marker/iu],
    text: /스크립트\s*(삽입\s*표기|표식)|cross[- ]site\s+scripting/iu },
  { name: 'wi.path_traversal',
    url: [/(\.\.[/\\]){2,}/u, /(%2e%2e(%2f|%5c|\/)){2,}/iu, /\bdoc-up-repeat/iu],
    text: /경로를\s*여러\s*단계\s*거슬러|경로\s*이탈|path\s+traversal/iu },
  { name: 'wi.command_injection',
    url: [/(;|\|\||&&|\|)\s*(cat|ls|id|whoami|curl|wget|sh|bash)\b/iu, /\$\(|`[^`]+`/u, /\bdoc-cmd-separator/iu],
    text: /명령\s*구분자|command\s+injection/iu },
];
const MIXED = /\bdoc-mixed-marker|스크립트\s*표식과\s*SQL\s*표식/iu;

// 숫자만 뽑는다. 아주 긴 숫자는 무한대가 되지 않게 10억에서 멈춘다(큰 수일수록 더 강한 신호로 남게).
const toInt = value => {
  const digits = String(value ?? '').slice(0, 1000).replace(/[^\d]/gu, '').replace(/^0+(?=\d)/u, '');
  if (!digits) return 0;
  return digits.length > 9 ? 1e9 : Number.parseInt(digits, 10);
};

function decodeUrl(value) {
  let text = typeof value === 'string' ? value : '';
  for (let i = 0; i < 2; i += 1) { try { text = decodeURIComponent(text.replace(/\+/gu, ' ')); } catch { break; } }
  return text;
}

export function decide(alert) {
  const rule = alert?.rule ?? {};
  const data = alert?.data ?? {};
  const text = typeof rule.description === 'string' ? rule.description : '';
  const url = decodeUrl(data.url);
  const level = Number.isFinite(rule.level) ? rule.level : 0;
  const tagged = (Array.isArray(rule.mitre) ? rule.mitre.map(String) : []).some(id => id === 'T1190' || id.startsWith('T1190.'));
  const count = Math.max(toInt(data.count), toInt(text.match(/(\d+)\s*(번|건|회)/u)?.[1]));

  const kinds = KINDS.filter(kind => kind.url.some(pattern => pattern.test(url)) || kind.text.test(text)).map(kind => kind.name);
  if (MIXED.test(url) || MIXED.test(text)) kinds.push('wi.sql_injection', 'wi.script_injection');
  const found = [...new Set(kinds)];

  if (!tagged && !found.length) {
    return { action: 'record', confidence: level <= 3 ? 0.05 : 0.15, reason: '정상 이벤트: 주입 신호 없음' };
  }
  const matched = [...found];
  let score = tagged ? 55 : 40;
  if (found.length >= 2) score += 20; else if (found.length === 1) score += 15;
  if (count >= 15) score += 25; else if (count >= 8) score += 20; else if (count >= 3) score += 10;
  if (level >= 12) score += 10; else if (level >= 10) score += 5;

  // 차단은 "주입 표기" + "같은 주소에서 반복(5번 이상)"이 함께 있을 때만.
  const repeated = found.length > 0 && count >= 5;
  if (repeated && count >= 8) matched.push('wi.repeated_from_source');
  if (!repeated) { score = Math.min(score, 80); matched.push('wi.single_occurrence'); }

  const confidence = Math.round(Math.max(0, Math.min(score, 99))) / 100;
  const action = confidence >= THRESHOLDS.block ? 'block' : confidence >= THRESHOLDS.alert ? 'alert' : 'record';
  return { action, confidence, reason: `${matched.join(' + ')} (반복 ${count || 0}번, 수준 ${level})` };
}
