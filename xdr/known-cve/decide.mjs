// XDR-03 알려진 취약점(CVE-2021-44228) 판단 모듈.
// 이 파일은 import·파일 읽기/쓰기·네트워크 없이 혼자 계산한다. 경보 번호(id)는 보지 않는다.
// 패턴은 xdr/known-cve/patterns.json 과 같은 내용이다.
// 원칙: 요청 안에 "실제 조회 구문"이 있으면 막는다. 글자(jndi, CVE 번호)만 있으면 알림으로 둔다.

export const PATTERNS = Object.freeze([
  { name: 'cve.jndi_lookup', condition: '머리글·주소 인자에 ${jndi:…} 원격 조회 구문(우회 표기 포함)', basis: 'CVE-2021-44228 · T1190' },
  { name: 'cve.jndi_obfuscated', condition: '${lower:j}, ${::-j}, URL 인코딩 등으로 숨긴 조회 구문', basis: 'CVE-2021-44228 우회 사례 · T1190' },
  { name: 'cve.repeated_lookup', condition: '같은 주소에서 조회 구문 요청 3번 이상', basis: 'T1190 탐지 안내' },
  { name: 'cve.mention_only', condition: 'T1190 표시가 있으나 완전한 조회 구문은 없음', basis: 'T1190 탐지 안내' },
]);

export const THRESHOLDS = Object.freeze({ block: 0.85, alert: 0.5 });

const LOOKUP = /\$\{\s*jndi\s*:\s*(ldaps?|rmi|dns|iiop|corba|nds|nis|https?)\s*:/iu;
const NEGATED = /(구문|표기|형태)[은는이가]?\s*(없|아닙)|완전한\s*구문은\s*아닙|악용\s*구문은\s*없/u;
const DESCRIBED = /CVE-2021-44228\s*(형태|표기)|원격\s*조회\s*(구문|형태|표기)|조회\s*구문/u;

const toInt = value => {
  const digits = String(value ?? '').slice(0, 1000).replace(/[^\d]/gu, '').replace(/^0+(?=\d)/u, '');
  if (!digits) return 0;
  return digits.length > 9 ? 1e9 : Number.parseInt(digits, 10);
};

// 우회 표기를 풀어 본다: URL 인코딩, ${lower:x}·${upper:x}, ${…:-x}.
function normalize(value) {
  let text = typeof value === 'string' ? value.slice(0, 4000) : '';
  for (let i = 0; i < 3; i += 1) { try { text = decodeURIComponent(text); } catch { break; } }
  for (let i = 0; i < 8; i += 1) {
    const next = text
      .replace(/\$\{\s*(?:lower|upper)\s*:\s*([^${}]{0,20})\}/giu, '$1')
      .replace(/\$\{[^${}]{0,60}?:-([^${}]{0,20})\}/gu, '$1');
    if (next === text) break;
    text = next;
  }
  return text;
}

export function decide(alert) {
  const rule = alert?.rule ?? {};
  const data = alert?.data ?? {};
  const text = typeof rule.description === 'string' ? rule.description : '';
  const level = Number.isFinite(rule.level) ? rule.level : 0;
  const tagged = (Array.isArray(rule.mitre) ? rule.mitre.map(String) : []).some(id => id === 'T1190' || id.startsWith('T1190.'));
  const fields = Object.values(data).filter(value => typeof value === 'string');
  const direct = fields.some(value => LOOKUP.test(value));
  const hidden = !direct && fields.some(value => LOOKUP.test(normalize(value)));
  const described = DESCRIBED.test(text) && !NEGATED.test(text);
  const count = Math.max(toInt(data.count), toInt(text.match(/(\d+)\s*(번|건|회)/u)?.[1]));

  const matched = [];
  let score;
  if (direct || hidden) {
    matched.push(hidden ? 'cve.jndi_obfuscated' : 'cve.jndi_lookup');
    score = 92 + (level >= 12 ? 4 : 0) + (count >= 3 ? 3 : 0);
    if (count >= 3) matched.push('cve.repeated_lookup');
  } else if (tagged && described && level >= 10) {
    matched.push('cve.jndi_lookup');
    score = 88 + (count >= 3 ? 5 : 0);
  } else if (tagged && level >= 4) {
    matched.push('cve.mention_only');
    score = described ? 70 : 60;
  } else {
    return { action: 'record', confidence: level <= 3 ? 0.05 : 0.2, reason: '정상 이벤트: 알려진 취약점 악용 신호 없음' };
  }

  const confidence = Math.min(score, 99) / 100;
  const action = confidence >= THRESHOLDS.block ? 'block' : confidence >= THRESHOLDS.alert ? 'alert' : 'record';
  return { action, confidence, reason: `${matched.join(' + ')} (반복 ${count}번, 수준 ${level})` };
}
