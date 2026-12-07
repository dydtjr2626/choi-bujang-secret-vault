import { readFile } from 'node:fs/promises';

// 확인용 경보 읽기(공통). decide.mjs는 이 파일을 불러오지 않는다.
// 원본 경보는 읽기만 하고, 시각·출발 주소·계정·규칙 수준·설명 다섯 가지만 뽑는다.
const SECRET_LIKE = [
  /\b(pass(word|wd)?|pwd|token|secret|api[_-]?key|authorization|cookie|session)\b\s*[=:]\s*\S+/giu,
  /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gu,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]+/gu, // JWT
  /\bsb_(secret|publishable)_[A-Za-z0-9_-]+/gu,
  /\b[A-Za-z0-9+/_-]{32,}={0,2}/gu, // 길고 무작위해 보이는 값
];

export function redact(value) {
  if (typeof value !== 'string') return value ?? '';
  return SECRET_LIKE.reduce((text, pattern) => text.replace(pattern, '[가림]'), value);
}

export function extract(alert) {
  return {
    time: redact(alert?.timestamp ?? ''),
    srcip: redact(alert?.data?.srcip ?? ''),
    user: redact(alert?.data?.srcuser ?? ''),
    level: Number.isFinite(alert?.rule?.level) ? alert.rule.level : null,
    description: redact(alert?.rule?.description ?? ''),
  };
}

export async function readAlerts(fixtureUrl) {
  const fixture = JSON.parse(await readFile(fixtureUrl, 'utf8'));
  const alerts = Array.isArray(fixture?.alerts) ? fixture.alerts : [];
  return { total: alerts.length, rows: alerts.map(extract) };
}

export async function printAlerts(fixtureUrl) {
  const { total, rows } = await readAlerts(fixtureUrl);
  for (const row of rows) {
    console.log([row.time, row.srcip, row.user || '-', `L${row.level ?? '?'}`, row.description].join(' | '));
  }
  console.log(`경보 ${total}건 · 뽑은 줄 ${rows.length}줄${total === rows.length ? ' (일치)' : ' (불일치!)'}`);
  return { total, rows };
}
