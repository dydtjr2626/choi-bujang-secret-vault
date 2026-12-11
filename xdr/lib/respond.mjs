import { appendFile, readFile, writeFile } from 'node:fs/promises';

// 판단 결과(decide)를 받아 ① 알림을 xdr/alerts.log 에 한 줄씩 쌓고 ② 차단 후보만 ZTNA 판정기 거부 규칙으로 넣는다.
// decide.mjs 는 판단만 하고, 파일 쓰기와 판정기 연결은 여기서만 한다. src/decider.mjs 의 기존 규칙은 고치지 않는다.
// 거부 규칙은 xdr/ztna-deny-rules.json 에 모은다(판정기 앞단이 출발 주소로 대조하는 목록). 규칙마다 만료 시각과 근거 경보 번호가 있다.

export const RULES_FILE = new URL('../ztna-deny-rules.json', import.meta.url);
export const ALERTS_LOG = new URL('../alerts.log', import.meta.url);
export const BLOCK_TTL_MS = 60 * 60 * 1000; // 차단은 1시간 뒤 저절로 풀린다(오탐이어도 피해가 오래가지 않게).

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/u;
// 갈래마다 "무엇을 막을지"가 다르다. 좁게 막을수록 정상 사용자가 덜 다친다.
//  privilege   : 그 계정이 그 주소에서 연 세션만 거둔다(평소 주소의 같은 계정은 그대로).
//  exfiltration: 보내는 PC가 아니라 빠져나가는 목적지를 막는다.
//  나머지      : 출발 주소(몰래 심은 프로그램은 그 PC의 격리).
export const MATCH_KEYS = Object.freeze({ privilege: ['srcuser', 'srcip'], exfiltration: ['dstip'] });
const keysFor = moduleKey => MATCH_KEYS[moduleKey] ?? ['srcip'];
const targetOf = (alert, keys) => keys.map(key => alert?.data?.[key]);
const validTarget = (keys, values) => keys.every((key, i) => typeof values[i] === 'string' && values[i]
  && (key === 'srcuser' ? /^[\w.@-]{1,64}$/u.test(values[i]) : IPV4.test(values[i])));
const clean = value => String(value ?? '').replace(/[\r\n\t]/gu, ' ').slice(0, 200);

export function planResponse(moduleKey, alerts, decisions, now = Date.now()) {
  // 같은 묶음에서 공격 신호 없이 정상 기록(record)으로만 나온 주소·계정 = 정상 사용자. 이 주소는 절대 막지 않는다.
  const keys = keysFor(moduleKey);
  const normalTargets = new Set();
  alerts.forEach((alert, index) => {
    const decision = decisions[index];
    const tagged = Array.isArray(alert?.rule?.mitre) && alert.rule.mitre.length > 0;
    // 목적지를 막는 갈래는 MITRE 표시가 있어도 정상 기록이면 평소 목적지로 본다.
    if (decision?.action === 'record' && (!tagged || moduleKey === 'exfiltration')) {
      const values = targetOf(alert, keys);
      if (values.every(Boolean)) normalTargets.add(values.join(' '));
    }
  });

  const byTarget = new Map();
  const logLines = [];
  const skipped = [];
  alerts.forEach((alert, index) => {
    const decision = decisions[index];
    if (!decision || decision.action === 'record') return;
    const ip = alert?.data?.srcip;
    logLines.push([new Date(now).toISOString(), moduleKey, clean(alert?.id), decision.action, decision.confidence.toFixed(2),
      clean(ip || '-'), clean(alert?.data?.srcuser || '-'), clean(decision.reason)].join('\t'));
    if (decision.action !== 'block') return;
    const values = targetOf(alert, keys);
    if (!validTarget(keys, values)) { skipped.push({ alertId: alert?.id, why: '막을 대상이 없거나 형식이 아님' }); return; }
    const target = values.join(' ');
    if (normalTargets.has(target)) { skipped.push({ alertId: alert?.id, why: '정상 사용자도 쓰는 대상이라 차단하지 않음' }); return; }
    const rule = byTarget.get(target) ?? {
      ruleId: `xdr.${moduleKey}.deny.${values.join('@')}`, moduleKey, decision: 'deny', match: Object.fromEntries(keys.map((key, i) => [key, values[i]])),
      createdAt: new Date(now).toISOString(), expiresAt: new Date(now + BLOCK_TTL_MS).toISOString(),
      evidenceAlertIds: [], confidence: 0, reason: '',
    };
    rule.evidenceAlertIds.push(clean(alert.id));
    if (decision.confidence >= rule.confidence) { rule.confidence = decision.confidence; rule.reason = clean(decision.reason); }
    byTarget.set(target, rule);
  });
  return { rules: [...byTarget.values()], logLines, skipped };
}

export async function applyResponse(moduleKey, plan, now = Date.now()) {
  let existing = [];
  try { existing = JSON.parse(await readFile(RULES_FILE, 'utf8')).rules ?? []; } catch { existing = []; }
  // 만료된 규칙과, 이번에 다시 만든 같은 모듈의 규칙은 지우고 새로 넣는다(기존 다른 모듈 규칙은 보존).
  const kept = existing.filter(rule => Date.parse(rule.expiresAt) > now && rule.moduleKey !== moduleKey);
  const rules = [...kept, ...plan.rules].sort((a, b) => a.ruleId.localeCompare(b.ruleId));
  await writeFile(RULES_FILE, `${JSON.stringify({ schema: 'aleph.xdr.deny-rules.v1', updatedAt: new Date(now).toISOString(), rules }, null, 2)}\n`, 'utf8');
  if (plan.logLines.length) await appendFile(ALERTS_LOG, `${plan.logLines.join('\n')}\n`, 'utf8');
  return rules;
}

// 판정기 앞단이 쓰는 대조 함수: 만료되지 않은 거부 규칙에 출발 주소가 걸리면 그 규칙을 돌려준다.
// 두 번째 값은 출발 주소 문자열이거나 { srcip, srcuser, dstip } 묶음이다. 규칙의 조건이 모두 맞아야 걸린다.
export function matchDenyRule(rules, request, now = Date.now()) {
  const context = typeof request === 'string' ? { srcip: request } : request ?? {};
  return rules.find(rule => {
    const conditions = Object.entries(rule.match ?? {});
    return conditions.length > 0 && conditions.every(([key, value]) => context[key] === value) && Date.parse(rule.expiresAt) > now;
  }) ?? null;
}

export async function runResponse(moduleKey) {
  const fixture = JSON.parse(await readFile(new URL(`../fixtures/${moduleKey}.json`, import.meta.url), 'utf8'));
  const { decide } = await import(new URL(`../${moduleKey}/decide.mjs`, import.meta.url).href);
  const decisions = [];
  for (const alert of fixture.alerts) decisions.push(await decide(alert));
  const plan = planResponse(moduleKey, fixture.alerts, decisions);
  const rules = await applyResponse(moduleKey, plan);
  console.log(`${moduleKey}: 알림 기록 ${plan.logLines.length}줄 · 거부 규칙 ${plan.rules.length}개(전체 ${rules.length}개) · 차단 보류 ${plan.skipped.length}건`);
  for (const rule of plan.rules) console.log(`  deny ${Object.entries(rule.match).map(pair => pair.join('=')).join(' & ')} · 근거 ${rule.evidenceAlertIds.join(',')} · 만료 ${rule.expiresAt}`);
  for (const item of plan.skipped) console.log(`  보류 ${item.alertId}: ${item.why}`);
  return plan;
}
