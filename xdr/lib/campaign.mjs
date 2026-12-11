import { appendFile, readFile, writeFile } from 'node:fs/promises';
import { ALERTS_LOG, BLOCK_TTL_MS, RULES_FILE } from './respond.mjs';

// 공격 캠페인 묶음 탐지: 경보를 한 건씩 보는 decide.mjs 위에서, 같은 출발 주소의 경보들을 시간 창으로 묶어 본다.
// ① 여러 갈래: 같은 주소가 1시간 안에 서로 다른 공격 갈래(무차별 로그인 + 웹 주입 등)에서 알림 이상을 받으면 → 캠페인 차단
// ② 끈질긴 시도: 같은 주소가 1시간 안에 한 갈래에서 알림 3건 이상을 쌓으면(한 건씩은 애매해도) → 캠페인 차단
// 정상 활동이 섞인 주소는 올리지 않는다. decide.mjs(심판이 부르는 파일)와 그 결과는 바꾸지 않고, 거부 규칙만 더한다.

export const XDR_MODULES = Object.freeze(['brute-force', 'web-injection', 'known-cve', 'persistence', 'privilege', 'exfiltration']);
export const CAMPAIGN_WINDOW_MS = 60 * 60 * 1000;
export const PERSISTENT_ALERTS = 3;
const clean = value => String(value ?? '').replace(/[\r\n\t]/gu, ' ').slice(0, 200);

// entries: [{ moduleKey, alert, decision }]
export function correlate(entries, { now = Date.now(), windowMs = CAMPAIGN_WINDOW_MS } = {}) {
  const normalIps = new Set();
  const byIp = new Map();
  for (const { moduleKey, alert, decision } of entries) {
    const ip = alert?.data?.srcip;
    if (!ip) continue;
    const tagged = Array.isArray(alert?.rule?.mitre) && alert.rule.mitre.length > 0;
    if (decision?.action === 'record' && !tagged) { normalIps.add(ip); continue; }
    if (!decision || decision.action === 'record') continue;
    const at = Date.parse(alert?.timestamp);
    if (!Number.isFinite(at)) continue;
    const list = byIp.get(ip) ?? [];
    list.push({ moduleKey, id: clean(alert.id), at, action: decision.action, confidence: decision.confidence });
    byIp.set(ip, list);
  }

  const campaigns = [];
  for (const [ip, list] of byIp) {
    if (normalIps.has(ip)) continue;
    list.sort((a, b) => a.at - b.at);
    let best = null;
    for (let start = 0; start < list.length; start += 1) {
      const window = list.filter(item => item.at >= list[start].at && item.at - list[start].at <= windowMs);
      const modules = new Set(window.map(item => item.moduleKey));
      const alertsOnly = window.filter(item => item.action === 'alert');
      const perModule = Math.max(0, ...[...modules].map(key => alertsOnly.filter(item => item.moduleKey === key).length));
      const kind = modules.size >= 2 ? 'multi_vector' : perModule >= PERSISTENT_ALERTS ? 'persistent' : null;
      if (kind && (!best || window.length > best.window.length)) best = { kind, window, modules };
    }
    if (!best) continue;
    const confidence = Math.min(0.99, Math.max(...best.window.map(item => item.confidence)) + 0.05 * (best.window.length - 1));
    campaigns.push({
      ruleId: `xdr.campaign.deny.${ip}`, moduleKey: 'campaign', decision: 'deny', match: { srcip: ip },
      createdAt: new Date(now).toISOString(), expiresAt: new Date(now + BLOCK_TTL_MS).toISOString(),
      evidenceAlertIds: best.window.map(item => item.id), confidence: Math.round(confidence * 100) / 100,
      reason: best.kind === 'multi_vector'
        ? `campaign.multi_vector: 1시간 안에 ${[...best.modules].join('·')} 공격을 함께 시도`
        : `campaign.persistent: 1시간 안에 애매한 시도 ${best.window.length}건이 쌓임`,
    });
  }
  return campaigns.sort((a, b) => a.ruleId.localeCompare(b.ruleId));
}

export async function runCampaign(moduleKeys = XDR_MODULES) {
  const entries = [];
  for (const moduleKey of moduleKeys) {
    const fixture = JSON.parse(await readFile(new URL(`../fixtures/${moduleKey}.json`, import.meta.url), 'utf8'));
    const { decide } = await import(new URL(`../${moduleKey}/decide.mjs`, import.meta.url).href);
    for (const alert of fixture.alerts) entries.push({ moduleKey, alert, decision: await decide(alert) });
  }
  const now = Date.now();
  const campaigns = correlate(entries, { now });
  let existing = [];
  try { existing = JSON.parse(await readFile(RULES_FILE, 'utf8')).rules ?? []; } catch { existing = []; }
  const kept = existing.filter(rule => Date.parse(rule.expiresAt) > now && rule.moduleKey !== 'campaign');
  const rules = [...kept, ...campaigns].sort((a, b) => a.ruleId.localeCompare(b.ruleId));
  await writeFile(RULES_FILE, `${JSON.stringify({ schema: 'aleph.xdr.deny-rules.v1', updatedAt: new Date(now).toISOString(), rules }, null, 2)}\n`, 'utf8');
  if (campaigns.length) {
    await appendFile(ALERTS_LOG, `${campaigns.map(c => [new Date(now).toISOString(), 'campaign', c.evidenceAlertIds.join(','), 'block',
      c.confidence.toFixed(2), c.match.srcip, '-', c.reason].join('\t')).join('\n')}\n`, 'utf8');
  }
  console.log(`캠페인 묶음: ${campaigns.length}건`);
  for (const c of campaigns) console.log(`  deny ${c.match.srcip} · ${c.reason} · 근거 ${c.evidenceAlertIds.join(',')}`);
  return campaigns;
}
