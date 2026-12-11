import { readFile, writeFile } from 'node:fs/promises';
import { correlate, XDR_MODULES as MODULES } from './lib/campaign.mjs';
import { extract } from './lib/read-alerts.mjs';
import { MATCH_KEYS, planResponse } from './lib/respond.mjs';

// 판단 근거 보고서: 경보마다 어떤 패턴이 맞았고 확신도가 얼마인지, 무엇을 막고 무엇을 보류했는지 표로 만든다.
// 실행: node xdr/report.mjs  → xdr/report.md (경보 원본은 읽기만 하고, 비밀값처럼 보이는 값은 가린다)
const ICON = { block: '⛔ block', alert: '⚠️ alert', record: '· record' };
const cell = value => String(value ?? '').replace(/\|/gu, '\|').replace(/\r?\n/gu, ' ');

const lines = ['# XDR 판단 근거 보고서', '',
  '수업용 가상 Wazuh 경보(`xdr/fixtures/`)를 각 항목의 `decide.mjs`로 판단한 결과입니다. 정답표는 저장소에 없으므로, 아래 "정상 이벤트" 판별은 MITRE 표시가 없는 경보를 기준으로 셉니다.',
  '이 보고서는 `node xdr/report.mjs`로 다시 만들 수 있으며, 심판의 판정이 아닙니다.', ''];
const entries = [];
for (const moduleKey of MODULES) {
  const fixture = JSON.parse(await readFile(new URL(`./fixtures/${moduleKey}.json`, import.meta.url), 'utf8'));
  const { decide, PATTERNS } = await import(new URL(`./${moduleKey}/decide.mjs`, import.meta.url).href);
  const decisions = [];
  for (const alert of fixture.alerts) decisions.push(await decide(alert));
  fixture.alerts.forEach((alert, i) => entries.push({ moduleKey, alert, decision: decisions[i] }));
  const plan = planResponse(moduleKey, fixture.alerts, decisions, Date.parse('2026-12-07T00:00:00Z'));
  const counts = { block: 0, alert: 0, record: 0 };
  decisions.forEach(d => { counts[d.action] += 1; });
  const normal = fixture.alerts.filter(a => !(a.rule?.mitre ?? []).length);
  const normalBlocked = normal.filter(a => decisions[fixture.alerts.indexOf(a)].action === 'block').length;
  const hits = Object.fromEntries(PATTERNS.map(p => [p.name, 0]));
  decisions.forEach(d => PATTERNS.forEach(p => { if (d.reason.includes(p.name)) hits[p.name] += 1; }));

  lines.push(`## ${moduleKey}`, '',
    `- 경보 ${fixture.alerts.length}건 → block ${counts.block} · alert ${counts.alert} · record ${counts.record}`,
    `- 정상 이벤트(MITRE 표시 없음) ${normal.length}건 중 block ${normalBlocked}건`,
    `- 거부 규칙 ${plan.rules.length}개(${(MATCH_KEYS[moduleKey] ?? ['srcip']).join('+')} 기준, 만료 1시간), 차단 보류 ${plan.skipped.length}건`, '',
    '| 패턴 | 근거 | 맞은 경보 수 |', '|---|---|---|',
    ...PATTERNS.map(p => `| \`${p.name}\` | ${cell(p.basis)} | ${hits[p.name]} |`), '',
    '| 경보 | 시각 | 출발 주소 | 수준 | 설명 | 판단 | 확신도 | 이유 |', '|---|---|---|---|---|---|---|---|',
    ...fixture.alerts.map((alert, i) => {
      const row = extract(alert);
      const d = decisions[i];
      return `| ${cell(alert.id)} | ${cell(row.time.slice(11, 19))} | ${cell(row.srcip)} | ${row.level ?? ''} | ${cell(row.description)} | ${ICON[d.action]} | ${d.confidence.toFixed(2)} | ${cell(d.reason)} |`;
    }), '');
}
const campaigns = correlate(entries, { now: Date.parse('2026-12-07T00:00:00Z') });
lines.push('## 공격 캠페인 묶음', '', '같은 출발 주소의 경보를 1시간 창으로 묶어 본 결과입니다(`xdr/lib/campaign.mjs`).', '');
if (!campaigns.length) lines.push('- 없음', '');
for (const c of campaigns) lines.push(`- ⛔ \`${c.match.srcip}\` — ${cell(c.reason)} · 근거 ${c.evidenceAlertIds.join(', ')} · 확신도 ${c.confidence.toFixed(2)}`);
lines.push('');
await writeFile(new URL('./report.md', import.meta.url), `${lines.join('\n')}\n`, 'utf8');
console.log(`xdr/report.md 생성: 경보 ${entries.length}건, 캠페인 ${campaigns.length}건`);
