import { randomUUID } from 'node:crypto';
import { decide as decideBruteForce } from '../xdr/brute-force/decide.mjs';

// 자료실 ↔ XDR 연결: 실제 로그인 서버 함수(/api/session)가 본 실패를 보너스 과제와 같은 Wazuh 경보 모양으로 만들어
// XDR-01 판단 모듈(xdr/brute-force/decide.mjs)에 그대로 넣는다. 연습 경보용 모듈이 실제 서비스를 지키는 탐지기가 된다.
// - 판단이 block이면 그 주소의 로그인을 1시간 막는다(기본 실패 제한 10분보다 길게: 계속 두드리는 공격자를 오래 막음).
// - 한 주소가 여러 계정을 돌아가며 넣는 비밀번호 스프레이도 잡는다(계정 기준 제한만으로는 못 잡는 형태).
// - 알림 이상 경보는 기록 통로(sink)로 내보낸다: Vercel 로그(항상) + Supabase security_events 테이블(있으면).
// - 이메일은 원문을 남기지 않고 해시 앞부분만 쓴다. 비밀번호는 이 파일로 들어오지도 않는다.
// 한계: 서버 인스턴스 메모리에서 센다(인스턴스가 여럿이거나 다시 시작되면 나뉘거나 사라짐).

export const WINDOW_MS = 10 * 60 * 1000;
export const XDR_BLOCK_MS = 60 * 60 * 1000;
const MAX_TRACKED = 5000;
const MILESTONES = new Set([10, 20, 50, 100, 200, 500, 1000]);
const RANK = { record: 0, alert: 1, block: 2 };

function levelFor(count, accounts) {
  if (count >= 30 || accounts >= 8) return 12;
  if (count >= 15 || accounts >= 5) return 11;
  if (count >= 5) return 8;
  if (count >= 3) return 6;
  return 4;
}

export function createXdrBridge({ now = Date.now, decide = decideBruteForce, agentName = 'choi-bujang-vault' } = {}) {
  const tracked = new Map();

  const state = ip => {
    let entry = tracked.get(ip);
    if (!entry) {
      entry = { failures: [], accounts: new Map(), blockedUntil: 0, lastRank: 0 };
      tracked.set(ip, entry);
      if (tracked.size > MAX_TRACKED) tracked.delete(tracked.keys().next().value);
    }
    const cutoff = now() - WINDOW_MS;
    entry.failures = entry.failures.filter(at => at > cutoff);
    for (const [account, at] of entry.accounts) if (at <= cutoff) entry.accounts.delete(account);
    return entry;
  };

  const alertFor = (ip, account, description, count, accounts, tagged) => ({
    id: `vault-${randomUUID().slice(0, 8)}`,
    timestamp: new Date(now()).toISOString(),
    agent: { name: agentName },
    rule: { level: levelFor(count, accounts), description, mitre: tagged ? ['T1110'] : [] },
    data: { srcip: ip, srcuser: account ? `acct:${account.slice(0, 10)}` : '-', count: String(count),
      ...(accounts >= 2 ? { accounts: [...Array(accounts).keys()].map(i => `acct${i + 1}`).join(',') } : {}) },
  });

  async function emit(sinks, alert, decision) {
    const row = { source: 'vault.login', alert, action: decision.action, confidence: decision.confidence, reason: decision.reason };
    const timeout = new Promise(resolve => { setTimeout(resolve, 1500).unref?.(); });
    await Promise.race([Promise.allSettled(sinks.map(sink => Promise.resolve().then(() => sink(row)))), timeout]);
    return row;
  }

  return {
    isBlocked(ip) {
      const entry = tracked.get(ip);
      return entry && entry.blockedUntil > now() ? Math.ceil((entry.blockedUntil - now()) / 1000) : 0;
    },

    // 실패(틀린 비밀번호, 또는 이미 막힌 상태에서 또 온 시도)를 하나 보고 판단한다.
    async failure(ip, account, sinks = []) {
      const entry = state(ip);
      entry.failures.push(now());
      if (account) entry.accounts.set(account, now());
      const count = entry.failures.length;
      const accounts = entry.accounts.size;
      const minutes = Math.max(1, Math.ceil((now() - entry.failures[0]) / 60000));
      const description = `같은 주소에서 ${minutes}분 안에 로그인 실패 ${count}건이 쌓였습니다.`
        + (accounts >= 2 ? ` 서로 다른 계정 ${accounts}개에 같은 주소가 시도했습니다.` : '')
        + ' 성공은 없습니다.';
      const alert = alertFor(ip, account, description, count, accounts, count >= 3 || accounts >= 3);
      const decision = await decide(alert);
      if (decision.action === 'block') entry.blockedUntil = Math.max(entry.blockedUntil, now() + XDR_BLOCK_MS);
      const rank = RANK[decision.action] ?? 0;
      const shouldEmit = rank > 0 && (rank > entry.lastRank || MILESTONES.has(count));
      entry.lastRank = Math.max(entry.lastRank, rank);
      return { decision, alert, emitted: shouldEmit ? await emit(sinks, alert, decision) : null };
    },

    // 성공. 앞선 실패가 있었다면 "실패 N건 뒤 성공" 경보로 판단해 남기고(탈취 의심 확인용), 그 주소의 기록을 비운다.
    async success(ip, account, sinks = []) {
      const entry = state(ip);
      const count = entry.failures.length;
      tracked.delete(ip);
      if (!count) return { decision: null, alert: null, emitted: null };
      const alert = alertFor(ip, account, `로그인 실패 ${count}건 뒤에 성공했습니다.`, count, 1, count >= 3);
      const decision = await decide(alert);
      return { decision, alert, emitted: decision.action === 'record' ? null : await emit(sinks, alert, decision) };
    },
  };
}

// 기록 통로: Vercel 로그 한 줄(JSON) + Supabase 테이블(없거나 실패해도 로그인은 계속).
export function defaultSinks(db) {
  const sinks = [row => console.warn(`XDR_ALERT ${JSON.stringify(row)}`)];
  if (db?.from) {
    sinks.push(async row => {
      const { error } = await db.from('security_events').insert(row);
      if (error) console.warn(`XDR_ALERT_STORE_SKIPPED ${error.code ?? ''}`);
    });
  }
  return sinks;
}
