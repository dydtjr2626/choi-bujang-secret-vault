// "첫 의심 요청부터 탐지까지 얼마나 걸렸나"를 가상 사건으로 보여 준다. 실행: node scripts/detect-timeline.mjs
// 연습용이며 실제 접속 회수나 심판 판정이 아니다.
import { findBurst, LIMIT } from '../src/detect.mjs';

const START = Date.UTC(2026, 9, 1);
const reads = (count, everySeconds, sub) => Array.from({ length: count }, (_, i) => ({
  at: new Date(START + i * everySeconds * 1000).toISOString(), method: 'GET', identity: { sub } }));

const scenes = [
  ['빠른 긁어 가기 (1초마다 200건)', reads(200, 1, 'doppel_fixture')],
  ['조심스러운 긁어 가기 (4초마다 200건)', reads(200, 4, 'doppel_fixture')],
  ['느린 긁어 가기 (6초마다 500건)', reads(500, 6, 'slow_fixture')],
  ['정상 사용 (20초마다 30건)', reads(30, 20, 'learner_fixture')],
];

for (const [name, events] of scenes) {
  const burst = findBurst(events);
  process.stdout.write(burst
    ? `${name}: ${LIMIT + 1}번째 조회에서 탐지 · 첫 조회 뒤 ${(burst.detectedAt - burst.firstAt) / 1000}초\n`
    : `${name}: 탐지 안 됨\n`);
}
process.stdout.write('가상 사건 연습입니다. 10분에 120건 이하로 천천히 긁으면 이 규칙으로는 잡히지 않습니다.\n');
