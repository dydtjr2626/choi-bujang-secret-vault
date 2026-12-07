import { runResponse } from '../lib/respond.mjs';

// XDR web-injection 대응: decide 결과 가운데 차단 후보만 ZTNA 판정기 거부 규칙(xdr/ztna-deny-rules.json)으로 넣고,
// 알림·차단 후보는 xdr/alerts.log 에 한 줄씩 쌓는다. 실행: node xdr/web-injection/respond.mjs
await runResponse('web-injection');
