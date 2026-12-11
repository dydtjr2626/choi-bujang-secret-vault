import { runResponse } from '../lib/respond.mjs';

// XDR persistence 대응: 차단 후보만 거부 규칙으로 넣고 알림은 xdr/alerts.log 에 쌓는다. 실행: node xdr/persistence/respond.mjs
await runResponse('persistence');
