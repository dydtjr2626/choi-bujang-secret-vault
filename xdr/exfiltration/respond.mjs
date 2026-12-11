import { runResponse } from '../lib/respond.mjs';

// XDR exfiltration 대응: 차단 후보만 거부 규칙으로 넣고 알림은 xdr/alerts.log 에 쌓는다. 실행: node xdr/exfiltration/respond.mjs
await runResponse('exfiltration');
