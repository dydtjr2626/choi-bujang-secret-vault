import { printAlerts } from '../lib/read-alerts.mjs';

// 확인용: node xdr/exfiltration/read-alerts.mjs  (decide.mjs는 이 파일을 불러오지 않는다)
await printAlerts(new URL('../fixtures/exfiltration.json', import.meta.url));
