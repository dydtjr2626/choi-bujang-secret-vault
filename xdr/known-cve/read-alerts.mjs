import { printAlerts } from '../lib/read-alerts.mjs';

// 확인용: node xdr/known-cve/read-alerts.mjs  (decide.mjs는 이 파일을 불러오지 않는다)
await printAlerts(new URL('../fixtures/known-cve.json', import.meta.url));
