import { printAlerts } from '../lib/read-alerts.mjs';

// 확인용: node xdr/persistence/read-alerts.mjs  (decide.mjs는 이 파일을 불러오지 않는다)
await printAlerts(new URL('../fixtures/persistence.json', import.meta.url));
