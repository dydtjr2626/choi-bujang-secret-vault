import { printAlerts } from '../lib/read-alerts.mjs';

// 확인용: xdr/fixtures/web-injection.json 경보를 시각·출발 주소·계정·규칙 수준·설명만 뽑아 보여 준다.
// 실행: node xdr/web-injection/read-alerts.mjs  (decide.mjs는 이 파일을 불러오지 않는다)
await printAlerts(new URL('../fixtures/web-injection.json', import.meta.url));
