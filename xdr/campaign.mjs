import { runCampaign } from './lib/campaign.mjs';

// 여러 XDR 항목의 경보를 출발 주소·시간 창으로 묶어 공격 캠페인을 찾는다. 실행: node xdr/campaign.mjs
await runCampaign();
