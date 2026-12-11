import { handleWarRoom } from '../src/war-room-api.mjs';
import { withDevice } from '../src/device-api.mjs';

// 12단계: 탈환 작전실 요약(GET). 승인된 기기의 요청 서명이 필요하다.
export default withDevice(handleWarRoom);
