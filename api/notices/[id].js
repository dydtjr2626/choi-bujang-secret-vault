import { handleNotice } from '../../src/notices-api.mjs';
import { withDevice } from '../../src/device-api.mjs';

// 반 공지 한 건(읽기 전용). 11단계부터 승인된 기기의 요청 서명이 필요하다.
export default withDevice(handleNotice);
