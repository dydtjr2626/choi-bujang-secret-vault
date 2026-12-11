import { handleRestore } from '../../../src/restore-api.mjs';
import { withDevice } from '../../../src/device-api.mjs';

// 백업에서 메모 한 건 복구(POST). 11단계부터 승인된 기기의 요청 서명이 필요하다.
export default withDevice(handleRestore);
