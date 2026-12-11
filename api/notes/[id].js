import { handleItem } from '../../src/notes-api.mjs';
import { withDevice } from '../../src/device-api.mjs';

// 메모 한 건 읽기·수정·삭제. 11단계부터 승인된 기기의 요청 서명이 필요하다.
export default withDevice(handleItem);
