import { handleCollection } from '../src/notes-api.mjs';
import { withDevice } from '../src/device-api.mjs';

// 메모 목록(GET)·추가(POST). 11단계부터 승인된 기기의 요청 서명이 필요하다.
export default withDevice(handleCollection);
