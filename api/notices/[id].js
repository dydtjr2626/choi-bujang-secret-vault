import { handleNotice } from '../../src/notices-api.mjs';

// 8단계: 반 공지 한 건(읽기 전용).
export default function handler(request, response) {
  return handleNotice(request, response);
}
