import { handleNotices } from '../src/notices-api.mjs';

// 8단계: 반 공지 목록(읽기 전용). 로직은 src/notices-api.mjs에 있다.
export default function handler(request, response) {
  return handleNotices(request, response);
}
