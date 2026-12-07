import { handleCollection } from '../src/notes-api.mjs';

// 3단계: 로그인한 사용자의 메모 목록(GET)과 추가(POST). 로직은 src/notes-api.mjs에 있다.
export default function handler(request, response) {
  return handleCollection(request, response);
}
