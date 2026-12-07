import { handleItem } from '../../src/notes-api.mjs';

// 3단계: 메모 한 건 읽기(GET)·수정(PUT)·삭제(DELETE). 로직은 src/notes-api.mjs에 있다.
export default function handler(request, response) {
  return handleItem(request, response);
}
