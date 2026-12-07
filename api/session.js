import { handleSession } from '../src/session-api.mjs';

// 5단계: 로그인(POST)·로그인 확인(GET)·로그아웃(DELETE). 로직은 src/session-api.mjs에 있다.
export default function handler(request, response) {
  return handleSession(request, response);
}
