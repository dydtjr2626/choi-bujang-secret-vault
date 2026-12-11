import { handleDevice } from '../src/device-api.mjs';

// 11단계: 기기 등록과 앱 세션. 로직은 src/device-api.mjs에 있다.
export default function handler(request, response) {
  return handleDevice(request, response);
}
