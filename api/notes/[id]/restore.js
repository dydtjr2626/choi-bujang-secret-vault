import { handleRestore } from '../../../src/restore-api.mjs';

// 10단계: 백업에서 메모 한 건 복구(POST).
export default function handler(request, response) {
  return handleRestore(request, response);
}
