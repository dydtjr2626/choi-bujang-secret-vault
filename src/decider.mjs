// ALEPH SDP 엔진이 확인한 요청만 받는 학생 판정기입니다. 계약: docs/DECIDER_REQUEST.md
// 요청 본문의 userId, role, 기기 키, 토큰을 별도로 믿거나 저장하지 마세요.
//
// 6단계 규칙 device_registered: 등록이 확인된 기기만 자료실에 들어온다.
// 기본은 거부다. deviceRegistered 가 "진짜 true"이고 계약 형식의 deviceId 가 있을 때만 허용한다.
// 'true'(글자)·1·객체처럼 비슷해 보이는 값이나 빠진 값은 모두 미등록으로 본다.
export const RULE_IDS = Object.freeze(['device_registered']);

const DEVICE_ID = /^[0-9a-f]{16}$/u;

export async function decide(request) {
  const registered = request?.deviceRegistered === true
    && typeof request.deviceId === 'string' && DEVICE_ID.test(request.deviceId);
  return {
    schema: 'aleph.decision.v1',
    requestId: request?.requestId,
    decision: registered ? 'allow' : 'deny',
    reasonCode: registered ? 'approved' : 'device_not_registered',
    ruleIds: [RULE_IDS[0]],
  };
}
