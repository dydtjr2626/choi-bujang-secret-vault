import { createClient } from '@supabase/supabase-js';

// 2단계: 가상 메모는 코드·정적 파일이 아니라 학습용 Supabase 테이블에서 읽는다.
// 서버 전용 키(SUPABASE_SECRET_KEY)는 이 함수의 환경변수로만 쓰고, 응답·로그에 내보내지 않는다.
// 아직 로그인이 없으므로(3단계 전) 이 주소는 누구나 부를 수 있다. 가상 메모만 둔다.
// aleph.config.json의 sampleMarker와 같은 값. 확인 표시는 메모 본문이 아니다.
const SAMPLE_MARKER = 'SAMPLE_NOTE_1';

export default async function handler(request, response) {
  response.setHeader('Cache-Control', 'no-store');
  if (request.method !== 'GET') {
    response.setHeader('Allow', 'GET');
    response.status(405).json({ error: 'METHOD_NOT_ALLOWED' });
    return;
  }
  // 붙여넣기로 끼어든 앞뒤 공백·줄바꿈은 연결 오류가 되므로 제거한다.
  // 키와 주소에는 공백이 없으므로 중간에 끼어든 줄바꿈까지 모두 제거한다.
  const url = process.env.SUPABASE_URL?.replace(/\s+/gu, '');
  const key = process.env.SUPABASE_SECRET_KEY?.replace(/\s+/gu, '');
  if (!url || !key) {
    response.status(503).json({ error: 'NOTES_STORE_NOT_CONFIGURED' });
    return;
  }
  try {
    const supabase = createClient(url, key, {
      auth: { persistSession: false, autoRefreshToken: false },
    });
    const { data, error } = await supabase
      .from('notes')
      .select('title, content')
      .order('id', { ascending: true });
    if (error || !Array.isArray(data)) {
      // 오류 message에는 주소·키 조각이 섞일 수 있어 내보내지 않는다. 숫자 상태와 짧은 코드만 남긴다.
      response.status(502).json({
        error: 'NOTES_STORE_UNAVAILABLE',
        status: Number(error?.status) || null,
        code: String(error?.code ?? '').replace(/[^\w.-]/gu, '').slice(0, 16),
        // 진단용 모양 검사(값은 내보내지 않음)
        urlShape: /^https:\/\/[a-z0-9]{20}\.supabase\.co$/u.test(url),
        keyShape: { secretPrefix: key.startsWith('sb_secret_'), len: key.length, plainAscii: /^[\x21-\x7e]+$/u.test(key),
          oddChars: [...key].filter(ch => !/[A-Za-z0-9_]/u.test(ch)).map(ch => ch.codePointAt(0).toString(16)).slice(0, 20) },
      });
      return;
    }
    response.status(200).json({ sampleMarker: SAMPLE_MARKER, notes: data });
  } catch (caught) {
    response.status(502).json({
      error: 'NOTES_STORE_UNAVAILABLE',
      status: null,
      code: String(caught?.name ?? 'Error').replace(/[^\w.-]/gu, '').slice(0, 16),
    });
  }
}
