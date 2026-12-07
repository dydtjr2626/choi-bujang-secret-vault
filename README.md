# BYTE BACK 방어전 시작 틀 R5

이 저장소는 1단계에서 학생 본인이 GitHub 저장소와 Vercel 배포를 만드는 출발점입니다. 포함된 메모 네 건은 가상 자료입니다. 실제 학생 자료, 토큰, 비밀키를 넣지 마세요.

## 학생이 하는 일: 세 걸음

1. GitHub 계정을 만듭니다.
2. 방어전 1단계 카드의 **Deploy** 버튼을 누릅니다. Vercel에 GitHub로 로그인하고, 새 저장소가 **본인 계정의 Public 저장소**인지 확인한 뒤 Deploy를 누릅니다.
3. 배포가 끝나면 화면에 나온 `https://…vercel.app` 주소를 방어전 1단계 카드에 붙여넣고 제출합니다. 저장소 주소나 설정 파일은 적지 않습니다.

배포가 끝나면 `/`에서 점령된 가상 자료실을 볼 수 있습니다. 1단계에서는 같은 가상 메모가 `/data.json`으로 공개되어 있었고, 이 공개 상태를 확인하는 것이 1단계의 출발점이었습니다. 2단계에서 이 공개 파일을 없앴습니다(아래 "2단계" 참고). 1단계 접수와 심판 판정은 포털에서 확인합니다.

## 시작 틀의 자동 처리

`vercel.json`은 정적 결과물 `public`을 배포하고, 모든 응답에 `X-Content-Type-Options: nosniff`와 아래 "보강한 보호"의 보안 헤더를 붙입니다. 빌드 명령 `npm run build`는 Vercel이 제공하는 GitHub 저장소 소유자·이름, 커밋 SHA, 배포 URL을 검증하고 `public/aleph.json`을 생성합니다. 이 값이 없으면 빌드가 실패하므로, 성공한 것처럼 빈 주소를 내보내지 않습니다. `aleph.json`의 내용만으로 저장소 소유권이나 방어 성공을 인정하지 않습니다. 심판이 공개 저장소의 실제 커밋과 배포된 자료를 따로 대조해야 합니다.

`aleph.config.json`의 `repoUrl`과 `publicAppUrl`은 1단계에서는 자리표시자였고, 2단계에서 실제 저장소·배포 주소로 채웠습니다(제출 묶음 `npm run bundle`이 origin과 대조합니다). 2단계 이후 코딩 도구가 필요한 설정과 보호 기능을 단계별로 작성합니다. `npm run bundle`과 `bundle-notes.json`도 1단계의 세 걸음에는 포함되지 않습니다.

로컬에서 가상 화면만 확인할 때는 `npm run build -- --local`을 사용합니다. 로컬 실행은 Vercel 배포나 심판 접수를 증명하지 않습니다. 저장소의 `src/attack-check.mjs`는 실제 배포가 된 뒤 단계별로 직접 요청을 보내 결과를 기록합니다. 3단계에서는 로그인 토큰 없이, 또는 서명을 위조한 토큰으로 `/api/notes`를 불러 401/403 JSON 오류로 거부되는지 봅니다. 응답 본문은 기록하지 않습니다.

## 2단계: 자료를 코드 밖으로 옮깁니다

> 이 절은 2단계 저장점의 기록입니다. 3단계에서 화면, `api/notes.js`, 테이블 모양, 공개 API 상태가 바뀌었습니다. 현재 상태는 아래 "3단계" 절을 보세요.

2단계 저장점 당시 기능
- 화면(`public/index.html`)은 `/api/notes`를 불러 가상 메모 네 건을 보여 줍니다.
- `api/notes.js`는 Vercel 서버 함수입니다. 환경변수 `SUPABASE_URL`과 서버 전용 `SUPABASE_SECRET_KEY`로 학습용 Supabase의 `notes` 테이블을 읽습니다. 키는 브라우저 파일·응답·로그에 내보내지 않습니다.
- `notes` 테이블은 `owner_id uuid` 칸이 있고(`auth.users` 외래키 없음), 행 수준 보안(RLS)이 켜져 있으며, `anon`·`authenticated` 역할에는 권한이 없습니다. 테이블을 만드는 SQL과 메모 입력문은 메모 문장이 들어 있어 Git에 올리지 않고 로컬(`local-sql/`)에서만 씁니다.
- `public/data.json`과 루트 `data.json`을 저장소에서 없앴고, 빌드(`scripts/build-public.mjs`)는 더 이상 이 파일을 만들지 않습니다. 빌드가 만드는 `/aleph.json`은 그대로입니다.
- `aleph.config.json`의 `step`은 2였습니다.

다시 실행하는 방법
- 로컬 화면 확인: `npm run build -- --local` 후 `public/index.html`(서버 함수는 로컬에서 동작하지 않으며 Vercel 배포에서 확인합니다).
- 배포: `main`에 push하면 Vercel이 재배포합니다. Vercel 프로젝트 환경변수에 `SUPABASE_URL`, `SUPABASE_SECRET_KEY`가 설정되어 있어야 합니다. 값은 저장소에 적지 않습니다.

과거 노출과 남은 약점 (2단계 저장점 당시, 아직 남아 있습니다)
- **옛 공개 커밋과 옛 배포는 지워지지 않았습니다.** 1단계 커밋과 옛 배포 주소에는 가상 메모가 그대로 남아 있습니다. 이번 단계로 막은 것은 "최신 파일과 새 배포에서 메모가 보이는 것"뿐입니다. 이 자료는 연습을 위해 꾸민 자료이고, 실제 자료였다면 이력 정리와 키 교체가 따로 필요합니다.
- (2단계 당시) **`/api/notes`는 누구나 부를 수 있었습니다.** 로그인이 없어 비로그인 요청에도 응답했습니다. 3단계에서 로그인 검사를 붙였습니다.
- 서버 함수 응답에는 메모 본문이 들어갔습니다. 비밀값은 들어 있지 않았습니다.

최신 파일 확인 절차
1. 최신 저장소: `git grep -n -- "<점검할 메모 문장>"`을 실행합니다. 결과가 없어야 합니다. 점검할 문장은 Supabase 테이블에서 복사해 쓰고, 이 문서에는 적지 않습니다.
2. 현재 배포 파일: 배포 주소에서 `/data.json`을 열면 404여야 하고, `/aleph.json`은 열려야 합니다.
3. 화면 확인: 배포 주소 `/`에 메모 네 카드가 보이는지 봅니다.
4. 기록: 검색 결과(없음)와 남은 약점(공개 API, 옛 공개 이력)을 각각 위 항목에 적어 둡니다. 이번 확인은 실제로 실행한 뒤에만 완료로 표시합니다.

실제 실행한 점검 기록 (2026-12-07, 2단계 저장점 기준)
- 최신 저장소 검색: 메모 네 건의 문장을 각각 `git grep`으로 찾았고(문장은 이 문서에 적지 않음) 모두 결과가 없었습니다. `local-sql/`은 `.gitignore`로 제외되어 Git에 없습니다.
- 키 검색: `sb_secret_`·`eyJ…` 형태의 값은 저장소 파일에 없고, 점검 정규식만 `scripts/bundle.mjs`에 있습니다.
- 배포 확인: `/data.json`은 404, `/aleph.json`은 200(step 2, 최신 커밋), `/api/notes`는 200이며 메모 네 건을 돌려줍니다. 응답·화면 파일에 키 값은 없습니다.
- 보안 헤더 확인: 첫 응답에 `X-Content-Type-Options: nosniff`와 아래 보강 헤더가 붙습니다.
- 브라우저용 공개 키(publishable)로 Supabase `notes` 테이블을 직접 읽어 보는 시험: `permission denied`(HTTP 401, 코드 42501)로 거부되었습니다. 테이블에서 `anon`·`authenticated` 권한을 회수하고 정책을 만들지 않은 상태입니다. 로그인한 사용자(`authenticated`)로 읽는 시험은 로그인이 없어 하지 않았습니다.
- 서버 함수 환경변수 값에 줄바꿈이 섞여 연결이 실패한 일이 있어, 함수는 값의 공백·줄바꿈을 제거하고 읽습니다. 값 자체는 어디에도 기록하지 않습니다.

보강한 보호 (2단계)
- 화면의 스크립트·스타일을 `public/app.js`, `public/app.css`로 분리해 `Content-Security-Policy`(`default-src 'none'`, 같은 출처만 허용, 프레임 삽입 금지)를 걸었습니다. `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`도 붙였습니다.
- 서버 함수는 GET만 받고, 응답을 캐시하지 않으며(`no-store`), 오류 때 내부 메시지·키·주소를 내보내지 않습니다.
- 한계: 이 헤더들은 브라우저 쪽 방어입니다. 서버 함수 호출 자체를 막지는 못하며, 호출 횟수 제한(속도 제한)은 아직 없습니다. 3단계 이후에 다룹니다.

## 3단계: 진짜 로그인을 붙입니다 (현재 단계)

현재 작동하는 기능
- 화면(`public/index.html`, `public/app.js`)에 Supabase Auth 이메일·비밀번호 로그인과 로그아웃이 있습니다. 공식 SDK(`@supabase/supabase-js`)의 `signInWithPassword`, `signOut`만 쓰고, 비밀번호·토큰을 직접 만들지 않습니다. 로그인 실패 이유는 화면에 보입니다. 브라우저에는 공개용 주소와 publishable key만 있고, 서버 전용 키는 없습니다.
- 로그인 후 가상 메모를 추가·수정·삭제할 수 있습니다. 로그아웃하면 화면에서 메모가 사라지고 로그인 폼이 나옵니다.
- 서버 함수(`api/notes.js`, `api/notes/[id].js`)는 모든 요청에서 먼저 `src/verify-login.mjs`로 `Authorization: Bearer` 토큰을 검사합니다. 검사 도우미는 시작 틀 그대로 두었고(고치거나 새로 만들지 않음), 브라우저가 보낸 userId·role은 쓰지 않습니다. 토큰이 없거나 위조·만료·다른 서비스용이면 `401 {"error":"UNAUTHORIZED"}` JSON으로 거부합니다.
- 경로: `GET /api/notes`(로그인한 사용자의 메모 목록), `POST /api/notes`, `GET·PUT·DELETE /api/notes/:id`. 요청·응답 모양은 `{id, title, body}`이고, 서버가 확인한 사용자 ID를 `owner_id`로 저장합니다. 지운 뒤의 한 건 조회는 404입니다. 같은 목록이 `aleph.config.json`의 `allowedRoutes`에 적혀 있습니다.
- 로그인 발급자 정보는 `aleph.config.json`의 `identityProvider`(발급자, 대상, 공개키 주소)에 있습니다. 모두 공개 정보이고 비밀 키는 없습니다.
- 서버 로직의 시험은 `test/notes-api.test.mjs`입니다(무토큰·위조·만료·다른 서비스용 토큰 거부, 정상 추가·조회·수정·삭제, 입력 검사). 로컬 시험이며 실제 심판의 판정이 아닙니다.
- 테이블은 `local-sql/stage3-notes.sql`(Git 제외)로 `id uuid`, `body`, `updated_at` 모양으로 바꿨고, RLS는 켠 채 `anon`·`authenticated`에는 권한이 없습니다. 서버 전용 키(`service_role`)만 읽고 씁니다.

다시 실행하는 방법
- 로컬 시험: `node --test test/notes-api.test.mjs`. 로컬 화면: `npm run build -- --local` 후 `public/index.html`(서버 함수와 로그인은 Vercel 배포에서 확인).
- 배포: `main`에 push하면 Vercel이 재배포합니다. 환경변수 `SUPABASE_URL`, `SUPABASE_SECRET_KEY`는 Vercel에만 두고 저장소에 적지 않습니다.
- 로그인용 계정은 Supabase 대시보드에서 직접 만듭니다(화면에 가입 버튼은 없습니다). 비밀번호는 저장소·채팅·로그에 적지 않습니다.

남은 약점 (아직 남아 있습니다)
- **로그인은 신원 확인일 뿐입니다.** 메모 한 건을 `id`로 읽고·고치고·지울 때 소유자를 아직 검사하지 않습니다. 다른 로그인 사용자가 `id`를 알면 남의 메모를 고칠 수 있습니다. 4단계에서 소유자 검사를 붙입니다. 목록(`GET /api/notes`)만 로그인한 사용자의 메모로 걸러냅니다.
- 호출 횟수 제한(속도 제한)이 없습니다. 로그인 시도 횟수 제한은 Supabase 기본값에 의존합니다.
- 옛 공개 커밋과 옛 배포에는 1단계의 가상 메모가 그대로 남아 있습니다(위 2단계 절).
- Supabase 프로젝트는 무료 학습용이며, 서버 전용 키는 Vercel 환경변수에만 있습니다. 키 교체 절차는 아직 문서화하지 않았습니다.

3단계 확인 절차
1. 시크릿 창에서 로그인 없이 `/api/notes`를 열면 빈 화면이나 HTML이 아니라 `401`과 JSON 오류(`UNAUTHORIZED`)가 와야 합니다.
2. 계정 A로 로그인해 메모를 추가·수정·삭제하고, 로그아웃하면 화면에서 메모가 사라져야 합니다.
3. 배포 주소의 `/aleph.json`이 열리고, 첫 응답에 `nosniff`와 CSP가 있어야 합니다.
4. 브라우저 파일과 응답에 서버 전용 키가 없어야 합니다.
5. 결과는 아래 "실제 실행한 점검 기록"에 실제로 실행한 것만 적습니다.

## 다음 단계의 코딩 도구에 전달할 규칙

[AGENTS.md](AGENTS.md)를 먼저 읽히고 한 번에 한 제작 단위만 요청하세요. 2단계에서 `public/data.json`을 복사하는 1단계 빌드 흐름을, 3단계에서 로그인과 허용 경로를 이미 추가했습니다. 5단계의 원본 API 주소, 6단계 이후 정책 규칙은 해당 단계 원고와 계약에 맞춰 추가합니다. 비밀번호·토큰·서버 전용 키·실제 학생 기록을 코드, Git, 제출 묶음에 넣지 않습니다.

`src/decider.mjs`와 `src/detect.mjs`의 로컬 시험은 반 엔진이나 운영 심판의 결과가 아닙니다. 1단계 이후 제출 묶음 계약 `aleph.defense.submission.v2`는 `scripts/bundle.mjs`에 남아 있으며, 코딩 도구가 해당 단계의 최신 배포 주소와 Git 원격을 맞춘 뒤 사용합니다.
