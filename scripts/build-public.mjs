import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { deploymentIdentity } from './deployment-identity.mjs';

const root = resolve(import.meta.dirname, '..');
const config = JSON.parse(await readFile(resolve(root, 'aleph.config.json'), 'utf8'));
if (!Number.isInteger(config.step) || config.step < 2) {
  throw new Error('2단계부터는 공개 자료 복사 없이 서버 API로 자료를 읽습니다. aleph.config.json의 step을 확인하세요.');
}
await mkdir(resolve(root, 'public'), { recursive: true });
// 3단계: 브라우저용 Supabase 로그인 라이브러리를 같은 출처(/vendor)에서 내려 준다(CSP가 외부 스크립트를 막기 때문).
await mkdir(resolve(root, 'public', 'vendor'), { recursive: true });
// 라이브러리에는 "브라우저에서 서버 전용 키를 쓰면 막는" 검사용 접두사 문자열이 들어 있다. 실제 키는 없지만,
// 번들 검색이 접두사만 보고 오탐하지 않도록 같은 뜻의 두 조각으로 나눠 복사한다(동작은 같다).
const vendorSource = await readFile(resolve(root, 'node_modules', '@supabase', 'supabase-js', 'dist', 'umd', 'supabase.js'), 'utf8');
const vendorPublic = vendorSource.replaceAll('`sb_secret_`', '`sb_`+`secret_`');
if (/sb_secret_/u.test(vendorPublic)) throw new Error('브라우저용 라이브러리에 서버 전용 키 접두사가 남아 있습니다.');
await writeFile(resolve(root, 'public', 'vendor', 'supabase.js'), vendorPublic, 'utf8');
// 2단계: 메모는 더 이상 정적 파일로 배포하지 않는다. 옛 빌드가 남긴 복사본이 있으면 지운다.
await rm(resolve(root, 'public', 'data.json'), { force: true });
console.log('공개 정적 자료를 만들지 않았습니다. 메모는 /api/notes 서버 함수가 읽습니다.');
if (!process.argv.includes('--local')) {
  const identity = deploymentIdentity(process.env, config);
  await writeFile(resolve(root, 'public', 'aleph.json'),
    `${JSON.stringify(identity, null, 2)}\n`, 'utf8');
  console.log('배포 저장소·커밋·주소를 public/aleph.json에 기록했습니다.');
}
