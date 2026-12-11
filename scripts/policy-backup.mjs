// 10단계: 안전 정책 사본. 실제 운영 정책은 건드리지 않고 시험 사본에서만 침공과 복원을 흉내 낸다.
//   node scripts/policy-backup.mjs snapshot   지금 정책의 사본과 해시를 backup/policy/ 에 만든다
//   node scripts/policy-backup.mjs verify     사본이 해시와 맞는지, 지금 정책과 같은지 본다
//   node scripts/policy-backup.mjs testcopy <폴더>          저장소 밖에 시험용 정책 사본을 만든다
//   node scripts/policy-backup.mjs restore <폴더>           사본 검증 후 버전과 바뀔 항목만 보여 준다
//   node scripts/policy-backup.mjs restore <폴더> --apply   사본을 다시 읽어 검증한 뒤 그 폴더를 복원한다
//   node scripts/policy-backup.mjs rehearse   시험 사본을 일부러 바꾸고 → 차이 표시 → 복원 → 재확인
import { createHash } from 'node:crypto';
import { appendFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { handleItem } from '../src/notes-api.mjs';
import { fixtureRequests } from './fixture-7.mjs';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const SNAPSHOT = join(ROOT, 'backup', 'policy');
const FILES = ['decider.mjs', 'allowed-routes.json', 'access-policy.sql'];
const sha256 = text => createHash('sha256').update(text, 'utf8').digest('hex');
const read = async path => (await readFile(path, 'utf8')).replace(/\r\n/gu, '\n');

export async function currentPolicy() {
  const config = JSON.parse(await read(join(ROOT, 'aleph.config.json')));
  return {
    'decider.mjs': await read(join(ROOT, 'src', 'decider.mjs')),
    'allowed-routes.json': `${JSON.stringify(config.allowedRoutes, null, 2)}\n`,
    'access-policy.sql': await read(join(ROOT, 'db', 'access-policy.sql')),
  };
}

export async function snapshot(dir = SNAPSHOT) {
  const policy = await currentPolicy();
  await mkdir(dir, { recursive: true });
  const hashes = {};
  for (const name of FILES) { await writeFile(join(dir, name), policy[name]); hashes[name] = sha256(policy[name]); }
  const version = sha256(JSON.stringify(hashes)).slice(0, 12);
  await writeFile(join(dir, 'manifest.json'), `${JSON.stringify({ version, hashes }, null, 2)}\n`);
  return version;
}

// 사본이 없거나 해시가 다르면 예외를 던져 복원을 중단시킨다.
export async function loadVerified(dir = SNAPSHOT) {
  const readCopy = async name => {
    try { return await read(join(dir, name)); }
    catch { throw new Error(`사본이 없습니다: ${name} — 복원을 중단합니다.`); }
  };
  const manifest = JSON.parse(await readCopy('manifest.json'));
  const files = {};
  for (const name of FILES) {
    files[name] = await readCopy(name);
    if (sha256(files[name]) !== manifest.hashes?.[name]) throw new Error(`사본 해시 불일치: ${name} — 복원을 중단합니다.`);
  }
  const version = sha256(JSON.stringify(Object.fromEntries(FILES.map(name => [name, manifest.hashes[name]])))).slice(0, 12);
  if (version !== manifest.version) throw new Error('사본 버전 불일치 — 복원을 중단합니다.');
  return { version, files };
}

// 시험 사본 폴더 하나를 복원한다. 저장소 안(실제 정책)은 거부한다.
export async function restorePolicy(target, { apply = false, from = SNAPSHOT, log = () => {} } = {}) {
  const inside = relative(ROOT, resolve(target));
  if (!inside.startsWith('..') && !isAbsolute(inside)) throw new Error('저장소 안의 실제 정책은 복원 대상이 아닙니다.');
  const first = await loadVerified(from);
  const readTarget = async () => Object.fromEntries(await Promise.all(
    FILES.map(async name => [name, await read(join(target, name)).catch(() => '')])));
  const changes = differences(first.files, await readTarget());
  log(`복원할 버전 ${first.version} · 바뀔 항목 ${changes.length}건`);
  for (const c of changes) log(`  ${c.file}:${c.line}\n    지금  ${c.now}\n    복원  ${c.safe}`);
  if (!apply || !changes.length) return { version: first.version, changes: changes.length, applied: false };

  const again = await loadVerified(from); // 쓰기 직전에 사본을 다시 읽어 검증한다.
  if (again.version !== first.version) throw new Error('확인한 뒤 사본이 바뀌었습니다 — 복원을 중단합니다.');
  for (const name of new Set(changes.map(c => c.file))) await writeFile(join(target, name), again.files[name]);
  if (differences(again.files, await readTarget()).length) throw new Error('복원 결과가 사본과 다릅니다.');
  await appendFile(join(target, 'audit.log'), `restored ${again.version}\n`);
  return { version: again.version, changes: changes.length, applied: true };
}

export async function testCopy(target) {
  const inside = relative(ROOT, resolve(target));
  if (!inside.startsWith('..') && !isAbsolute(inside)) throw new Error('시험 사본은 저장소 밖에 만들어 주세요.');
  const policy = await currentPolicy();
  await mkdir(target, { recursive: true });
  for (const name of FILES) await writeFile(join(target, name), policy[name]);
}

export function differences(expected, actual) {
  return FILES.flatMap(name => {
    const a = expected[name].split('\n');
    const b = actual[name].split('\n');
    return Array.from({ length: Math.max(a.length, b.length) }, (_, i) => (a[i] === b[i] ? null
      : { file: name, line: i + 1, safe: a[i]?.trim() ?? '(없음)', now: b[i]?.trim() ?? '(없음)' })).filter(Boolean);
  });
}

async function noticeWrite(dir, stamp) {
  const { decide } = await import(`${pathToFileURL(join(dir, 'decider.mjs')).href}?v=${stamp}`);
  const { normal } = fixtureRequests();
  const attack = await decide({ ...normal, service: 'notices', method: 'PUT', path: '/notices/notice-1', route: 'PUT /notices/:id' });
  const own = await decide(normal);
  return `공지 수정 ${attack.decision} · 내 메모 읽기 ${own.decision}`;
}

// 가짜 계정 A·B와 가짜 DB로 자료 API의 주인 비교를 확인한다. 실제 DB와 계정은 쓰지 않는다.
export async function ownerCheck() {
  const A = '00000000-0000-4000-8000-0000000000a0';
  const B = '00000000-0000-4000-8000-0000000000b0';
  const note = { id: '00000000-0000-4000-8000-0000000000a1', owner_id: A, title: 'A의 메모', body: '가상 내용' };
  const from = () => {
    const filters = [];
    const query = { select: () => query, eq: (k, v) => { filters.push([k, v]); return query; },
      maybeSingle: async () => ({ data: filters.every(([k, v]) => note[k] === v) ? { ...note } : null, error: null }) };
    return query;
  };
  const deps = { db: { from }, verify: async token => ({ 'Bearer a': { userId: A }, 'Bearer b': { userId: B } })[token] ?? null };
  const ask = async token => {
    let status = 0;
    const response = { setHeader() {}, status(code) { status = code; return { json() {} }; } };
    await handleItem({ method: 'GET', headers: { authorization: `Bearer ${token}` }, query: { id: note.id } }, response, deps);
    return status;
  };
  const log = console.log;
  console.log = () => {}; // 거부 로그 한 줄은 리허설 출력에서 뺀다.
  try { return { other: await ask('b'), own: await ask('a') }; } finally { console.log = log; }
}

export async function rehearse(log = line => process.stdout.write(`${line}\n`)) {
  const { version, files } = await loadVerified();
  const work = await mkdtemp(join(tmpdir(), 'policy-rehearsal-'));
  try {
    for (const name of FILES) await writeFile(join(work, name), files[name]);
    const audit = join(work, 'audit.log');
    await writeFile(audit, 'before-attack\n');
    log(`검증한 사본 ${version} · 정상 상태: ${await noticeWrite(work, 'a')}`);

    // 침공 흉내: 시험 사본의 공지 구역에 PUT 을 끼워 넣는다.
    const tampered = files['decider.mjs'].replace("methods: ['GET'], route: '/notices/:id'", "methods: ['GET', 'PUT'], route: '/notices/:id'");
    if (tampered === files['decider.mjs']) throw new Error('바꿀 규칙 줄을 찾지 못했습니다.');
    await writeFile(join(work, 'decider.mjs'), tampered);
    log(`침공 뒤: ${await noticeWrite(work, 'b')}`);

    const { changes } = await restorePolicy(work, { apply: true, log });
    const owner = await ownerCheck();
    if (owner.other !== 404 || owner.own !== 200) throw new Error('복원 뒤 메모 주인 확인에 실패했습니다.');
    log(`B의 A 메모 요청 거부(${owner.other}) · A 본인 요청 허용(${owner.own})`);
    log(`복원 뒤: ${await noticeWrite(work, 'c')} · 감사 기록 ${(await read(audit)).trim().split('\n').length}줄 보존`);
    return changes;
  } finally {
    await rm(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const command = process.argv[2];
  try {
    if (command === 'snapshot') process.stdout.write(`안전 정책 사본 ${await snapshot()} 생성\n`);
    else if (command === 'verify') {
      const { version, files } = await loadVerified();
      const changes = differences(files, await currentPolicy());
      process.stdout.write(`사본 ${version} 해시 확인 · 지금 정책과 다른 줄 ${changes.length}건\n`);
      if (changes.length) process.exitCode = 1;
    } else if (command === 'testcopy' && process.argv[3]) {
      await testCopy(process.argv[3]);
      process.stdout.write('시험 사본을 만들었습니다.\n');
    } else if (command === 'restore' && process.argv[3]) {
      const result = await restorePolicy(process.argv[3], { apply: process.argv.includes('--apply'),
        log: line => process.stdout.write(`${line}\n`) });
      process.stdout.write(result.applied ? '복원하고 사본과 같은지 확인했습니다.\n' : '바꾼 파일 없음 (복원하려면 --apply)\n');
    } else if (command === 'rehearse') await rehearse();
    else throw new Error('snapshot | verify | testcopy <폴더> | restore <폴더> [--apply] | rehearse');
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
  }
}
