// 10단계: 안전 정책 사본. 실제 운영 정책은 건드리지 않고 시험 사본에서만 침공과 복원을 흉내 낸다.
//   node scripts/policy-backup.mjs snapshot   지금 정책의 사본과 해시를 backup/policy/ 에 만든다
//   node scripts/policy-backup.mjs verify     사본이 해시와 맞는지, 지금 정책과 같은지 본다
//   node scripts/policy-backup.mjs rehearse   시험 사본을 일부러 바꾸고 → 차이 표시 → 복원 → 재확인
import { createHash } from 'node:crypto';
import { appendFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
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
  const manifest = JSON.parse(await read(join(dir, 'manifest.json')));
  const files = {};
  for (const name of FILES) {
    files[name] = await read(join(dir, name));
    if (sha256(files[name]) !== manifest.hashes?.[name]) throw new Error(`사본 해시 불일치: ${name} — 복원을 중단합니다.`);
  }
  return { version: manifest.version, files };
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

    const now = {};
    for (const name of FILES) now[name] = await read(join(work, name));
    const changes = differences(files, now);
    log(`복원할 버전 ${version} · 바뀔 항목 ${changes.length}건`);
    for (const c of changes) log(`  ${c.file}:${c.line}\n    지금  ${c.now}\n    복원  ${c.safe}`);

    for (const name of new Set(changes.map(c => c.file))) await writeFile(join(work, name), files[name]);
    await appendFile(audit, `restored ${version}\n`);
    log(`복원 뒤: ${await noticeWrite(work, 'c')} · 감사 기록 ${(await read(audit)).trim().split('\n').length}줄 보존`);
    return changes.length;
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
    } else if (command === 'rehearse') await rehearse();
    else throw new Error('snapshot | verify | rehearse 중 하나를 적어 주세요.');
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
  }
}
