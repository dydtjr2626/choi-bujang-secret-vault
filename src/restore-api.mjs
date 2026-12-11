import { createHash } from 'node:crypto';
import { bearerFrom } from './session-cookie.mjs';
import { runtimeDeps, send } from './notes-api.mjs';

// 10단계: 메모 한 건 복구. POST /api/notes/:id/restore
// - 본인 소유의 사본(note_backups)에서 그 한 건만 되돌린다. 다른 메모와 감사 기록은 건드리지 않는다.
// - 사본의 해시가 맞지 않으면 멈춘다. 요청 본문은 읽지 않는다(내용·소유자를 요청이 정할 수 없게).
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
export const contentHash = (title, body) => createHash('sha256').update(`${title}\n${body}`, 'utf8').digest('hex');

export async function handleRestore(request, response, deps = runtimeDeps()) {
  if (request.method !== 'POST') {
    response.setHeader('Allow', 'POST');
    return send(response, 405, { error: 'METHOD_NOT_ALLOWED' });
  }
  if (!deps) return send(response, 503, { error: 'NOTES_STORE_NOT_CONFIGURED' });
  let identity = null;
  try { identity = await deps.verify(bearerFrom(request)); } catch { identity = null; }
  if (!identity || !UUID.test(identity.userId ?? '')) {
    response.setHeader('WWW-Authenticate', 'Bearer');
    return send(response, 401, { error: 'UNAUTHORIZED' });
  }
  const id = Array.isArray(request.query?.id) ? request.query.id[0] : request.query?.id;
  if (typeof id !== 'string' || !UUID.test(id)) return send(response, 400, { error: 'INVALID_ID' });
  const owner = identity.userId;
  const unavailable = () => send(response, 502, { error: 'NOTES_STORE_UNAVAILABLE' });

  try {
    const backup = await deps.db.from('note_backups').select('note_id, owner_id, title, body, content_sha256, created_at')
      .eq('note_id', id).eq('owner_id', owner).maybeSingle();
    if (backup.error) return unavailable();
    if (!backup.data) return send(response, 404, { error: 'NOT_FOUND' }); // 남의 메모는 "없음"과 같다.
    const { title, body, content_sha256: expected, created_at: createdAt } = backup.data;
    // 사본의 ID·소유자·내용 해시가 모두 맞을 때만 복원을 시작한다.
    // 해시 입력이 "제목 + 줄바꿈 + 본문"이므로, 제목에 줄바꿈이 있는 사본은 경계를 믿을 수 없어 쓰지 않는다.
    if (title.includes(String.fromCharCode(10)) || title.includes(String.fromCharCode(13))
        || backup.data.note_id !== id || backup.data.owner_id !== owner || contentHash(title, body) !== expected) {
      return send(response, 409, { error: 'BACKUP_HASH_MISMATCH' });
    }

    const current = await deps.db.from('notes').select('owner_id').eq('id', id).maybeSingle();
    if (current.error) return unavailable();
    if (current.data && current.data.owner_id !== owner) return send(response, 409, { error: 'OWNER_MISMATCH' });

    const write = current.data
      ? await deps.db.from('notes').update({ title, body, updated_at: new Date().toISOString() })
        .eq('id', id).eq('owner_id', owner).select('id, title, body, created_at, updated_at').maybeSingle()
      : await deps.db.from('notes').insert({ id, owner_id: owner, title, body, created_at: createdAt })
        .select('id, title, body, created_at, updated_at').single();
    if (write.error || !write.data) return unavailable();
    // 복구한 뒤 메모와 사본을 둘 다 다시 읽어 ID·소유자·내용 해시를 대조한다.
    const stored = await deps.db.from('notes').select('id, owner_id, title, body').eq('id', id).maybeSingle();
    const copy = await deps.db.from('note_backups').select('note_id, owner_id, content_sha256').eq('note_id', id).maybeSingle();
    if (stored.error || copy.error) return unavailable();
    const verified = {
      id: stored.data?.id === copy.data?.note_id,
      ownerId: stored.data?.owner_id === copy.data?.owner_id,
      contentSha256: Boolean(stored.data) && contentHash(stored.data.title, stored.data.body) === copy.data?.content_sha256,
    };
    if (!verified.id || !verified.ownerId || !verified.contentSha256) {
      return send(response, 409, { error: 'RESTORE_NOT_VERIFIED', verified });
    }

    // 감사 기록은 덧붙이기만 한다. 기록 실패가 복구 결과를 숨기지는 않되 응답에 알린다.
    const audit = await deps.db.from('note_audit')
      .insert({ action: 'restore', note_id: id, owner_id: owner, content_sha256: expected });
    const { id: noteId, title: noteTitle, body: noteBody, created_at, updated_at } = write.data;
    return send(response, 200, { resourceId: `memo:${id}`, id: noteId, title: noteTitle, body: noteBody,
      created_at, updated_at, restored: true, contentSha256: expected, verified, audited: !audit.error });
  } catch {
    return unavailable();
  }
}
