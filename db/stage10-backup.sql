-- 10단계: 메모 백업·감사 기록. Supabase SQL Editor에 붙여 넣어 한 번 실행합니다(여러 번 실행해도 안전).
-- 비밀값은 없습니다. 백업은 "처음 저장된 내용"이고, 이후 수정·삭제가 덮어쓰지 못합니다.

create table if not exists public.note_backups (
  note_id uuid primary key,
  owner_id uuid not null,
  title text not null,
  body text not null,
  content_sha256 text not null,
  created_at timestamptz not null,
  saved_at timestamptz not null default now()
);

create table if not exists public.note_audit (
  seq bigint generated always as identity primary key,
  at timestamptz not null default now(),
  action text not null,
  note_id uuid not null,
  owner_id uuid not null,
  content_sha256 text not null
);

create or replace function public.keep_note_history() returns trigger
language plpgsql security definer set search_path = '' as $$
declare
  item public.notes;
  digest text;
begin
  if tg_op = 'DELETE' then item := old; else item := new; end if;
  if item.owner_id is null then return item; end if; -- 주인 없는 옛 예시 행은 기록하지 않습니다.
  digest := encode(sha256(convert_to(item.title || E'\n' || item.body, 'UTF8')), 'hex');
  if tg_op = 'INSERT' then
    insert into public.note_backups (note_id, owner_id, title, body, content_sha256, created_at)
    values (item.id, item.owner_id, item.title, item.body, digest, item.created_at)
    on conflict (note_id) do nothing;
  end if;
  insert into public.note_audit (action, note_id, owner_id, content_sha256)
  values (lower(tg_op), item.id, item.owner_id, digest);
  return item;
end $$;

drop trigger if exists notes_history on public.notes;
create trigger notes_history after insert or update or delete on public.notes
  for each row execute function public.keep_note_history();

-- 지금 있는 메모를 기준 사본으로 담습니다.
insert into public.note_backups (note_id, owner_id, title, body, content_sha256, created_at)
select id, owner_id, title, body,
       encode(sha256(convert_to(title || E'\n' || body, 'UTF8')), 'hex'), created_at
from public.notes
where owner_id is not null
on conflict (note_id) do nothing;

-- 브라우저용 역할은 접근할 수 없고, 서버 키도 백업을 고치거나 지우지 못합니다(읽기만). 감사 기록은 추가만 됩니다.
alter table public.note_backups enable row level security;
alter table public.note_audit enable row level security;
revoke all on table public.note_backups, public.note_audit from anon, authenticated, service_role;
grant select on table public.note_backups to service_role;
grant select, insert on table public.note_audit to service_role;
revoke all on function public.keep_note_history() from public, anon, authenticated;

-- 확인용
select (select count(*) from public.notes) as notes, (select count(*) from public.note_backups) as backups;
