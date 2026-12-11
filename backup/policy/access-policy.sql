-- 안전 정책 중 DB 접근 정책(10단계 사본 대상). 비밀값 없음.
alter table public.notes enable row level security;
revoke all on table public.notes from anon, authenticated;
grant select, insert, update, delete on table public.notes to service_role;
