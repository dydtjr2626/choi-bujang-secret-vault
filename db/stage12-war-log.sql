-- 12단계: 보호 요청의 가린 서버 기록. Supabase SQL Editor에서 한 번 실행합니다. 본문·토큰·메모 ID는 저장하지 않습니다.
create table if not exists public.war_log (
  id bigint generated always as identity primary key,
  at timestamptz not null default now(),
  request_id uuid not null,
  owner_id uuid not null,
  method text not null,
  route text not null,
  status integer not null,
  reason text not null default ''
);
alter table public.war_log enable row level security;
revoke all on table public.war_log from anon, authenticated, service_role;
grant select, insert on table public.war_log to service_role;

-- 확인용
select count(*) as war_log from public.war_log;
