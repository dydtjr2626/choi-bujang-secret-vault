-- 11단계: 등록 기기·앱 세션·재사용 방지. Supabase SQL Editor에서 한 번 실행합니다(다시 실행해도 안전). 비밀값 없음.
create table if not exists public.devices (
  device_id text primary key check (device_id ~ '^[0-9a-f]{16}$'),
  owner_id uuid not null,
  credential_id text not null unique,
  public_key text not null,
  approved boolean not null default false,
  created_at timestamptz not null default now()
);
create table if not exists public.app_sessions (
  session_id uuid primary key,
  owner_id uuid not null,
  device_id text not null references public.devices(device_id) on delete cascade,
  public_key jsonb not null,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);
create table if not exists public.used_nonces (
  session_id uuid not null,
  nonce text not null,
  at timestamptz not null default now(),
  primary key (session_id, nonce)
);
alter table public.devices enable row level security;
alter table public.app_sessions enable row level security;
alter table public.used_nonces enable row level security;
-- 서버 키는 등록·조회만 합니다. 승인(update)은 운영자가 이 편집기에서만 할 수 있습니다.
revoke all on table public.devices, public.app_sessions, public.used_nonces from anon, authenticated, service_role;
grant select, insert on table public.devices, public.app_sessions, public.used_nonces to service_role;

-- 확인용
select count(*) as devices from public.devices;
