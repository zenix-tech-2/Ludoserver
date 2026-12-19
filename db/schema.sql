-- Ludo Meme (agon) database schema for Supabase Postgres.
-- Run once in the Supabase SQL editor (or `npm run migrate`). Safe to re-run: everything is idempotent.
--
-- Layout:
--   schema core    : private tables only the server touches (identity, credentials, ledger, matches...)
--   schema public  : the names the Android app reads through Supabase (profiles, wallets, notifications are
--                    real tables so Realtime works; the rest are views that only ever show the caller's rows)
-- The server connects with the database owner role (bypasses RLS). The app only gets SELECT on what it needs.

create extension if not exists pgcrypto;
create schema if not exists core;

-- Caller id from the JWT that PostgREST validated (works with both claim settings formats).
create or replace function core.me() returns uuid language sql stable as $$
  select nullif(coalesce(
    nullif(current_setting('request.jwt.claim.sub', true), ''),
    (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')
  ), '')::uuid
$$;

-- ------------------------------------------------------------------ identity
create table if not exists core.players (
  id uuid primary key default gen_random_uuid(),
  phone text not null unique check (phone ~ '^\+[1-9][0-9]{7,14}$'),
  status text not null default 'active' check (status in ('active', 'suspended', 'closed')),
  phone_verified_at timestamptz,            -- set only by a successful payment from this number
  created_at timestamptz not null default now()
);

create table if not exists core.credentials (
  player_id uuid primary key references core.players(id) on delete cascade,
  pin_hash text not null,
  recovery_hash text not null,
  pin_changed_at timestamptz not null default now()
);

-- Failed-login counter per phone hash. Also used for numbers that do not exist, so lockouts look identical.
create table if not exists core.auth_throttle (
  phone_hash text primary key,
  failed int not null default 0,
  locked_until timestamptz,
  updated_at timestamptz not null default now()
);

create table if not exists core.devices (
  id uuid primary key default gen_random_uuid(),
  player_id uuid not null references core.players(id) on delete cascade,
  device_id text not null,
  label text,
  public_key text,                           -- Android Keystore EC key (base64 SPKI) used to sign withdrawals
  attestation jsonb,                         -- certificate chain, stored; verified when ATTESTATION_MODE=enforce
  trusted_at timestamptz,
  restricted_until timestamptz,              -- new devices cannot withdraw until this time
  transport text check (transport in ('unifiedpush')),
  endpoint text,
  p256dh text,
  auth_secret text,
  locale text,
  app_version text,
  created_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  revoked_at timestamptz,
  unique (player_id, device_id)
);

create table if not exists core.sessions (
  id uuid primary key default gen_random_uuid(),
  family_id uuid not null,
  player_id uuid not null references core.players(id) on delete cascade,
  device_row_id uuid references core.devices(id) on delete cascade,
  refresh_hash text not null unique,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz
);
create index if not exists sessions_player on core.sessions (player_id) where revoked_at is null;

-- ------------------------------------------------------------------ app-facing tables (real tables: Realtime)
create table if not exists public.profiles (
  id uuid primary key references core.players(id) on delete cascade,
  username text,
  avatar_id text not null default '0',
  country text,
  date_of_birth date,
  kyc_status text not null default 'none' check (kyc_status in ('none', 'pending', 'approved', 'rejected')),
  kyc_rejection_reason text,
  level int not null default 1,
  matches int not null default 0,
  wins int not null default 0,
  win_rate numeric not null default 0,
  best_streak int not null default 0,
  streak int not null default 0,
  total_winnings bigint not null default 0,
  weekly_rank int,
  daily_deposit_limit bigint,
  weekly_deposit_limit bigint,
  daily_deposit_remaining bigint,
  weekly_deposit_remaining bigint,
  self_excluded boolean not null default false,
  self_excluded_until timestamptz,
  suspended boolean not null default false,
  suspended_until timestamptz,
  cooldown_until timestamptz,
  created_at timestamptz not null default now()
);
create unique index if not exists profiles_username_lower on public.profiles (lower(username)) where username is not null;

create table if not exists public.wallets (
  player_id uuid primary key references core.players(id) on delete cascade,
  balance bigint not null default 0 check (balance >= 0),
  locked bigint not null default 0 check (locked >= 0),
  available bigint generated always as (balance - locked) stored,
  daily_withdrawal_remaining bigint,
  updated_at timestamptz not null default now(),
  check (locked <= balance)
);

create table if not exists public.notifications (
  id uuid primary key default gen_random_uuid(),
  player_id uuid not null references core.players(id) on delete cascade,
  type text not null,
  title text,
  body text,
  message text,
  data jsonb not null default '{}',
  is_read boolean not null default false,
  created_at timestamptz not null default now(),
  pushed_at timestamptz
);
create index if not exists notifications_player on public.notifications (player_id, created_at desc);
create index if not exists notifications_unpushed on public.notifications (created_at) where pushed_at is null;

-- ------------------------------------------------------------------ money (private)
create table if not exists core.ledger_entries (
  id bigint generated always as identity primary key,
  player_id uuid not null references core.players(id),
  kind text not null check (kind in ('deposit', 'withdrawal', 'stake', 'winnings', 'refund', 'adjustment')),
  amount bigint not null,                    -- signed: positive adds to the balance
  balance_after bigint not null,
  ref_type text not null,
  ref_id text not null,
  fee bigint not null default 0,
  created_at timestamptz not null default now(),
  unique (player_id, kind, ref_type, ref_id)  -- makes every posting idempotent
);

create table if not exists core.stake_holds (
  match_id uuid not null,
  player_id uuid not null references core.players(id),
  amount bigint not null check (amount > 0),
  status text not null default 'held' check (status in ('held', 'consumed', 'released')),
  created_at timestamptz not null default now(),
  settled_at timestamptz,
  primary key (match_id, player_id)
);

create table if not exists core.platform_ledger (
  match_id uuid primary key,
  fee bigint not null,
  created_at timestamptz not null default now()
);

create table if not exists core.deposits (
  id uuid primary key default gen_random_uuid(),
  player_id uuid not null references core.players(id),
  amount bigint not null check (amount > 0),
  fee bigint not null default 0,
  country text, network text, msisdn text,
  status text not null default 'pending' check (status in ('pending', 'success', 'failed', 'cancelled', 'expired')),
  provider text, provider_reference text unique,
  checkout_url text, otp_required boolean not null default false,
  idempotency_key text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (player_id, idempotency_key)
);

create table if not exists core.withdrawals (
  id uuid primary key default gen_random_uuid(),
  player_id uuid not null references core.players(id),
  amount bigint not null check (amount > 0),
  fee bigint not null default 0,
  country text, network text, msisdn text,
  status text not null default 'pending_review'
    check (status in ('pending_review', 'processing', 'success', 'failed', 'cancelled', 'expired')),
  provider text, provider_reference text unique,
  device_row_id uuid references core.devices(id),
  idempotency_key text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (player_id, idempotency_key)
);

-- single-use challenges for signed withdrawals
create table if not exists core.withdrawal_challenges (
  id uuid primary key default gen_random_uuid(),
  player_id uuid not null references core.players(id),
  device_row_id uuid not null references core.devices(id),
  intent text not null,
  expires_at timestamptz not null,
  used_at timestamptz
);

-- ------------------------------------------------------------------ games
create table if not exists core.matches (
  id uuid primary key,
  game text not null check (game in ('ludo', 'checkers')),
  status text not null default 'lobby' check (status in ('lobby', 'live', 'over', 'abandoned')),
  practice boolean not null default false,
  stake bigint not null default 0,
  max_players int not null,
  mode text not null default 'classic',
  rules jsonb not null default '{}',
  state jsonb,                               -- LiveMatch.serialize(): lets a restart resume the game
  final_frame jsonb,                         -- the match.over frame, replayed to late reconnects
  seq int not null default 0,
  created_at timestamptz not null default now(),
  started_at timestamptz,
  ended_at timestamptz,
  updated_at timestamptz not null default now()
);
create index if not exists matches_live on core.matches (status) where status in ('lobby', 'live');

create table if not exists core.match_players (
  match_id uuid not null references core.matches(id) on delete cascade,
  player_id uuid not null references core.players(id),
  seat int not null,
  result text check (result in ('win', 'loss', 'draw')),
  payout bigint not null default 0,
  primary key (match_id, player_id)
);
create index if not exists match_players_player on core.match_players (player_id);

create table if not exists core.match_events (
  match_id uuid not null references core.matches(id) on delete cascade,
  seq int not null,
  frame jsonb not null,
  primary key (match_id, seq)
);

create table if not exists core.rooms (
  id uuid primary key default gen_random_uuid(),
  code text not null unique check (code ~ '^[A-Z0-9]{6}$'),
  match_id uuid not null references core.matches(id) on delete cascade,
  host_id uuid not null references core.players(id),
  status text not null default 'open' check (status in ('open', 'started', 'closed')),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '2 hours'
);

-- ------------------------------------------------------------------ social, support, limits, config
create table if not exists core.friendships (
  low uuid not null references core.players(id) on delete cascade,
  high uuid not null references core.players(id) on delete cascade,
  requester uuid not null references core.players(id) on delete cascade,
  status text not null default 'pending' check (status in ('pending', 'accepted', 'blocked')),
  created_at timestamptz not null default now(),
  primary key (low, high), check (low < high)
);

create table if not exists core.clubs (
  id uuid primary key default gen_random_uuid(),
  name text not null, description text, avatar_id text default '0',
  invite_only boolean not null default false, owner_id uuid references core.players(id),
  created_at timestamptz not null default now()
);
create table if not exists core.club_members (
  club_id uuid references core.clubs(id) on delete cascade,
  player_id uuid references core.players(id) on delete cascade,
  role text not null default 'member', created_at timestamptz not null default now(),
  primary key (club_id, player_id)
);
create table if not exists core.club_messages (
  id uuid primary key default gen_random_uuid(),
  club_id uuid references core.clubs(id) on delete cascade,
  player_id uuid references core.players(id) on delete set null,
  message text not null check (char_length(message) <= 500),
  created_at timestamptz not null default now()
);

create table if not exists core.tournaments (
  id uuid primary key default gen_random_uuid(),
  name text not null, game text not null default 'ludo', status text not null default 'open',
  entry_fee bigint not null default 0, prize_pool bigint not null default 0,
  max_players int not null default 16, rules jsonb not null default '{}',
  starts_at timestamptz, created_at timestamptz not null default now()
);
create table if not exists core.tournament_entries (
  tournament_id uuid references core.tournaments(id) on delete cascade,
  player_id uuid references core.players(id) on delete cascade,
  created_at timestamptz not null default now(), primary key (tournament_id, player_id)
);

create table if not exists core.support_tickets (
  id uuid primary key default gen_random_uuid(),
  player_id uuid not null references core.players(id) on delete cascade,
  subject text not null check (char_length(subject) <= 120),
  message text not null check (char_length(message) <= 4000),
  status text not null default 'open',
  created_at timestamptz not null default now()
);

create table if not exists core.responsible_limits (
  player_id uuid primary key references core.players(id) on delete cascade,
  daily_deposit bigint, weekly_deposit bigint,
  pending_daily bigint, pending_weekly bigint, pending_at timestamptz,   -- increases wait 24 h
  self_excluded_until timestamptz,
  updated_at timestamptz not null default now()
);

create table if not exists core.account_requests (
  id uuid primary key default gen_random_uuid(),
  player_id uuid not null references core.players(id) on delete cascade,
  kind text not null, created_at timestamptz not null default now()
);

create table if not exists core.app_config (key text primary key, value jsonb not null);

insert into core.app_config (key, value) values
 ('countries', '[
   {"code":"CM","name":"Cameroun","dial_code":"237","phone_lengths":[9],"currency":"XAF","is_active":true,"networks":[]},
   {"code":"SN","name":"Senegal","dial_code":"221","phone_lengths":[9],"currency":"XOF","is_active":true,"networks":[]},
   {"code":"CI","name":"Cote d''Ivoire","dial_code":"225","phone_lengths":[10],"currency":"XOF","is_active":true,"networks":[]}
 ]'::jsonb),
 ('wallet_limits', '{"deposit":{"min":500,"max":500000},"withdraw":{"min":1000,"max":500000},"quick_amounts":[1000,2000,5000,10000]}'::jsonb),
 ('stake_tiers', '{"ludo":[],"checkers":[]}'::jsonb)
on conflict (key) do nothing;

-- ------------------------------------------------------------------ protocol v2 additions (idempotent upgrades)
-- Identity: a number can be held by several UNVERIFIED subjects (claims); only one VERIFIED subject per number.
alter table core.players drop constraint if exists players_phone_key;
alter table core.players drop constraint if exists players_status_check;
alter table core.players add constraint players_status_check check (status in ('pending', 'active', 'suspended', 'closed'));
alter table core.players add column if not exists displaced_at timestamptz;
alter table core.players add column if not exists review_required boolean not null default false;
create index if not exists players_phone on core.players (phone);
create unique index if not exists players_one_verified on core.players (phone) where phone_verified_at is not null and status in ('active', 'suspended');

alter table core.devices add column if not exists key_id text;      -- SHA-256 of the DER SubjectPublicKeyInfo, base64url
alter table core.devices add column if not exists model text;
alter table core.devices drop constraint if exists devices_transport_check;
alter table core.devices add constraint devices_transport_check check (transport in ('unifiedpush', 'polling', 'none'));

-- 32-byte single-use nonces: device registration proofs (kind device) and signed withdrawals (kind withdrawal).
create table if not exists core.challenges (
  id uuid primary key default gen_random_uuid(),
  kind text not null check (kind in ('device', 'withdrawal')),
  device_id text not null,
  player_id uuid references core.players(id) on delete cascade,
  session_id uuid,
  key_id text,
  intent_id uuid unique,
  nonce bytea not null unique check (octet_length(nonce) = 32),
  canonical text,
  step_digest text unique,
  expires_at timestamptz not null,
  used_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists challenges_expiry on core.challenges (expires_at);

-- Signup, claim, PIN recovery and code renewal are two-step: issue a ticket + one-time code, activate on /auth/recovery/ack.
-- Only hashes are stored; the code is never kept in plaintext and never replayed.
create table if not exists core.enrolments (
  id uuid primary key default gen_random_uuid(),
  ticket_hash text not null unique,
  kind text not null check (kind in ('signup', 'claim', 'recover', 'regenerate')),
  player_id uuid not null references core.players(id) on delete cascade,
  device jsonb not null,
  new_pin_hash text,
  recovery_hash text not null,
  restricted boolean not null default false,
  expires_at timestamptz not null,
  used_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists core.idempotency (
  principal text not null, operation text not null, key text not null,
  body_digest text not null, status int, response jsonb,
  created_at timestamptz not null default now(),
  primary key (principal, operation, key)
);

create table if not exists core.destinations (
  id text primary key,
  player_id uuid not null references core.players(id) on delete cascade,
  msisdn text not null, country text not null, network text not null,
  verified_at timestamptz not null, cooldown_until timestamptz not null,
  registered_name text, name_match boolean,
  unique (player_id, msisdn, network)
);

alter table core.withdrawals add column if not exists destination_id text;
alter table core.withdrawals add column if not exists intent_id uuid;
create unique index if not exists withdrawals_intent on core.withdrawals (intent_id) where intent_id is not null;

alter table core.ledger_entries drop constraint if exists ledger_entries_kind_check;
alter table core.ledger_entries add constraint ledger_entries_kind_check check (kind in ('deposit', 'withdrawal', 'stake', 'winnings', 'refund', 'adjustment', 'tournament_entry', 'tournament_refund'));

create table if not exists core.offers (
  id uuid primary key default gen_random_uuid(),
  sender uuid not null references core.players(id) on delete cascade,
  recipient uuid not null references core.players(id) on delete cascade,
  game text not null check (game in ('ludo', 'checkers')),
  tier_id text not null, stake bigint not null,
  status text not null default 'pending' check (status in ('pending', 'accepted', 'declined', 'expired')),
  expires_at timestamptz not null, match_id uuid,
  created_at timestamptz not null default now(),
  check (sender <> recipient)
);

alter table core.support_tickets alter column player_id drop not null;
alter table core.support_tickets add column if not exists category text not null default 'account';
alter table core.support_tickets add column if not exists match_id text;
alter table core.support_tickets add column if not exists tx_id text;
alter table core.support_tickets add column if not exists contact_phone text;
create table if not exists core.support_replies (
  id uuid primary key default gen_random_uuid(),
  ticket_id uuid not null references core.support_tickets(id) on delete cascade,
  from_staff boolean not null default false,
  message text not null check (char_length(message) <= 2000),
  created_at timestamptz not null default now()
);
create table if not exists core.attachments (
  id uuid primary key default gen_random_uuid(),
  player_id uuid not null references core.players(id) on delete cascade,
  ticket_id uuid references core.support_tickets(id) on delete set null,
  size int not null check (size between 1 and 3000000),
  data bytea, expires_at timestamptz not null, uploaded_at timestamptz,
  created_at timestamptz not null default now()
);
create table if not exists core.kyc_submissions (
  id uuid primary key default gen_random_uuid(),
  player_id uuid not null references core.players(id) on delete cascade,
  data jsonb not null, status text not null default 'pending',
  created_at timestamptz not null default now()
);

-- Columns the app reads from public.profiles / wallets / notifications (see docs/contract/schema.sql in the app).
alter table public.profiles add column if not exists phone text;
alter table public.profiles add column if not exists phone_verified_at timestamptz;
alter table public.profiles add column if not exists device_withdraw_after timestamptz;
alter table public.profiles add column if not exists language text;
alter table public.profiles add column if not exists status text not null default 'active';
alter table public.profiles add column if not exists badges jsonb not null default '[]';
alter table public.profiles add column if not exists stats jsonb not null default '{}';
alter table public.profiles add column if not exists payout_destinations jsonb not null default '[]';
alter table public.profiles add column if not exists user_id uuid generated always as (id) stored;
alter table public.profiles alter column kyc_status set default 'not_started';
alter table public.profiles drop constraint if exists profiles_kyc_status_check;
alter table public.profiles add constraint profiles_kyc_status_check check (kyc_status in ('not_started', 'none', 'pending', 'approved', 'rejected'));
update public.profiles set kyc_status = 'not_started' where kyc_status = 'none';
alter table public.wallets add column if not exists user_id uuid generated always as (player_id) stored;
alter table public.notifications add column if not exists user_id uuid generated always as (player_id) stored;

create or replace function core.profile_stats() returns trigger language plpgsql as $$
begin
  new.stats := jsonb_build_object('matches', new.matches, 'wins', new.wins, 'win_rate', new.win_rate, 'best_streak', new.best_streak, 'total_winnings', new.total_winnings);
  return new;
end $$;
drop trigger if exists profiles_stats on public.profiles;
create trigger profiles_stats before insert or update on public.profiles for each row execute function core.profile_stats();

-- ------------------------------------------------------------------ views the app reads (own rows only)
-- Views hold no data, so they are dropped and rebuilt on every run; that keeps re-running after an edit safe.
drop view if exists public.wallet_transactions, public.deposits, public.withdrawals, public.matches, public.match_players,
  public.live_matches, public.friendships, public.clubs, public.club_members, public.club_messages, public.tournaments,
  public.tournament_entries, public.leaderboard_weekly, public.leaderboard_alltime cascade;

create or replace view public.wallet_transactions as
  select id::text as id, player_id as user_id, kind as type, amount, 'success'::text as status, created_at,
         ref_id as reference, fee, null::text as provider_reference, null::text as reason, '[]'::jsonb as timeline
  from core.ledger_entries where player_id = core.me();

create or replace view public.deposits as
  select id, player_id as user_id, amount, fee, country, network, msisdn, status, provider_reference, created_at
  from core.deposits where player_id = core.me();

create or replace view public.withdrawals as
  select id, player_id as user_id, amount, fee, country, network, msisdn, destination_id, status, provider_reference, created_at
  from core.withdrawals where player_id = core.me();

create or replace view public.matches as
  select m.id, m.id as match_id, mp.player_id as user_id, m.game, m.stake, m.status, mp.result, mp.payout, m.created_at, m.ended_at
  from core.match_players mp join core.matches m on m.id = mp.match_id
  where mp.player_id = core.me() and m.status = 'over' and not m.practice;

create or replace view public.match_players as
  select mp.match_id, mp.player_id as user_id, mp.seat, mp.result, mp.payout, p.username, p.avatar_id
  from core.match_players mp join public.profiles p on p.id = mp.player_id
  where mp.match_id in (select match_id from core.match_players where player_id = core.me());

create or replace view public.live_matches as
  select m.id, m.id as match_id, m.game, m.stake, m.status, m.max_players as players, m.created_at
  from core.matches m where m.status = 'live' and not m.practice and m.stake >= 0;

create or replace view public.friendships as
  select (case when f.low = core.me() then f.high else f.low end) as id,
         (case when f.low = core.me() then f.high else f.low end) as user_id,
         f.requester as requester_id, f.status, f.created_at,
         p.username, p.avatar_id, p.level, p.wins
  from core.friendships f
  join public.profiles p on p.id = (case when f.low = core.me() then f.high else f.low end)
  where core.me() in (f.low, f.high) and f.status <> 'blocked';

create or replace view public.clubs as
  select c.id, c.name, c.description, c.avatar_id, c.invite_only,
         (select count(*) from core.club_members x where x.club_id = c.id) as member_count
  from core.clubs c;

create or replace view public.club_members as
  select cm.club_id, cm.player_id as user_id, cm.role, p.username, p.avatar_id
  from core.club_members cm join public.profiles p on p.id = cm.player_id
  where cm.club_id in (select club_id from core.club_members where player_id = core.me());

create or replace view public.club_messages as
  select m.id, m.club_id, m.player_id as user_id, m.message, m.created_at, p.username, p.avatar_id
  from core.club_messages m left join public.profiles p on p.id = m.player_id
  where m.club_id in (select club_id from core.club_members where player_id = core.me());

create or replace view public.tournaments as
  select t.id, t.name, t.game, t.status, t.entry_fee, t.prize_pool, t.rules, t.starts_at as start_at, t.starts_at,
         greatest(t.max_players - (select count(*) from core.tournament_entries e where e.tournament_id = t.id), 0) as spots_left
  from core.tournaments t;

create or replace view public.tournament_entries as
  select e.tournament_id, e.player_id as user_id, p.username, p.avatar_id
  from core.tournament_entries e join public.profiles p on p.id = e.player_id;

create or replace view public.leaderboard_weekly as
  select p.id as user_id, p.username, p.avatar_id, p.level,
         count(*) filter (where mp.result = 'win') as wins,
         coalesce(sum(mp.payout), 0) as total_winnings
  from core.match_players mp
  join core.matches m on m.id = mp.match_id and m.status = 'over' and not m.practice and m.ended_at > now() - interval '7 days'
  join public.profiles p on p.id = mp.player_id
  group by p.id having count(*) filter (where mp.result = 'win') > 0
  order by wins desc, total_winnings desc limit 100;

create or replace view public.leaderboard_alltime as
  select p.id as user_id, p.username, p.avatar_id, p.level, p.wins, p.total_winnings
  from public.profiles p where p.wins > 0 order by p.wins desc, p.total_winnings desc limit 100;

-- ------------------------------------------------------------------ access control
-- Nothing in core is reachable from the app. Public tables get RLS; views already filter by core.me().
alter table public.profiles enable row level security;
alter table public.wallets enable row level security;
alter table public.notifications enable row level security;

drop policy if exists profiles_own on public.profiles;
create policy profiles_own on public.profiles for select to authenticated using (id = core.me());
drop policy if exists wallets_own on public.wallets;
create policy wallets_own on public.wallets for select to authenticated using (player_id = core.me());
drop policy if exists notifications_own on public.notifications;
create policy notifications_own on public.notifications for select to authenticated using (player_id = core.me());
drop policy if exists notifications_mark on public.notifications;
create policy notifications_mark on public.notifications for update to authenticated using (player_id = core.me()) with check (player_id = core.me());

do $$
declare r text;
begin
  -- Supabase roles; skip quietly on plain Postgres.
  if exists (select 1 from pg_roles where rolname = 'authenticated') then
    execute 'revoke all on schema core from anon, authenticated';
    execute 'revoke all on all tables in schema core from anon, authenticated';
    execute 'revoke all on all tables in schema public from anon, authenticated';
    execute 'alter default privileges in schema public revoke all on tables from anon, authenticated';
    execute 'alter default privileges in schema public revoke all on functions from anon, authenticated';
    foreach r in array array['profiles','wallets','notifications','wallet_transactions','deposits','withdrawals','matches',
        'match_players','live_matches','friendships','clubs','club_members','club_messages','tournaments',
        'tournament_entries','leaderboard_weekly','leaderboard_alltime'] loop
      execute format('grant select on public.%I to authenticated', r);
    end loop;
    execute 'grant update (is_read) on public.notifications to authenticated';
    execute 'grant execute on function core.me() to authenticated';
    execute 'grant usage on schema core to authenticated';
  end if;
  -- Realtime listens to the three real tables.
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    begin execute 'alter publication supabase_realtime add table public.wallets'; exception when duplicate_object then null; end;
    begin execute 'alter publication supabase_realtime add table public.notifications'; exception when duplicate_object then null; end;
    begin execute 'alter publication supabase_realtime add table public.profiles'; exception when duplicate_object then null; end;
  end if;
end $$;
