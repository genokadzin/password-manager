-- Password manager: the whole database. Paste it into Supabase > SQL Editor > Run (once; running it again is safe).
--
-- The vault is sealed on your device (lib/passwords/crypto.ts): these tables hold only ciphertext, the salt and the
-- wrapped vault key. Reading them without your master password AND your Secret Key opens nothing. One vault per login.
-- Row level security is on with no policies: only the server's service key reads or writes, never the browser.

create table if not exists public.pw_vaults (
  owner        text primary key,                 -- the login (lowercase email)
  kdf          jsonb not null,                   -- {alg: "pbkdf2-sha256", iterations, salt}
  wrapped_key  text not null,                    -- the vault key, sealed with the unlock key (password + Secret Key)
  revision     bigint not null default 0,        -- goes up by 1 on every change: the sync cursor of every device
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now()
);

create table if not exists public.pw_items (
  id          uuid primary key,                  -- made on the device (bound into the seal)
  owner       text not null references public.pw_vaults(owner) on delete cascade,
  data        text not null,                     -- "v1.<iv>.<ciphertext>" (AES-256-GCM)
  revision    bigint not null,                   -- the vault revision of the last write
  deleted     boolean not null default false,    -- a delete keeps the row (devices sync it away; restorable from history)
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create index if not exists pw_items_sync on public.pw_items (owner, revision);

-- every earlier version of every item (still sealed): nothing you saved can be lost by an overwrite or a delete
create table if not exists public.pw_item_history (
  id          bigserial primary key,
  item_id     uuid not null,
  owner       text not null,
  data        text not null,
  deleted     boolean not null,
  revision    bigint not null,
  saved_at    timestamptz not null default now()
);
create index if not exists pw_item_history_item on public.pw_item_history (owner, item_id, id desc);

-- browsers paired with the vault (the Chrome extension): only the sha256 of each device's token is kept
create table if not exists public.pw_devices (
  id            uuid primary key default gen_random_uuid(),
  owner         text not null references public.pw_vaults(owner) on delete cascade,
  name          text not null,
  token_hash    text not null unique,
  created_at    timestamptz not null default now(),
  last_seen_at  timestamptz,
  last_ip       text,
  revoked_at    timestamptz
);
create index if not exists pw_devices_owner on public.pw_devices (owner);

-- who opened or changed the vault, from where (shown on the Devices page)
create table if not exists public.pw_events (
  id      bigserial primary key,
  owner   text not null,
  at      timestamptz not null default now(),
  actor   text not null,                         -- "web" or "device:<name>"
  action  text not null,                         -- created, read, saved, rekeyed, paired, revoked
  detail  text,
  ip      text
);
create index if not exists pw_events_owner on public.pw_events (owner, at desc);

alter table public.pw_vaults enable row level security;
alter table public.pw_items enable row level security;
alter table public.pw_item_history enable row level security;
alter table public.pw_devices enable row level security;
alter table public.pw_events enable row level security;
revoke all on public.pw_vaults, public.pw_items, public.pw_item_history, public.pw_devices, public.pw_events from anon, authenticated;

-- One write = one revision, in one transaction. The update of pw_vaults locks the owner's row until commit, so two writers
-- queue and revisions always become visible in order (a device that has seen revision N never misses an older write).
-- items: [{id, data, deleted}]. An id that belongs to another owner is refused (never overwritten).
create or replace function public.pw_put(p_owner text, p_items jsonb) returns bigint
language plpgsql security definer set search_path = public as $$
declare
  r bigint;
  it jsonb;
begin
  update pw_vaults set revision = revision + 1, updated_at = now() where owner = p_owner returning revision into r;
  if r is null then raise exception 'no vault for this owner'; end if;
  if exists (select 1 from pw_items i join jsonb_array_elements(p_items) x on i.id = (x->>'id')::uuid where i.owner <> p_owner) then
    raise exception 'item belongs to another vault';
  end if;
  -- keep what is being replaced
  insert into pw_item_history (item_id, owner, data, deleted, revision)
    select i.id, i.owner, i.data, i.deleted, i.revision from pw_items i
    join jsonb_array_elements(p_items) x on i.id = (x->>'id')::uuid
    where i.owner = p_owner;
  for it in select * from jsonb_array_elements(p_items) loop
    insert into pw_items (id, owner, data, revision, deleted)
      values ((it->>'id')::uuid, p_owner, it->>'data', r, coalesce((it->>'deleted')::boolean, false))
    on conflict (id) do update set data = excluded.data, revision = r, deleted = excluded.deleted, updated_at = now()
      where pw_items.owner = p_owner;
  end loop;
  return r;
end $$;
revoke all on function public.pw_put(text, jsonb) from public, anon, authenticated;

-- 2FA: one row per account (key "2fa:<id>"), the 2FA secret encrypted on the server with TWOFA_ENCRYPTION_KEY
create table if not exists public.pm_kv (
  key         text primary key,
  value       jsonb not null,
  updated_at  timestamptz not null default now()
);
alter table public.pm_kv enable row level security;
revoke all on public.pm_kv from anon, authenticated;
