-- FORM & FUEL Supabase setup
-- Run the entire script in Supabase Dashboard > SQL Editor.
-- Uses Supabase Auth for email/password and Row Level Security for data isolation.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  role text not null default 'athlete' check (role in ('athlete','coach')),
  created_at timestamptz not null default now()
);

create table if not exists public.user_app_data (
  user_id uuid primary key references auth.users(id) on delete cascade,
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

create table if not exists public.coach_clients (
  id uuid primary key default gen_random_uuid(),
  coach_id uuid not null references public.profiles(id) on delete cascade,
  client_id uuid not null references public.profiles(id) on delete cascade,
  status text not null default 'active' check (status in ('pending','active','revoked')),
  created_at timestamptz not null default now(),
  unique (coach_id, client_id),
  check (coach_id <> client_id)
);

create index if not exists coach_clients_coach_idx on public.coach_clients(coach_id);
create index if not exists coach_clients_client_idx on public.coach_clients(client_id);

-- Create a profile and empty app data row for every new auth user.
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, email, role)
  values (
    new.id,
    new.email,
    case when new.raw_user_meta_data->>'role' = 'coach' then 'coach' else 'athlete' end
  )
  on conflict (id) do update set email = excluded.email;

  insert into public.user_app_data (user_id, data)
  values (new.id, '{}'::jsonb)
  on conflict (user_id) do nothing;

  return new;
end;
$$;

drop trigger if exists on_auth_user_created_form_fuel on auth.users;
create trigger on_auth_user_created_form_fuel
after insert on auth.users
for each row execute procedure public.handle_new_user();

alter table public.profiles enable row level security;
alter table public.user_app_data enable row level security;
alter table public.coach_clients enable row level security;

-- Profiles: a user can see and update their own profile.
drop policy if exists "Users can view own profile" on public.profiles;
create policy "Users can view own profile"
on public.profiles for select
to authenticated
using (id = auth.uid());

drop policy if exists "Coaches can view connected client profiles" on public.profiles;
create policy "Coaches can view connected client profiles"
on public.profiles for select
to authenticated
using (
  exists (
    select 1 from public.coach_clients cc
    where cc.coach_id = auth.uid()
      and cc.client_id = profiles.id
      and cc.status = 'active'
  )
);

drop policy if exists "Users can update own profile" on public.profiles;
create policy "Users can update own profile"
on public.profiles for update
to authenticated
using (id = auth.uid())
with check (id = auth.uid());

-- App data: users own all data; connected coaches can read the client's data.
drop policy if exists "Users can read own app data" on public.user_app_data;
create policy "Users can read own app data"
on public.user_app_data for select
to authenticated
using (user_id = auth.uid());

drop policy if exists "Users can insert own app data" on public.user_app_data;
create policy "Users can insert own app data"
on public.user_app_data for insert
to authenticated
with check (user_id = auth.uid());

drop policy if exists "Users can update own app data" on public.user_app_data;
create policy "Users can update own app data"
on public.user_app_data for update
to authenticated
using (user_id = auth.uid())
with check (user_id = auth.uid());

drop policy if exists "Coaches can read connected client app data" on public.user_app_data;
create policy "Coaches can read connected client app data"
on public.user_app_data for select
to authenticated
using (
  exists (
    select 1 from public.coach_clients cc
    where cc.coach_id = auth.uid()
      and cc.client_id = user_app_data.user_id
      and cc.status = 'active'
  )
);

-- An athlete can create a connection to a coach. The coach can see their own connections.
drop policy if exists "Athletes can connect themselves to a coach" on public.coach_clients;
create policy "Athletes can connect themselves to a coach"
on public.coach_clients for insert
to authenticated
with check (
  client_id = auth.uid()
  and status = 'active'
  and exists (
    select 1 from public.profiles p
    where p.id = coach_clients.coach_id and p.role = 'coach'
  )
);

drop policy if exists "Users can view their own coach links" on public.coach_clients;
create policy "Users can view their own coach links"
on public.coach_clients for select
to authenticated
using (coach_id = auth.uid() or client_id = auth.uid());

drop policy if exists "Athletes can revoke their own coach links" on public.coach_clients;
create policy "Athletes can revoke their own coach links"
on public.coach_clients for update
to authenticated
using (client_id = auth.uid())
with check (client_id = auth.uid());

grant usage on schema public to authenticated;
grant select, insert, update on public.profiles to authenticated;
grant select, insert, update on public.user_app_data to authenticated;
grant select, insert, update on public.coach_clients to authenticated;
