alter table public.watch_settings
  add column if not exists party_enabled boolean not null default true,
  add column if not exists party_max_members smallint not null default 6 check (party_max_members between 2 and 32),
  add column if not exists party_ttl interval not null default interval '12 hours',
  add column if not exists parties_per_hour smallint not null default 10 check (parties_per_hour > 0);

create table if not exists public.watch_parties (
  id uuid primary key default gen_random_uuid(),
  code text not null unique,
  created_by uuid not null references auth.users (id) on delete cascade,
  host_member_id uuid,
  host_only boolean not null default false,
  media jsonb not null,
  playback jsonb,
  max_members smallint not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);

create index if not exists watch_parties_creator_idx on public.watch_parties (created_by, created_at desc);
create index if not exists watch_parties_expires_idx on public.watch_parties (expires_at);

create table if not exists public.watch_party_members (
  id uuid primary key default gen_random_uuid(),
  party_id uuid not null references public.watch_parties (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  device_id text not null check (char_length(device_id) between 1 and 128),
  display_name text not null check (char_length(display_name) between 1 and 40),
  avatar_url text check (avatar_url is null or (char_length(avatar_url) <= 512 and avatar_url ~ '^https://[^@[:space:]]+$')),
  avatar_color text check (avatar_color is null or avatar_color ~ '^#[0-9A-Fa-f]{6}$'),
  profile_index int,
  joined_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  unique (party_id, user_id, device_id)
);

create index if not exists watch_party_members_user_idx on public.watch_party_members (user_id);

alter table public.watch_parties
  drop constraint if exists watch_parties_host_fk,
  add constraint watch_parties_host_fk
    foreign key (host_member_id) references public.watch_party_members (id)
    on delete set null deferrable initially deferred;

create table if not exists public.watch_party_bans (
  party_id uuid not null references public.watch_parties (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  primary key (party_id, user_id)
);

create table if not exists public.watch_party_messages (
  id bigint generated always as identity primary key,
  party_id uuid not null references public.watch_parties (id) on delete cascade,
  member_id uuid not null references public.watch_party_members (id) on delete cascade,
  body text not null check (char_length(body) between 1 and 300),
  client_id text,
  sent_at timestamptz not null default now()
);

create index if not exists watch_party_messages_party_idx on public.watch_party_messages (party_id, id);

alter table public.watch_parties enable row level security;
alter table public.watch_party_members enable row level security;
alter table public.watch_party_bans enable row level security;
alter table public.watch_party_messages enable row level security;

create or replace function public.watch_party_now_ms()
returns bigint
language sql
stable
as $$
  select (extract(epoch from clock_timestamp()) * 1000)::bigint;
$$;

create or replace function public.watch_party_snapshot(p_party uuid, p_member uuid)
returns jsonb
language sql
stable
security definer
set search_path = public
as $$
  select jsonb_build_object(
    'party', jsonb_build_object(
      'id', p.id,
      'code', p.code,
      'host_member_id', p.host_member_id,
      'host_only', p.host_only,
      'media', p.media,
      'playback', p.playback,
      'max_members', p.max_members
    ),
    'members', coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', m.id,
        'display_name', m.display_name,
        'avatar_url', m.avatar_url,
        'avatar_color', m.avatar_color
      ) order by m.joined_at, m.id)
      from public.watch_party_members m where m.party_id = p.id
    ), '[]'::jsonb),
    'member_id', p_member,
    'server_time_ms', public.watch_party_now_ms()
  )
  from public.watch_parties p
  where p.id = p_party;
$$;

create or replace function public.watch_party_emit(p_party uuid, p_event text, p_payload jsonb)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  perform realtime.send(p_payload, p_event, 'watch-party:' || p_party::text, true);
end;
$$;

create or replace function public.watch_party_prune(p_party uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  stale record;
  successor uuid;
begin
  for stale in
    select m.id from public.watch_party_members m
    where m.party_id = p_party and m.last_seen_at < now() - interval '6 minutes'
  loop
    delete from public.watch_party_members where id = stale.id;
    select id into successor from public.watch_party_members
      where party_id = p_party order by joined_at, id limit 1;
    update public.watch_parties set host_member_id = successor
      where id = p_party and host_member_id is null;
    perform public.watch_party_emit(p_party, 'member_left', jsonb_build_object(
      'member_id', stale.id, 'reason', 'timeout',
      'host_member_id', (select host_member_id from public.watch_parties where id = p_party)
    ));
  end loop;
  if not exists (select 1 from public.watch_party_members where party_id = p_party) then
    delete from public.watch_parties where id = p_party;
  end if;
end;
$$;

create or replace function public.watch_party_member(p_party uuid, p_device text)
returns uuid
language sql
stable
security definer
set search_path = public
as $$
  select m.id from public.watch_party_members m
  join public.watch_parties p on p.id = m.party_id
  where m.party_id = p_party
    and m.user_id = (select auth.uid())
    and m.device_id = p_device
    and p.expires_at > now();
$$;

create or replace function public.watch_party_release(p_user uuid, p_device text, p_keep uuid default null)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  old record;
  successor uuid;
begin
  for old in
    select m.id, m.party_id from public.watch_party_members m
    where m.user_id = p_user and m.device_id = p_device
      and (p_keep is null or m.party_id <> p_keep)
  loop
    delete from public.watch_party_members where id = old.id;
    select id into successor from public.watch_party_members
      where party_id = old.party_id order by joined_at, id limit 1;
    if successor is null then
      delete from public.watch_parties where id = old.party_id;
    else
      update public.watch_parties set host_member_id = successor
        where id = old.party_id and host_member_id is not distinct from old.id;
      perform public.watch_party_emit(old.party_id, 'member_left', jsonb_build_object(
        'member_id', old.id, 'reason', 'left',
        'host_member_id', (select host_member_id from public.watch_parties where id = old.party_id)
      ));
    end if;
  end loop;
end;
$$;

create or replace function public.watch_party_enabled()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select party_enabled from public.watch_settings where id;
$$;

create or replace function public.watch_party_clock()
returns bigint
language sql
stable
as $$
  select public.watch_party_now_ms();
$$;

create or replace function public.watch_party_create(
  p_device_id text,
  p_display_name text,
  p_avatar_url text,
  p_avatar_color text,
  p_media jsonb,
  p_playback jsonb default null,
  p_profile_index int default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  actor uuid := auth.uid();
  limits public.watch_settings;
  candidate text;
  created public.watch_parties;
  member uuid;
begin
  if actor is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;
  select * into limits from public.watch_settings where id;
  if not limits.party_enabled then
    return jsonb_build_object('error', 'unavailable');
  end if;
  if jsonb_typeof(p_media) is distinct from 'object' or pg_column_size(p_media) > 8192
     or coalesce(p_media ->> 'meta_id', '') = '' or coalesce(p_media ->> 'meta_type', '') = '' then
    raise exception 'invalid media' using errcode = '22023';
  end if;
  if p_playback is not null and (jsonb_typeof(p_playback) <> 'object' or pg_column_size(p_playback) > 2048) then
    raise exception 'invalid playback' using errcode = '22023';
  end if;
  if (
    select count(*) from public.watch_parties
    where created_by = actor and created_at > now() - interval '1 hour'
  ) >= limits.parties_per_hour then
    return jsonb_build_object('error', 'rate_limited');
  end if;

  perform public.watch_party_release(actor, p_device_id);

  for attempt in 1..32 loop
    candidate := public.watch_room_code();
    begin
      insert into public.watch_parties (code, created_by, media, playback, max_members, expires_at)
      values (candidate, actor, p_media, p_playback, limits.party_max_members, now() + limits.party_ttl)
      returning * into created;
      exit;
    exception when unique_violation then
      created := null;
    end;
  end loop;
  if created.id is null then
    raise exception 'could not allocate a party code' using errcode = '53400';
  end if;

  insert into public.watch_party_members (party_id, user_id, device_id, display_name, avatar_url, avatar_color, profile_index)
  values (
    created.id, actor, p_device_id,
    coalesce(nullif(left(btrim(coalesce(p_display_name, '')), 40), ''), 'Guest'),
    p_avatar_url, p_avatar_color, p_profile_index
  )
  returning id into member;

  update public.watch_parties set host_member_id = member where id = created.id;
  return public.watch_party_snapshot(created.id, member);
end;
$$;

create or replace function public.watch_party_join(
  p_code text,
  p_device_id text,
  p_display_name text,
  p_avatar_url text,
  p_avatar_color text,
  p_profile_index int default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  actor uuid := auth.uid();
  target public.watch_parties;
  member uuid;
begin
  if actor is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;
  if not public.watch_party_enabled() then
    return jsonb_build_object('error', 'unavailable');
  end if;

  select * into target from public.watch_parties
  where code = upper(btrim(p_code)) and expires_at > now()
  for update;
  if not found then
    return jsonb_build_object('error', 'party_not_found');
  end if;
  if exists (select 1 from public.watch_party_bans b where b.party_id = target.id and b.user_id = actor) then
    return jsonb_build_object('error', 'removed');
  end if;

  perform public.watch_party_prune(target.id);
  select * into target from public.watch_parties where id = target.id;
  if not found then
    return jsonb_build_object('error', 'party_not_found');
  end if;

  select id into member from public.watch_party_members
  where party_id = target.id and user_id = actor and device_id = p_device_id;

  if member is not null then
    update public.watch_party_members set
      display_name = coalesce(nullif(left(btrim(coalesce(p_display_name, '')), 40), ''), display_name),
      avatar_url = p_avatar_url,
      avatar_color = p_avatar_color,
      last_seen_at = now()
    where id = member;
    return public.watch_party_snapshot(target.id, member);
  end if;

  if (select count(*) from public.watch_party_members where party_id = target.id) >= target.max_members then
    return jsonb_build_object('error', 'party_full');
  end if;

  perform public.watch_party_release(actor, p_device_id, target.id);

  insert into public.watch_party_members (party_id, user_id, device_id, display_name, avatar_url, avatar_color, profile_index)
  values (
    target.id, actor, p_device_id,
    coalesce(nullif(left(btrim(coalesce(p_display_name, '')), 40), ''), 'Guest'),
    p_avatar_url, p_avatar_color, p_profile_index
  )
  returning id into member;

  perform public.watch_party_emit(target.id, 'member_joined', jsonb_build_object('member_id', member));
  return public.watch_party_snapshot(target.id, member);
end;
$$;

create or replace function public.watch_party_preview(p_code text)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  target public.watch_parties;
  host record;
begin
  if auth.uid() is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;
  select * into target from public.watch_parties
  where code = upper(btrim(p_code)) and expires_at > now();
  if not found then
    return jsonb_build_object('error', 'party_not_found');
  end if;
  select m.id, m.display_name, m.avatar_url, m.avatar_color into host
    from public.watch_party_members m where m.id = target.host_member_id;
  return jsonb_build_object(
    'media', target.media,
    'host', case when host.id is null then null else jsonb_build_object(
      'id', host.id, 'display_name', host.display_name,
      'avatar_url', host.avatar_url, 'avatar_color', host.avatar_color) end,
    'members', (select count(*) from public.watch_party_members where party_id = target.id),
    'max_members', target.max_members
  );
end;
$$;

create or replace function public.watch_party_heartbeat(p_party_id uuid, p_device_id text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  member uuid := public.watch_party_member(p_party_id, p_device_id);
begin
  if auth.uid() is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;
  if not exists (select 1 from public.watch_parties where id = p_party_id and expires_at > now()) then
    return jsonb_build_object('error', 'party_ended');
  end if;
  if member is null then
    return jsonb_build_object('error', 'not_member');
  end if;
  update public.watch_party_members set last_seen_at = now() where id = member;
  perform public.watch_party_prune(p_party_id);
  return coalesce(public.watch_party_snapshot(p_party_id, member), jsonb_build_object('error', 'party_ended'));
end;
$$;

create or replace function public.watch_party_update(
  p_party_id uuid,
  p_device_id text,
  p_media jsonb default null,
  p_playback jsonb default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  member uuid := public.watch_party_member(p_party_id, p_device_id);
  target public.watch_parties;
  new_playback jsonb;
begin
  if auth.uid() is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;
  select * into target from public.watch_parties where id = p_party_id and expires_at > now() for update;
  if not found then
    return jsonb_build_object('error', 'party_ended');
  end if;
  if member is null then
    return jsonb_build_object('error', 'not_member');
  end if;
  if p_playback is not null and (jsonb_typeof(p_playback) <> 'object' or pg_column_size(p_playback) > 2048) then
    raise exception 'invalid playback' using errcode = '22023';
  end if;

  if p_media is not null and member is not distinct from target.host_member_id then
    if jsonb_typeof(p_media) <> 'object' or pg_column_size(p_media) > 8192 then
      raise exception 'invalid media' using errcode = '22023';
    end if;
    update public.watch_parties set media = p_media where id = p_party_id;
    new_playback := coalesce(p_playback, target.playback);
    if p_playback is not null then
      update public.watch_parties set playback = p_playback where id = p_party_id;
    end if;
    perform public.watch_party_emit(p_party_id, 'media',
      jsonb_build_object('media', p_media, 'playback', new_playback));
  elsif p_playback is not null and (not target.host_only or member is not distinct from target.host_member_id) then
    if coalesce((target.playback ->> 'seq')::bigint, -1) <= coalesce((p_playback ->> 'seq')::bigint, 0) then
      update public.watch_parties set playback = p_playback where id = p_party_id;
    end if;
  end if;

  update public.watch_party_members set last_seen_at = now() where id = member;
  return public.watch_party_snapshot(p_party_id, member);
end;
$$;

create or replace function public.watch_party_leave(p_party_id uuid, p_device_id text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  actor uuid := auth.uid();
begin
  if actor is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;
  perform public.watch_party_release(actor, p_device_id);
  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.watch_party_end(p_party_id uuid, p_device_id text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  member uuid := public.watch_party_member(p_party_id, p_device_id);
begin
  if auth.uid() is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;
  if member is null or not exists (
    select 1 from public.watch_parties where id = p_party_id and host_member_id = member
  ) then
    return jsonb_build_object('error', 'not_member');
  end if;
  perform public.watch_party_emit(p_party_id, 'ended', jsonb_build_object('reason', 'ended'));
  delete from public.watch_parties where id = p_party_id;
  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.watch_party_set_host_only(p_party_id uuid, p_device_id text, p_host_only boolean)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  member uuid := public.watch_party_member(p_party_id, p_device_id);
begin
  if auth.uid() is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;
  if member is null then
    return jsonb_build_object('error', 'not_member');
  end if;
  update public.watch_parties set host_only = p_host_only
    where id = p_party_id and host_member_id = member;
  if not found then
    return jsonb_build_object('error', 'not_member');
  end if;
  perform public.watch_party_emit(p_party_id, 'control', jsonb_build_object('host_only', p_host_only));
  return public.watch_party_snapshot(p_party_id, member);
end;
$$;

create or replace function public.watch_party_remove_member(p_party_id uuid, p_device_id text, p_member_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  member uuid := public.watch_party_member(p_party_id, p_device_id);
  banned uuid;
begin
  if auth.uid() is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;
  if member is null or p_member_id = member or not exists (
    select 1 from public.watch_parties where id = p_party_id and host_member_id = member
  ) then
    return jsonb_build_object('error', 'not_member');
  end if;
  select user_id into banned from public.watch_party_members
    where id = p_member_id and party_id = p_party_id;
  if banned is not null then
    insert into public.watch_party_bans (party_id, user_id) values (p_party_id, banned)
      on conflict do nothing;
    delete from public.watch_party_members where id = p_member_id;
    perform public.watch_party_emit(p_party_id, 'member_left', jsonb_build_object(
      'member_id', p_member_id, 'reason', 'removed', 'host_member_id', member));
  end if;
  return public.watch_party_snapshot(p_party_id, member);
end;
$$;

create or replace function public.watch_party_send_message(
  p_party_id uuid,
  p_device_id text,
  p_body text,
  p_client_id text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  member uuid := public.watch_party_member(p_party_id, p_device_id);
  who public.watch_party_members;
  saved public.watch_party_messages;
  payload jsonb;
begin
  if auth.uid() is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;
  if member is null then
    return jsonb_build_object('error', 'not_member');
  end if;
  p_body := left(btrim(coalesce(p_body, '')), 300);
  if p_body = '' then
    return jsonb_build_object('error', 'empty');
  end if;
  if exists (
    select 1 from public.watch_party_messages
    where member_id = member and sent_at > now() - interval '300 milliseconds'
  ) then
    return jsonb_build_object('error', 'rate_limited');
  end if;
  select * into who from public.watch_party_members where id = member;
  insert into public.watch_party_messages (party_id, member_id, body, client_id)
  values (p_party_id, member, p_body, left(p_client_id, 64))
  returning * into saved;
  payload := jsonb_build_object(
    'id', saved.id, 'member_id', member, 'name', who.display_name,
    'avatar_url', who.avatar_url, 'avatar_color', who.avatar_color,
    'body', saved.body, 'client_id', saved.client_id,
    'sent_at', (extract(epoch from saved.sent_at) * 1000)::bigint
  );
  perform public.watch_party_emit(p_party_id, 'chat', payload);
  return jsonb_build_object('message', payload || jsonb_build_object('mine', true));
end;
$$;

create or replace function public.watch_party_list_messages(p_party_id uuid, p_device_id text, p_after bigint default null)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  member uuid := public.watch_party_member(p_party_id, p_device_id);
begin
  if auth.uid() is null then
    raise exception 'authentication required' using errcode = '42501';
  end if;
  if member is null then
    return jsonb_build_object('error', 'not_member');
  end if;
  return jsonb_build_object('messages', coalesce((
    select jsonb_agg(row order by row_id) from (
      select m.id as row_id, jsonb_build_object(
        'id', m.id, 'member_id', m.member_id, 'name', w.display_name,
        'avatar_url', w.avatar_url, 'avatar_color', w.avatar_color,
        'body', m.body, 'client_id', m.client_id,
        'sent_at', (extract(epoch from m.sent_at) * 1000)::bigint,
        'mine', m.member_id = member
      ) as row
      from public.watch_party_messages m
      join public.watch_party_members w on w.id = m.member_id
      where m.party_id = p_party_id and (p_after is null or m.id > p_after)
      order by m.id desc limit 50
    ) recent
  ), '[]'::jsonb));
end;
$$;

create or replace function public.is_watch_party_member(p_topic text)
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.watch_party_members m
    join public.watch_parties p on p.id = m.party_id
    where m.user_id = (select auth.uid())
      and p.id::text = substr(p_topic, 13)
      and p.expires_at > now()
  );
$$;

create policy "watch party members receive"
  on realtime.messages for select to authenticated
  using (realtime.topic() like 'watch-party:%' and public.is_watch_party_member(realtime.topic()));

create policy "watch party members send"
  on realtime.messages for insert to authenticated
  with check (realtime.topic() like 'watch-party:%' and public.is_watch_party_member(realtime.topic()));

revoke all on function public.watch_party_snapshot(uuid, uuid) from public, anon, authenticated;
revoke all on function public.watch_party_emit(uuid, text, jsonb) from public, anon, authenticated;
revoke all on function public.watch_party_prune(uuid) from public, anon, authenticated;
revoke all on function public.watch_party_member(uuid, text) from public, anon, authenticated;
revoke all on function public.watch_party_release(uuid, text, uuid) from public, anon, authenticated;
revoke all on function public.watch_party_now_ms() from public, anon;
revoke all on function public.watch_party_enabled() from public, anon;
revoke all on function public.watch_party_clock() from public, anon;
revoke all on function public.watch_party_create(text, text, text, text, jsonb, jsonb, int) from public, anon;
revoke all on function public.watch_party_join(text, text, text, text, text, int) from public, anon;
revoke all on function public.watch_party_preview(text) from public, anon;
revoke all on function public.watch_party_heartbeat(uuid, text) from public, anon;
revoke all on function public.watch_party_update(uuid, text, jsonb, jsonb) from public, anon;
revoke all on function public.watch_party_leave(uuid, text) from public, anon;
revoke all on function public.watch_party_end(uuid, text) from public, anon;
revoke all on function public.watch_party_set_host_only(uuid, text, boolean) from public, anon;
revoke all on function public.watch_party_remove_member(uuid, text, uuid) from public, anon;
revoke all on function public.watch_party_send_message(uuid, text, text, text) from public, anon;
revoke all on function public.watch_party_list_messages(uuid, text, bigint) from public, anon;
revoke all on function public.is_watch_party_member(text) from public, anon;

grant execute on function public.watch_party_now_ms() to authenticated;
grant execute on function public.watch_party_enabled() to authenticated;
grant execute on function public.watch_party_clock() to authenticated;
grant execute on function public.watch_party_create(text, text, text, text, jsonb, jsonb, int) to authenticated;
grant execute on function public.watch_party_join(text, text, text, text, text, int) to authenticated;
grant execute on function public.watch_party_preview(text) to authenticated;
grant execute on function public.watch_party_heartbeat(uuid, text) to authenticated;
grant execute on function public.watch_party_update(uuid, text, jsonb, jsonb) to authenticated;
grant execute on function public.watch_party_leave(uuid, text) to authenticated;
grant execute on function public.watch_party_end(uuid, text) to authenticated;
grant execute on function public.watch_party_set_host_only(uuid, text, boolean) to authenticated;
grant execute on function public.watch_party_remove_member(uuid, text, uuid) to authenticated;
grant execute on function public.watch_party_send_message(uuid, text, text, text) to authenticated;
grant execute on function public.watch_party_list_messages(uuid, text, bigint) to authenticated;
grant execute on function public.is_watch_party_member(text) to authenticated;
