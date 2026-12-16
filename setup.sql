-- Séjour Nouvel An 2026-2027 : base des idées, des « J'aime », des photos et des infos de l'équipe.
-- À coller une seule fois dans Supabase > SQL Editor, puis « Run ».
-- Tout le monde peut lire et ajouter ; chacun ne peut modifier ou supprimer que ce qu'il a lui-même posé
-- (reconnu par une clé gardée dans son navigateur). Les post-it se déplacent librement.

create extension if not exists pgcrypto with schema extensions;

-- ---------------------------------------------------------------- tables
create table if not exists public.ideas (
  id uuid primary key default gen_random_uuid(),
  text text not null check (char_length(text) between 1 and 200),
  sig text not null default '' check (char_length(sig) <= 30),
  d text not null default 'none' check (char_length(d) <= 6),
  x integer check (x between 0 and 6000),
  y integer check (y between 0 and 6000),
  c smallint not null default 0 check (c between 0 and 4),
  by_hash text not null default '' check (char_length(by_hash) <= 64),
  ts bigint not null default (extract(epoch from now()) * 1000)::bigint
);

create table if not exists public.votes (
  target text not null check (char_length(target) between 1 and 80),
  voter_hash text not null check (char_length(voter_hash) = 64),
  ts bigint not null default (extract(epoch from now()) * 1000)::bigint,
  primary key (target, voter_hash)
);

create table if not exists public.photos (
  id uuid primary key default gen_random_uuid(),
  path text not null unique check (path ~ '^[A-Za-z0-9_-]{8,80}\.jpg$'),
  sig text not null default '' check (char_length(sig) <= 30),
  day text not null default '' check (char_length(day) <= 4),
  by_hash text not null default '' check (char_length(by_hash) <= 64),
  ts bigint not null default (extract(epoch from now()) * 1000)::bigint
);

create table if not exists public.notes (
  id uuid primary key default gen_random_uuid(),
  title text not null default '' check (char_length(title) <= 80),
  text text not null default '' check (char_length(text) <= 1500),
  sig text not null default '' check (char_length(sig) <= 30),
  by_hash text not null default '' check (char_length(by_hash) <= 64),
  ts bigint not null default (extract(epoch from now()) * 1000)::bigint
);

-- ---------------------------------------------------------------- droits
alter table public.ideas enable row level security;
alter table public.votes enable row level security;
alter table public.photos enable row level security;
alter table public.notes enable row level security;

grant usage on schema public to anon, authenticated;
revoke all on public.ideas, public.votes, public.photos, public.notes from anon, authenticated;
grant select on public.ideas, public.votes, public.photos, public.notes to anon, authenticated;
grant insert (text, sig, d, x, y, c, by_hash) on public.ideas to anon, authenticated;
grant update (x, y, d) on public.ideas to anon, authenticated;
grant insert (path, sig, day, by_hash) on public.photos to anon, authenticated;
grant insert (title, text, sig, by_hash) on public.notes to anon, authenticated;

drop policy if exists "lecture" on public.ideas;
drop policy if exists "lecture" on public.votes;
drop policy if exists "lecture" on public.photos;
drop policy if exists "lecture" on public.notes;
drop policy if exists "ajout" on public.ideas;
drop policy if exists "ajout" on public.photos;
drop policy if exists "ajout" on public.notes;
drop policy if exists "deplacer" on public.ideas;

create policy "lecture" on public.ideas for select to anon, authenticated using (true);
create policy "lecture" on public.votes for select to anon, authenticated using (true);
create policy "lecture" on public.photos for select to anon, authenticated using (true);
create policy "lecture" on public.notes for select to anon, authenticated using (true);
create policy "ajout" on public.ideas for insert to anon, authenticated with check (true);
create policy "ajout" on public.photos for insert to anon, authenticated with check (true);
create policy "ajout" on public.notes for insert to anon, authenticated with check (true);
create policy "deplacer" on public.ideas for update to anon, authenticated using (true) with check (true);

-- ---------------------------------------------------------------- actions réservées à l'auteur
create or replace function public.key_hash(p_key text) returns text
language sql immutable set search_path = '' as $$
  select encode(extensions.digest(coalesce(p_key, ''), 'sha256'), 'hex')
$$;

create or replace function public.toggle_vote(p_target text, p_key text) returns boolean
language plpgsql security definer set search_path = '' as $$
declare h text := public.key_hash(p_key);
begin
  if char_length(coalesce(p_key, '')) < 16 or char_length(coalesce(p_target, '')) not between 1 and 80 then
    raise exception 'requête invalide';
  end if;
  delete from public.votes where target = p_target and voter_hash = h;
  if found then return false; end if;
  insert into public.votes (target, voter_hash) values (p_target, h);
  return true;
end $$;

create or replace function public.edit_idea(p_id uuid, p_key text, p_text text, p_c integer) returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  update public.ideas set text = left(p_text, 200), c = greatest(0, least(4, p_c))
  where id = p_id and by_hash <> '' and by_hash = public.key_hash(p_key);
  return found;
end $$;

create or replace function public.edit_note(p_id uuid, p_key text, p_title text, p_text text) returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  update public.notes set title = left(p_title, 80), text = left(p_text, 1500)
  where id = p_id and by_hash <> '' and by_hash = public.key_hash(p_key);
  return found;
end $$;

create or replace function public.delete_item(p_kind text, p_id uuid, p_key text) returns boolean
language plpgsql security definer set search_path = '' as $$
declare h text := public.key_hash(p_key);
begin
  if p_kind = 'idea' then
    delete from public.ideas where id = p_id and by_hash <> '' and by_hash = h;
    if found then delete from public.votes where target = 'i.' || p_id::text; return true; end if;
  elsif p_kind = 'photo' then
    delete from public.photos where id = p_id and by_hash <> '' and by_hash = h;
    return found;
  elsif p_kind = 'note' then
    delete from public.notes where id = p_id and by_hash <> '' and by_hash = h;
    return found;
  end if;
  return false;
end $$;

revoke all on function public.toggle_vote(text, text), public.edit_idea(uuid, text, text, integer),
  public.edit_note(uuid, text, text, text), public.delete_item(text, uuid, text) from public;
grant execute on function public.toggle_vote(text, text), public.edit_idea(uuid, text, text, integer),
  public.edit_note(uuid, text, text, text), public.delete_item(text, uuid, text) to anon, authenticated;

-- ---------------------------------------------------------------- photos : stockage
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('photos', 'photos', true, 10485760, array['image/jpeg'])
on conflict (id) do update set public = true, file_size_limit = excluded.file_size_limit, allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "photos : ajout pour tous" on storage.objects;
create policy "photos : ajout pour tous" on storage.objects for insert to anon, authenticated
  with check (bucket_id = 'photos' and name ~ '^[A-Za-z0-9_-]{8,80}\.jpg$');

-- ---------------------------------------------------------------- mises à jour en direct
do $$
begin
  alter publication supabase_realtime add table public.ideas, public.votes, public.photos, public.notes;
exception when others then null;
end $$;

-- ---------------------------------------------------------------- premières idées (seulement si la table est vide)
insert into public.ideas (text, sig, d, c)
select v.text, 'Planning', v.d, 0
from (values
  ('Barryland à Martigny : le parc des chiens Saint-Bernard, 1h30 de route', 'none'),
  ('Papiliorama à Kerzers : jungle tropicale au chaud en plein hiver, 1h45 de route', 'none'),
  ('Radio Nouvel An : micro-trottoir et interviews des participants, à écouter le soir', 'none'),
  ('Chorale du séjour : une chanson apprise ensemble pour le soir du 31', '31'),
  ('Percussions : tambours, maracas, œufs sonores, chacun à son rythme', 'none'),
  ('Gym douce et danse assise', 'none'),
  ('Chasse au trésor des Rois mages dans la maison', 'none'),
  ('Atelier de danse inclusive avec Dansehabile, à demander', 'none'),
  ('Soirée cabaret : scène ouverte, magie, chansons', 'none'),
  ('Soirée fondue ou crêpes (penser aux mixés)', 'none'),
  ('Bingo musical : un blind test sur des cartons de loto', 'none'),
  ('Défilé de mode du réveillon', '31'),
  ('Sets de table plastifiés avec la photo de chacun', '31')
) as v(text, d)
where not exists (select 1 from public.ideas);

select 'Base prête' as resultat;
