-- =====================================================================
--  แอพเช็คสต็อกบาร์น้ำ  —  ตั้งค่าฐานข้อมูล (Supabase โปรเจ็ค sahai-daily-pay)
--  สร้างตารางใหม่ชื่อขึ้นต้นด้วย bar_  ของแอพรายจ่ายแก้แค่ 2 จุดท้ายไฟล์ (ตัวรับสมัคร + กฎบล็อกผู้ดูแลสต็อก)
--  ใช้ของเดิมแค่ฟังก์ชัน is_owner() (อ่านอย่างเดียว) เพื่อให้เจ้าของล็อกอินด้วยอีเมลเดิมได้
--  รันซ้ำได้ (ปลอดภัย)
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- ตาราง ----------
create table if not exists public.bar_items (           -- รายการสินค้า
  id         uuid primary key default gen_random_uuid(),
  cat        text not null check (cat in ('beer','liquor')),   -- beer = เบียร์·น้ำ·โซดา, liquor = ไวน์·เหล้า·โซจู
  name       text not null,
  per        int  check (per is null or per > 0),     -- กี่ขวดต่อลัง (null = นับเป็นขวดอย่างเดียว)
  unit       text not null default 'ขวด',             -- ขวด / กป / ซอง ...
  pack       text not null default 'ลัง',             -- ลัง / แพค ...
  sort       int  not null default 0,
  active     boolean not null default true
);

create table if not exists public.bar_staff (           -- ลูกน้องบาร์ (คนละกลุ่มกับซัพพลาย)
  id           uuid primary key default gen_random_uuid(),
  name         text not null unique,
  pin_hash     text not null,
  active       boolean not null default true,
  fails        int not null default 0,
  locked_until timestamptz
);

create table if not exists public.bar_sessions (        -- การล็อกอินของลูกน้อง (อายุ 30 วัน)
  token      text primary key,
  staff_id   uuid not null references public.bar_staff(id) on delete cascade,
  expires_at timestamptz not null
);
-- คนมาแทน: ไม่มีชื่อในรายชื่อพนักงาน ใช้ชื่อที่พิมพ์เอง (guest_name)
alter table public.bar_sessions alter column staff_id drop not null;
alter table public.bar_sessions add column if not exists guest_name text;

create table if not exists public.bar_counts (          -- ยอดนับรายวัน (หน่วยเป็นขวดทั้งหมด ยกเว้น wh)
  day        date not null,
  item_id    uuid not null references public.bar_items(id) on delete cascade,
  recv       int,      -- รับเข้า (ขวด)
  wh         numeric,  -- โกดัง (ลัง)
  front      int,      -- หน้าร้าน (ขวด)
  shop_use   int,      -- ร้านใช้ (ขวด)
  pos        int,      -- ยอด POS (เจ้าของกรอกเท่านั้น)
  counted_by text,
  updated_at timestamptz not null default now(),
  primary key (day, item_id)
);

alter table public.bar_counts add column if not exists note text;   -- หมายเหตุ

create table if not exists public.bar_days (            -- ส่งยอดนับของแต่ละวัน
  day        date primary key,
  checker    text,
  done_at    timestamptz
);

create table if not exists public.bar_edits (           -- ประวัติการแก้ย้อนหลัง
  id        bigint generated always as identity primary key,
  day       date not null,
  item_id   uuid not null,
  item_name text not null,
  field     text not null,
  old_val   numeric,
  new_val   numeric,
  who       text not null,
  at        timestamptz not null default now()
);
create index if not exists bar_edits_day on public.bar_edits (day);

-- ---------- ผู้ดูแลสต็อก (สิทธิ์เจ้าของเฉพาะแอพสต็อก ไม่มีสิทธิ์ในแอพรายจ่าย) ----------
create table if not exists public.bar_owners (
  user_id    uuid primary key references auth.users(id) on delete cascade,
  name       text not null,
  created_at timestamptz not null default now()
);
create table if not exists public.bar_secrets (key text primary key, value text not null);
insert into public.bar_secrets (key, value)
values ('owner_code', upper(encode(extensions.gen_random_bytes(6), 'hex')))
on conflict (key) do nothing;
alter table public.bar_owners  enable row level security;
alter table public.bar_secrets enable row level security;
revoke all on public.bar_owners, public.bar_secrets from anon, authenticated;   -- อ่านผ่านฟังก์ชันเท่านั้น

create or replace function public.bar_is_owner() returns boolean
language sql stable security definer set search_path = public as $$
  select public.is_owner() or exists(select 1 from public.bar_owners where user_id = auth.uid())
$$;
create or replace function public.bar_only() returns boolean
language sql stable security definer set search_path = public as $$
  select exists(select 1 from public.bar_owners where user_id = auth.uid()) and not public.is_owner()
$$;
create or replace function public.bar_me() returns jsonb
language sql stable security definer set search_path = public as $$
  select case
    when public.is_owner() then jsonb_build_object('name', 'เจ้าของ', 'main', true)
    else (select jsonb_build_object('name', name, 'main', false) from public.bar_owners where user_id = auth.uid())
  end
$$;
-- รหัสสมัครผู้ดูแลสต็อก: ดูและเปลี่ยนได้เฉพาะเจ้าของร้านตัวจริง
create or replace function public.bar_owner_code(p_new boolean default false) returns text
language plpgsql volatile security definer set search_path = public, extensions as $$
begin
  if not public.is_owner() then raise exception 'not_allowed'; end if;
  if p_new then update public.bar_secrets set value = upper(encode(gen_random_bytes(6), 'hex')) where key = 'owner_code'; end if;
  return (select value from public.bar_secrets where key = 'owner_code');
end $$;
grant execute on function public.bar_is_owner(), public.bar_only(), public.bar_me(), public.bar_owner_code(boolean) to authenticated;

-- ---------- สิทธิ์ ----------
-- เจ้าของ: ทำได้ทุกอย่างผ่านล็อกอินเดิม   ลูกน้อง: ไม่มีสิทธิ์ตรงกับตาราง ต้องผ่านฟังก์ชันด้านล่างเท่านั้น
alter table public.bar_items    enable row level security;
alter table public.bar_staff    enable row level security;
alter table public.bar_sessions enable row level security;
alter table public.bar_counts   enable row level security;
alter table public.bar_days     enable row level security;
alter table public.bar_edits    enable row level security;

-- สิทธิ์ระดับตาราง: คนไม่ล็อกอินแตะตารางไม่ได้เลย ส่วนคนล็อกอินยังต้องผ่าน policy "เจ้าของเท่านั้น"
revoke all on public.bar_items, public.bar_staff, public.bar_sessions, public.bar_counts, public.bar_days, public.bar_edits from anon, authenticated;
grant select, insert, update, delete on public.bar_items, public.bar_counts, public.bar_days to authenticated;
grant select (id, name, active) on public.bar_staff to authenticated;
grant select on public.bar_edits to authenticated;

drop policy if exists bar_edits_owner on public.bar_edits;

drop policy if exists bar_items_owner  on public.bar_items;
drop policy if exists bar_staff_owner  on public.bar_staff;
drop policy if exists bar_counts_owner on public.bar_counts;
drop policy if exists bar_days_owner   on public.bar_days;
create policy bar_items_owner  on public.bar_items  for all to authenticated using (public.bar_is_owner()) with check (public.bar_is_owner());
create policy bar_staff_owner  on public.bar_staff  for select to authenticated using (public.bar_is_owner());
create policy bar_counts_owner on public.bar_counts for all to authenticated using (public.bar_is_owner()) with check (public.bar_is_owner());
create policy bar_days_owner   on public.bar_days   for all to authenticated using (public.bar_is_owner()) with check (public.bar_is_owner());
create policy bar_edits_owner  on public.bar_edits  for select to authenticated using (public.bar_is_owner());
-- bar_sessions: ไม่มี policy = ไม่มีใครอ่านตรงได้

-- วันทำงานของร้าน (ตัดวันตอนตี 6 เวลาไทย)
create or replace function public.bar_today() returns date
language sql stable set search_path = public as $$
  select ((now() at time zone 'Asia/Bangkok') - interval '6 hours')::date
$$;

-- ตรวจ token ของลูกน้อง
create or replace function public.bar_who(p_token text) returns public.bar_staff
language plpgsql stable security definer set search_path = public as $$
declare s public.bar_staff; g text;
begin
  select guest_name into g from public.bar_sessions where token = p_token and expires_at > now();
  if g is not null then s.name := g; s.active := true; return s; end if;
  select st.* into s from public.bar_sessions se join public.bar_staff st on st.id = se.staff_id
   where se.token = p_token and se.expires_at > now() and st.active;
  if not found then raise exception 'bad_token'; end if;
  return s;
end $$;
revoke all on function public.bar_who(text) from public, anon, authenticated;

-- รายชื่อลูกน้องให้เลือกตอนล็อกอิน (เฉพาะชื่อ)
create or replace function public.bar_staff_names() returns setof text
language sql stable security definer set search_path = public as $$
  select name from public.bar_staff where active order by name
$$;

-- ลูกน้องล็อกอิน: ผิด 5 ครั้งล็อก 15 นาที
create or replace function public.bar_login(p_name text, p_pin text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare s public.bar_staff; t text;
begin
  -- คืนค่า error แทนการ raise เพื่อให้ตัวนับครั้งที่ผิดถูกบันทึกจริง
  select * into s from public.bar_staff where name = p_name and active;
  if not found then return jsonb_build_object('error', 'bad_login'); end if;
  if s.locked_until is not null and s.locked_until > now() then return jsonb_build_object('error', 'locked'); end if;
  if s.pin_hash <> crypt(p_pin, s.pin_hash) then
    update public.bar_staff
       set fails = case when fails + 1 >= 5 then 0 else fails + 1 end,
           locked_until = case when fails + 1 >= 5 then now() + interval '15 minutes' else locked_until end
     where id = s.id;
    return jsonb_build_object('error', 'bad_login');
  end if;
  update public.bar_staff set fails = 0, locked_until = null where id = s.id;
  delete from public.bar_sessions where expires_at < now();
  t := encode(gen_random_bytes(24), 'hex');
  insert into public.bar_sessions (token, staff_id, expires_at) values (t, s.id, now() + interval '30 days');
  return jsonb_build_object('token', t, 'name', s.name);
end $$;

-- ข้อมูลของวันสำหรับลูกน้อง: ยอดวันนี้ + ยอดเมื่อวาน (ไม่มี POS)
create or replace function public.bar_day(p_token text, p_day date) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare s public.bar_staff := public.bar_who(p_token); pd date;
begin
  -- วันล่าสุดก่อนหน้าที่มีการนับ (ใช้เป็นยอดเมื่อวาน)
  select max(day) into pd from public.bar_counts where day < p_day and (wh is not null or front is not null);
  return jsonb_build_object(
    'prev', case when pd is null then null else jsonb_build_object('day', pd, 'counts',
       (select jsonb_object_agg(c.item_id, jsonb_build_object('recv',c.recv,'wh',c.wh,'front',c.front)) from public.bar_counts c where c.day = pd)) end,
    'today', public.bar_today(),
    'items', coalesce((select jsonb_agg(to_jsonb(i) order by i.cat, i.sort) from public.bar_items i where i.active), '[]'),
    'counts', coalesce((select jsonb_object_agg(c.item_id, jsonb_build_object('recv',c.recv,'wh',c.wh,'front',c.front,'shop_use',c.shop_use,'note',c.note))
                        from public.bar_counts c where c.day = p_day), '{}'),
    'info', (select to_jsonb(d) from public.bar_days d where d.day = p_day));
end $$;

-- ลูกน้องบันทึกยอดนับ 1 รายการ (เฉพาะวันนี้และเมื่อวาน · แตะ POS ไม่ได้)
create or replace function public.bar_save(p_token text, p_day date, p_item uuid,
  p_recv int, p_wh numeric, p_front int, p_use int) returns void
language plpgsql volatile security definer set search_path = public as $$
declare s public.bar_staff := public.bar_who(p_token);
begin
  if p_day not between public.bar_today() - 1 and public.bar_today() then raise exception 'day_closed'; end if;
  if coalesce(p_recv,0) < 0 or coalesce(p_wh,0) < 0 or coalesce(p_front,0) < 0 or coalesce(p_use,0) < 0 then raise exception 'negative'; end if;
  insert into public.bar_counts (day, item_id, recv, wh, front, shop_use, counted_by, updated_at)
  values (p_day, p_item, p_recv, p_wh, p_front, p_use, s.name, now())
  on conflict (day, item_id) do update set recv = excluded.recv, wh = excluded.wh, front = excluded.front,
    shop_use = excluded.shop_use, counted_by = excluded.counted_by, updated_at = now();
end $$;

-- ลูกน้องใส่หมายเหตุ (เฉพาะวันนี้และเมื่อวาน)
create or replace function public.bar_note(p_token text, p_day date, p_item uuid, p_note text) returns void
language plpgsql volatile security definer set search_path = public as $$
declare s public.bar_staff := public.bar_who(p_token);
begin
  if p_day not between public.bar_today() - 1 and public.bar_today() then raise exception 'day_closed'; end if;
  insert into public.bar_counts (day, item_id, note, counted_by) values (p_day, p_item, nullif(left(trim(p_note), 300), ''), s.name)
  on conflict (day, item_id) do update set note = excluded.note, updated_at = now();
end $$;
grant execute on function public.bar_note(text,date,uuid,text) to anon, authenticated;

-- ลูกน้องกดส่งยอดนับ
create or replace function public.bar_submit(p_token text, p_day date) returns void
language plpgsql volatile security definer set search_path = public as $$
declare s public.bar_staff := public.bar_who(p_token);
begin
  if p_day not between public.bar_today() - 1 and public.bar_today() then raise exception 'day_closed'; end if;
  insert into public.bar_days values (p_day, s.name, now())
  on conflict (day) do update set checker = excluded.checker, done_at = now();
end $$;

create or replace function public.bar_logout(p_token text) returns void
language sql volatile security definer set search_path = public as $$
  delete from public.bar_sessions where token = p_token
$$;

-- เจ้าของเพิ่ม/แก้ลูกน้อง + ตั้ง PIN
create or replace function public.bar_set_staff(p_id uuid, p_name text, p_pin text, p_active boolean) returns uuid
language plpgsql volatile security definer set search_path = public, extensions as $$
declare r uuid;
begin
  if not public.bar_is_owner() then raise exception 'not_allowed'; end if;
  if p_pin is not null and p_pin !~ '^\d{4}$' then raise exception 'bad_pin'; end if;
  if p_id is null then
    if p_pin is null then raise exception 'bad_pin'; end if;
    insert into public.bar_staff (name, pin_hash) values (trim(p_name), crypt(p_pin, gen_salt('bf'))) returning id into r;
  else
    update public.bar_staff set name = trim(p_name), active = coalesce(p_active, active),
      pin_hash = case when p_pin is null then pin_hash else crypt(p_pin, gen_salt('bf')) end,
      fails = 0, locked_until = null
    where id = p_id returning id into r;
    if p_active = false then delete from public.bar_sessions where staff_id = p_id; end if;
  end if;
  return r;
end $$;

grant execute on function public.bar_today()                                  to anon, authenticated;
grant execute on function public.bar_staff_names()                            to anon, authenticated;
grant execute on function public.bar_login(text,text)                         to anon, authenticated;
grant execute on function public.bar_day(text,date)                           to anon, authenticated;
grant execute on function public.bar_save(text,date,uuid,int,numeric,int,int) to anon, authenticated;
grant execute on function public.bar_submit(text,date)                        to anon, authenticated;
grant execute on function public.bar_logout(text)                             to anon, authenticated;
grant execute on function public.bar_set_staff(uuid,text,text,boolean)        to authenticated;

-- ---------- คนมาแทน: พิมพ์ชื่อเอง + รหัสร้าน 6 หลัก ----------
create table if not exists public.bar_shop (            -- มีได้แถวเดียว · ไม่มีแถว = ปิดการใช้รหัสร้าน
  id           boolean primary key default true check (id),
  pin_hash     text not null,
  fails        int not null default 0,
  locked_until timestamptz
);
alter table public.bar_shop enable row level security;
revoke all on public.bar_shop from anon, authenticated;   -- อ่านผ่านฟังก์ชันเท่านั้น

create or replace function public.bar_guest_open() returns boolean
language sql stable security definer set search_path = public as $$
  select exists(select 1 from public.bar_shop)
$$;

create or replace function public.bar_guest_login(p_name text, p_pin text) returns jsonb
language plpgsql volatile security definer set search_path = public, extensions as $$
declare sh public.bar_shop; t text; nm text := trim(regexp_replace(coalesce(p_name, ''), '\s+', ' ', 'g'));
begin
  if char_length(nm) < 2 or char_length(nm) > 30 or position('(' in nm) > 0 then return jsonb_build_object('error', 'bad_name'); end if;
  if lower(nm) = 'เจ้าของ' or exists(select 1 from public.bar_staff where active and lower(name) = lower(nm)) then
    return jsonb_build_object('error', 'name_taken'); end if;
  select * into sh from public.bar_shop for update;         -- ล็อกแถว กันยิงเดารหัสพร้อมกันหลายคำขอ
  if not found then return jsonb_build_object('error', 'bad_shop'); end if;
  if sh.locked_until is not null and sh.locked_until > now() then return jsonb_build_object('error', 'locked'); end if;
  if p_pin is null or sh.pin_hash <> crypt(p_pin, sh.pin_hash) then
    update public.bar_shop
       set fails = case when fails + 1 >= 5 then 0 else fails + 1 end,
           locked_until = case when fails + 1 >= 5 then now() + interval '15 minutes' else locked_until end
     where id;
    return jsonb_build_object('error', 'bad_shop');
  end if;
  update public.bar_shop set fails = 0, locked_until = null where id;
  delete from public.bar_sessions where expires_at < now();
  nm := nm || ' (มาแทน)';
  t := encode(gen_random_bytes(24), 'hex');
  insert into public.bar_sessions (token, staff_id, guest_name, expires_at) values (t, null, nm, now() + interval '18 hours');
  return jsonb_build_object('token', t, 'name', nm);
end $$;

-- เจ้าของตั้ง / เปลี่ยน / ปิดรหัสร้าน (p_pin = null คือปิด) · คนมาแทนที่เข้าอยู่จะถูกให้ออกทันที
create or replace function public.bar_set_shop_pin(p_pin text) returns void
language plpgsql volatile security definer set search_path = public, extensions as $$
begin
  if not public.bar_is_owner() then raise exception 'not_allowed'; end if;
  if p_pin is not null and p_pin !~ '^\d{6}$' then raise exception 'bad_shop_pin'; end if;
  delete from public.bar_sessions where guest_name is not null;
  if p_pin is null then delete from public.bar_shop where id;
  else insert into public.bar_shop (id, pin_hash) values (true, crypt(p_pin, gen_salt('bf')))
       on conflict (id) do update set pin_hash = excluded.pin_hash, fails = 0, locked_until = null;
  end if;
end $$;
revoke all on function public.bar_set_shop_pin(text) from public, anon;
grant execute on function public.bar_guest_open(), public.bar_guest_login(text,text) to anon, authenticated;
grant execute on function public.bar_set_shop_pin(text) to authenticated;

-- ---------- บันทึกประวัติการแก้ ----------
-- เก็บเมื่อ: แก้ตัวเลขของวันที่กดส่งยอดแล้ว หรือแก้ตัวเลขเดิมของวันที่ผ่านมาแล้ว (ลบ/แก้ประวัติจากแอพไม่ได้)
create or replace function public.bar_log_edit() returns trigger
language plpgsql security definer set search_path = public as $$
declare f text; o numeric; n numeric; by_who text; nm text; sent boolean; last_id bigint; last_old numeric;
begin
  sent := exists(select 1 from public.bar_days where day = new.day and done_at is not null);
  by_who := case when public.bar_is_owner() then public.bar_me() ->> 'name' else coalesce(new.counted_by, '?') end;
  select name into nm from public.bar_items where id = new.item_id;
  foreach f in array array['recv','wh','front','shop_use','pos'] loop
    n := (to_jsonb(new) ->> f)::numeric;
    o := case when tg_op = 'UPDATE' then (to_jsonb(old) ->> f)::numeric end;
    continue when o is not distinct from n;
    continue when f = 'pos' and o is null;                       -- เจ้าของใส่ POS ครั้งแรกเป็นเรื่องปกติ
    continue when not sent and not (new.day < public.bar_today() and o is not null);
    -- พิมพ์ต่อเนื่องภายใน 2 นาที รวมเป็นรายการเดียว
    last_id := null;
    select e.id, e.old_val into last_id, last_old from public.bar_edits e
     where e.day = new.day and e.item_id = new.item_id and e.field = f and e.who = by_who and e.at > now() - interval '2 minutes'
     order by e.id desc limit 1;
    if last_id is null then
      insert into public.bar_edits (day, item_id, item_name, field, old_val, new_val, who)
      values (new.day, new.item_id, coalesce(nm, '?'), f, o, n, by_who);
    elsif last_old is not distinct from n then
      delete from public.bar_edits where id = last_id;
    else
      update public.bar_edits set new_val = n, at = now() where id = last_id;
    end if;
  end loop;
  return null;
end $$;
drop trigger if exists bar_counts_log on public.bar_counts;
create trigger bar_counts_log after insert or update on public.bar_counts for each row execute function public.bar_log_edit();

-- ---------- รายการสินค้าตั้งต้น (จากใบเช็คสต็อก) ใส่ครั้งเดียวตอนตารางยังว่าง ----------
insert into public.bar_items (cat, name, per, unit, pack, sort)
select v.cat, v.name, v.per, v.unit, v.pack, v.sort from (values
 ('beer','สิงห์',12,'ขวด','ลัง',1),('beer','สิงห์ทอง',12,'ขวด','ลัง',2),('beer','ลีโอ',12,'ขวด','ลัง',3),
 ('beer','ช้าง',12,'ขวด','ลัง',4),('beer','ช้าง 25 ปี',12,'ขวด','ลัง',5),('beer','ไฮเนเก้น',12,'ขวด','ลัง',6),
 ('beer','คาราบาว.ตะวันแดง',12,'ขวด','ลัง',7),('beer','น้ำเปล่า ใหญ่',6,'ขวด','ลัง',8),('beer','น้ำเปล่า เล็ก',12,'ขวด','ลัง',9),
 ('beer','โค้ก ใหญ่',12,'ขวด','ลัง',10),('beer','โค้ก เล็ก',12,'ขวด','ลัง',11),('beer','น้ำแดง เล็ก',12,'ขวด','ลัง',12),
 ('beer','น้ำเขียว เล็ก',12,'ขวด','ลัง',13),('beer','น้ำส้ม เล็ก',12,'ขวด','ลัง',14),('beer','สไปร์ท เล็ก',12,'ขวด','ลัง',15),
 ('beer','สแปช',12,'ขวด','ลัง',16),('beer','เลม่อนโซดา',24,'กป','ลัง',17),('beer','พิงค์เลม่อนโซดา',24,'กป','ลัง',18),
 ('beer','โซดา',24,'ขวด','ลัง',19),('beer','Hoe โรเซ่ ใหญ่',6,'ขวด','ลัง',20),('beer','Hoe โรเซ่ เล็ก',24,'ขวด','ลัง',21),
 ('beer','Hoe ออริ ใหญ่',6,'ขวด','ลัง',22),('beer','Hoe ออริ เล็ก',24,'ขวด','ลัง',23),('beer','Paulaner ขาว',20,'ขวด','ลัง',24),
 ('beer','Paulaner ดำ',20,'ขวด','ลัง',25),('beer','Erdinger ขาว',20,'ขวด','ลัง',26),('beer','Erdinger ดำ',20,'ขวด','ลัง',27),
 ('beer','โค้ก Zero',null,'ขวด','ลัง',28),('beer','LM แดง',null,'ขวด','ลัง',29),('beer','LM เขียว',null,'ขวด','ลัง',30),
 ('liquor','Montes',6,'ขวด','ลัง',1),('liquor','Robert gold',6,'ขวด','ลัง',2),('liquor','Robert',6,'ขวด','ลัง',3),
 ('liquor','Grand reserva',6,'ขวด','ลัง',4),('liquor','Koonunga hill',6,'ขวด','ลัง',5),('liquor','รีเจนซี่ กลม',12,'ขวด','ลัง',6),
 ('liquor','รีเจนซี่ แบน',12,'ขวด','ลัง',7),('liquor','หงส์ทอง กลม',12,'ขวด','ลัง',8),('liquor','หงส์ทอง แบน',12,'ขวด','ลัง',9),
 ('liquor','แสงโสม กลม',12,'ขวด','ลัง',10),('liquor','แสงโสม แบน',12,'ขวด','ลัง',11),('liquor','เมอริเดียน กลม',12,'ขวด','ลัง',12),
 ('liquor','เมอริเดียน แบน',12,'แบน','ลัง',13),('liquor','285 กลม',12,'ขวด','ลัง',14),('liquor','285 สีทอง 1 ลิตร',12,'ขวด','ลัง',15),
 ('liquor','Black label',12,'ขวด','ลัง',16),('liquor','Red label',12,'ขวด','ลัง',17),('liquor','Grande',12,'ขวด','ลัง',18),
 ('liquor','โซจู สตรอเบอรี่',12,'ขวด','ลัง',19),('liquor','โซจู แอปเปิ้ล',12,'ขวด','ลัง',20),('liquor','โซจู องุ่นเขียว',12,'ขวด','ลัง',21),
 ('liquor','โซจู องุ่นม่วง',12,'ขวด','ลัง',22),('liquor','โซจู ยาคูลท์',12,'ขวด','ลัง',23),('liquor','โซจู พีช',12,'ขวด','ลัง',24),
 ('liquor','สปาย ม่วง',24,'ขวด','ลัง',25),('liquor','สปาย classic',24,'ขวด','ลัง',26),('liquor','สปาย red',24,'ขวด','ลัง',27),
 ('liquor','ผ้าเย็น ใหญ่',10,'ซอง','แพค',28),('liquor','Ballantine 10',null,'ขวด','ลัง',29),('liquor','Ballantine Finest',null,'ขวด','ลัง',30)
) as v(cat,name,per,unit,pack,sort)
where not exists (select 1 from public.bar_items);

-- =====================================================================
--  ส่วนที่ใช้ร่วมกับแอพรายจ่าย (แก้เท่าที่จำเป็น)
-- =====================================================================
-- ตัวรับสมัคร: ของเดิมทุกบรรทัด + เพิ่มเฉพาะกรณี kind = 'bar_owner' (ไม่สร้าง profiles จึงไม่มีตัวตนในแอพรายจ่าย)
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path to 'public', 'auth' as $function$
declare m jsonb := coalesce(new.raw_user_meta_data, '{}'::jsonb);
  code text := m ->> 'code'; kind text := m ->> 'kind';
  nm text := coalesce(nullif(trim(m ->> 'name'), ''), 'พนักงาน'); r text;
begin
  if kind = 'bar_owner' then
    if code is null or upper(trim(code)) is distinct from (select value from public.bar_secrets where key = 'owner_code') then raise exception 'bar_code_invalid'; end if;
    insert into public.bar_owners (user_id, name) values (new.id, left(coalesce(nullif(split_part(new.email, '@', 1), ''), 'ผู้ดูแลสต็อก'), 60));
    update auth.users set raw_user_meta_data = raw_user_meta_data - 'code' where id = new.id;
    return new;
  end if;
  if kind = 'owner' then
    if code is null or code is distinct from (select value from public.app_secrets where key = 'owner_code') then raise exception 'owner_code_invalid'; end if;
    r := 'owner';
  elsif kind = 'staff' then
    if code is null or code is distinct from (select value from public.app_secrets where key = 'invite_code') then raise exception 'invite_code_invalid'; end if;
    r := 'staff';
  else
    raise exception 'signup_not_allowed';
  end if;
  insert into public.profiles (id, name, role) values (new.id, left(nm, 60), r);
  update auth.users set raw_user_meta_data = raw_user_meta_data - 'code' where id = new.id;
  return new;
end $function$;

-- บัญชีผู้ดูแลสต็อกแตะข้อมูลแอพรายจ่ายไม่ได้เลย (คนอื่นไม่ได้รับผลกระทบ)
drop policy if exists docs_block_bar_only on public.docs;
create policy docs_block_bar_only on public.docs as restrictive for all to authenticated
  using (not public.bar_only()) with check (not public.bar_only());
