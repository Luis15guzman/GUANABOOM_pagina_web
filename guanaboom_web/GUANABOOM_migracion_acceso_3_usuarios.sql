-- GUANABOOM: habilitar exactamente 3 cuentas (admin, empleado1, empleado3)
-- Ejecutar DESPUES de crear las 3 cuentas en Supabase Authentication > Users.
-- No crea tablas de pedidos ni repite la migracion de pedidos web.
-- No elimina ni modifica ventas, productos, pagos, gastos o pedidos existentes.

begin;

-- 1) Registro privado de cuentas autorizadas.
create table if not exists public.guanaboom_staff_users (
  user_id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique,
  enabled boolean not null default true,
  created_at timestamptz not null default now(),
  constraint guanaboom_username_format check (username ~ '^[a-z0-9_]{3,30}$')
);

alter table public.guanaboom_staff_users enable row level security;
revoke all on public.guanaboom_staff_users from anon, public, authenticated;
grant select on public.guanaboom_staff_users to authenticated;

drop policy if exists "Staff can read own account" on public.guanaboom_staff_users;
create policy "Staff can read own account"
on public.guanaboom_staff_users for select to authenticated
using (user_id = auth.uid() and enabled = true);

-- 2) Funcion central de autorizacion. SECURITY DEFINER evita recursividad RLS.
create or replace function public.is_guanaboom_staff()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
set row_security = off
as $$
  select exists (
    select 1 from public.guanaboom_staff_users s
    where s.user_id = auth.uid() and s.enabled = true
  );
$$;
revoke all on function public.is_guanaboom_staff() from public, anon;
grant execute on function public.is_guanaboom_staff() to authenticated;

-- 3) Vincular las tres cuentas existentes por correo, sin almacenar contrasenas.
do $$
begin
  if (select count(*) from auth.users where lower(email) in (
    'cadeteluis8@hotmail.com',
    'celemarcortes@gmail.com',
    'guanaboom1@gmail.com'
  )) <> 3 then
    raise exception 'No se encontraron exactamente las tres cuentas Auth esperadas. Verifica Authentication > Users y vuelve a ejecutar.';
  end if;
end;
$$;

delete from public.guanaboom_staff_users
where user_id not in (
  select id from auth.users where lower(email) in (
    'cadeteluis8@hotmail.com', 'celemarcortes@gmail.com', 'guanaboom1@gmail.com'
  )
);

insert into public.guanaboom_staff_users(user_id, username, enabled)
select id,
       case lower(email)
         when 'cadeteluis8@hotmail.com' then 'admin'
         when 'celemarcortes@gmail.com' then 'empleado1'
         when 'guanaboom1@gmail.com' then 'empleado3'
       end,
       true
from auth.users
where lower(email) in (
  'cadeteluis8@hotmail.com',
  'celemarcortes@gmail.com',
  'guanaboom1@gmail.com'
)
on conflict (user_id) do update
set username = excluded.username, enabled = true;

-- 4) Reemplazar las politicas que estaban limitadas al UID del administrador.
-- Productos: el personal puede administrar; el catalogo publico conserva lectura de activos.
drop policy if exists "Admin manages products" on public.products;
create policy "Admin manages products" on public.products
for all to authenticated
using (public.is_guanaboom_staff())
with check (public.is_guanaboom_staff());

-- Ventas, detalles y pagos: mismas operaciones para las tres cuentas.
drop policy if exists "Admin manages sales" on public.sales;
create policy "Admin manages sales" on public.sales
for all to authenticated
using (public.is_guanaboom_staff())
with check (public.is_guanaboom_staff());

drop policy if exists "Admin manages sale items" on public.sale_items;
create policy "Admin manages sale items" on public.sale_items
for all to authenticated
using (public.is_guanaboom_staff())
with check (public.is_guanaboom_staff());

drop policy if exists "Admin manages payments" on public.payments;
create policy "Admin manages payments" on public.payments
for all to authenticated
using (public.is_guanaboom_staff())
with check (public.is_guanaboom_staff());

-- Gastos e historial de movimientos.
drop policy if exists "Admin manages expenses" on public.expenses;
create policy "Admin manages expenses" on public.expenses
for all to authenticated
using (public.is_guanaboom_staff())
with check (public.is_guanaboom_staff());

drop policy if exists "Admin views inventory movements" on public.inventory_movements;
create policy "Admin views inventory movements" on public.inventory_movements
for select to authenticated
using (public.is_guanaboom_staff());

-- Pedidos web: lectura administrativa; creacion publica sigue limitada a la RPC existente.
drop policy if exists "Admin reads customer orders" on public.customer_orders;
create policy "Admin reads customer orders" on public.customer_orders
for select to authenticated
using (public.is_guanaboom_staff());

drop policy if exists "Admin reads customer order items" on public.customer_order_items;
create policy "Admin reads customer order items" on public.customer_order_items
for select to authenticated
using (
  exists (
    select 1 from public.customer_orders o
    where o.id = customer_order_items.order_id
      and public.is_guanaboom_staff()
  )
);

-- 5) Actualizar RPC administrativas para permitir las tres cuentas autorizadas.
create or replace function public.admin_adjust_stock(
  p_product_id bigint,
  p_delta integer,
  p_note text default null
)
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  v_before integer;
  v_after integer;
  v_type text;
begin
  if not public.is_guanaboom_staff() then
    raise exception 'No autorizado para modificar el inventario.';
  end if;
  if p_delta is null or p_delta = 0 then
    raise exception 'La cantidad del ajuste no puede ser cero.';
  end if;
  select stock_quantity into v_before from public.products where id = p_product_id for update;
  if not found then raise exception 'Producto no encontrado.'; end if;
  v_after := v_before + p_delta;
  if v_after < 0 then raise exception 'El ajuste dejaria el inventario en negativo.'; end if;
  update public.products set stock_quantity = v_after where id = p_product_id;
  v_type := case when p_delta > 0 then 'adjustment_in' else 'adjustment_out' end;
  insert into public.inventory_movements(product_id, movement_type, quantity, stock_after, note, created_by)
  values (p_product_id, v_type, abs(p_delta), v_after,
          coalesce(nullif(trim(p_note), ''), 'Ajuste manual'), auth.uid());
  return v_after;
end;
$$;
revoke all on function public.admin_adjust_stock(bigint, integer, text) from public;
grant execute on function public.admin_adjust_stock(bigint, integer, text) to authenticated;

create or replace function public.admin_register_sale(
  p_product_id bigint,
  p_quantity integer,
  p_method text,
  p_sale_number text
)
returns table(sale_id bigint, total numeric)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_product public.products%rowtype;
  v_total numeric(12,2);
  v_sale_id bigint;
begin
  if not public.is_guanaboom_staff() then
    raise exception 'No autorizado para registrar ventas.';
  end if;
  if p_quantity is null or p_quantity < 1 or p_quantity > 1000 then
    raise exception 'La cantidad debe estar entre 1 y 1000.';
  end if;
  select * into v_product from public.products
  where id = p_product_id and active = true for update;
  if not found then raise exception 'El producto no existe o esta inactivo.'; end if;
  if v_product.stock_quantity < p_quantity then
    raise exception 'Stock insuficiente. Existencias actuales: %', v_product.stock_quantity;
  end if;
  v_total := v_product.price * p_quantity;
  insert into public.sales(sale_number, source, status, total, notes)
  values (coalesce(nullif(trim(p_sale_number), ''), 'GB-' || extract(epoch from now())::bigint),
          'admin', 'paid', v_total, 'Venta registrada desde administracion')
  returning id into v_sale_id;
  insert into public.sale_items(sale_id, product_id, quantity, unit_price)
  values (v_sale_id, p_product_id, p_quantity, v_product.price);
  insert into public.payments(sale_id, method, amount) values (v_sale_id, p_method, v_total);
  return query select v_sale_id, v_total;
end;
$$;
revoke all on function public.admin_register_sale(bigint, integer, text, text) from public;
grant execute on function public.admin_register_sale(bigint, integer, text, text) to authenticated;

create or replace function public.admin_confirm_customer_order(
  p_order_id bigint,
  p_method text
)
returns table(sale_id bigint, sale_number text, total numeric)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_order public.customer_orders%rowtype;
  v_sale_id bigint;
  v_item record;
begin
  if not public.is_guanaboom_staff() then
    raise exception 'No autorizado para confirmar pedidos.';
  end if;
  if p_method not in ('Efectivo','Nequi','Daviplata','Transferencia bancaria','Transferencia') then
    raise exception 'Metodo de pago no valido.';
  end if;
  select * into v_order from public.customer_orders where id = p_order_id for update;
  if not found then raise exception 'Pedido no encontrado.'; end if;
  if v_order.status <> 'pending' then raise exception 'Este pedido ya fue procesado.'; end if;
  insert into public.sales(sale_number, source, status, total, notes)
  values (v_order.order_number, 'web', 'paid', v_order.total,
          'Pedido web ' || v_order.order_number || ' - ' || v_order.customer_name)
  returning id into v_sale_id;
  for v_item in
    select product_id, quantity, unit_price from public.customer_order_items
    where order_id = v_order.id order by id
  loop
    insert into public.sale_items(sale_id, product_id, quantity, unit_price)
    values (v_sale_id, v_item.product_id, v_item.quantity, v_item.unit_price);
  end loop;
  insert into public.payments(sale_id, method, amount) values (v_sale_id, p_method, v_order.total);
  update public.customer_orders
  set status = 'confirmed', sale_id = v_sale_id, confirmed_at = now(), confirmed_by = auth.uid()
  where id = v_order.id;
  return query select v_sale_id, v_order.order_number, v_order.total;
end;
$$;
revoke all on function public.admin_confirm_customer_order(bigint, text) from public;
grant execute on function public.admin_confirm_customer_order(bigint, text) to authenticated;

create or replace function public.admin_reject_customer_order(p_order_id bigint)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_guanaboom_staff() then
    raise exception 'No autorizado para rechazar pedidos.';
  end if;
  update public.customer_orders set status = 'rejected'
  where id = p_order_id and status = 'pending';
  if not found then raise exception 'El pedido no existe o ya fue procesado.'; end if;
end;
$$;
revoke all on function public.admin_reject_customer_order(bigint) from public;
grant execute on function public.admin_reject_customer_order(bigint) to authenticated;

commit;

-- Verificacion posterior: debe devolver exactamente 3 filas.
select username, user_id, enabled
from public.guanaboom_staff_users
order by username;
