-- Migration: Add effective-permission resolution to JWT claims.
-- Plan: .kiro/plans/2026-12-09_permission-based-access_plan.md (Phase B)
-- Depends on: 20261209110305_create_permission_catalog (permissions,
--   role_permissions, membership_permission_grants tables).
--
-- What/Why:
--   effective_permissions(user, org) = role defaults (role_permissions via
--   membership_roles) UNION per-member grants (membership_permission_grants).
--   get_jwt_claims gains a `permissions` array so every app can enforce
--   requirePermission() from the verified token with no extra RPC.
--   Grants take effect on next token refresh; revoking the member sessions
--   makes revocation immediate (existing mechanism).
--
-- Compatibility: Additive. Existing claims keys are unchanged; consumers that
--   ignore `permissions` are unaffected. Access tokens minted before this
--   migration simply carry no permissions claim and deny (fail-closed).
--
-- APPROVAL-GATED: written to disk only; apply with
--   `npx supabase migration up` after explicit approval.

CREATE OR REPLACE FUNCTION "public"."effective_permissions"("p_user_id" "uuid", "p_org_id" "uuid")
 RETURNS "text"[]
 LANGUAGE "sql"
 STABLE
 SET "search_path" TO 'public'
AS $$
  select coalesce(array_agg(distinct key order by key), '{}'::text[])
  from (
    select rp.permission_key as key
    from public.memberships m
    join public.membership_roles mr on mr.membership_id = m.id
    join public.role_permissions rp on rp.role_id = mr.role_id
    where m.user_id = p_user_id and m.org_id = p_org_id

    union

    select g.permission_key as key
    from public.memberships m
    join public.membership_permission_grants g on g.membership_id = m.id
    where m.user_id = p_user_id and m.org_id = p_org_id
  ) effective;
$$;

ALTER FUNCTION "public"."effective_permissions"("p_user_id" "uuid", "p_org_id" "uuid") OWNER TO "postgres";

CREATE OR REPLACE FUNCTION "public"."get_jwt_claims"("p_user_id" "uuid", "p_org_id" "uuid") RETURNS "jsonb"
    LANGUAGE "sql" STABLE
    SET "search_path" TO 'public'
    AS $$
  select jsonb_build_object(
    'roles', coalesce(
      (select array_agg(distinct r.name order by r.name)
       from membership_roles mr
       join roles r on r.id = mr.role_id
       where mr.membership_id = m.id),
      '{}'::text[]),
    'products', coalesce(
      (select array_agg(distinct p.code order by p.code)
       from membership_products mp
       join products p on p.id = mp.product_id
       join organization_products op
         on op.product_id = mp.product_id
         and op.org_id = m.org_id
         and op.active = true
       where mp.membership_id = m.id),
      '{}'::text[]),
    'permissions', coalesce(
      (select effective_permissions(p_user_id, p_org_id)),
      '{}'::text[]),
    'membership_status', m.status
  )
  from memberships m
  where m.user_id = p_user_id
    and m.org_id = p_org_id
  limit 1;
$$;

ALTER FUNCTION "public"."get_jwt_claims"("p_user_id" "uuid", "p_org_id" "uuid") OWNER TO "postgres";
