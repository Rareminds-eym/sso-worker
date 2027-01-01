-- Migration: Scope effective permissions by organization type.
-- Depends on: 20261209110938_add_permission_claims (effective_permissions).
--
-- What/Why:
--   effective_permissions(user, org) returned every role default regardless of
--   the organization. Two privilege leaks followed:
--   * Institution owners: every school/college/university admin signup also
--     holds `owner`, whose defaults include all recruitment.* keys, so school
--     admins carried recruiter permissions (verified on QA).
--   * Catalog: `admin` (and rm_admin/rm_manager) default to catalog.read/write
--     in ANY organization, and LTE's catalog admin gate checks only the
--     permission, so an admin of a customer org could edit the global catalog.
--   The grant policy (sso-worker routes/permissions.ts permissionAvailableForOrg)
--   already forbids granting these keys in such orgs; this applies the same
--   audience rules to the effective set (role defaults and grants alike):
--   * catalog.*     only in the platform organization (metadata.is_platform_org,
--                   the seeded authoritative flag);
--   * recruitment.* never in school, college or university organizations
--                   (metadata.organization_type).
--
-- Compatibility: CREATE OR REPLACE of one STABLE SQL function with the same
--   signature; get_jwt_claims picks it up unchanged. Tokens shrink on their next
--   refresh. Rollback: re-run the previous definition from
--   20261209110938_add_permission_claims.
--
-- APPROVAL-GATED: written to disk only; apply with
--   `npx supabase migration up` after explicit approval.

CREATE OR REPLACE FUNCTION "public"."effective_permissions"("p_user_id" "uuid", "p_org_id" "uuid")
 RETURNS "text"[]
 LANGUAGE "sql"
 STABLE
 SET "search_path" TO 'public'
AS $$
  with org as (
    select coalesce(o.metadata->>'is_platform_org', '') = 'true' as is_platform,
           o.metadata->>'organization_type' as organization_type
    from public.organizations o
    where o.id = p_org_id
  )
  select coalesce(array_agg(distinct effective.key order by effective.key), '{}'::text[])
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
  ) effective
  left join org on true
  where (effective.key not like 'catalog.%' or coalesce(org.is_platform, false))
    and (effective.key not like 'recruitment.%'
         or coalesce(org.organization_type, '') not in ('school', 'college', 'university'));
$$;

ALTER FUNCTION "public"."effective_permissions"("p_user_id" "uuid", "p_org_id" "uuid") OWNER TO "postgres";
