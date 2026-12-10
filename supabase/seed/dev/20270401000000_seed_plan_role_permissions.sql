-- Seed: per-plan subscription operation roles (plan_role_permissions).
--
-- credit-execution reads allowed roles for subscription.* operations from
-- plan_role_permissions. This copies each published revision's
-- canonical_plan.configuration.subscription_execution.operationRoles into
-- rows: one per (plan, revision, subscription.<operation>, role).
--
-- Ordering: runs after
--   20261209090000_seed_permission_catalog.sql       (permissions keys + roles mappings)
--   20270326000000_seed_subscription_catalog.sql      (published revisions)
--   20270330000001_seed_repair_enterprise_revision_ids.sql
-- so every key and published revision it reads already exists. Revisions
-- published later through the worker write their own rows (publication.ts).
--
-- Data only and idempotent (ON CONFLICT DO NOTHING): safe to re-run, and to
-- apply to an existing database with
--   npx supabase db query --remote=<ref> -f supabase/seed/<env>/20270401000000_seed_plan_role_permissions.sql
-- Never deletes or changes existing rows. Requires explicit approval per target
-- (see supabase/README.md).

-- Explicit operations.
INSERT INTO public.plan_role_permissions (plan_id, revision_id, permission_key, role_id)
SELECT e.plan_id,
       e.revision_id,
       'subscription.' || op.key,
       r.id
FROM public.subscription_plan_publication_events e
JOIN LATERAL jsonb_each(
  e.canonical_plan -> 'configuration' -> 'subscription_execution' -> 'operationRoles'
) op ON true
JOIN LATERAL jsonb_array_elements_text(op.value) AS role_name ON true
JOIN public.roles r ON r.name = role_name
WHERE EXISTS (
  SELECT 1 FROM public.permissions p WHERE p.key = 'subscription.' || op.key
)
ON CONFLICT DO NOTHING;

-- Reactivate implication: revisions published before reactivate was a
-- configured operation inherit cancel's roles (matches credit-execution).
INSERT INTO public.plan_role_permissions (plan_id, revision_id, permission_key, role_id)
SELECT e.plan_id,
       e.revision_id,
       'subscription.reactivate',
       r.id
FROM public.subscription_plan_publication_events e
JOIN LATERAL jsonb_array_elements_text(
  e.canonical_plan -> 'configuration' -> 'subscription_execution' -> 'operationRoles' -> 'cancel'
) AS role_name ON true
JOIN public.roles r ON r.name = role_name
WHERE NOT ((e.canonical_plan -> 'configuration' -> 'subscription_execution' -> 'operationRoles') ? 'reactivate')
  AND EXISTS (
    SELECT 1 FROM public.permissions p WHERE p.key = 'subscription.reactivate'
  )
ON CONFLICT DO NOTHING;
