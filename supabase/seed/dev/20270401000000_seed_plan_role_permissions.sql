-- Seed: per-plan subscription operation roles (plan_role_permissions).
--
-- credit-execution reads allowed roles for subscription.* operations from
-- plan_role_permissions. For each published revision that has NO rows yet, this
-- copies canonical_plan.configuration.subscription_execution.operationRoles into
-- rows: one per (plan, revision, subscription.<operation>, role), plus the
-- reactivate<-cancel implication. This is the same mapping publication.ts writes
-- when a revision is published through the worker.
--
-- Ordering: runs after
--   20261209090000_seed_permission_catalog.sql       (permissions keys)
--   20270326000000_seed_subscription_catalog.sql      (published revisions)
--   20270330000001_seed_repair_enterprise_revision_ids.sql
--
-- Behaviour:
--   * Strict, like publication.ts: malformed operationRoles, an unknown permission
--     key or an unknown role raises an exception naming it. Nothing is skipped
--     silently (a silent skip is what left QA with an empty table).
--   * All-or-nothing: a single DO block, so any exception rolls back every insert.
--   * Scope: every published revision, not only current ones, because
--     subscriptions bind to a specific revision (subscriptions.plan_revision_id).
--   * Fills gaps only: revisions that already have rows are never touched, so a
--     re-run cannot restore a row removed from a revision that still has rows.
--     A revision with zero rows is always treated as never seeded: the reader fails
--     on zero rows (missing data), so emptying a revision is not a way to revoke
--     access. Revoke by removing the specific rows instead.
--   * Post-condition: fails if any published revision is still without rows.
--   * Data only; safe to re-run. Apply to an existing database with
--       npx supabase db query --remote=<ref> -f supabase/seed/<env>/20270401000000_seed_plan_role_permissions.sql
--     Requires explicit approval per target (see supabase/README.md).
--   * Keep the dev and production copies identical.

DO $seed$
DECLARE
  problem text;
BEGIN
  -- 1. Shape: each revision still without rows needs an operationRoles object of arrays
  --    that grants at least one role (only-empty arrays would insert nothing).
  WITH pending AS (
    SELECT e.plan_id, e.revision_id,
           e.canonical_plan -> 'configuration' -> 'subscription_execution' -> 'operationRoles' AS roles
    FROM public.subscription_plan_publication_events e
    WHERE NOT EXISTS (SELECT 1 FROM public.plan_role_permissions x
                      WHERE x.plan_id = e.plan_id AND x.revision_id = e.revision_id)
  )
  SELECT string_agg(format('%s/%s', plan_id, revision_id), ', ') INTO problem
  FROM pending p
  WHERE jsonb_typeof(p.roles) IS DISTINCT FROM 'object'
     OR p.roles = '{}'::jsonb
     OR EXISTS (SELECT 1 FROM jsonb_each(CASE WHEN jsonb_typeof(p.roles) = 'object' THEN p.roles ELSE '{}'::jsonb END) op
                WHERE jsonb_typeof(op.value) <> 'array')
     OR NOT EXISTS (SELECT 1 FROM jsonb_each(CASE WHEN jsonb_typeof(p.roles) = 'object' THEN p.roles ELSE '{}'::jsonb END) op
                    WHERE jsonb_typeof(op.value) = 'array' AND jsonb_array_length(op.value) > 0);
  IF problem IS NOT NULL THEN
    RAISE EXCEPTION 'operationRoles missing or malformed for published revisions (plan/revision): %', problem;
  END IF;

  -- 2. Every permission key must exist (seed_permission_catalog runs first).
  WITH pending AS (
    SELECT e.plan_id, e.revision_id,
           e.canonical_plan -> 'configuration' -> 'subscription_execution' -> 'operationRoles' AS roles
    FROM public.subscription_plan_publication_events e
    WHERE NOT EXISTS (SELECT 1 FROM public.plan_role_permissions x
                      WHERE x.plan_id = e.plan_id AND x.revision_id = e.revision_id)
  ), keys AS (
    SELECT 'subscription.' || op.key AS permission_key FROM pending p, jsonb_each(p.roles) op
    UNION
    SELECT 'subscription.reactivate' FROM pending p WHERE NOT (p.roles ? 'reactivate') AND p.roles ? 'cancel'
  )
  SELECT string_agg(permission_key, ', ' ORDER BY permission_key) INTO problem
  FROM keys k WHERE NOT EXISTS (SELECT 1 FROM public.permissions pk WHERE pk.key = k.permission_key);
  IF problem IS NOT NULL THEN
    RAISE EXCEPTION 'permission keys missing (apply 20261209090000_seed_permission_catalog.sql first): %', problem;
  END IF;

  -- 3. Every role must exist.
  WITH pending AS (
    SELECT e.canonical_plan -> 'configuration' -> 'subscription_execution' -> 'operationRoles' AS roles
    FROM public.subscription_plan_publication_events e
    WHERE NOT EXISTS (SELECT 1 FROM public.plan_role_permissions x
                      WHERE x.plan_id = e.plan_id AND x.revision_id = e.revision_id)
  ), names AS (
    SELECT DISTINCT role_name FROM pending p, jsonb_each(p.roles) op, jsonb_array_elements_text(op.value) role_name
  )
  SELECT string_agg(role_name, ', ' ORDER BY role_name) INTO problem
  FROM names n WHERE NOT EXISTS (SELECT 1 FROM public.roles r WHERE r.name = n.role_name);
  IF problem IS NOT NULL THEN
    RAISE EXCEPTION 'unknown roles in operationRoles: %', problem;
  END IF;

  -- 4. Insert, only for revisions that have no rows yet.
  WITH pending AS (
    SELECT e.plan_id, e.revision_id,
           e.canonical_plan -> 'configuration' -> 'subscription_execution' -> 'operationRoles' AS roles
    FROM public.subscription_plan_publication_events e
    WHERE NOT EXISTS (SELECT 1 FROM public.plan_role_permissions x
                      WHERE x.plan_id = e.plan_id AND x.revision_id = e.revision_id)
  ), pairs AS (
    SELECT p.plan_id, p.revision_id, 'subscription.' || op.key AS permission_key, role_name
    FROM pending p, jsonb_each(p.roles) op, jsonb_array_elements_text(op.value) role_name
    UNION
    SELECT p.plan_id, p.revision_id, 'subscription.reactivate', role_name
    FROM pending p, jsonb_array_elements_text(p.roles -> 'cancel') role_name
    WHERE NOT (p.roles ? 'reactivate') AND p.roles ? 'cancel'
  )
  INSERT INTO public.plan_role_permissions (plan_id, revision_id, permission_key, role_id)
  SELECT pr.plan_id, pr.revision_id, pr.permission_key, r.id
  FROM pairs pr JOIN public.roles r ON r.name = pr.role_name
  ON CONFLICT DO NOTHING;

  -- 5. Post-condition: no published revision is left without rows.
  SELECT string_agg(format('%s/%s', e.plan_id, e.revision_id), ', ') INTO problem
  FROM public.subscription_plan_publication_events e
  WHERE NOT EXISTS (SELECT 1 FROM public.plan_role_permissions x
                    WHERE x.plan_id = e.plan_id AND x.revision_id = e.revision_id);
  IF problem IS NOT NULL THEN
    RAISE EXCEPTION 'published revisions still without plan_role_permissions (plan/revision): %', problem;
  END IF;
END
$seed$;
