-- Migration: Backfill plan_role_permissions from published plan revisions.
-- Plan: .kiro/plans/2026-12-09_permission-based-access_plan.md (Phase D1)
-- Depends on: 20261209110305_create_permission_catalog (tables + catalog seed
--   must be applied first so subscription.* keys exist).
--
-- What/Why:
--   Subscription execution authorization (`operationRoles` inside each
--   published revision's canonical_plan configuration) moves to the
--   plan_role_permissions table. This migration copies every published
--   revision's operation -> roles mapping into table rows:
--     permission_key = 'subscription.' || operation
--   The pre-reactivate implication (reactivate inherits cancel roles when
--   reactivate is not configured) is materialized as explicit rows so the
--   table is the complete enforcement source.
--
-- Fresh-chain guard: this migration's timestamp precedes the
--   subscription_plan_publication_events table (20270317...). On a fresh
--   chain that table does not exist yet and the backfill is a no-op;
--   existing databases (the deployment target) have it. Same guard pattern
--   as 20261207..._rqd_473_* migrations.
--
-- Equivalence (Phase D gate): after this migration, for every published
--   revision and operation, the table role set must equal the role set in
--   canonical_plan configuration (with reactivate implied from cancel).
--   Verify with the query in the plan before deploying the reader change.
--
-- APPROVAL-GATED: written to disk only; apply with
--   `npx supabase migration up` after explicit approval, AFTER the catalog
--   migration + seed and BEFORE deploying code that reads the table.

DO $$
BEGIN
  IF to_regclass('public.subscription_plan_publication_events') IS NULL
     OR to_regclass('public.plan_role_permissions') IS NULL THEN
    RAISE NOTICE 'plan_role_permissions backfill skipped: publication events or catalog table absent (fresh chain)';
    RETURN;
  END IF;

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
END $$;
