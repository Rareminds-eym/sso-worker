-- Curriculum Builder grant (SSO side): publish new plan revisions carrying the
-- curriculum_builder boolean grant for paid school/college plans (owner decision
-- 2026-12-08). Apply AFTER the matching SkillPassport migration
-- 20261208173213_curriculum_builder_grant.sql has staged compatible projections.
-- Revision ids derive deterministically (UUIDv5 of each plan's current revision) in
-- both databases, so ids agree across DBs. Re-running is a no-op per plan.
-- Fresh-chain guard: %ROWTYPE declarations fail before the inner guard when catalog
-- tables are installed by later migrations. Skip entirely until all are present;
-- the final corrective migration (20270412...) re-applies this block at chain end.
DO $grant_outer$
BEGIN
  IF to_regclass('public.subscription_plan_drafts') IS NULL
     OR to_regclass('public.subscription_plan_publications') IS NULL
     OR to_regclass('public.subscription_plan_publication_events') IS NULL
     OR to_regclass('public.plans') IS NULL THEN
    RETURN;
  END IF;
  EXECUTE $grant_inner$
DO $grant$
DECLARE
  target record;
  prior_plan public.plans%ROWTYPE;
  prior_draft public.subscription_plan_drafts%ROWTYPE;
  prior_event public.subscription_plan_publication_events%ROWTYPE;
  current_revision_id uuid;
  new_revision_id uuid;
  new_credit_id uuid;
  new_snapshot jsonb;
  new_config jsonb;
  canonical jsonb;
  already_present boolean;
BEGIN
  IF to_regclass('public.subscription_plan_drafts') IS NULL
     OR to_regclass('public.subscription_plan_publications') IS NULL
     OR to_regclass('public.subscription_plan_publication_events') IS NULL
     OR to_regclass('public.plans') IS NULL THEN
    RETURN;
  END IF;

  FOR target IN
    SELECT * FROM (VALUES
      ('pln_9b9026f94eec1443bb76639d05f8b3a0'),
      ('pln_e416e9d22481cb059a69136319381c6e'),
      ('pln_c8e17810d6f9bcbe6fd486ad2ff75f81'),
      ('pln_cbd304f63fda002e6a0a6d60253106ec'),
      ('pln_758c768b9d06d49c1101eb9bbd55eb82'),
      ('pln_ec12b244ee466835984a314aee431587'),
      ('pln_921352f6475bd31ae9162d5f43e2a66b')
    ) AS t(plan_code)
  LOOP
    SELECT * INTO prior_plan FROM public.plans WHERE plan_code = target.plan_code;
    IF NOT FOUND THEN CONTINUE; END IF;  -- fresh setups: catalog seeds run after migrations
    SELECT revision_id INTO current_revision_id FROM public.subscription_plan_publications
      WHERE plan_id = prior_plan.id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Curriculum grant: plan % has no current publication; refusing', target.plan_code;
    END IF;

    SELECT * INTO STRICT prior_draft FROM public.subscription_plan_drafts
      WHERE plan_id = prior_plan.id AND id = current_revision_id;
    SELECT * INTO STRICT prior_event FROM public.subscription_plan_publication_events
      WHERE plan_id = prior_plan.id AND revision_id = current_revision_id;

    SELECT (COALESCE(array_agg(f->>'key'), ARRAY[]::text[]) @> ARRAY['curriculum_builder'])
      INTO already_present
      FROM jsonb_array_elements(prior_draft.snapshot->'features') AS f;
    IF already_present THEN
      CONTINUE;
    END IF;

    new_revision_id := extensions.uuid_generate_v5(current_revision_id, 'curriculum-builder-grant:revision');
    new_credit_id := extensions.uuid_generate_v5(current_revision_id, 'curriculum-builder-grant:included-credits');

    new_snapshot := prior_draft.snapshot || jsonb_build_object(
      'id', new_revision_id,
      'revisionNumber', prior_draft.revision_number + 1,
      'features',
        COALESCE((SELECT jsonb_agg(f) FROM jsonb_array_elements(prior_draft.snapshot->'features') AS f
                  WHERE NOT (f->>'key' = 'curriculum_builder')), '[]'::jsonb)
        || jsonb_build_array(jsonb_build_object('key', 'curriculum_builder', 'type', 'boolean', 'enabled', true)));

    PERFORM public.stage_subscription_plan_draft(
      new_snapshot,
      prior_draft.staged_by,
      prior_draft.included_credits || jsonb_build_object('id', new_credit_id, 'revisionId', new_revision_id));

    new_config := prior_plan.entity_config;
    IF NOT EXISTS (
      SELECT 1 FROM jsonb_array_elements(COALESCE(new_config->'subscription_revision_changes', '[]'::jsonb)) AS c
      WHERE c->>'fromRevisionId' = current_revision_id::text
        AND c->>'toRevisionId' = new_revision_id::text
    ) THEN
      new_config := jsonb_set(new_config, '{subscription_revision_changes}',
        COALESCE(new_config->'subscription_revision_changes', '[]'::jsonb)
        || jsonb_build_object('fromRevisionId', current_revision_id,
                              'toRevisionId', new_revision_id, 'operation', 'upgrade'));
    END IF;

    UPDATE public.plans SET entity_config = new_config WHERE id = prior_plan.id;

    canonical := jsonb_build_object('id', prior_plan.id, 'code', prior_plan.plan_code,
      'productId', prior_plan.product_id, 'audiences', to_jsonb(prior_plan.applicable_entities),
      'configuration', new_config);

    PERFORM public.publish_subscription_plan_revision(
      prior_plan.id, new_revision_id, current_revision_id,
      prior_event.published_by, canonical);
  END LOOP;
END
$grant$;
$grant_inner$;
END
$grant_outer$;
