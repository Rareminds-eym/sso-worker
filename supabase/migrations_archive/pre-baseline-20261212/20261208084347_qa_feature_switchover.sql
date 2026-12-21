-- QA feature switchover (SSO side): publish new plan revisions carrying the approved
-- boolean grants (career_ai, ai_job_matching, educator_ai, video_portfolio) and the
-- recruiter.shortlist.generate action binding (Growth/Pro/Enterprise).
-- Apply AFTER the matching SkillPassport migration
-- 20261208084405_qa_feature_switchover.sql has staged compatible projections.
-- New revisions derive deterministically (UUIDv5 of each plan's current revision) in
-- both databases, so ids agree across DBs. Re-running is a no-op per plan (grants or
-- binding already present on the current revision). Existing seed/migration files are
-- untouched.
-- Fresh-chain guard: %ROWTYPE declarations fail before the inner guard when catalog
-- tables are installed by later migrations. Skip entirely until all are present;
-- the final corrective migration (20270412...) re-applies this block at chain end.
DO $switchover_outer$
BEGIN
  IF to_regclass('public.subscription_plan_drafts') IS NULL
     OR to_regclass('public.subscription_plan_publications') IS NULL
     OR to_regclass('public.subscription_plan_publication_events') IS NULL
     OR to_regclass('public.plans') IS NULL THEN
    RETURN;
  END IF;
  EXECUTE $switchover_inner$
DO $switchover$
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
  binding jsonb;
  already_present boolean;
BEGIN
  -- A fresh database installs the catalog schema later; the ordered seed chain owns it there.
  IF to_regclass('public.subscription_plan_drafts') IS NULL
     OR to_regclass('public.subscription_plan_publications') IS NULL
     OR to_regclass('public.subscription_plan_publication_events') IS NULL
     OR to_regclass('public.plans') IS NULL THEN
    RETURN;
  END IF;

  FOR target IN
    SELECT * FROM (VALUES
      ('learner',   'pln_95383be6a151497bf05f498078fd98a3', ARRAY['career_ai','ai_job_matching']),
      ('learner',   'pln_ae80d0904a5ba9e3118532cdb253cac1', ARRAY['career_ai','ai_job_matching']),
      ('org',       'pln_9b9026f94eec1443bb76639d05f8b3a0', ARRAY['video_portfolio','educator_ai']),
      ('org',       'pln_e416e9d22481cb059a69136319381c6e', ARRAY['video_portfolio','educator_ai']),
      ('org',       'pln_c8e17810d6f9bcbe6fd486ad2ff75f81', ARRAY['video_portfolio','educator_ai']),
      ('org',       'pln_cbd304f63fda002e6a0a6d60253106ec', ARRAY['video_portfolio','educator_ai']),
      ('org',       'pln_758c768b9d06d49c1101eb9bbd55eb82', ARRAY['video_portfolio','educator_ai']),
      ('org',       'pln_ec12b244ee466835984a314aee431587', ARRAY['video_portfolio','educator_ai']),
      ('org',       'pln_b9125a981a5ab32166d970dfee3e52fc', ARRAY['video_portfolio','educator_ai']),
      ('org',       'pln_d5ed85dbf450738a22046dd2b2636962', ARRAY['video_portfolio','educator_ai']),
      ('org',       'pln_0e70d51926d15767d4a904b585e4afa6', ARRAY['video_portfolio','educator_ai']),
      ('recruiter', 'pln_cbda725b45b75838ecf5b24872fb5b2e', ARRAY[]::text[]),
      ('recruiter', 'pln_a160b4c2eec50ffa900fc88212ee4bd5', ARRAY[]::text[]),
      ('recruiter', 'pln_b1586760562774bcc652bed66e30df99', ARRAY[]::text[])
    ) AS t(group_name, plan_code, grant_keys)
  LOOP
    SELECT * INTO prior_plan FROM public.plans WHERE plan_code = target.plan_code;
    IF NOT FOUND THEN CONTINUE; END IF;  -- fresh setups: catalog seeds run after migrations
    SELECT revision_id INTO current_revision_id FROM public.subscription_plan_publications
      WHERE plan_id = prior_plan.id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'QA switchover: plan % has no current publication; refusing', target.plan_code;
    END IF;

    SELECT * INTO STRICT prior_draft FROM public.subscription_plan_drafts
      WHERE plan_id = prior_plan.id AND id = current_revision_id;
    SELECT * INTO STRICT prior_event FROM public.subscription_plan_publication_events
      WHERE plan_id = prior_plan.id AND revision_id = current_revision_id;

    IF target.group_name = 'recruiter' THEN
      SELECT EXISTS (
        SELECT 1 FROM jsonb_array_elements(COALESCE(prior_plan.entity_config#>'{subscription_actions,bindings}', '[]'::jsonb)) AS b
        WHERE b->>'actionKey' = 'recruiter.shortlist.generate'
      ) INTO already_present;
    ELSE
      SELECT (COALESCE(array_agg(f->>'key'), ARRAY[]::text[]) @> target.grant_keys)
        INTO already_present
        FROM jsonb_array_elements(prior_draft.snapshot->'features') AS f;
    END IF;
    IF already_present THEN
      CONTINUE; -- already switched over
    END IF;

    new_revision_id := extensions.uuid_generate_v5(current_revision_id, 'qa-feature-switchover:revision');
    new_credit_id := extensions.uuid_generate_v5(current_revision_id, 'qa-feature-switchover:included-credits');

    new_snapshot := prior_draft.snapshot || jsonb_build_object(
      'id', new_revision_id,
      'revisionNumber', prior_draft.revision_number + 1,
      'features',
        COALESCE((SELECT jsonb_agg(f) FROM jsonb_array_elements(prior_draft.snapshot->'features') AS f
                  WHERE NOT (f->>'key' = ANY (target.grant_keys))), '[]'::jsonb)
        || COALESCE((SELECT jsonb_agg(jsonb_build_object('key', k, 'type', 'boolean', 'enabled', true))
                     FROM unnest(target.grant_keys) AS k), '[]'::jsonb));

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

    IF target.group_name = 'recruiter' THEN
      binding := jsonb_build_object('mode', 'write', 'actionKey', 'recruiter.shortlist.generate', 'featureKey', 'ai_credits');
      new_config := jsonb_set(new_config, '{subscription_actions,bindings}',
        COALESCE(new_config#>'{subscription_actions,bindings}', '[]'::jsonb) || binding);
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
$switchover$;
$switchover_inner$;
END
$switchover_outer$;
