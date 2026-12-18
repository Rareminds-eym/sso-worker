-- Fresh-chain final state (owner-approved hand-named corrective migration, 2026-12-09).
-- Wave migrations dated 20261208 sort before the repo's 2027-dated migrations, so on a
-- fresh database their guarded rewrites/backfills/drops were deferred. This migration
-- re-applies every wave's structural blocks in original order at the end of the chain,
-- bringing fresh databases to the same final state as upgraded databases. All blocks are
-- idempotent (CREATE OR REPLACE / IF NOT EXISTS / ON CONFLICT DO NOTHING / guarded DROPs).
-- Data-seeding waves (feature switchover, curriculum grant) are no-ops on unseeded fresh
-- databases and remain fully effective on upgraded databases.
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '120s';

-- ===== re-applied from 20261208084347_qa_feature_switchover.sql =====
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

-- ===== re-applied from 20261208101905_remove_catalog_hybrid_plan_id.sql =====
DO $switchover$
BEGIN
  IF to_regprocedure('public.install_subscription_catalog_candidates(jsonb)') IS NULL
     OR to_regprocedure('public.commit_subscription_catalog_transition(jsonb)') IS NULL
     OR to_regprocedure('public.commit_subscription_catalog_availability(jsonb)') IS NULL
     OR to_regclass('public.subscription_catalog_installations') IS NULL
     OR to_regclass('public.subscription_catalog_transition_operations') IS NULL THEN
    RETURN;
  END IF;
  EXECUTE $mig1$
CREATE OR REPLACE FUNCTION public.install_subscription_catalog_candidates(p_command jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE v_op uuid; v_product uuid; v_actor uuid; v_entry jsonb; v_plan jsonb;
  v_id uuid; v_old public.plans%ROWTYPE; v_prior public.subscription_catalog_installations%ROWTYPE;
  v_expected jsonb; v_actual jsonb; v_preserved jsonb; v_after jsonb; v_receipt jsonb;
BEGIN
  IF jsonb_typeof(p_command) IS DISTINCT FROM 'object'
    OR (SELECT count(*) FROM jsonb_object_keys(p_command))<>6
    OR NOT p_command ?& ARRAY['schemaVersion','operationId','actorId','productId','approvalReference','entries']
    OR p_command->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR jsonb_typeof(p_command->'approvalReference') IS DISTINCT FROM 'string'
    OR btrim(p_command->>'approvalReference')=''
    OR jsonb_typeof(p_command->'entries') IS DISTINCT FROM 'array'
    OR jsonb_array_length(p_command->'entries')=0
    THEN RAISE EXCEPTION 'Explicit canonical catalog installation required'; END IF;
  v_op:=(p_command->>'operationId')::uuid; v_product:=(p_command->>'productId')::uuid;
  v_actor:=(p_command->>'actorId')::uuid;
  IF v_op IS NULL OR v_product IS NULL OR v_actor IS NULL THEN RAISE EXCEPTION 'Exact identities required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_installation:'||v_op::text,0));
  SELECT * INTO v_prior FROM public.subscription_catalog_installations WHERE operation_id=v_op;
  IF FOUND THEN
    IF v_prior.command IS DISTINCT FROM p_command THEN RAISE EXCEPTION 'Catalog installation replay conflicts'; END IF;
    RETURN v_prior.receipt;
  END IF;
  -- Canonical product lock also blocks concurrent foreign-key candidate inserts.
  PERFORM id FROM public.products WHERE id=v_product FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Canonical product unavailable'; END IF;
  PERFORM id FROM public.plans WHERE product_id=v_product ORDER BY id FOR UPDATE;
  IF (SELECT count(*) FROM jsonb_array_elements(p_command->'entries'))<>(SELECT count(DISTINCT x->>'reference') FROM jsonb_array_elements(p_command->'entries') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'entries'))<>(SELECT count(DISTINCT x#>>'{plan,id}') FROM jsonb_array_elements(p_command->'entries') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'entries'))<>(SELECT count(DISTINCT x#>>'{plan,plan_code}') FROM jsonb_array_elements(p_command->'entries') x)
    THEN RAISE EXCEPTION 'Duplicate source or canonical identity'; END IF;
  PERFORM id FROM public.subscriptions WHERE product_id=v_product ORDER BY id FOR UPDATE;
  SELECT jsonb_build_object(
    'purchases',(SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]'::jsonb) FROM public.subscriptions s WHERE s.product_id=v_product),
    'drafts',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.id),'[]'::jsonb) FROM public.subscription_plan_drafts d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product),
    'publications',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.plan_id),'[]'::jsonb) FROM public.subscription_plan_publications d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product),
    'events',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.id),'[]'::jsonb) FROM public.subscription_plan_publication_events d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product)
  ) INTO v_preserved;
  FOR v_entry IN SELECT value FROM jsonb_array_elements(p_command->'entries') LOOP
    IF jsonb_typeof(v_entry) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(v_entry))<>3
      OR NOT v_entry ?& ARRAY['reference','expected','plan'] OR jsonb_typeof(v_entry->'reference') IS DISTINCT FROM 'string'
      OR btrim(v_entry->>'reference')='' THEN RAISE EXCEPTION 'Exact source entry required'; END IF;
    v_plan:=v_entry->'plan';
    IF jsonb_typeof(v_plan) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(v_plan))<>11
      OR NOT v_plan ?& ARRAY['id','plan_code','product_id','name','business_type','applicable_entities','pricing_matrix','base_features','entity_config','display_order','is_active']
      OR (v_plan->>'product_id')::uuid IS DISTINCT FROM v_product OR v_plan->'is_active' IS DISTINCT FROM 'false'::jsonb
      OR jsonb_typeof(v_plan->'plan_code') IS DISTINCT FROM 'string' OR (v_plan->>'plan_code' ~ '^pln_[0-9a-f]{32}$') IS DISTINCT FROM true
      OR jsonb_typeof(v_plan->'name') IS DISTINCT FROM 'string' OR btrim(v_plan->>'name')=''
      OR jsonb_typeof(v_plan->'business_type') IS DISTINCT FROM 'string' OR btrim(v_plan->>'business_type')=''
      OR jsonb_typeof(v_plan->'applicable_entities') IS DISTINCT FROM 'array' OR jsonb_array_length(v_plan->'applicable_entities')=0
      OR jsonb_typeof(v_plan->'pricing_matrix') IS DISTINCT FROM 'object' OR jsonb_typeof(v_plan->'entity_config') IS DISTINCT FROM 'object'
      OR (v_plan->'base_features'<>'null'::jsonb AND jsonb_typeof(v_plan->'base_features') IS DISTINCT FROM 'array')
      OR (v_plan->'display_order'<>'null'::jsonb AND (jsonb_typeof(v_plan->'display_order') IS DISTINCT FROM 'number'
        OR (v_plan->>'display_order')::numeric<>trunc((v_plan->>'display_order')::numeric)
        OR (v_plan->>'display_order')::numeric NOT BETWEEN -2147483648 AND 2147483647))
      THEN RAISE EXCEPTION 'Inactive generic canonical candidate fields required'; END IF;
    v_id:=(v_plan->>'id')::uuid;
    IF v_id IS NULL THEN RAISE EXCEPTION 'Candidate plan identity required'; END IF;
    IF EXISTS(SELECT 1 FROM jsonb_array_elements(v_plan->'applicable_entities') a WHERE jsonb_typeof(a) IS DISTINCT FROM 'string' OR btrim(a#>>'{}')='')
      OR jsonb_array_length(v_plan->'applicable_entities')<>(SELECT count(DISTINCT a) FROM jsonb_array_elements(v_plan->'applicable_entities') a)
      THEN RAISE EXCEPTION 'Explicit unique audiences required'; END IF;
    SELECT * INTO v_old FROM public.plans WHERE id=v_id FOR UPDATE;
    v_expected:=v_entry->'expected';
    IF FOUND THEN
      IF jsonb_typeof(v_expected) IS DISTINCT FROM 'object' OR to_jsonb(v_old) IS DISTINCT FROM v_expected
        OR v_old.product_id<>v_product OR v_old.is_active IS DISTINCT FROM false
        OR (to_jsonb(v_old)-'created_at'-'updated_at'-'entity_config') IS DISTINCT FROM (v_plan-'entity_config')
        OR EXISTS(SELECT 1 FROM public.subscriptions WHERE plan_id=v_id)
        OR EXISTS(SELECT 1 FROM public.subscription_plan_publications WHERE plan_id=v_id)
        OR EXISTS(SELECT 1 FROM public.subscription_plan_publication_events WHERE plan_id=v_id)
        THEN RAISE EXCEPTION 'Existing candidate baseline or protected history differs'; END IF;
      IF EXISTS(SELECT 1 FROM jsonb_each(v_old.entity_config) prior WHERE prior.key NOT LIKE 'subscription\_%' ESCAPE '\'
        AND (v_plan->'entity_config'->prior.key) IS DISTINCT FROM prior.value)
        THEN RAISE EXCEPTION 'Unrelated existing owner configuration must be preserved'; END IF;
      UPDATE public.plans SET entity_config=v_plan->'entity_config' WHERE id=v_id;
    ELSE
      IF v_expected IS DISTINCT FROM 'null'::jsonb OR EXISTS(SELECT 1 FROM public.plans WHERE plan_code=v_plan->>'plan_code') THEN RAISE EXCEPTION 'Explicit absence and unique generic code required'; END IF;
      INSERT INTO public.plans(id,plan_code,product_id,name,business_type,applicable_entities,pricing_matrix,base_features,entity_config,display_order,is_active)
        VALUES(v_id,v_plan->>'plan_code',v_product,v_plan->>'name',v_plan->>'business_type',
          ARRAY(SELECT jsonb_array_elements_text(v_plan->'applicable_entities')),v_plan->'pricing_matrix',
          CASE WHEN v_plan->'base_features'='null'::jsonb THEN NULL ELSE v_plan->'base_features' END,
          v_plan->'entity_config',(v_plan->>'display_order')::integer,false);
    END IF;
    SELECT to_jsonb(p)-'created_at'-'updated_at' INTO v_actual FROM public.plans p WHERE p.id=v_id;
    IF v_actual IS DISTINCT FROM v_plan THEN RAISE EXCEPTION 'Persisted canonical candidate differs from validated owner terms'; END IF;
  END LOOP;
  SELECT jsonb_build_object(
    'purchases',(SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]'::jsonb) FROM public.subscriptions s WHERE s.product_id=v_product),
    'drafts',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.id),'[]'::jsonb) FROM public.subscription_plan_drafts d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product),
    'publications',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.plan_id),'[]'::jsonb) FROM public.subscription_plan_publications d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product),
    'events',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.id),'[]'::jsonb) FROM public.subscription_plan_publication_events d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product)
  ) INTO v_after;
  IF v_preserved IS DISTINCT FROM v_after THEN RAISE EXCEPTION 'Historical catalog and purchases must be preserved'; END IF;
  v_receipt:=jsonb_build_object('operationId',v_op,'actorId',v_actor,'command',p_command,
    'planIds',(SELECT jsonb_agg(x#>'{plan,id}' ORDER BY ordinal) FROM jsonb_array_elements(p_command->'entries') WITH ORDINALITY r(x,ordinal)));
  INSERT INTO public.subscription_catalog_installations(operation_id,product_id,actor_id,command,receipt) VALUES(v_op,v_product,v_actor,p_command,v_receipt);
  RETURN v_receipt;
END;
$$;
$mig1$;
  EXECUTE $mig2$
CREATE OR REPLACE FUNCTION public.commit_subscription_catalog_transition(p_command jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE op uuid; product uuid; prior public.subscription_catalog_transition_operations%ROWTYPE;
  expected jsonb; actual jsonb; replacement jsonb; receipt jsonb; ids uuid[];
BEGIN
  IF jsonb_typeof(p_command) IS DISTINCT FROM 'object'
    OR (SELECT count(*) FROM jsonb_object_keys(p_command))<>10
    OR NOT p_command ?& ARRAY['schemaVersion','operationId','productId','actorId','approvalReference','effectiveAt',
      'expectedPlans','replacements','retainedSubscriptions','preservation']
    OR p_command->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR p_command->>'preservation' IS DISTINCT FROM 'retain_original_purchases_and_history'
    OR jsonb_typeof(p_command->'approvalReference') IS DISTINCT FROM 'string'
    OR btrim(p_command->>'approvalReference')='' THEN RAISE EXCEPTION 'Explicit transition identity and preservation required'; END IF;
  op:=(p_command->>'operationId')::uuid; product:=(p_command->>'productId')::uuid;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_transition:'||op::text,0));
  SELECT * INTO prior FROM public.subscription_catalog_transition_operations WHERE operation_id=op;
  IF FOUND THEN
    IF prior.command IS DISTINCT FROM p_command THEN RAISE EXCEPTION 'Catalog transition replay conflicts'; END IF;
    RETURN prior.receipt;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_product:'||product::text,0));
  IF jsonb_typeof(p_command->'effectiveAt') IS DISTINCT FROM 'number'
    OR (p_command->>'effectiveAt')::numeric<>trunc((p_command->>'effectiveAt')::numeric)
    OR (p_command->>'effectiveAt')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (p_command->>'effectiveAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR jsonb_typeof(p_command->'expectedPlans') IS DISTINCT FROM 'array'
    OR jsonb_typeof(p_command->'replacements') IS DISTINCT FROM 'array'
    OR jsonb_array_length(p_command->'replacements')=0
    OR jsonb_typeof(p_command->'retainedSubscriptions') IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'Explicit effective cohort required'; END IF;
  IF EXISTS(SELECT 1 FROM jsonb_array_elements(p_command->'expectedPlans') x
      WHERE jsonb_typeof(x) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(x))<>3
        OR NOT x ?& ARRAY['id','code','active'] OR jsonb_typeof(x->'active') IS DISTINCT FROM 'boolean')
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'expectedPlans'))<>(SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(p_command->'expectedPlans') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'retainedSubscriptions'))<>(SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(p_command->'retainedSubscriptions') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'replacements'))<>(SELECT count(DISTINCT x->>'legacyPlanId') FROM jsonb_array_elements(p_command->'replacements') x)
    THEN RAISE EXCEPTION 'Duplicate or malformed transition cohort'; END IF;
  SELECT array_agg((x->>'id')::uuid) INTO ids FROM jsonb_array_elements(p_command->'expectedPlans') x;
  -- Lock source/target/Hybrid and all purchase rows in deterministic order. No
  -- purchase table UPDATE occurs anywhere in this operation.
  PERFORM id FROM public.plans WHERE id=ANY(ids) ORDER BY id FOR UPDATE;
  SELECT jsonb_agg(jsonb_build_object('id',id,'code',plan_code,'active',is_active) ORDER BY id)
    INTO actual FROM public.plans WHERE product_id=product AND id=ANY(ids);
  SELECT jsonb_agg(x ORDER BY x->>'id') INTO expected FROM jsonb_array_elements(p_command->'expectedPlans') x;
  IF actual IS DISTINCT FROM expected THEN RAISE EXCEPTION 'Fresh exact plan baseline required'; END IF;
  PERFORM id FROM public.subscriptions WHERE product_id=product AND plan_id=ANY(ids) ORDER BY id FOR UPDATE;
  SELECT coalesce(jsonb_agg(jsonb_build_object('id',id,'planId',plan_id,'purchasedTerms',jsonb_build_object(
      'planCode',plan_code,'planType',plan_type,'amount',plan_amount,'billingCycle',billing_cycle,'features',features,
      'startsAt',subscription_start_date,'endsAt',subscription_end_date,'revisionId',plan_revision_id,
      'lifecycleState',lifecycle_state,'lifecyclePolicy',lifecycle_policy,'metadata',metadata)) ORDER BY id),'[]'::jsonb)
    INTO actual FROM public.subscriptions WHERE product_id=product AND plan_id=ANY(ids);
  SELECT coalesce(jsonb_agg(x ORDER BY x->>'id'),'[]'::jsonb) INTO expected FROM jsonb_array_elements(p_command->'retainedSubscriptions') x;
  IF actual IS DISTINCT FROM expected THEN RAISE EXCEPTION 'Purchase cohort changed; immutable terms must be preserved'; END IF;
  FOR replacement IN SELECT value FROM jsonb_array_elements(p_command->'replacements') LOOP
    IF jsonb_typeof(replacement) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(replacement))<>3
      OR NOT replacement ?& ARRAY['legacyPlanId','planId','revisionId']
      OR replacement->'legacyPlanId'=replacement->'planId'
      OR NOT (replacement->>'legacyPlanId')::uuid=ANY(ids) OR NOT (replacement->>'planId')::uuid=ANY(ids)
      OR EXISTS(SELECT 1 FROM jsonb_array_elements(p_command->'replacements') x WHERE x->'legacyPlanId'=replacement->'planId')
      OR NOT EXISTS(SELECT 1 FROM public.plans WHERE id=(replacement->>'legacyPlanId')::uuid AND product_id=product AND is_active)
      OR NOT EXISTS(SELECT 1 FROM public.plans WHERE id=(replacement->>'planId')::uuid AND product_id=product AND is_active)
      OR NOT EXISTS(SELECT 1 FROM public.subscription_plan_publications p JOIN public.plans t ON t.id=p.plan_id
        WHERE p.plan_id=(replacement->>'planId')::uuid AND p.revision_id=(replacement->>'revisionId')::uuid AND t.product_id=product)
      THEN RAISE EXCEPTION 'Exact published replacement required'; END IF;
  END LOOP;
  UPDATE public.plans SET is_active=false WHERE id IN (SELECT (x->>'legacyPlanId')::uuid FROM jsonb_array_elements(p_command->'replacements') x);
  receipt:=jsonb_build_object('operationId',op,'command',p_command,
    'retiredPlanIds',(SELECT jsonb_agg(x->'legacyPlanId' ORDER BY ordinal) FROM jsonb_array_elements(p_command->'replacements') WITH ORDINALITY r(x,ordinal)),
    'preservedSubscriptionIds',(SELECT coalesce(jsonb_agg(x->'id' ORDER BY ordinal),'[]'::jsonb) FROM jsonb_array_elements(p_command->'retainedSubscriptions') WITH ORDINALITY r(x,ordinal)));
  INSERT INTO public.subscription_catalog_transition_operations(operation_id,product_id,actor_id,command,receipt)
    VALUES(op,product,(p_command->>'actorId')::uuid,p_command,receipt);
  RETURN receipt;
END;
$$;
$mig2$;
  EXECUTE $mig3$
CREATE OR REPLACE FUNCTION public.commit_subscription_catalog_availability(p_command jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE v_op uuid; v_product uuid; v_entry jsonb; v_plan public.plans%ROWTYPE;
  v_prior public.subscription_catalog_transition_operations%ROWTYPE; v_canonical jsonb;
  v_purchases jsonb; v_after jsonb; v_receipt jsonb;
BEGIN
  IF jsonb_typeof(p_command) IS DISTINCT FROM 'object'
    OR (SELECT count(*) FROM jsonb_object_keys(p_command))<>7
    OR NOT p_command ?& ARRAY['schemaVersion','operationId','productId','actorId','approvalReference','effectiveAt','entries']
    OR p_command->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR jsonb_typeof(p_command->'approvalReference') IS DISTINCT FROM 'string' OR btrim(p_command->>'approvalReference')=''
    OR jsonb_typeof(p_command->'effectiveAt') IS DISTINCT FROM 'number'
    OR (p_command->>'effectiveAt')::numeric<>trunc((p_command->>'effectiveAt')::numeric)
    OR (p_command->>'effectiveAt')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (p_command->>'effectiveAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR jsonb_typeof(p_command->'entries') IS DISTINCT FROM 'array' OR jsonb_array_length(p_command->'entries')=0
    THEN RAISE EXCEPTION 'Exact effective availability operation required'; END IF;
  v_op:=(p_command->>'operationId')::uuid; v_product:=(p_command->>'productId')::uuid;
  IF v_op IS NULL OR v_product IS NULL OR (p_command->>'actorId')::uuid IS NULL THEN RAISE EXCEPTION 'Exact owner identities required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_transition:'||v_op::text,0));
  SELECT * INTO v_prior FROM public.subscription_catalog_transition_operations WHERE operation_id=v_op;
  IF FOUND THEN
    IF v_prior.command IS DISTINCT FROM p_command THEN RAISE EXCEPTION 'Availability replay conflicts'; END IF;
    RETURN v_prior.receipt;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_product:'||v_product::text,0));
  PERFORM id FROM public.products WHERE id=v_product FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Canonical product unavailable'; END IF;
  PERFORM id FROM public.plans WHERE product_id=v_product ORDER BY id FOR UPDATE;
  IF (SELECT count(*) FROM jsonb_array_elements(p_command->'entries'))<>(SELECT count(DISTINCT x->>'planId') FROM jsonb_array_elements(p_command->'entries') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'entries'))<>(SELECT count(DISTINCT x->>'revisionId') FROM jsonb_array_elements(p_command->'entries') x)
    THEN RAISE EXCEPTION 'Duplicate availability identity'; END IF;
  PERFORM id FROM public.subscriptions WHERE product_id=v_product ORDER BY id FOR UPDATE;
  SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]'::jsonb) INTO v_purchases FROM public.subscriptions s WHERE product_id=v_product;
  FOR v_entry IN SELECT value FROM jsonb_array_elements(p_command->'entries') LOOP
    IF jsonb_typeof(v_entry) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(v_entry))<>4
      OR NOT v_entry ?& ARRAY['planId','revisionId','expectedActive','expectedCanonical']
      OR v_entry->'expectedActive' IS DISTINCT FROM 'false'::jsonb
      OR jsonb_typeof(v_entry->'expectedCanonical') IS DISTINCT FROM 'object'
      OR (SELECT count(*) FROM jsonb_object_keys(v_entry->'expectedCanonical'))<>5
      OR NOT (v_entry->'expectedCanonical') ?& ARRAY['id','code','productId','audiences','configuration']
      THEN RAISE EXCEPTION 'Exact inactive availability entry required'; END IF;
    SELECT * INTO v_plan FROM public.plans WHERE id=(v_entry->>'planId')::uuid AND product_id=v_product FOR UPDATE;
    IF NOT FOUND OR v_plan.is_active IS DISTINCT FROM false OR v_plan.plan_code !~ '^pln_[0-9a-f]{32}$' THEN RAISE EXCEPTION 'Canonical offer state changed'; END IF;
    v_canonical:=jsonb_build_object('id',v_plan.id,'code',v_plan.plan_code,'productId',v_plan.product_id,
      'audiences',to_jsonb(v_plan.applicable_entities),'configuration',v_plan.entity_config);
    IF v_canonical IS DISTINCT FROM v_entry->'expectedCanonical'
      OR NOT EXISTS(SELECT 1 FROM public.subscription_plan_publications p
        JOIN public.subscription_plan_publication_events e ON e.plan_id=p.plan_id AND e.revision_id=p.revision_id
        WHERE p.plan_id=v_plan.id AND p.revision_id=(v_entry->>'revisionId')::uuid AND e.canonical_plan=v_canonical)
      THEN RAISE EXCEPTION 'Exact owner-verified publication or canonical configuration changed'; END IF;
    UPDATE public.plans SET is_active=true WHERE id=v_plan.id AND product_id=v_product AND is_active=false;
    IF NOT FOUND THEN RAISE EXCEPTION 'Availability compare and set failed'; END IF;
  END LOOP;
  SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]'::jsonb) INTO v_after FROM public.subscriptions s WHERE product_id=v_product;
  IF v_after IS DISTINCT FROM v_purchases THEN RAISE EXCEPTION 'Availability must preserve every purchased column'; END IF;
  v_receipt:=jsonb_build_object('operationId',v_op,'command',p_command,
    'activatedPlanIds',(SELECT jsonb_agg(x->'planId' ORDER BY ordinal) FROM jsonb_array_elements(p_command->'entries') WITH ORDINALITY r(x,ordinal)));
  INSERT INTO public.subscription_catalog_transition_operations(operation_id,product_id,actor_id,command,receipt)
    VALUES(v_op,v_product,(p_command->>'actorId')::uuid,p_command,v_receipt);
  RETURN v_receipt;
END;
$$;
$mig3$;
  EXECUTE 'DROP FUNCTION IF EXISTS public.commit_subscription_hybrid_identity_transition(jsonb)';
END
$switchover$;
-- Guarded (fresh chains: functions arrive in later migrations; corrective migration re-applies).
DO $grants$
BEGIN
  IF to_regprocedure('public.install_subscription_catalog_candidates(jsonb)') IS NOT NULL THEN
    REVOKE ALL ON FUNCTION public.install_subscription_catalog_candidates(jsonb) FROM PUBLIC,anon,authenticated;
    GRANT EXECUTE ON FUNCTION public.install_subscription_catalog_candidates(jsonb) TO service_role;
  END IF;
  IF to_regprocedure('public.commit_subscription_catalog_transition(jsonb)') IS NOT NULL THEN
    REVOKE ALL ON FUNCTION public.commit_subscription_catalog_transition(jsonb) FROM PUBLIC,anon,authenticated;
    GRANT EXECUTE ON FUNCTION public.commit_subscription_catalog_transition(jsonb) TO service_role;
  END IF;
  IF to_regprocedure('public.commit_subscription_catalog_availability(jsonb)') IS NOT NULL THEN
    REVOKE ALL ON FUNCTION public.commit_subscription_catalog_availability(jsonb) FROM PUBLIC,anon,authenticated;
    GRANT EXECUTE ON FUNCTION public.commit_subscription_catalog_availability(jsonb) TO service_role;
  END IF;
END
$grants$;

-- ===== re-applied from 20261208104757_subscription_cleanup_indexes.sql =====
CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_active_org_subscription
  ON public.subscriptions (organization_id)
  WHERE is_organization_subscription AND status IN ('active', 'pending', 'grace_period')
    AND organization_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_subscription_order
  ON public.subscriptions (razorpay_order_id)
  WHERE razorpay_order_id IS NOT NULL;

-- ===== re-applied from 20261208105432_subscription_usage_time_proportional_only.sql =====
DO $switchover$
BEGIN
  IF to_regprocedure('public.freeze_subscription_commerce_refund(jsonb)') IS NULL
     OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN
    RETURN;
  END IF;
  EXECUTE $mig$
CREATE OR REPLACE FUNCTION public.freeze_subscription_commerce_refund(p_identity jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE s public.subscription_commerce_settlements%ROWTYPE; r public.subscriptions%ROWTYPE; q jsonb; policy jsonb;
  op uuid:=(p_identity->>'operationId')::uuid; at_ms numeric; start_ms numeric; end_ms numeric; usage_minor numeric; refunded numeric; amount numeric;
  at_time timestamptz; valuation public.subscription_commerce_usage_valuations%ROWTYPE; usage jsonb;
BEGIN
  IF p_identity#>>'{request,kind}' IS DISTINCT FROM 'refund' THEN RAISE EXCEPTION 'Explicit refund identity required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  IF EXISTS(SELECT 1 FROM public.subscription_commerce_operations WHERE operation_id=op) THEN RAISE EXCEPTION 'Refund already reserved; reconcile existing provider operation'; END IF;
  SELECT * INTO r FROM public.subscriptions WHERE id=(p_identity#>>'{request,subscriptionId}')::uuid FOR UPDATE;
  SELECT * INTO s FROM public.subscription_commerce_settlements WHERE id=(p_identity#>>'{request,settlementId}')::uuid FOR UPDATE;
  IF r.id IS NULL OR s.id IS NULL OR s.subscription_id<>r.id OR s.purpose='retake'
    OR s.product_id::text IS DISTINCT FROM p_identity->>'productId' OR s.subject IS DISTINCT FROM p_identity->'subject'
    OR r.lifecycle_state->'subject' IS DISTINCT FROM s.subject THEN RAISE EXCEPTION 'Refund purchase owner differs'; END IF;
  IF EXISTS(SELECT 1 FROM public.subscription_commerce_refund_freezes WHERE subscription_id=r.id) THEN RAISE EXCEPTION 'Purchase usage already frozen; reconcile refund'; END IF;
  SELECT cq.quote,e.canonical_plan#>'{configuration,subscription_commerce_usage}' INTO q,policy
    FROM public.subscription_commerce_quotes cq JOIN public.subscription_plan_publication_events e ON e.revision_id=(cq.quote->>'revisionId')::uuid WHERE cq.id=s.quote_id;
  at_ms:=floor(extract(epoch FROM clock_timestamp())*1000); at_time:=to_timestamp(at_ms/1000);
  IF policy=jsonb_build_object('schemaVersion',1,'basis','time_proportional_service') THEN
    start_ms:=(q->>'periodStartsAt')::numeric; end_ms:=(q->>'periodEndsAt')::numeric;
    IF s.purpose='upgrade' THEN start_ms:=greatest(start_ms,extract(epoch FROM s.settled_at)*1000); END IF;
    IF start_ms IS NULL OR end_ms IS NULL OR start_ms>=end_ms OR at_time<s.settled_at THEN RAISE EXCEPTION 'Actual paid coverage required'; END IF;
    usage_minor:=floor(s.amount_minor::numeric*greatest(0,least(end_ms-start_ms,at_ms-start_ms))/(end_ms-start_ms));
  ELSE RAISE EXCEPTION 'Explicit retained monetary usage basis required'; END IF;
  IF usage_minor NOT BETWEEN 0 AND 9007199254740991 THEN RAISE EXCEPTION 'Usage valuation outside exact currency range'; END IF;
  INSERT INTO public.subscription_commerce_usage_valuations(settlement_id,subscription_id,product_id,subject,currency,amount_minor,complete,through_at,source_evidence)
    VALUES(s.id,r.id,s.product_id,s.subject,s.currency,usage_minor,true,at_time,
      jsonb_build_object('policy',policy,'quoteId',s.quote_id,'settlementId',s.id,'coverageStartsAt',start_ms,'coverageEndsAt',end_ms,'operationId',op)) RETURNING * INTO valuation;
  usage:=to_jsonb(valuation)-'id'-'source_evidence';
  SELECT coalesce(sum(amount_minor),0) INTO refunded FROM public.subscription_commerce_refunds WHERE settlement_id=s.id AND status='processed';
  amount:=greatest(0,least(s.amount_minor-refunded,s.amount_minor-usage_minor-refunded));
  -- The original owner validates live CAS, scope, refund window, uncertain prior
  -- refunds and exact frozen evidence. Failure rolls back this entire transaction.
  PERFORM public.reserve_subscription_commerce_operation(p_identity,jsonb_build_object('settlementId',s.id,'amountMinor',amount,'usage',usage,'requestedAt',at_ms));
  INSERT INTO public.subscription_commerce_refund_freezes(operation_id,settlement_id,subscription_id,product_id,subject,through_at,policy,valuation_id)
    VALUES(op,s.id,r.id,s.product_id,s.subject,at_time,policy,valuation.id);
  RETURN jsonb_build_object('amountMinor',amount,'usage',usage,'requestedAt',at_ms);
END;
$$;
$mig$;
  EXECUTE 'DROP FUNCTION IF EXISTS public.open_subscription_commerce_usage_account(uuid,text,jsonb)';
  EXECUTE 'DROP FUNCTION IF EXISTS public.record_subscription_commerce_usage(uuid,uuid,text,bigint,text,jsonb)';
  EXECUTE 'DROP TABLE IF EXISTS public.subscription_commerce_usage_events';
  EXECUTE 'DROP TABLE IF EXISTS public.subscription_commerce_usage_accounts';
END
$switchover$;
DO $grants$
BEGIN
  IF to_regprocedure('public.freeze_subscription_commerce_refund(jsonb)') IS NOT NULL THEN
    REVOKE ALL ON FUNCTION public.freeze_subscription_commerce_refund(jsonb) FROM PUBLIC,anon,authenticated;
    GRANT EXECUTE ON FUNCTION public.freeze_subscription_commerce_refund(jsonb) TO service_role;
  END IF;
END
$grants$;

-- ===== re-applied from 20261208105714_subscription_lifecycle_intents_retirement.sql =====
DO $switchover$
BEGIN
  IF to_regprocedure('public.commit_subscription_lifecycle(jsonb,jsonb)') IS NULL
     OR to_regclass('public.subscription_lifecycle_operations') IS NULL THEN
    RETURN;
  END IF;
  EXECUTE $mig$
CREATE OR REPLACE FUNCTION public.commit_subscription_lifecycle(p_identity jsonb, p_decision jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  v_op uuid; v_actor uuid; v_state jsonb; v_next jsonb; v_request jsonb; v_policy jsonb;
  v_row public.subscriptions%ROWTYPE; v_old public.subscription_lifecycle_operations%ROWTYPE;
  v_tx public.transactions%ROWTYPE; v_quote jsonb; v_settlement jsonb; v_transaction uuid;
  v_target jsonb; v_scheduled jsonb; v_currency jsonb; v_minor integer; v_amount numeric;
  v_receipt jsonb; v_at timestamptz; v_operation text; v_current_publication jsonb;
  v_expected_downgraded_at jsonb; v_effective_downgrade numeric; v_starts_paid_period boolean:=false; v_target_draft jsonb;
BEGIN
  IF jsonb_typeof(p_identity) IS DISTINCT FROM 'object' OR jsonb_typeof(p_decision) IS DISTINCT FROM 'object'
    OR NOT p_identity ?& ARRAY['operationId','state','request','policy','actorId','subject','quote','settlement','approval','revisionChanges']
    OR ((SELECT count(*) FROM jsonb_object_keys(p_identity)) <> 10
      AND NOT ((SELECT count(*) FROM jsonb_object_keys(p_identity))=11 AND p_identity ? 'capture'))
    OR NOT p_decision ?& ARRAY['expectedVersion','expectedRevisionId','next','access','retryAt','audit']
    OR (SELECT count(*) FROM jsonb_object_keys(p_decision)) <> 6
    OR jsonb_typeof(p_decision->'audit') IS DISTINCT FROM 'object'
    OR jsonb_typeof(p_decision->'retryAt') IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'Invalid lifecycle identity'; END IF;
  v_op := (p_identity->>'operationId')::uuid; v_actor := (p_identity->>'actorId')::uuid;
  v_state := p_identity->'state'; v_request := p_identity->'request'; v_policy := p_identity->'policy'; v_next := p_decision->'next';
  v_operation := v_request->>'operation';
  IF v_op IS NULL OR v_actor IS NULL THEN RAISE EXCEPTION 'Lifecycle identity required'; END IF;
  -- Operation lock precedes the subscription lock; exact replay is read before current-state CAS.
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_lifecycle_operation:' || v_op::text,0));
  SELECT * INTO v_old FROM public.subscription_lifecycle_operations WHERE operation_id = v_op;
  IF FOUND THEN
    IF v_old.kind <> 'transition' OR v_old.identity IS DISTINCT FROM p_identity THEN RAISE EXCEPTION 'Lifecycle replay conflicts'; END IF;
    RETURN v_old.receipt;
  END IF;
  SELECT * INTO v_row FROM public.subscriptions WHERE id = (v_state->>'id')::uuid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Existing lifecycle subscription required'; END IF;
  PERFORM public.assert_subscription_lifecycle_binding(v_row);
  SELECT canonical_plan INTO v_current_publication FROM public.subscription_plan_publication_events WHERE revision_id=v_row.plan_revision_id AND plan_id=v_row.plan_id;
  SELECT e.canonical_plan,d.snapshot INTO v_target,v_target_draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.plan_id=(v_next->>'planId')::uuid AND e.revision_id=(v_next->>'revisionId')::uuid;
  IF jsonb_typeof(p_identity->'revisionChanges') IS DISTINCT FROM 'array'
    OR EXISTS(SELECT value FROM jsonb_array_elements(p_identity->'revisionChanges')
      EXCEPT SELECT value FROM jsonb_array_elements(coalesce(v_current_publication#>'{configuration,subscription_revision_changes}','[]'::jsonb)
        ||coalesce(v_target#>'{configuration,subscription_revision_changes}','[]'::jsonb)))
    OR EXISTS(SELECT value FROM jsonb_array_elements(coalesce(v_current_publication#>'{configuration,subscription_revision_changes}','[]'::jsonb))
      EXCEPT SELECT value FROM jsonb_array_elements(p_identity->'revisionChanges')) THEN RAISE EXCEPTION 'Exact owner-published revision directions required'; END IF;
  v_starts_paid_period:=coalesce(v_operation='upgrade' AND v_policy->>'billing'='not_applicable'
    AND EXISTS(SELECT 1 FROM public.subscription_plan_drafts WHERE id=v_row.plan_revision_id AND snapshot->>'purchaseMode'='free')
    AND v_target_draft->>'purchaseMode'='self_service'
    AND jsonb_typeof(v_target#>'{configuration,subscription_lifecycle}')='object'
    AND v_target#>>'{configuration,subscription_lifecycle,productId}'=v_state->>'productId'
    AND v_target#>>'{configuration,subscription_lifecycle,billing}' IS DISTINCT FROM 'not_applicable',false);
  IF v_operation IN ('upgrade','downgrade') AND NOT EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_identity->'revisionChanges') change
      WHERE change->'fromRevisionId'=v_state->'revisionId' AND change->>'operation'=v_operation
        AND change->'toRevisionId'=CASE WHEN v_operation='upgrade' THEN p_identity#>'{quote,revisionId}' ELSE v_request->'targetRevisionId' END
  ) THEN RAISE EXCEPTION 'Owner-published transition direction required'; END IF;
  IF v_row.lifecycle_state IS DISTINCT FROM v_state OR v_row.lifecycle_policy IS DISTINCT FROM v_policy
    OR v_request->'subject' IS DISTINCT FROM v_state->'subject' OR p_identity->'subject' IS DISTINCT FROM v_state->'subject'
    OR v_request->'subscriptionId' IS DISTINCT FROM v_state->'id'
    OR v_request->'expectedVersion' IS DISTINCT FROM v_state->'version' OR v_request->'expectedRevisionId' IS DISTINCT FROM v_state->'revisionId'
    OR p_decision->'expectedVersion' IS DISTINCT FROM v_state->'version' OR p_decision->'expectedRevisionId' IS DISTINCT FROM v_state->'revisionId'
    OR v_next->'id' IS DISTINCT FROM v_state->'id' OR v_next->'subject' IS DISTINCT FROM v_state->'subject'
    OR v_next->'productId' IS DISTINCT FROM v_state->'productId'
    OR (v_next->>'version')::numeric IS DISTINCT FROM (v_state->>'version')::numeric + 1
    OR p_decision#>>'{audit,actorId}' IS DISTINCT FROM v_actor::text
    OR p_decision#>'{audit,policyId}' IS DISTINCT FROM v_policy->'id'
    OR p_decision#>'{audit,policyVersion}' IS DISTINCT FROM v_policy->'version'
    OR p_decision#>>'{audit,operation}' IS DISTINCT FROM v_operation
    OR p_decision#>'{audit,reason}' IS DISTINCT FROM v_request->'reason'
    OR length(btrim(v_request->>'reason')) = 0
    OR (p_decision#>>'{audit,at}')::numeric > extract(epoch FROM clock_timestamp()) * 1000
    OR v_operation NOT IN ('upgrade','renew','downgrade','cancel','expire','payment_failed','suspend','reactivate') THEN
    RAISE EXCEPTION 'Lifecycle CAS, subject, policy or audit differs';
  END IF;
  -- Owner decision (WS6): suspend/reactivate approval branches are removed.
  IF p_identity->'approval' IS DISTINCT FROM 'null'::jsonb OR v_request ? 'approvalId'
    THEN RAISE EXCEPTION 'Lifecycle approval evidence is not applicable'; END IF;
  SELECT canonical_plan INTO v_target FROM public.subscription_plan_publication_events
    WHERE plan_id=(v_next->>'planId')::uuid AND revision_id=(v_next->>'revisionId')::uuid;
  IF v_target IS NULL OR v_target->>'productId' IS DISTINCT FROM v_state->>'productId'
    OR v_target->>'id' IS DISTINCT FROM v_next->>'planId'
    OR (NOT v_starts_paid_period AND v_target#>'{configuration,subscription_lifecycle}' IS DISTINCT FROM v_policy) THEN RAISE EXCEPTION 'Published target and exact policy required'; END IF;
  IF v_next->'scheduledChange' IS DISTINCT FROM 'null'::jsonb THEN
    SELECT canonical_plan INTO v_scheduled FROM public.subscription_plan_publication_events
      WHERE plan_id=(v_next#>>'{scheduledChange,planId}')::uuid AND revision_id=(v_next#>>'{scheduledChange,revisionId}')::uuid;
    IF v_scheduled IS NULL OR v_scheduled->>'productId' IS DISTINCT FROM v_state->>'productId' THEN RAISE EXCEPTION 'Published scheduled target required'; END IF;
  END IF;
  IF v_starts_paid_period THEN
    IF v_next ? 'validity' OR v_next->'renewalEnabled' IS DISTINCT FROM 'true'::jsonb
      OR ((v_target#>'{configuration,subscription_lifecycle}' ? 'readOnlyDurationMs')
        AND v_next->'downgradedAt' IS DISTINCT FROM 'null'::jsonb)
      OR ((NOT (v_target#>'{configuration,subscription_lifecycle}' ? 'readOnlyDurationMs')) AND v_next ? 'downgradedAt')
      THEN RAISE EXCEPTION 'First paid period state differs'; END IF;
  ELSIF v_policy ? 'readOnlyDurationMs' THEN
    IF jsonb_typeof(p_decision#>'{audit,at}') IS DISTINCT FROM 'number' THEN RAISE EXCEPTION 'Invalid lifecycle retention event time'; END IF;
    IF (p_decision#>>'{audit,at}')::numeric NOT BETWEEN 0 AND 9007199254740991
      OR (p_decision#>>'{audit,at}')::numeric <> trunc((p_decision#>>'{audit,at}')::numeric) THEN RAISE EXCEPTION 'Invalid lifecycle retention event time'; END IF;
    v_expected_downgraded_at := v_state->'downgradedAt';
    IF v_operation='downgrade' AND v_request->>'timing'='immediate' THEN
      v_effective_downgrade := (p_decision#>>'{audit,at}')::numeric;
    ELSIF v_operation='renew' AND v_state->'scheduledChange' <> 'null'::jsonb THEN
      v_effective_downgrade := (v_state#>>'{scheduledChange,effectiveAt}')::numeric;
    END IF;
    IF v_effective_downgrade IS NOT NULL THEN
      IF v_expected_downgraded_at='null'::jsonb THEN v_expected_downgraded_at := to_jsonb(v_effective_downgrade);
      ELSE v_expected_downgraded_at := to_jsonb(least((v_expected_downgraded_at#>>'{}')::numeric,v_effective_downgrade)); END IF;
    END IF;
    IF v_next->'downgradedAt' IS DISTINCT FROM v_expected_downgraded_at THEN RAISE EXCEPTION 'Lifecycle retention clock differs'; END IF;
  END IF;
  IF p_identity ? 'capture' AND v_operation NOT IN ('upgrade','renew') THEN RAISE EXCEPTION 'Capture evidence applies only to paid lifecycle settlement'; END IF;
  IF v_operation IN ('upgrade','renew') THEN
    v_quote := p_identity->'quote'; v_settlement := p_identity->'settlement';
    -- JSON null/missing numerics produce SQL NULL in comparisons. Validate the exact
    -- payment envelopes before any binding/expiry comparison so malformed evidence
    -- cannot make a rejection predicate unknown and pass through PL/pgSQL IF.
    IF jsonb_typeof(v_quote) IS DISTINCT FROM 'object' OR jsonb_typeof(v_settlement) IS DISTINCT FROM 'object' THEN
      RAISE EXCEPTION 'Invalid lifecycle payment evidence';
    END IF;
    IF (SELECT count(*) FROM jsonb_object_keys(v_quote)) <> 13
      OR NOT v_quote ?& ARRAY['id','subscriptionId','subject','stateVersion','operation','planId','revisionId','productId','currency','amountMinor','periodStartsAt','periodEndsAt','validUntil']
      OR (SELECT count(*) FROM jsonb_object_keys(v_settlement)) <> 12
      OR NOT v_settlement ?& ARRAY['id','quoteId','subscriptionId','subject','stateVersion','revisionId','amountMinor','currency','operation','kind','recordedAt','validUntil']
      OR EXISTS (SELECT 1 FROM jsonb_each(v_quote) item WHERE item.key IN ('id','subscriptionId','operation','planId','revisionId','productId','currency') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
      OR EXISTS (SELECT 1 FROM jsonb_each(v_settlement) item WHERE item.key IN ('id','quoteId','subscriptionId','revisionId','currency','operation','kind') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
      OR EXISTS (SELECT 1 FROM jsonb_each(v_quote) item WHERE item.key IN ('stateVersion','amountMinor','periodStartsAt','periodEndsAt','validUntil')
        AND CASE WHEN jsonb_typeof(item.value)='number' THEN
          (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric <> trunc((item.value#>>'{}')::numeric) ELSE true END)
      OR EXISTS (SELECT 1 FROM jsonb_each(v_settlement) item WHERE item.key IN ('stateVersion','amountMinor','recordedAt','validUntil')
        AND NOT (item.key='validUntil' AND item.value='null'::jsonb)
        AND CASE WHEN jsonb_typeof(item.value)='number' THEN
          (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric <> trunc((item.value#>>'{}')::numeric) ELSE true END) THEN
      RAISE EXCEPTION 'Invalid lifecycle payment evidence';
    END IF;
    IF v_settlement->>'kind' IS DISTINCT FROM 'verified_payment' THEN RAISE EXCEPTION 'Approved invoice owner is unavailable'; END IF;
    IF p_identity ? 'capture' AND NOT EXISTS(
      SELECT 1 FROM public.subscription_commerce_captures c
      JOIN public.subscription_commerce_quotes q ON q.id=c.quote_id AND q.provider_order_id=c.provider_order_id
      JOIN public.subscription_commerce_settlements s ON s.quote_id=q.id AND s.provider_payment_id=c.provider_payment_id
      WHERE s.id=(v_settlement->>'id')::uuid AND q.id=(v_quote->>'id')::uuid
        AND q.quote->'actorId'=p_identity->'actorId'
        AND public.subscription_commerce_has_timely_capture(v_quote,c.provider_payment_id,s.id)
        AND p_identity->'capture'=jsonb_build_object('eventId',c.event_id,'actorId',q.quote->'actorId','quoteId',q.id,'settlementId',s.id,
          'productId',q.quote->'productId','subscriptionId',q.quote->'subscriptionId','subject',q.quote->'subject','stateVersion',q.quote->'stateVersion',
          'revisionId',q.quote->'revisionId','amountMinor',c.amount_minor,'currency',c.currency,'providerPaymentId',c.provider_payment_id,
          'providerOrderId',c.provider_order_id,'capturedAt',c.captured_at_ms,'paymentCreatedAt',c.payment_created_at_ms,'quoteCreatedAt',q.quote->'createdAt')
    ) THEN RAISE EXCEPTION 'Lifecycle capture witness differs from immutable payment owner'; END IF;
    IF v_settlement->'quoteId' IS DISTINCT FROM v_quote->'id' OR v_request->'quoteId' IS DISTINCT FROM v_quote->'id'
      OR v_request->'settlementId' IS DISTINCT FROM v_settlement->'id'
      OR v_quote->'subscriptionId' IS DISTINCT FROM v_state->'id' OR v_settlement->'subscriptionId' IS DISTINCT FROM v_state->'id'
      OR v_quote->'subject' IS DISTINCT FROM v_state->'subject' OR v_settlement->'subject' IS DISTINCT FROM v_state->'subject'
      OR v_quote->'stateVersion' IS DISTINCT FROM v_state->'version' OR v_settlement->'stateVersion' IS DISTINCT FROM v_state->'version'
      OR v_quote->'productId' IS DISTINCT FROM v_state->'productId' OR v_quote->'revisionId' IS DISTINCT FROM v_next->'revisionId'
      OR v_quote->'planId' IS DISTINCT FROM v_next->'planId' OR v_settlement->'revisionId' IS DISTINCT FROM v_next->'revisionId'
      OR v_quote->>'operation' IS DISTINCT FROM v_operation OR v_settlement->>'operation' IS DISTINCT FROM v_operation
      OR v_quote->'currency' IS DISTINCT FROM v_settlement->'currency' OR v_quote->'amountMinor' IS DISTINCT FROM v_settlement->'amountMinor'
      OR v_quote->'periodStartsAt' IS DISTINCT FROM v_next->'periodStartsAt' OR v_quote->'periodEndsAt' IS DISTINCT FROM v_next->'periodEndsAt'
      OR ((v_quote->>'validUntil')::numeric <= extract(epoch FROM clock_timestamp()) * 1000
        AND (NOT (p_identity ? 'capture') OR NOT public.subscription_commerce_has_timely_capture(v_quote,NULL,(v_settlement->>'id')::uuid)))
      OR (v_settlement->>'recordedAt')::numeric > (p_decision#>>'{audit,at}')::numeric
      OR (v_settlement->'validUntil' <> 'null'::jsonb AND (v_settlement->>'validUntil')::numeric <= extract(epoch FROM clock_timestamp()) * 1000) THEN RAISE EXCEPTION 'Settlement lifecycle binding differs'; END IF;
    SELECT value INTO v_currency FROM jsonb_array_elements(v_target#>'{configuration,subscription_authoring,currencies}') WHERE value->>'code'=v_quote->>'currency';
    IF v_currency IS NULL THEN RAISE EXCEPTION 'Explicit published currency required'; END IF;
    v_minor := (v_currency->>'minorUnit')::integer;
    -- The decision engine exposes safe-integer minor amounts; higher precision cannot represent
    -- any nonzero numeric(10,2) owner amount in that public contract.
    IF v_minor IS NULL OR v_minor < 0 OR v_minor > length('9007199254740991') THEN RAISE EXCEPTION 'Currency precision exceeds exact execution bounds'; END IF;
    v_transaction := (v_settlement->>'id')::uuid;
    SELECT * INTO v_tx FROM public.transactions WHERE id=v_transaction FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Completed transaction owner required'; END IF;
    v_amount := v_tx.amount * power(10::numeric,v_minor);
    IF v_tx.status <> 'completed' OR v_tx.subscription_id IS DISTINCT FROM v_row.id OR v_tx.product_id IS DISTINCT FROM v_row.product_id
      OR v_tx.user_id IS DISTINCT FROM v_row.user_id OR v_tx.organization_id IS DISTINCT FROM v_row.organization_id
      OR v_tx.transaction_type IS DISTINCT FROM (CASE WHEN v_operation='upgrade' THEN 'upgrade' ELSE 'subscription' END)
      OR v_tx.currency IS DISTINCT FROM v_quote->>'currency' OR v_amount <> trunc(v_amount)
      OR v_amount IS DISTINCT FROM (v_quote->>'amountMinor')::numeric
      OR (v_state#>>'{subject,kind}'='organization' AND v_tx.organization_id IS DISTINCT FROM (v_state#>>'{subject,id}')::uuid)
      OR (v_state#>>'{subject,kind}'='user' AND v_tx.user_id IS DISTINCT FROM (v_state#>>'{subject,id}')::uuid)
      OR floor(extract(epoch FROM v_tx.updated_at)*1000) IS DISTINCT FROM (v_settlement->>'recordedAt')::numeric
      OR v_tx.metadata->'subscription_lifecycle' IS DISTINCT FROM jsonb_build_object('productId',v_state->'productId','quote',v_quote,'settlement',v_settlement,'currencyMinorUnit',v_minor) THEN
      RAISE EXCEPTION 'Completed transaction evidence differs';
    END IF;
    -- Unique transaction_id additionally serializes competing subscription/operation claims.
    IF EXISTS (SELECT 1 FROM public.subscription_lifecycle_operations WHERE transaction_id=v_transaction) THEN RAISE EXCEPTION 'Settlement already consumed'; END IF;
  ELSIF p_identity->'quote' IS DISTINCT FROM 'null'::jsonb OR p_identity->'settlement' IS DISTINCT FROM 'null'::jsonb THEN
    RAISE EXCEPTION 'Settlement is not applicable to lifecycle operation';
  END IF;
  -- The trusted worker's existing decision engine owns business transitions. SQL verifies owner
  -- evidence and an exact CAS; it does not add alternate business rules or silently recover errors.
  v_at := clock_timestamp();
  v_receipt := jsonb_build_object('operationId',v_op,'decision',p_decision,'committedAt',v_at);
  INSERT INTO public.subscription_lifecycle_operations(operation_id,subscription_id,actor_id,transaction_id,kind,identity,receipt,committed_at)
    VALUES(v_op,v_row.id,v_actor,v_transaction,'transition',p_identity,v_receipt,v_at);
  UPDATE public.subscriptions SET lifecycle_state=v_next,
    lifecycle_policy=CASE WHEN v_starts_paid_period THEN v_target#>'{configuration,subscription_lifecycle}' ELSE v_row.lifecycle_policy END,
    plan_code=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target->>'code' ELSE v_row.plan_code END,
    plan_type=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target_draft->>'name' ELSE v_row.plan_type END,
    features=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target_draft->'features' ELSE v_row.features END,
    plan_amount=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.amount ELSE v_row.plan_amount END,
    billing_cycle=CASE WHEN v_operation IN ('upgrade','renew') THEN
      (SELECT CASE value->>'intervalUnit' WHEN 'month' THEN 'monthly' WHEN 'year' THEN 'yearly' END
        FROM public.subscription_commerce_quotes cq, LATERAL jsonb_array_elements(v_target_draft->'prices') value
        WHERE cq.id=(v_quote->>'id')::uuid AND value->'id'=cq.quote->'priceId') ELSE v_row.billing_cycle END,
    razorpay_order_id=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.razorpay_order_id ELSE v_row.razorpay_order_id END,
    razorpay_payment_id=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.razorpay_payment_id ELSE v_row.razorpay_payment_id END,
    plan_id=(v_next->>'planId')::uuid,
    metadata=CASE WHEN v_operation IN ('renew','upgrade')
      AND (v_starts_paid_period OR (v_quote->>'periodEndsAt')::numeric>(v_row.metadata#>>'{subscription_execution,subscriptionEndsAt}')::numeric)
      THEN jsonb_set(v_row.metadata,'{subscription_execution,subscriptionEndsAt}',v_quote->'periodEndsAt') ELSE v_row.metadata END,
    plan_revision_id=(v_next->>'revisionId')::uuid, status=v_next->>'status',auto_renew=(v_next->>'renewalEnabled')::boolean,
    paused_at=CASE WHEN v_operation='suspend' THEN to_timestamp((p_decision#>>'{audit,at}')::numeric/1000) WHEN v_operation='reactivate' THEN NULL ELSE v_row.paused_at END,
    cancellation_reason=CASE WHEN v_operation='cancel' THEN v_request->>'reason' ELSE v_row.cancellation_reason END,
    cancelled_by=CASE WHEN v_operation='cancel' THEN v_actor::text ELSE v_row.cancelled_by END,
    subscription_start_date=to_timestamp((v_next->>'periodStartsAt')::numeric/1000),
    subscription_end_date=to_timestamp((v_next->>'periodEndsAt')::numeric/1000),
    cancelled_at=CASE WHEN v_next->'cancelledAt'='null'::jsonb THEN NULL ELSE to_timestamp((v_next->>'cancelledAt')::numeric/1000) END
    WHERE id=v_row.id AND lifecycle_state=v_state AND plan_revision_id=(v_state->>'revisionId')::uuid;
  IF NOT FOUND THEN RAISE EXCEPTION 'Lifecycle compare-and-set failed'; END IF;
  RETURN v_receipt;
END;
$function$


$mig$;
END
$switchover$;
DROP TABLE IF EXISTS public.subscription_lifecycle_effect_intents;
DO $grants$
BEGIN
  IF to_regprocedure('public.commit_subscription_lifecycle(jsonb,jsonb)') IS NOT NULL THEN
    REVOKE ALL ON FUNCTION public.commit_subscription_lifecycle(jsonb,jsonb) FROM PUBLIC,anon,authenticated;
    GRANT EXECUTE ON FUNCTION public.commit_subscription_lifecycle(jsonb,jsonb) TO service_role;
  END IF;
END
$grants$;

-- ===== re-applied from 20261208105719_subscription_lifecycle_columns.sql =====
DO $phase1$
BEGIN
  IF to_regclass('public.subscriptions') IS NULL
     OR NOT EXISTS (SELECT 1 FROM information_schema.columns
                    WHERE table_schema = 'public' AND table_name = 'subscriptions' AND column_name = 'lifecycle_state') THEN
    RETURN;
  END IF;

  ALTER TABLE public.subscriptions
    ADD COLUMN IF NOT EXISTS lifecycle_version integer,
    ADD COLUMN IF NOT EXISTS trial_ends_at timestamptz,
    ADD COLUMN IF NOT EXISTS payment_failed_at timestamptz,
    ADD COLUMN IF NOT EXISTS scheduled_change jsonb,
    ADD COLUMN IF NOT EXISTS downgraded_at timestamptz,
    ADD COLUMN IF NOT EXISTS validity text;

  UPDATE public.subscriptions SET
    lifecycle_version = (lifecycle_state->>'version')::numeric::integer,
    trial_ends_at = CASE WHEN lifecycle_state->>'trialEndsAt' IS NULL THEN NULL
      ELSE to_timestamp((lifecycle_state->>'trialEndsAt')::numeric / 1000.0) END,
    payment_failed_at = CASE WHEN lifecycle_state->>'paymentFailedAt' IS NULL THEN NULL
      ELSE to_timestamp((lifecycle_state->>'paymentFailedAt')::numeric / 1000.0) END,
    scheduled_change = lifecycle_state->'scheduledChange',
    downgraded_at = CASE WHEN lifecycle_state->>'downgradedAt' IS NULL THEN NULL
      ELSE to_timestamp((lifecycle_state->>'downgradedAt')::numeric / 1000.0) END,
    validity = lifecycle_state->>'validity'
  WHERE lifecycle_state IS NOT NULL;
END
$phase1$;

-- ===== re-applied from 20261208112800_subscription_operations_consolidation_phase1.sql =====
CREATE TABLE IF NOT EXISTS public.subscription_operations (
  operation_id uuid PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('catalog_installation','catalog_transition','catalog_availability')),
  product_id uuid NOT NULL REFERENCES public.products(id),
  actor_id uuid NOT NULL REFERENCES public.users(id),
  command jsonb NOT NULL,
  receipt jsonb NOT NULL,
  committed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS subscription_operations_product_kind_idx
  ON public.subscription_operations(product_id, kind);
REVOKE ALL ON public.subscription_operations FROM PUBLIC,anon,authenticated,service_role;
GRANT SELECT ON public.subscription_operations TO service_role;
DO $copy$
BEGIN
  IF to_regclass('public.subscription_catalog_installations') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,committed_at)
    SELECT operation_id,'catalog_installation',product_id,actor_id,command,receipt,installed_at
      FROM public.subscription_catalog_installations
    ON CONFLICT DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_catalog_transition_operations') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,committed_at)
    SELECT operation_id,
      CASE WHEN command ? 'replacements' THEN 'catalog_transition'
           WHEN command ? 'entries' THEN 'catalog_availability'
           ELSE 'catalog_transition' END,
      product_id,actor_id,command,receipt,committed_at
      FROM public.subscription_catalog_transition_operations
    ON CONFLICT DO NOTHING;
  END IF;
END
$copy$;
DO $switchover$
BEGIN
  IF to_regprocedure('public.install_subscription_catalog_candidates(jsonb)') IS NULL
     OR to_regprocedure('public.commit_subscription_catalog_transition(jsonb)') IS NULL
     OR to_regprocedure('public.commit_subscription_catalog_availability(jsonb)') IS NULL THEN
    RETURN;
  END IF;
  EXECUTE $mig1$
CREATE OR REPLACE FUNCTION public.install_subscription_catalog_candidates(p_command jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE v_op uuid; v_product uuid; v_actor uuid; v_entry jsonb; v_plan jsonb;
  v_id uuid; v_old public.plans%ROWTYPE; v_prior public.subscription_operations%ROWTYPE;
  v_expected jsonb; v_actual jsonb; v_preserved jsonb; v_after jsonb; v_receipt jsonb;
BEGIN
  IF jsonb_typeof(p_command) IS DISTINCT FROM 'object'
    OR (SELECT count(*) FROM jsonb_object_keys(p_command))<>6
    OR NOT p_command ?& ARRAY['schemaVersion','operationId','actorId','productId','approvalReference','entries']
    OR p_command->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR jsonb_typeof(p_command->'approvalReference') IS DISTINCT FROM 'string'
    OR btrim(p_command->>'approvalReference')=''
    OR jsonb_typeof(p_command->'entries') IS DISTINCT FROM 'array'
    OR jsonb_array_length(p_command->'entries')=0
    THEN RAISE EXCEPTION 'Explicit canonical catalog installation required'; END IF;
  v_op:=(p_command->>'operationId')::uuid; v_product:=(p_command->>'productId')::uuid;
  v_actor:=(p_command->>'actorId')::uuid;
  IF v_op IS NULL OR v_product IS NULL OR v_actor IS NULL THEN RAISE EXCEPTION 'Exact identities required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_installation:'||v_op::text,0));
  SELECT * INTO v_prior FROM public.subscription_operations WHERE operation_id=v_op AND kind='catalog_installation';
  IF FOUND THEN
    IF v_prior.command IS DISTINCT FROM p_command THEN RAISE EXCEPTION 'Catalog installation replay conflicts'; END IF;
    RETURN v_prior.receipt;
  END IF;
  -- Canonical product lock also blocks concurrent foreign-key candidate inserts.
  PERFORM id FROM public.products WHERE id=v_product FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Canonical product unavailable'; END IF;
  PERFORM id FROM public.plans WHERE product_id=v_product ORDER BY id FOR UPDATE;
  IF (SELECT count(*) FROM jsonb_array_elements(p_command->'entries'))<>(SELECT count(DISTINCT x->>'reference') FROM jsonb_array_elements(p_command->'entries') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'entries'))<>(SELECT count(DISTINCT x#>>'{plan,id}') FROM jsonb_array_elements(p_command->'entries') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'entries'))<>(SELECT count(DISTINCT x#>>'{plan,plan_code}') FROM jsonb_array_elements(p_command->'entries') x)
    THEN RAISE EXCEPTION 'Duplicate source or canonical identity'; END IF;
  PERFORM id FROM public.subscriptions WHERE product_id=v_product ORDER BY id FOR UPDATE;
  SELECT jsonb_build_object(
    'purchases',(SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]'::jsonb) FROM public.subscriptions s WHERE s.product_id=v_product),
    'drafts',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.id),'[]'::jsonb) FROM public.subscription_plan_drafts d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product),
    'publications',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.plan_id),'[]'::jsonb) FROM public.subscription_plan_publications d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product),
    'events',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.id),'[]'::jsonb) FROM public.subscription_plan_publication_events d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product)
  ) INTO v_preserved;
  FOR v_entry IN SELECT value FROM jsonb_array_elements(p_command->'entries') LOOP
    IF jsonb_typeof(v_entry) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(v_entry))<>3
      OR NOT v_entry ?& ARRAY['reference','expected','plan'] OR jsonb_typeof(v_entry->'reference') IS DISTINCT FROM 'string'
      OR btrim(v_entry->>'reference')='' THEN RAISE EXCEPTION 'Exact source entry required'; END IF;
    v_plan:=v_entry->'plan';
    IF jsonb_typeof(v_plan) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(v_plan))<>11
      OR NOT v_plan ?& ARRAY['id','plan_code','product_id','name','business_type','applicable_entities','pricing_matrix','base_features','entity_config','display_order','is_active']
      OR (v_plan->>'product_id')::uuid IS DISTINCT FROM v_product OR v_plan->'is_active' IS DISTINCT FROM 'false'::jsonb
      OR jsonb_typeof(v_plan->'plan_code') IS DISTINCT FROM 'string' OR (v_plan->>'plan_code' ~ '^pln_[0-9a-f]{32}$') IS DISTINCT FROM true
      OR jsonb_typeof(v_plan->'name') IS DISTINCT FROM 'string' OR btrim(v_plan->>'name')=''
      OR jsonb_typeof(v_plan->'business_type') IS DISTINCT FROM 'string' OR btrim(v_plan->>'business_type')=''
      OR jsonb_typeof(v_plan->'applicable_entities') IS DISTINCT FROM 'array' OR jsonb_array_length(v_plan->'applicable_entities')=0
      OR jsonb_typeof(v_plan->'pricing_matrix') IS DISTINCT FROM 'object' OR jsonb_typeof(v_plan->'entity_config') IS DISTINCT FROM 'object'
      OR (v_plan->'base_features'<>'null'::jsonb AND jsonb_typeof(v_plan->'base_features') IS DISTINCT FROM 'array')
      OR (v_plan->'display_order'<>'null'::jsonb AND (jsonb_typeof(v_plan->'display_order') IS DISTINCT FROM 'number'
        OR (v_plan->>'display_order')::numeric<>trunc((v_plan->>'display_order')::numeric)
        OR (v_plan->>'display_order')::numeric NOT BETWEEN -2147483648 AND 2147483647))
      THEN RAISE EXCEPTION 'Inactive generic canonical candidate fields required'; END IF;
    v_id:=(v_plan->>'id')::uuid;
    IF v_id IS NULL THEN RAISE EXCEPTION 'Candidate plan identity required'; END IF;
    IF EXISTS(SELECT 1 FROM jsonb_array_elements(v_plan->'applicable_entities') a WHERE jsonb_typeof(a) IS DISTINCT FROM 'string' OR btrim(a#>>'{}')='')
      OR jsonb_array_length(v_plan->'applicable_entities')<>(SELECT count(DISTINCT a) FROM jsonb_array_elements(v_plan->'applicable_entities') a)
      THEN RAISE EXCEPTION 'Explicit unique audiences required'; END IF;
    SELECT * INTO v_old FROM public.plans WHERE id=v_id FOR UPDATE;
    v_expected:=v_entry->'expected';
    IF FOUND THEN
      IF jsonb_typeof(v_expected) IS DISTINCT FROM 'object' OR to_jsonb(v_old) IS DISTINCT FROM v_expected
        OR v_old.product_id<>v_product OR v_old.is_active IS DISTINCT FROM false
        OR (to_jsonb(v_old)-'created_at'-'updated_at'-'entity_config') IS DISTINCT FROM (v_plan-'entity_config')
        OR EXISTS(SELECT 1 FROM public.subscriptions WHERE plan_id=v_id)
        OR EXISTS(SELECT 1 FROM public.subscription_plan_publications WHERE plan_id=v_id)
        OR EXISTS(SELECT 1 FROM public.subscription_plan_publication_events WHERE plan_id=v_id)
        THEN RAISE EXCEPTION 'Existing candidate baseline or protected history differs'; END IF;
      IF EXISTS(SELECT 1 FROM jsonb_each(v_old.entity_config) prior WHERE prior.key NOT LIKE 'subscription\_%' ESCAPE '\'
        AND (v_plan->'entity_config'->prior.key) IS DISTINCT FROM prior.value)
        THEN RAISE EXCEPTION 'Unrelated existing owner configuration must be preserved'; END IF;
      UPDATE public.plans SET entity_config=v_plan->'entity_config' WHERE id=v_id;
    ELSE
      IF v_expected IS DISTINCT FROM 'null'::jsonb OR EXISTS(SELECT 1 FROM public.plans WHERE plan_code=v_plan->>'plan_code') THEN RAISE EXCEPTION 'Explicit absence and unique generic code required'; END IF;
      INSERT INTO public.plans(id,plan_code,product_id,name,business_type,applicable_entities,pricing_matrix,base_features,entity_config,display_order,is_active)
        VALUES(v_id,v_plan->>'plan_code',v_product,v_plan->>'name',v_plan->>'business_type',
          ARRAY(SELECT jsonb_array_elements_text(v_plan->'applicable_entities')),v_plan->'pricing_matrix',
          CASE WHEN v_plan->'base_features'='null'::jsonb THEN NULL ELSE v_plan->'base_features' END,
          v_plan->'entity_config',(v_plan->>'display_order')::integer,false);
    END IF;
    SELECT to_jsonb(p)-'created_at'-'updated_at' INTO v_actual FROM public.plans p WHERE p.id=v_id;
    IF v_actual IS DISTINCT FROM v_plan THEN RAISE EXCEPTION 'Persisted canonical candidate differs from validated owner terms'; END IF;
  END LOOP;
  SELECT jsonb_build_object(
    'purchases',(SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]'::jsonb) FROM public.subscriptions s WHERE s.product_id=v_product),
    'drafts',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.id),'[]'::jsonb) FROM public.subscription_plan_drafts d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product),
    'publications',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.plan_id),'[]'::jsonb) FROM public.subscription_plan_publications d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product),
    'events',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.id),'[]'::jsonb) FROM public.subscription_plan_publication_events d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product)
  ) INTO v_after;
  IF v_preserved IS DISTINCT FROM v_after THEN RAISE EXCEPTION 'Historical catalog and purchases must be preserved'; END IF;
  v_receipt:=jsonb_build_object('operationId',v_op,'actorId',v_actor,'command',p_command,
    'planIds',(SELECT jsonb_agg(x#>'{plan,id}' ORDER BY ordinal) FROM jsonb_array_elements(p_command->'entries') WITH ORDINALITY r(x,ordinal)));
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt) VALUES(v_op,'catalog_installation',v_product,v_actor,p_command,v_receipt);
  RETURN v_receipt;
END;
$function$


$mig1$;
  EXECUTE $mig2$
CREATE OR REPLACE FUNCTION public.commit_subscription_catalog_transition(p_command jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE op uuid; product uuid; prior public.subscription_operations%ROWTYPE;
  expected jsonb; actual jsonb; replacement jsonb; receipt jsonb; ids uuid[];
BEGIN
  IF jsonb_typeof(p_command) IS DISTINCT FROM 'object'
    OR (SELECT count(*) FROM jsonb_object_keys(p_command))<>10
    OR NOT p_command ?& ARRAY['schemaVersion','operationId','productId','actorId','approvalReference','effectiveAt',
      'expectedPlans','replacements','retainedSubscriptions','preservation']
    OR p_command->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR p_command->>'preservation' IS DISTINCT FROM 'retain_original_purchases_and_history'
    OR jsonb_typeof(p_command->'approvalReference') IS DISTINCT FROM 'string'
    OR btrim(p_command->>'approvalReference')='' THEN RAISE EXCEPTION 'Explicit transition identity and preservation required'; END IF;
  op:=(p_command->>'operationId')::uuid; product:=(p_command->>'productId')::uuid;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_transition:'||op::text,0));
  SELECT * INTO prior FROM public.subscription_operations WHERE operation_id=op AND kind='catalog_transition';
  IF FOUND THEN
    IF prior.command IS DISTINCT FROM p_command THEN RAISE EXCEPTION 'Catalog transition replay conflicts'; END IF;
    RETURN prior.receipt;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_product:'||product::text,0));
  IF jsonb_typeof(p_command->'effectiveAt') IS DISTINCT FROM 'number'
    OR (p_command->>'effectiveAt')::numeric<>trunc((p_command->>'effectiveAt')::numeric)
    OR (p_command->>'effectiveAt')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (p_command->>'effectiveAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR jsonb_typeof(p_command->'expectedPlans') IS DISTINCT FROM 'array'
    OR jsonb_typeof(p_command->'replacements') IS DISTINCT FROM 'array'
    OR jsonb_array_length(p_command->'replacements')=0
    OR jsonb_typeof(p_command->'retainedSubscriptions') IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'Explicit effective cohort required'; END IF;
  IF EXISTS(SELECT 1 FROM jsonb_array_elements(p_command->'expectedPlans') x
      WHERE jsonb_typeof(x) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(x))<>3
        OR NOT x ?& ARRAY['id','code','active'] OR jsonb_typeof(x->'active') IS DISTINCT FROM 'boolean')
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'expectedPlans'))<>(SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(p_command->'expectedPlans') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'retainedSubscriptions'))<>(SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(p_command->'retainedSubscriptions') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'replacements'))<>(SELECT count(DISTINCT x->>'legacyPlanId') FROM jsonb_array_elements(p_command->'replacements') x)
    THEN RAISE EXCEPTION 'Duplicate or malformed transition cohort'; END IF;
  SELECT array_agg((x->>'id')::uuid) INTO ids FROM jsonb_array_elements(p_command->'expectedPlans') x;
  -- Lock source/target/Hybrid and all purchase rows in deterministic order. No
  -- purchase table UPDATE occurs anywhere in this operation.
  PERFORM id FROM public.plans WHERE id=ANY(ids) ORDER BY id FOR UPDATE;
  SELECT jsonb_agg(jsonb_build_object('id',id,'code',plan_code,'active',is_active) ORDER BY id)
    INTO actual FROM public.plans WHERE product_id=product AND id=ANY(ids);
  SELECT jsonb_agg(x ORDER BY x->>'id') INTO expected FROM jsonb_array_elements(p_command->'expectedPlans') x;
  IF actual IS DISTINCT FROM expected THEN RAISE EXCEPTION 'Fresh exact plan baseline required'; END IF;
  PERFORM id FROM public.subscriptions WHERE product_id=product AND plan_id=ANY(ids) ORDER BY id FOR UPDATE;
  SELECT coalesce(jsonb_agg(jsonb_build_object('id',id,'planId',plan_id,'purchasedTerms',jsonb_build_object(
      'planCode',plan_code,'planType',plan_type,'amount',plan_amount,'billingCycle',billing_cycle,'features',features,
      'startsAt',subscription_start_date,'endsAt',subscription_end_date,'revisionId',plan_revision_id,
      'lifecycleState',lifecycle_state,'lifecyclePolicy',lifecycle_policy,'metadata',metadata)) ORDER BY id),'[]'::jsonb)
    INTO actual FROM public.subscriptions WHERE product_id=product AND plan_id=ANY(ids);
  SELECT coalesce(jsonb_agg(x ORDER BY x->>'id'),'[]'::jsonb) INTO expected FROM jsonb_array_elements(p_command->'retainedSubscriptions') x;
  IF actual IS DISTINCT FROM expected THEN RAISE EXCEPTION 'Purchase cohort changed; immutable terms must be preserved'; END IF;
  FOR replacement IN SELECT value FROM jsonb_array_elements(p_command->'replacements') LOOP
    IF jsonb_typeof(replacement) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(replacement))<>3
      OR NOT replacement ?& ARRAY['legacyPlanId','planId','revisionId']
      OR replacement->'legacyPlanId'=replacement->'planId'
      OR NOT (replacement->>'legacyPlanId')::uuid=ANY(ids) OR NOT (replacement->>'planId')::uuid=ANY(ids)
      OR EXISTS(SELECT 1 FROM jsonb_array_elements(p_command->'replacements') x WHERE x->'legacyPlanId'=replacement->'planId')
      OR NOT EXISTS(SELECT 1 FROM public.plans WHERE id=(replacement->>'legacyPlanId')::uuid AND product_id=product AND is_active)
      OR NOT EXISTS(SELECT 1 FROM public.plans WHERE id=(replacement->>'planId')::uuid AND product_id=product AND is_active)
      OR NOT EXISTS(SELECT 1 FROM public.subscription_plan_publications p JOIN public.plans t ON t.id=p.plan_id
        WHERE p.plan_id=(replacement->>'planId')::uuid AND p.revision_id=(replacement->>'revisionId')::uuid AND t.product_id=product)
      THEN RAISE EXCEPTION 'Exact published replacement required'; END IF;
  END LOOP;
  UPDATE public.plans SET is_active=false WHERE id IN (SELECT (x->>'legacyPlanId')::uuid FROM jsonb_array_elements(p_command->'replacements') x);
  receipt:=jsonb_build_object('operationId',op,'command',p_command,
    'retiredPlanIds',(SELECT jsonb_agg(x->'legacyPlanId' ORDER BY ordinal) FROM jsonb_array_elements(p_command->'replacements') WITH ORDINALITY r(x,ordinal)),
    'preservedSubscriptionIds',(SELECT coalesce(jsonb_agg(x->'id' ORDER BY ordinal),'[]'::jsonb) FROM jsonb_array_elements(p_command->'retainedSubscriptions') WITH ORDINALITY r(x,ordinal)));
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt)
    VALUES(op,'catalog_transition',op,product,(p_command->>'actorId')::uuid,p_command,receipt);
  RETURN receipt;
END;
$function$


$mig2$;
  EXECUTE $mig3$
CREATE OR REPLACE FUNCTION public.commit_subscription_catalog_availability(p_command jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE v_op uuid; v_product uuid; v_entry jsonb; v_plan public.plans%ROWTYPE;
  v_prior public.subscription_operations%ROWTYPE; v_canonical jsonb;
  v_purchases jsonb; v_after jsonb; v_receipt jsonb;
BEGIN
  IF jsonb_typeof(p_command) IS DISTINCT FROM 'object'
    OR (SELECT count(*) FROM jsonb_object_keys(p_command))<>7
    OR NOT p_command ?& ARRAY['schemaVersion','operationId','productId','actorId','approvalReference','effectiveAt','entries']
    OR p_command->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR jsonb_typeof(p_command->'approvalReference') IS DISTINCT FROM 'string' OR btrim(p_command->>'approvalReference')=''
    OR jsonb_typeof(p_command->'effectiveAt') IS DISTINCT FROM 'number'
    OR (p_command->>'effectiveAt')::numeric<>trunc((p_command->>'effectiveAt')::numeric)
    OR (p_command->>'effectiveAt')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (p_command->>'effectiveAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR jsonb_typeof(p_command->'entries') IS DISTINCT FROM 'array' OR jsonb_array_length(p_command->'entries')=0
    THEN RAISE EXCEPTION 'Exact effective availability operation required'; END IF;
  v_op:=(p_command->>'operationId')::uuid; v_product:=(p_command->>'productId')::uuid;
  IF v_op IS NULL OR v_product IS NULL OR (p_command->>'actorId')::uuid IS NULL THEN RAISE EXCEPTION 'Exact owner identities required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_transition:'||v_op::text,0));
  SELECT * INTO v_prior FROM public.subscription_operations WHERE operation_id=v_op AND kind='catalog_availability';
  IF FOUND THEN
    IF v_prior.command IS DISTINCT FROM p_command THEN RAISE EXCEPTION 'Availability replay conflicts'; END IF;
    RETURN v_prior.receipt;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_product:'||v_product::text,0));
  PERFORM id FROM public.products WHERE id=v_product FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Canonical product unavailable'; END IF;
  PERFORM id FROM public.plans WHERE product_id=v_product ORDER BY id FOR UPDATE;
  IF (SELECT count(*) FROM jsonb_array_elements(p_command->'entries'))<>(SELECT count(DISTINCT x->>'planId') FROM jsonb_array_elements(p_command->'entries') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'entries'))<>(SELECT count(DISTINCT x->>'revisionId') FROM jsonb_array_elements(p_command->'entries') x)
    THEN RAISE EXCEPTION 'Duplicate availability identity'; END IF;
  PERFORM id FROM public.subscriptions WHERE product_id=v_product ORDER BY id FOR UPDATE;
  SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]'::jsonb) INTO v_purchases FROM public.subscriptions s WHERE product_id=v_product;
  FOR v_entry IN SELECT value FROM jsonb_array_elements(p_command->'entries') LOOP
    IF jsonb_typeof(v_entry) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(v_entry))<>4
      OR NOT v_entry ?& ARRAY['planId','revisionId','expectedActive','expectedCanonical']
      OR v_entry->'expectedActive' IS DISTINCT FROM 'false'::jsonb
      OR jsonb_typeof(v_entry->'expectedCanonical') IS DISTINCT FROM 'object'
      OR (SELECT count(*) FROM jsonb_object_keys(v_entry->'expectedCanonical'))<>5
      OR NOT (v_entry->'expectedCanonical') ?& ARRAY['id','code','productId','audiences','configuration']
      THEN RAISE EXCEPTION 'Exact inactive availability entry required'; END IF;
    SELECT * INTO v_plan FROM public.plans WHERE id=(v_entry->>'planId')::uuid AND product_id=v_product FOR UPDATE;
    IF NOT FOUND OR v_plan.is_active IS DISTINCT FROM false OR v_plan.plan_code !~ '^pln_[0-9a-f]{32}$' THEN RAISE EXCEPTION 'Canonical offer state changed'; END IF;
    v_canonical:=jsonb_build_object('id',v_plan.id,'code',v_plan.plan_code,'productId',v_plan.product_id,
      'audiences',to_jsonb(v_plan.applicable_entities),'configuration',v_plan.entity_config);
    IF v_canonical IS DISTINCT FROM v_entry->'expectedCanonical'
      OR NOT EXISTS(SELECT 1 FROM public.subscription_plan_publications p
        JOIN public.subscription_plan_publication_events e ON e.plan_id=p.plan_id AND e.revision_id=p.revision_id
        WHERE p.plan_id=v_plan.id AND p.revision_id=(v_entry->>'revisionId')::uuid AND e.canonical_plan=v_canonical)
      THEN RAISE EXCEPTION 'Exact owner-verified publication or canonical configuration changed'; END IF;
    UPDATE public.plans SET is_active=true WHERE id=v_plan.id AND product_id=v_product AND is_active=false;
    IF NOT FOUND THEN RAISE EXCEPTION 'Availability compare and set failed'; END IF;
  END LOOP;
  SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]'::jsonb) INTO v_after FROM public.subscriptions s WHERE product_id=v_product;
  IF v_after IS DISTINCT FROM v_purchases THEN RAISE EXCEPTION 'Availability must preserve every purchased column'; END IF;
  v_receipt:=jsonb_build_object('operationId',v_op,'command',p_command,
    'activatedPlanIds',(SELECT jsonb_agg(x->'planId' ORDER BY ordinal) FROM jsonb_array_elements(p_command->'entries') WITH ORDINALITY r(x,ordinal)));
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt)
    VALUES(v_op,'catalog_availability',v_op,v_product,(p_command->>'actorId')::uuid,p_command,v_receipt);
  RETURN v_receipt;
END;
$function$


$mig3$;
END
$switchover$;
DO $grants$
BEGIN
  IF to_regprocedure('public.install_subscription_catalog_candidates(jsonb)') IS NOT NULL THEN
    REVOKE ALL ON FUNCTION public.install_subscription_catalog_candidates(jsonb) FROM PUBLIC,anon,authenticated;
    GRANT EXECUTE ON FUNCTION public.install_subscription_catalog_candidates(jsonb) TO service_role;
  END IF;
  IF to_regprocedure('public.commit_subscription_catalog_transition(jsonb)') IS NOT NULL THEN
    REVOKE ALL ON FUNCTION public.commit_subscription_catalog_transition(jsonb) FROM PUBLIC,anon,authenticated;
    GRANT EXECUTE ON FUNCTION public.commit_subscription_catalog_transition(jsonb) TO service_role;
  END IF;
  IF to_regprocedure('public.commit_subscription_catalog_availability(jsonb)') IS NOT NULL THEN
    REVOKE ALL ON FUNCTION public.commit_subscription_catalog_availability(jsonb) FROM PUBLIC,anon,authenticated;
    GRANT EXECUTE ON FUNCTION public.commit_subscription_catalog_availability(jsonb) TO service_role;
  END IF;
END
$grants$;

-- ===== re-applied from 20261208120901_subscription_operations_evidence_mirror.sql =====
ALTER TABLE public.subscription_operations
  ADD COLUMN IF NOT EXISTS id uuid NOT NULL DEFAULT gen_random_uuid(),
  ADD COLUMN IF NOT EXISTS source_table text,
  ADD COLUMN IF NOT EXISTS source_id text;
ALTER TABLE public.subscription_operations
  ALTER COLUMN product_id DROP NOT NULL,
  ALTER COLUMN actor_id DROP NOT NULL;
ALTER TABLE public.subscription_operations DROP CONSTRAINT IF EXISTS subscription_operations_pkey;
ALTER TABLE public.subscription_operations DROP CONSTRAINT IF EXISTS subscription_operations_kind_check;
ALTER TABLE public.subscription_operations ADD CONSTRAINT subscription_operations_pkey PRIMARY KEY (id);
ALTER TABLE public.subscription_operations ADD CONSTRAINT subscription_operations_kind_check CHECK (kind IN (
  'catalog_installation','catalog_transition','catalog_availability',
  'subscription_commerce_operations','subscription_commerce_quotes','subscription_commerce_settlements',
  'subscription_commerce_captures','subscription_commerce_refunds','subscription_commerce_refund_freezes',
  'subscription_commerce_entry_contracts','subscription_commerce_usage_valuations','subscription_lifecycle_operations'));
CREATE UNIQUE INDEX IF NOT EXISTS subscription_operations_kind_operation_idx
  ON public.subscription_operations(kind, operation_id) WHERE operation_id IS NOT NULL;
CREATE OR REPLACE FUNCTION public.mirror_subscription_evidence()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  payload jsonb := to_jsonb(NEW);
  op uuid;
  prod uuid;
  actor uuid;
  committed timestamptz;
BEGIN
  CASE TG_TABLE_NAME
    WHEN 'subscription_commerce_settlements' THEN
      op := (payload->>'id')::uuid; prod := (payload->>'product_id')::uuid;
      committed := (payload->>'settled_at')::timestamptz;
    WHEN 'subscription_commerce_refunds' THEN
      op := (payload->>'operation_id')::uuid; prod := (payload->>'product_id')::uuid;
      committed := (payload->>'cancelled_at')::timestamptz;
    WHEN 'subscription_commerce_refund_freezes' THEN
      op := (payload->>'operation_id')::uuid; prod := (payload->>'product_id')::uuid;
      committed := (payload->>'through_at')::timestamptz;
    WHEN 'subscription_commerce_quotes' THEN
      op := (payload->>'order_operation_id')::uuid; prod := (payload->>'quote'->>'productId')::uuid;
    WHEN 'subscription_commerce_entry_contracts' THEN
      op := (payload->>'id')::uuid; prod := (payload->>'product_id')::uuid;
      actor := (payload->>'recorded_by')::uuid; committed := (payload->>'recorded_at')::timestamptz;
    WHEN 'subscription_commerce_usage_valuations' THEN
      prod := (payload->>'product_id')::uuid; committed := (payload->>'through_at')::timestamptz;
    WHEN 'subscription_commerce_operations' THEN
      op := (payload->>'operation_id')::uuid; prod := (payload->>'identity'->>'productId')::uuid;
      actor := (payload->>'identity'->>'actorId')::uuid; committed := (payload->>'created_at')::timestamptz;
    WHEN 'subscription_lifecycle_operations' THEN
      op := (payload->>'operation_id')::uuid; actor := (payload->>'actor_id')::uuid;
      committed := (payload->>'committed_at')::timestamptz;
    ELSE
      op := NULL; prod := NULL;
  END CASE;
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op, TG_TABLE_NAME, prod, actor, payload, payload, TG_TABLE_NAME,
         COALESCE(payload->>'id', payload->>'operation_id', payload->>'event_id'),
         COALESCE(committed, clock_timestamp()))
  ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL
  DO UPDATE SET command = EXCLUDED.command, receipt = EXCLUDED.receipt,
                committed_at = EXCLUDED.committed_at, source_id = EXCLUDED.source_id;
  RETURN NEW;
END;
$$;
DO $mirror$
DECLARE target text;
BEGIN
  FOREACH target IN ARRAY ARRAY[
    'subscription_commerce_settlements','subscription_commerce_captures','subscription_commerce_refunds',
    'subscription_commerce_refund_freezes','subscription_commerce_quotes','subscription_commerce_entry_contracts',
    'subscription_commerce_usage_valuations','subscription_commerce_operations','subscription_lifecycle_operations'
  ] LOOP
    IF to_regclass('public.' || target) IS NULL THEN
      CONTINUE;
    END IF;
    EXECUTE format('DROP TRIGGER IF EXISTS subscription_operations_mirror ON public.%I', target);
    EXECUTE format('CREATE TRIGGER subscription_operations_mirror AFTER INSERT OR UPDATE ON public.%I FOR EACH ROW EXECUTE FUNCTION public.mirror_subscription_evidence()', target);
  END LOOP;

  -- Historical copy with per-table identity/product extraction (same rules as the trigger).
  IF to_regclass('public.subscription_commerce_settlements') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT id,'subscription_commerce_settlements',product_id,NULL,to_jsonb(t),to_jsonb(t),'subscription_commerce_settlements',id::text,settled_at
      FROM public.subscription_commerce_settlements t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_commerce_captures') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT NULL,'subscription_commerce_captures',NULL,NULL,to_jsonb(t),to_jsonb(t),'subscription_commerce_captures',event_id,received_at
      FROM public.subscription_commerce_captures t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_commerce_refunds') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT operation_id,'subscription_commerce_refunds',product_id,NULL,to_jsonb(t),to_jsonb(t),'subscription_commerce_refunds',provider_refund_id,COALESCE(cancelled_at,clock_timestamp())
      FROM public.subscription_commerce_refunds t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_commerce_refund_freezes') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT operation_id,'subscription_commerce_refund_freezes',product_id,NULL,to_jsonb(t),to_jsonb(t),'subscription_commerce_refund_freezes',operation_id::text,through_at
      FROM public.subscription_commerce_refund_freezes t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_commerce_quotes') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT order_operation_id,'subscription_commerce_quotes',(quote->>'productId')::uuid,NULL,to_jsonb(t),to_jsonb(t),'subscription_commerce_quotes',id::text,clock_timestamp()
      FROM public.subscription_commerce_quotes t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_commerce_entry_contracts') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT id,'subscription_commerce_entry_contracts',product_id,recorded_by,to_jsonb(t),to_jsonb(t),'subscription_commerce_entry_contracts',id::text,recorded_at
      FROM public.subscription_commerce_entry_contracts t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_commerce_usage_valuations') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT NULL,'subscription_commerce_usage_valuations',product_id,NULL,to_jsonb(t),to_jsonb(t),'subscription_commerce_usage_valuations',id::text,through_at
      FROM public.subscription_commerce_usage_valuations t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_commerce_operations') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT operation_id,'subscription_commerce_operations',(identity->>'productId')::uuid,(identity->>'actorId')::uuid,to_jsonb(t),to_jsonb(t),'subscription_commerce_operations',operation_id::text,created_at
      FROM public.subscription_commerce_operations t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_lifecycle_operations') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT operation_id,'subscription_lifecycle_operations',NULL,actor_id,to_jsonb(t),to_jsonb(t),'subscription_lifecycle_operations',operation_id::text,committed_at
      FROM public.subscription_lifecycle_operations t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
END
$mirror$;
REVOKE ALL ON FUNCTION public.mirror_subscription_evidence() FROM PUBLIC,anon,authenticated,service_role;

-- ===== re-applied from 20261208121050_subscription_operations_mirror_fix.sql =====
DO $fix$
BEGIN
  IF to_regprocedure('public.mirror_subscription_evidence()') IS NULL THEN
    RETURN;
  END IF;
  EXECUTE $mig$
CREATE OR REPLACE FUNCTION public.mirror_subscription_evidence()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  payload jsonb := to_jsonb(NEW);
  op uuid;
  prod uuid;
  actor uuid;
  committed timestamptz;
BEGIN
  CASE TG_TABLE_NAME
    WHEN 'subscription_commerce_settlements' THEN
      op := (payload->>'id')::uuid; prod := (payload->>'product_id')::uuid;
      committed := (payload->>'settled_at')::timestamptz;
    WHEN 'subscription_commerce_refunds' THEN
      op := (payload->>'operation_id')::uuid; prod := (payload->>'product_id')::uuid;
      committed := (payload->>'cancelled_at')::timestamptz;
    WHEN 'subscription_commerce_refund_freezes' THEN
      op := (payload->>'operation_id')::uuid; prod := (payload->>'product_id')::uuid;
      committed := (payload->>'through_at')::timestamptz;
    WHEN 'subscription_commerce_quotes' THEN
      op := (payload->>'order_operation_id')::uuid; prod := (payload->'quote'->>'productId')::uuid;
    WHEN 'subscription_commerce_entry_contracts' THEN
      op := (payload->>'id')::uuid; prod := (payload->>'product_id')::uuid;
      actor := (payload->>'recorded_by')::uuid; committed := (payload->>'recorded_at')::timestamptz;
    WHEN 'subscription_commerce_usage_valuations' THEN
      prod := (payload->>'product_id')::uuid; committed := (payload->>'through_at')::timestamptz;
    WHEN 'subscription_commerce_operations' THEN
      op := (payload->>'operation_id')::uuid; prod := (payload->'identity'->>'productId')::uuid;
      actor := (payload->'identity'->>'actorId')::uuid; committed := (payload->>'created_at')::timestamptz;
    WHEN 'subscription_lifecycle_operations' THEN
      op := (payload->>'operation_id')::uuid; actor := (payload->>'actor_id')::uuid;
      committed := (payload->>'committed_at')::timestamptz;
    ELSE
      op := NULL; prod := NULL;
  END CASE;
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op, TG_TABLE_NAME, prod, actor, payload, payload, TG_TABLE_NAME,
         COALESCE(payload->>'id', payload->>'operation_id', payload->>'event_id'),
         COALESCE(committed, clock_timestamp()))
  ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL
  DO UPDATE SET command = EXCLUDED.command, receipt = EXCLUDED.receipt,
                committed_at = EXCLUDED.committed_at, source_id = EXCLUDED.source_id;
  RETURN NEW;
END;
$$;
$mig$;
END
$fix$;

-- ===== re-applied from 20261208152542_subscription_operations_rpc_rewrite_batch1.sql =====
DO $rw_subscription_commerce_has_timely_capture$
BEGIN
  IF to_regprocedure('public.subscription_commerce_has_timely_capture(jsonb,text,uuid)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_subscription_commerce_has_timely_capture$
CREATE OR REPLACE FUNCTION public.subscription_commerce_has_timely_capture(p_quote jsonb, p_payment_id text, p_settlement_id uuid)
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'public'
AS $function$
  SELECT EXISTS(
    SELECT 1 FROM public.subscription_operations c
    JOIN public.subscription_operations q ON q.kind='subscription_commerce_quotes' AND (q.command->>'id')::uuid=(c.command->>'quote_id')::uuid AND q.command->>'provider_order_id'=c.command->>'provider_order_id'
    WHERE c.kind='subscription_commerce_captures' AND (q.command->>'id')::uuid=(p_quote->>'id')::uuid AND (p_payment_id IS NULL OR c.command->>'provider_payment_id'=p_payment_id)
      AND NOT EXISTS(SELECT 1 FROM unnest(ARRAY['id','subscriptionId','productId','subject','planId','revisionId','stateVersion','amountMinor','currency','periodStartsAt','periodEndsAt','validUntil']) k
        WHERE q.command->'quote'->k IS DISTINCT FROM p_quote->k)
      AND q.command->'quote'->>'purpose'=CASE WHEN p_quote ? 'operation' THEN p_quote->>'operation' ELSE p_quote->>'purpose' END
      AND (c.command->>'amount_minor')::bigint=(q.command->'quote'->>'amountMinor')::bigint AND c.command->>'currency'=q.command->'quote'->>'currency'
      AND (c.command->>'captured_at_ms')::bigint>=(q.command->'quote'->>'createdAt')::bigint AND (c.command->>'captured_at_ms')::bigint+999<(q.command->'quote'->>'validUntil')::bigint
      AND (c.command->>'payment_created_at_ms')::bigint<=(c.command->>'captured_at_ms')::bigint
      AND (p_settlement_id IS NULL OR EXISTS(
        SELECT 1 FROM public.subscription_operations s WHERE s.kind='subscription_commerce_settlements' AND (s.command->>'id')::uuid=p_settlement_id
          AND (s.command->>'quote_id')::uuid=(q.command->>'id')::uuid AND s.command->>'provider_payment_id'=c.command->>'provider_payment_id' AND (s.command->>'amount_minor')::bigint=(c.command->>'amount_minor')::bigint AND s.command->>'currency'=c.command->>'currency'
          AND (s.command->>'subscription_id')::uuid=(q.command->'quote'->>'subscriptionId')::uuid AND (s.command->>'product_id')::uuid=(q.command->'quote'->>'productId')::uuid
          AND s.command->'subject'=q.command->'quote'->'subject' AND s.command->>'purpose'=q.command->'quote'->>'purpose'
          AND extract(epoch FROM (s.command->>'settled_at')::timestamptz)*1000=(c.command->>'captured_at_ms')::bigint
      ))
  );
$function$
$mig_subscription_commerce_has_timely_capture$;
END
$rw_subscription_commerce_has_timely_capture$;
DO $rw_settle_subscription_commerce_payment$
BEGIN
  IF to_regprocedure('public.settle_subscription_commerce_payment(jsonb,jsonb,jsonb,jsonb,jsonb,jsonb)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_settle_subscription_commerce_payment$
CREATE OR REPLACE FUNCTION public.settle_subscription_commerce_payment(p_identity jsonb, p_settlement jsonb, p_order jsonb, p_payment jsonb, p_lifecycle_identity jsonb DEFAULT NULL::jsonb, p_lifecycle_decision jsonb DEFAULT NULL::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE result jsonb; q jsonb; activation jsonb;
BEGIN
  SELECT command->'quote' INTO q FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(p_identity#>>'{request,quoteId}')::uuid;
  IF q->>'purpose' IN ('upgrade','renew') THEN
    IF jsonb_typeof(p_lifecycle_identity) IS DISTINCT FROM 'object' OR jsonb_typeof(p_lifecycle_decision) IS DISTINCT FROM 'object'
      OR p_lifecycle_identity->'operationId' IS DISTINCT FROM p_identity->'operationId'
      OR p_lifecycle_identity->'actorId' IS DISTINCT FROM p_identity->'actorId'
      OR p_lifecycle_identity->'subject' IS DISTINCT FROM p_identity->'subject'
      OR p_lifecycle_identity#>'{request,operation}' IS DISTINCT FROM q->'purpose'
      OR p_lifecycle_identity#>'{request,quoteId}' IS DISTINCT FROM q->'id'
      OR p_lifecycle_identity#>'{request,settlementId}' IS DISTINCT FROM p_settlement->'id' THEN
      RAISE EXCEPTION 'Atomic paid lifecycle decision required'; END IF;
  ELSIF p_lifecycle_identity IS NOT NULL OR p_lifecycle_decision IS NOT NULL THEN
    RAISE EXCEPTION 'Lifecycle decision is not applicable to this checkout';
  END IF;
  result:=public.record_subscription_commerce_payment(p_identity,p_settlement,p_order,p_payment);
  IF q->>'purpose' IN ('upgrade','renew') THEN
    activation:=public.commit_subscription_lifecycle(p_lifecycle_identity,p_lifecycle_decision);
    IF activation#>'{decision,next,revisionId}' IS DISTINCT FROM q->'revisionId' THEN RAISE EXCEPTION 'Paid activation revision differs'; END IF;
  END IF;
  RETURN result;
END;
$function$

$mig_settle_subscription_commerce_payment$;
END
$rw_settle_subscription_commerce_payment$;
DO $rw_complete_subscription_commerce_order$
BEGIN
  IF to_regprocedure('public.complete_subscription_commerce_order(jsonb,jsonb)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_complete_subscription_commerce_order$
CREATE OR REPLACE FUNCTION public.complete_subscription_commerce_order(p_identity jsonb, p_order jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE o jsonb; q jsonb; result jsonb;
BEGIN
  SELECT command INTO o FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=(p_identity->>'operationId')::uuid FOR UPDATE;
  IF NOT FOUND OR o->'identity' IS DISTINCT FROM p_identity OR p_identity#>>'{request,kind}'<>'order' THEN RAISE EXCEPTION 'Exact reserved order required'; END IF;
  IF o->'receipt'->>'kind'='not_issued' THEN RAISE EXCEPTION 'Order reservation was voided as not issued'; END IF;
  IF o->'receipt' IS NOT NULL AND o->'receipt' <> 'null'::jsonb THEN RETURN o->'receipt'; END IF;
  SELECT command INTO q FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(o->'evidence'->>'quoteId')::uuid FOR UPDATE;
  PERFORM public.assert_subscription_commerce_scope(p_identity,q->'quote');
  IF (q->>'order_operation_id')::uuid<>(o->>'operation_id')::uuid OR q->>'provider_order_id' IS NOT NULL OR p_order->>'id'!~'^order_[A-Za-z0-9]+$'
    OR p_order->'amount' IS DISTINCT FROM q->'quote'->'amountMinor' OR p_order->'currency' IS DISTINCT FROM q->'quote'->'currency'
    OR p_order->>'receipt' IS DISTINCT FROM q->>'id' OR p_order#>>'{notes,subscription_quote_id}' IS DISTINCT FROM q->>'id'
    OR p_order#>'{notes,subscription_id}' IS DISTINCT FROM q->'quote'->'subscriptionId' THEN RAISE EXCEPTION 'Provider order differs'; END IF;
  result:=jsonb_build_object('kind','order','operationId',(o->>'operation_id')::uuid,'quoteId',q->>'id','order',p_order);
  UPDATE public.subscription_operations SET command=jsonb_set(command,'{provider_order_id}',to_jsonb(p_order->>'id')), committed_at=clock_timestamp() WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(q->>'id')::uuid;
  UPDATE public.subscription_operations SET receipt=result, command=jsonb_set(command,'{receipt}',result), committed_at=clock_timestamp() WHERE kind='subscription_commerce_operations' AND operation_id=(o->>'operation_id')::uuid;
  RETURN result;
END;
$function$

$mig_complete_subscription_commerce_order$;
END
$rw_complete_subscription_commerce_order$;
DO $rw_void_unissued_subscription_commerce_order$
BEGIN
  IF to_regprocedure('public.void_unissued_subscription_commerce_order(jsonb)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_void_unissued_subscription_commerce_order$
CREATE OR REPLACE FUNCTION public.void_unissued_subscription_commerce_order(p_identity jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE o jsonb; q jsonb; result jsonb;
BEGIN
  SELECT command INTO o FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=(p_identity->>'operationId')::uuid FOR UPDATE;
  IF NOT FOUND OR o->'identity' IS DISTINCT FROM p_identity OR p_identity#>>'{request,kind}'<>'order' THEN RAISE EXCEPTION 'Exact reserved order required'; END IF;
  IF o->'receipt' IS NOT NULL AND o->'receipt' <> 'null'::jsonb THEN
    IF o->'receipt'->>'kind'='not_issued' THEN RETURN o->'receipt'; END IF;
    RAISE EXCEPTION 'Order already issued';
  END IF;
  SELECT command INTO q FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(o->'evidence'->>'quoteId')::uuid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Issued quote required'; END IF;
  -- Scope is the exact identity validated when the order was reserved, bound to this quote.
  -- assert_subscription_commerce_scope is not used: it rejects the expired quotes this RPC requires.
  IF (q->>'order_operation_id')::uuid IS DISTINCT FROM (o->>'operation_id')::uuid OR q->>'provider_order_id' IS NOT NULL THEN RAISE EXCEPTION 'Order already issued'; END IF;
  IF (q->'quote'->>'validUntil')::numeric>extract(epoch FROM clock_timestamp())*1000 THEN RAISE EXCEPTION 'Quote is still valid; order may be in progress'; END IF;
  result:=jsonb_build_object('kind','not_issued','operationId',(o->>'operation_id')::uuid,'quoteId',q->>'id',
    'voidedAt',floor(extract(epoch FROM clock_timestamp())*1000)::bigint);
  UPDATE public.subscription_operations SET receipt=result, command=jsonb_set(command,'{receipt}',result), committed_at=clock_timestamp() WHERE kind='subscription_commerce_operations' AND operation_id=(o->>'operation_id')::uuid;
  RETURN result;
END;
$function$

$mig_void_unissued_subscription_commerce_order$;
END
$rw_void_unissued_subscription_commerce_order$;
DO $rw_assert_subscription_commerce_scope$
BEGIN
  IF to_regprocedure('public.assert_subscription_commerce_scope(jsonb,jsonb)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_assert_subscription_commerce_scope$
CREATE OR REPLACE FUNCTION public.assert_subscription_commerce_scope(p_identity jsonb, p_quote jsonb)
 RETURNS void
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE r public.subscriptions%ROWTYPE; req jsonb:=p_identity->'request';
BEGIN
  IF jsonb_typeof(p_identity) IS DISTINCT FROM 'object' OR jsonb_typeof(req) IS DISTINCT FROM 'object'
    OR p_identity->'actorId' IS DISTINCT FROM p_quote->'actorId' OR p_identity->'subject' IS DISTINCT FROM p_quote->'subject'
    OR p_identity->'productId' IS DISTINCT FROM p_quote->'productId' OR p_identity->'audience' IS DISTINCT FROM p_quote->'audience'
    OR req->'subject' IS DISTINCT FROM p_quote->'subject' OR req->'subscriptionId' IS DISTINCT FROM p_quote->'subscriptionId'
    OR req->'expectedVersion' IS DISTINCT FROM p_quote->'stateVersion' OR req->'expectedRevisionId' IS DISTINCT FROM p_quote->'expectedRevisionId'
    OR ((p_quote->>'validUntil')::numeric<=extract(epoch FROM clock_timestamp())*1000
      AND (req->>'kind' IS DISTINCT FROM 'settle'
        OR NOT public.subscription_commerce_has_timely_capture(p_quote,req->>'paymentId',NULL))) THEN
    RAISE EXCEPTION 'Commerce scope CAS or expiry differs';
  END IF;
  SELECT * INTO r FROM public.subscriptions WHERE id=(p_quote->>'subscriptionId')::uuid FOR UPDATE;
  IF p_quote->>'purpose'='purchase' THEN
    IF FOUND OR p_quote->'stateVersion'<>'0'::jsonb THEN RAISE EXCEPTION 'Purchase requires unused subscription identity'; END IF;
  ELSE
    IF NOT FOUND OR r.product_id::text IS DISTINCT FROM p_quote->>'productId'
      OR r.lifecycle_state->'version' IS DISTINCT FROM p_quote->'stateVersion'
      OR r.lifecycle_state->'revisionId' IS DISTINCT FROM p_quote->'expectedRevisionId'
      OR r.lifecycle_state->'subject' IS DISTINCT FROM p_quote->'subject' THEN RAISE EXCEPTION 'Commerce subscription state differs'; END IF;
    PERFORM public.assert_subscription_lifecycle_binding(r);
    IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refund_freezes' AND (command->>'subscription_id')::uuid=r.id)
      OR EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND (command->>'subscription_id')::uuid=r.id AND command->>'status'='processed') THEN
      RAISE EXCEPTION 'Refund-frozen or cancelled subscription has no mutation authority';
    END IF;
  END IF;
END;
$function$

$mig_assert_subscription_commerce_scope$;
END
$rw_assert_subscription_commerce_scope$;
DO $rw_initialize_subscription_lifecycle$
BEGIN
  IF to_regprocedure('public.initialize_subscription_lifecycle(uuid,jsonb,jsonb,uuid,timestamptz)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_initialize_subscription_lifecycle$
CREATE OR REPLACE FUNCTION public.initialize_subscription_lifecycle(p_operation_id uuid, p_state jsonb, p_policy jsonb, p_actor_id uuid, p_activated_at timestamp with time zone)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE v_row public.subscriptions%ROWTYPE; v_old jsonb;
  v_identity jsonb; v_receipt jsonb; v_at timestamptz := clock_timestamp();
BEGIN
  IF p_operation_id IS NULL OR p_actor_id IS NULL OR p_activated_at IS NULL OR jsonb_typeof(p_state) IS DISTINCT FROM 'object' OR jsonb_typeof(p_policy) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Explicit lifecycle initialization inputs required'; END IF;
  IF p_state->'version' IS DISTINCT FROM '1'::jsonb THEN RAISE EXCEPTION 'Initialization version must be one'; END IF;
  v_identity := jsonb_build_object('operationId',p_operation_id,'state',p_state,'policy',p_policy,'actorId',p_actor_id,'activatedAt',p_activated_at);
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_lifecycle_operation:' || p_operation_id::text,0));
  SELECT command INTO v_old FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND operation_id = p_operation_id;
  IF FOUND THEN
    IF v_old->>'kind' <> 'initialize' OR v_old->'identity' IS DISTINCT FROM v_identity THEN RAISE EXCEPTION 'Lifecycle initialization replay conflicts'; END IF;
    RETURN v_old->'receipt';
  END IF;
  SELECT * INTO v_row FROM public.subscriptions WHERE id = (p_state->>'id')::uuid FOR UPDATE;
  IF NOT FOUND OR v_row.lifecycle_state IS NOT NULL THEN RAISE EXCEPTION 'Exact existing unbound subscription required'; END IF;
  v_row.lifecycle_state := p_state; v_row.lifecycle_policy := p_policy;
  v_row.lifecycle_activated_at := p_activated_at; v_row.plan_revision_id := (p_state->>'revisionId')::uuid;
  PERFORM public.assert_subscription_lifecycle_binding(v_row);
  v_receipt := jsonb_build_object('operationId',p_operation_id,'state',p_state,'policy',p_policy,'activatedAt',p_activated_at);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(p_operation_id,'subscription_lifecycle_operations',NULL,p_actor_id,
      jsonb_build_object('operation_id',p_operation_id,'subscription_id',v_row.id,'actor_id',p_actor_id,'transaction_id',NULL,'kind','initialize','identity',v_identity,'receipt',v_receipt,'committed_at',v_at),
      v_receipt,'subscription_lifecycle_operations',p_operation_id::text,v_at);
  UPDATE public.subscriptions SET lifecycle_state=p_state,lifecycle_policy=p_policy,lifecycle_activated_at=p_activated_at,plan_revision_id=v_row.plan_revision_id WHERE id=v_row.id;
  RETURN v_receipt;
END;
$function$

$mig_initialize_subscription_lifecycle$;
END
$rw_initialize_subscription_lifecycle$;
DO $rw_guard_consumed_subscription_transaction$
BEGIN
  IF to_regprocedure('public.guard_consumed_subscription_transaction()') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_guard_consumed_subscription_transaction$
CREATE OR REPLACE FUNCTION public.guard_consumed_subscription_transaction()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
BEGIN
  IF TG_OP = 'TRUNCATE' THEN
    IF EXISTS (SELECT 1 FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND command->>'transaction_id' IS NOT NULL) THEN RAISE EXCEPTION 'Consumed lifecycle transactions cannot be truncated'; END IF;
    RETURN NULL;
  END IF;
  IF EXISTS (SELECT 1 FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND (command->>'transaction_id')::uuid = OLD.id) THEN
    RAISE EXCEPTION 'Consumed lifecycle transaction is immutable';
  END IF;
  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END;
$function$

$mig_guard_consumed_subscription_transaction$;
END
$rw_guard_consumed_subscription_transaction$;
DO $rw_guard_refunded_subscription_mutation$
BEGIN
  IF to_regprocedure('public.guard_refunded_subscription_mutation()') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_guard_refunded_subscription_mutation$
CREATE OR REPLACE FUNCTION public.guard_refunded_subscription_mutation()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
BEGIN
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND (command->>'subscription_id')::uuid=OLD.id AND command->>'status'='processed') THEN
    RAISE EXCEPTION 'Refunded cancellation has no subscription mutation authority';
  END IF;
  IF TG_OP='DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END;
$function$

$mig_guard_refunded_subscription_mutation$;
END
$rw_guard_refunded_subscription_mutation$;
DO $rw_guard_subscription_commerce_capture_settlement$
BEGIN
  IF to_regprocedure('public.guard_subscription_commerce_capture_settlement()') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_guard_subscription_commerce_capture_settlement$
CREATE OR REPLACE FUNCTION public.guard_subscription_commerce_capture_settlement()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE q jsonb; capture jsonb;
BEGIN
  SELECT command->'quote' INTO q FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=NEW.quote_id;
  SELECT command INTO capture FROM public.subscription_operations WHERE kind='subscription_commerce_captures' AND (command->>'quote_id')::uuid=NEW.quote_id;
  IF FOUND THEN
    IF NOT public.subscription_commerce_has_timely_capture(q,NEW.provider_payment_id,NULL)
      OR extract(epoch FROM NEW.settled_at)*1000 IS DISTINCT FROM (capture->>'captured_at_ms')::numeric
      OR NEW.evidence->'settledAt' IS DISTINCT FROM to_jsonb((capture->>'captured_at_ms')::bigint) THEN
      RAISE EXCEPTION 'Settlement must retain exact signed capture time and identity';
    END IF;
  ELSIF (q->>'validUntil')::numeric<=extract(epoch FROM clock_timestamp())*1000 THEN
    RAISE EXCEPTION 'Expired settlement requires exact retained signed capture';
  END IF;
  RETURN NEW;
END;
$function$

$mig_guard_subscription_commerce_capture_settlement$;
END
$rw_guard_subscription_commerce_capture_settlement$;
DO $rw_guard_subscription_commerce_refund_freeze$
BEGIN
  IF to_regprocedure('public.guard_subscription_commerce_refund_freeze()') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_guard_subscription_commerce_refund_freeze$
CREATE OR REPLACE FUNCTION public.guard_subscription_commerce_refund_freeze()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
BEGIN
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refund_freezes' AND (command->>'subscription_id')::uuid=OLD.id) THEN
    RAISE EXCEPTION 'Refund-frozen subscription cannot mutate';
  END IF;
  IF TG_OP='DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END;
$function$

$mig_guard_subscription_commerce_refund_freeze$;
END
$rw_guard_subscription_commerce_refund_freeze$;
DO $rw_guard_subscription_commerce_transaction$
BEGIN
  IF to_regprocedure('public.guard_subscription_commerce_transaction()') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_guard_subscription_commerce_transaction$
CREATE OR REPLACE FUNCTION public.guard_subscription_commerce_transaction()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
BEGIN
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_settlements' AND (command->>'id')::uuid=OLD.id) THEN RAISE EXCEPTION 'Commerce settlement transaction is immutable'; END IF;
  IF TG_OP='DELETE' THEN RETURN OLD; END IF; RETURN NEW;
END;
$function$

$mig_guard_subscription_commerce_transaction$;
END
$rw_guard_subscription_commerce_transaction$;
DO $rw_bind_subscription_included_learner_capacity$
BEGIN
  IF to_regprocedure('public.bind_subscription_included_learner_capacity()') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_bind_subscription_included_learner_capacity$
CREATE OR REPLACE FUNCTION public.bind_subscription_included_learner_capacity()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE quote jsonb; publication jsonb; draft jsonb; grant_value jsonb;
  revision uuid; matches integer; capacity numeric; contract jsonb;
BEGIN
  IF NEW.is_organization_subscription IS NOT TRUE THEN RETURN NEW; END IF;
  IF TG_OP='INSERT' AND NEW.metadata ? 'subscription_purchase_quote' THEN
    SELECT q.command->'quote' INTO quote FROM public.subscription_operations q
      WHERE q.kind='subscription_commerce_quotes' AND (q.command->>'id')::uuid=(NEW.metadata#>>'{subscription_purchase_quote,id}')::uuid;
    IF quote IS NULL OR quote IS DISTINCT FROM NEW.metadata->'subscription_purchase_quote'
      OR quote->>'purpose' IS DISTINCT FROM 'purchase' OR quote->>'subscriptionId' IS DISTINCT FROM NEW.id::text
      OR quote->>'productId' IS DISTINCT FROM NEW.product_id::text OR quote->>'planId' IS DISTINCT FROM NEW.plan_id::text
      OR quote#>>'{subject,kind}' IS DISTINCT FROM 'organization'
      OR quote#>>'{subject,id}' IS DISTINCT FROM NEW.organization_id::text THEN RAISE EXCEPTION 'Included capacity requires exact purchased organization terms'; END IF;
    revision:=(quote->>'revisionId')::uuid;
  ELSIF NEW.plan_revision_id IS NOT NULL THEN
    revision:=NEW.plan_revision_id;
    IF NEW.lifecycle_state->>'revisionId' IS DISTINCT FROM revision::text
      OR NEW.lifecycle_state->>'planId' IS DISTINCT FROM NEW.plan_id::text
      OR NEW.lifecycle_state->>'productId' IS DISTINCT FROM NEW.product_id::text
      OR NEW.lifecycle_state#>>'{subject,kind}' IS DISTINCT FROM 'organization'
      OR NEW.lifecycle_state#>>'{subject,id}' IS DISTINCT FROM NEW.organization_id::text THEN RAISE EXCEPTION 'Included capacity lifecycle owner differs'; END IF;
  ELSE RETURN NEW;
  END IF;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.revision_id=revision AND e.plan_id=NEW.plan_id;
  IF publication IS NULL OR publication->>'productId' IS DISTINCT FROM NEW.product_id::text
    OR jsonb_typeof(draft->'features') IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'Included capacity publication unavailable'; END IF;
  SELECT count(*) INTO matches FROM jsonb_array_elements(draft->'features') g WHERE g->>'key'='included_learner_capacity';
  -- Other organization offerings have their own seat owner, not learner capacity.
  IF matches=0 THEN RETURN NEW; END IF;
  IF matches<>1 THEN RAISE EXCEPTION 'Ambiguous included learner capacity'; END IF;
  SELECT g INTO grant_value FROM jsonb_array_elements(draft->'features') g WHERE g->>'key'='included_learner_capacity';
  IF grant_value->>'type' IS DISTINCT FROM 'numeric_limit' OR grant_value->'enabled' IS DISTINCT FROM 'true'::jsonb THEN RAISE EXCEPTION 'Enabled included learner capacity required'; END IF;
  IF grant_value#>>'{limit,kind}'='contract_required' THEN
    SELECT command INTO contract FROM public.subscription_operations c
      WHERE c.kind='subscription_commerce_entry_contracts' AND (c.command->>'id')::uuid=(NEW.metadata->>'subscription_entry_contract')::uuid AND (c.command->>'source_subscription_id')::uuid=NEW.id
        AND (c.command->>'revision_id')::uuid=revision AND (c.command->>'product_id')::uuid=NEW.product_id
        AND c.command->'subject'=jsonb_build_object('kind','organization','id',NEW.organization_id);
    IF NOT FOUND OR draft->>'purchaseMode' IS DISTINCT FROM 'contact_sales'
      OR (contract->>'included_learner_capacity')::integer IS DISTINCT FROM NEW.seat_count
      OR (contract->>'starts_at')::timestamptz IS DISTINCT FROM NEW.subscription_start_date OR (contract->>'ends_at')::timestamptz IS DISTINCT FROM NEW.subscription_end_date THEN
      RAISE EXCEPTION 'Exact negotiated learner capacity owner required';
    END IF;
    capacity:=(contract->>'included_learner_capacity')::numeric;
  ELSE
    IF grant_value#>>'{limit,kind}' IS DISTINCT FROM 'finite' OR jsonb_typeof(grant_value#>'{limit,value}') IS DISTINCT FROM 'number' THEN RAISE EXCEPTION 'Finite included learner capacity required'; END IF;
    capacity:=(grant_value#>>'{limit,value}')::numeric;
  END IF;
  IF capacity IS NULL OR capacity<>trunc(capacity) OR capacity NOT BETWEEN 1 AND 2147483647 THEN RAISE EXCEPTION 'Included learner capacity outside persisted range'; END IF;
  IF TG_OP='UPDATE' AND OLD.seat_count IS NOT NULL AND capacity<OLD.seat_count THEN
    -- App usage is in another DB. A reduction requires its coordinated resource
    -- owner; silently retaining old seats or reducing occupied seats is invalid.
    RAISE EXCEPTION 'Learner capacity reduction requires coordinated resource ownership';
  END IF;
  NEW.seat_count:=capacity::integer;
  IF jsonb_typeof(NEW.metadata) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Subscription capacity metadata owner required'; END IF;
  NEW.metadata:=jsonb_set(NEW.metadata,'{subscription_included_learner_capacity}',jsonb_build_object('revisionId',revision,'quantity',capacity,'source','published_revision'));
  RETURN NEW;
END;
$function$

$mig_bind_subscription_included_learner_capacity$;
END
$rw_bind_subscription_included_learner_capacity$;
DO $rw_guard_subscription_lifecycle_binding$
BEGIN
  IF to_regprocedure('public.guard_subscription_lifecycle_binding()') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_guard_subscription_lifecycle_binding$
CREATE OR REPLACE FUNCTION public.guard_subscription_lifecycle_binding()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
BEGIN
  IF TG_OP = 'TRUNCATE' THEN
    IF EXISTS (SELECT 1 FROM public.subscriptions WHERE lifecycle_state IS NOT NULL) THEN RAISE EXCEPTION 'Bound subscriptions cannot be truncated'; END IF;
    RETURN NULL;
  END IF;
  IF TG_OP = 'DELETE' THEN
    IF OLD.lifecycle_state IS NOT NULL THEN RAISE EXCEPTION 'Bound subscription cannot be deleted'; END IF;
    RETURN OLD;
  END IF;
  IF NEW.lifecycle_state IS NULL THEN
    IF TG_OP = 'UPDATE' AND OLD.lifecycle_state IS NOT NULL THEN RAISE EXCEPTION 'Lifecycle binding cannot be removed'; END IF;
    RETURN NEW;
  END IF;
  PERFORM public.assert_subscription_lifecycle_binding(NEW);
  IF TG_OP = 'INSERT' THEN RAISE EXCEPTION 'Lifecycle initialization requires an existing subscription'; END IF;
  IF OLD.lifecycle_state IS NULL THEN
    IF NOT EXISTS (SELECT 1 FROM public.subscription_operations o WHERE o.kind='subscription_lifecycle_operations' AND (o.command->>'subscription_id')::uuid = NEW.id AND o.command->>'kind' = 'initialize'
      AND o.command->'receipt'->'state' = NEW.lifecycle_state AND o.command->'receipt'->'policy' = NEW.lifecycle_policy
      AND (o.command->'receipt'->>'activatedAt')::timestamptz = NEW.lifecycle_activated_at) THEN
      RAISE EXCEPTION 'Explicit initialization evidence required';
    END IF;
  ELSE
    IF NEW.lifecycle_activated_at IS DISTINCT FROM OLD.lifecycle_activated_at THEN RAISE EXCEPTION 'Lifecycle activation is immutable'; END IF;
    IF NEW.user_id IS DISTINCT FROM OLD.user_id OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
      OR NEW.is_organization_subscription IS DISTINCT FROM OLD.is_organization_subscription OR NEW.product_id IS DISTINCT FROM OLD.product_id THEN RAISE EXCEPTION 'Lifecycle subscriber identity is immutable'; END IF;
    IF NEW.metadata->'subscription_execution' IS DISTINCT FROM OLD.metadata->'subscription_execution' THEN
      -- A paid renewal/upgrade may extend, never shorten or reassign, purchased coverage.
      -- The immutable operation is inserted by the settlement-verifying commit in this transaction.
      IF NOT EXISTS (SELECT 1 FROM public.subscription_operations o
        WHERE o.kind='subscription_lifecycle_operations' AND (o.command->>'subscription_id')::uuid=NEW.id AND o.command->>'kind'='transition' AND o.command->>'transaction_id' IS NOT NULL
          AND o.command->'identity'->'state'=OLD.lifecycle_state AND o.command->'receipt'#>'{decision,next}'=NEW.lifecycle_state
          AND o.command->'receipt'#>>'{decision,audit,operation}' IN ('renew','upgrade')
          AND o.command->'identity'#>'{quote,periodEndsAt}'=NEW.metadata#>'{subscription_execution,subscriptionEndsAt}'
          AND ((NEW.metadata#>>'{subscription_execution,subscriptionEndsAt}')::numeric>(OLD.metadata#>>'{subscription_execution,subscriptionEndsAt}')::numeric
            OR (OLD.lifecycle_policy->>'billing'='not_applicable' AND o.command->'receipt'#>>'{decision,audit,operation}'='upgrade'
              AND OLD.metadata#>'{subscription_execution,subscriptionEndsAt}'='null'::jsonb))
          AND NEW.metadata->'subscription_execution'=jsonb_set(OLD.metadata->'subscription_execution','{subscriptionEndsAt}',o.command->'identity'#>'{quote,periodEndsAt}')) THEN
        RAISE EXCEPTION 'Paid contract amendment evidence required';
      END IF;
    END IF;
    IF NEW.lifecycle_state IS DISTINCT FROM OLD.lifecycle_state OR NEW.lifecycle_policy IS DISTINCT FROM OLD.lifecycle_policy THEN
      IF NOT EXISTS (SELECT 1 FROM public.subscription_operations o WHERE o.kind='subscription_lifecycle_operations' AND (o.command->>'subscription_id')::uuid = NEW.id AND o.command->>'kind' = 'transition'
        AND o.command->'identity'->'state' = OLD.lifecycle_state AND o.command->'identity'->'policy' = OLD.lifecycle_policy
        AND o.command->'receipt'#>'{decision,next}' = NEW.lifecycle_state
        AND o.command->'receipt'#>'{decision,audit,policyId}' = OLD.lifecycle_policy->'id'
        AND (NEW.lifecycle_policy = OLD.lifecycle_policy OR (OLD.lifecycle_policy->>'billing'='not_applicable'
          AND o.command->'receipt'#>>'{decision,audit,operation}'='upgrade' AND o.command->>'transaction_id' IS NOT NULL
          AND NEW.lifecycle_policy->>'billing' IS DISTINCT FROM 'not_applicable'
          AND EXISTS(SELECT 1 FROM public.subscription_plan_publication_events e
            WHERE e.revision_id=NEW.plan_revision_id AND e.plan_id=NEW.plan_id
              AND e.canonical_plan#>'{configuration,subscription_lifecycle}'=NEW.lifecycle_policy)))) THEN
        RAISE EXCEPTION 'Atomic lifecycle transition evidence required';
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$function$

$mig_guard_subscription_lifecycle_binding$;
END
$rw_guard_subscription_lifecycle_binding$;

-- ===== re-applied from 20261208152713_subscription_operations_nullable_operation_id.sql =====
DO $nnull$
BEGIN
  IF to_regclass('public.subscription_operations') IS NULL THEN RETURN; END IF;
  EXECUTE 'ALTER TABLE public.subscription_operations ALTER COLUMN operation_id DROP NOT NULL';
END
$nnull$;

-- ===== re-applied from 20261208153341_subscription_operations_rpc_rewrite_batch2.sql =====
DO $idx$
BEGIN
  IF to_regclass('public.subscription_operations') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  CREATE UNIQUE INDEX IF NOT EXISTS subscription_operations_kind_source_idx
    ON public.subscription_operations(kind, source_id) WHERE source_id IS NOT NULL;
  CREATE UNIQUE INDEX IF NOT EXISTS subscription_operations_lifecycle_tx_idx
    ON public.subscription_operations ((command->>'transaction_id'))
    WHERE kind='subscription_lifecycle_operations' AND command->>'transaction_id' IS NOT NULL;
END
$idx$;
DO $rw_activate_published_free_subscription$
BEGIN
  IF to_regprocedure('public.activate_published_free_subscription(uuid)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_activate_published_free_subscription$
CREATE OR REPLACE FUNCTION public.activate_published_free_subscription(p_intent_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE intent public.subscription_free_entry_intents%ROWTYPE; prior public.subscription_free_entry_activations%ROWTYPE;
  purchaser public.users%ROWTYPE; membership uuid; publications jsonb; selected jsonb; canonical jsonb; draft jsonb; entry jsonb;
  revision uuid; sub uuid:=gen_random_uuid(); operation uuid:=gen_random_uuid(); organization uuid; starts timestamptz;
  start_ms numeric; end_ms numeric; ends timestamptz; policy jsonb; state jsonb; capacity integer; features jsonb; grant_value jsonb;
BEGIN
  SELECT * INTO STRICT intent FROM public.subscription_free_entry_intents WHERE id=p_intent_id;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_purchase:'||intent.subject::text||':'||intent.product_id::text,0));
  SELECT * INTO STRICT purchaser FROM public.users WHERE id=intent.user_id AND is_email_verified=true AND is_blocked=false;
  IF purchaser.user_metadata->>'must_change_password'='true' THEN RAISE EXCEPTION 'Account activation required'; END IF;
  IF intent.subject->>'kind'='organization' THEN
    organization:=(intent.subject->>'id')::uuid;
    IF NOT EXISTS(SELECT 1 FROM public.organizations o WHERE o.id=organization AND o.deleted_at IS NULL
      AND o.created_by=intent.user_id AND o.metadata->>'organization_type'=intent.organization_type) THEN RAISE EXCEPTION 'Live signup organization required'; END IF;
    SELECT m.id INTO membership FROM public.memberships m WHERE m.user_id=intent.user_id AND m.org_id=organization AND m.status='active';
  ELSE
    IF intent.subject->>'id' IS DISTINCT FROM intent.user_id::text THEN RAISE EXCEPTION 'Personal signup subject differs'; END IF;
    IF NOT EXISTS(SELECT 1 FROM public.memberships m JOIN public.organizations o ON o.id=m.org_id
      WHERE m.user_id=intent.user_id AND m.status='active' AND o.deleted_at IS NULL) THEN RAISE EXCEPTION 'Active personal signup membership required'; END IF;
  END IF;
  IF organization IS NOT NULL AND membership IS NULL THEN RAISE EXCEPTION 'Active signup membership required'; END IF;
  SELECT * INTO prior FROM public.subscription_free_entry_activations WHERE intent_id=intent.id;
  IF FOUND THEN
    IF NOT EXISTS(SELECT 1 FROM public.subscriptions s WHERE s.id=prior.subscription_id AND s.product_id=intent.product_id
      AND s.lifecycle_state->'subject'=intent.subject)
      OR NOT EXISTS(SELECT 1 FROM public.subscription_operations o WHERE o.kind='subscription_lifecycle_operations' AND (o.command->>'subscription_id')::uuid=prior.subscription_id AND o.command->>'kind'='initialize'
        AND o.command->'receipt'#>>'{state,revisionId}'=prior.revision_id::text AND o.command->'receipt'#>'{state,subject}'=intent.subject) THEN RAISE EXCEPTION 'Free activation replay evidence differs'; END IF;
    RETURN prior.subscription_id;
  END IF;
  -- Select only the latest publication for each available plan. Multiple eligible
  -- free offers are an error, never a first-row choice or a legacy-cache substitute.
  SELECT jsonb_agg(jsonb_build_object('canonical',e.canonical_plan,'draft',d.snapshot,'revision',e.revision_id)) INTO publications
    FROM public.subscription_plan_publication_events e JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    JOIN public.plans p ON p.id=e.plan_id AND p.product_id=intent.product_id AND p.is_active=true
    WHERE e.canonical_plan->>'productId'=intent.product_id::text AND e.canonical_plan->'audiences' ? intent.audience
      AND d.snapshot->>'purchaseMode'='free' AND d.snapshot->'prices'='[]'::jsonb
      AND NOT EXISTS(SELECT 1 FROM public.subscription_plan_publication_events newer JOIN public.subscription_plan_drafts nd ON nd.id=newer.revision_id
        WHERE newer.plan_id=e.plan_id AND (nd.snapshot->>'revisionNumber')::integer>(d.snapshot->>'revisionNumber')::integer);
  IF publications IS NULL OR jsonb_array_length(publications)<>1 THEN RAISE EXCEPTION 'Exactly one published free offer required'; END IF;
  selected:=publications->0; canonical:=selected->'canonical'; draft:=selected->'draft'; revision:=(selected->>'revision')::uuid;
  IF canonical->>'id' IS DISTINCT FROM draft#>>'{plan,id}' OR canonical->>'productId' IS DISTINCT FROM draft#>>'{plan,productId}'
    OR draft->>'id' IS DISTINCT FROM revision::text THEN RAISE EXCEPTION 'Free publication identity differs'; END IF;
  IF NOT EXISTS(SELECT 1 FROM jsonb_array_elements(canonical#>'{configuration,subscription_commerce_eligibility,bindings}') b
    WHERE b->>'audience'=intent.audience AND b->>'subjectKind'=intent.subject->>'kind'
      AND EXISTS(SELECT 1 FROM public.membership_roles mr JOIN public.roles r ON r.id=mr.role_id JOIN public.memberships m ON m.id=mr.membership_id
        WHERE m.user_id=intent.user_id AND m.status='active' AND (organization IS NULL OR m.org_id=organization) AND b->'roles' ? r.name)) THEN RAISE EXCEPTION 'Free signup role is no longer eligible'; END IF;
  entry:=canonical#>'{configuration,subscription_entry}';
  starts:=date_trunc('milliseconds',clock_timestamp()); start_ms:=extract(epoch FROM starts)*1000;
  IF entry='{"schemaVersion":1,"validity":"perpetual"}'::jsonb THEN end_ms:=NULL; ends:=NULL;
  ELSIF entry->'schemaVersion'='1'::jsonb AND entry->>'validity'='fixed_duration'
    AND (SELECT count(*) FROM jsonb_object_keys(entry))=3 AND jsonb_typeof(entry->'durationDays')='number'
    AND (entry->>'durationDays')::numeric BETWEEN 1 AND 3650 AND (entry->>'durationDays')::numeric=trunc((entry->>'durationDays')::numeric) THEN
    end_ms:=start_ms+(entry->>'durationDays')::numeric*24*60*60*1000; ends:=to_timestamp(end_ms/1000);
  ELSE RAISE EXCEPTION 'Published free validity required'; END IF;
  IF EXISTS(SELECT 1 FROM public.subscriptions s WHERE s.product_id=intent.product_id AND s.status IN ('active','pending','paused','grace_period')
    AND CASE WHEN organization IS NULL THEN s.user_id=intent.user_id AND s.is_organization_subscription IS NOT TRUE
      ELSE s.organization_id=organization AND s.is_organization_subscription IS TRUE END) THEN RAISE EXCEPTION 'Existing subscription requires an explicit transition'; END IF;
  features:=draft->'features';
  IF organization IS NOT NULL AND EXISTS(SELECT 1 FROM jsonb_array_elements(features) g WHERE g->>'key'='included_learner_capacity') THEN
    IF (SELECT count(*) FROM jsonb_array_elements(features) g WHERE g->>'key'='included_learner_capacity')<>1 THEN RAISE EXCEPTION 'Ambiguous trial capacity'; END IF;
    SELECT g INTO grant_value FROM jsonb_array_elements(features) g WHERE g->>'key'='included_learner_capacity';
    IF grant_value->>'type' IS DISTINCT FROM 'numeric_limit' OR grant_value->'enabled' IS DISTINCT FROM 'true'::jsonb
      OR grant_value#>>'{limit,kind}' IS DISTINCT FROM 'finite' OR jsonb_typeof(grant_value#>'{limit,value}') IS DISTINCT FROM 'number'
      OR (grant_value#>>'{limit,value}')::numeric NOT BETWEEN 1 AND 2147483647
      OR (grant_value#>>'{limit,value}')::numeric<>trunc((grant_value#>>'{limit,value}')::numeric) THEN RAISE EXCEPTION 'Published trial capacity required'; END IF;
    capacity:=(grant_value#>>'{limit,value}')::integer;
  END IF;
  INSERT INTO public.subscriptions(id,user_id,organization_id,is_organization_subscription,purchased_by,plan_id,product_id,email,plan_code,plan_type,
    plan_amount,billing_cycle,features,status,auto_renew,subscription_start_date,subscription_end_date,seat_count,metadata)
    VALUES(sub,intent.user_id,organization,organization IS NOT NULL,intent.user_id,(canonical->>'id')::uuid,intent.product_id,purchaser.email,canonical->>'code',draft->>'name',
      0,'free',features,'active',false,starts,ends,capacity,jsonb_build_object('subscription_execution',jsonb_build_object('audience',intent.audience,'subscriptionEndsAt',end_ms)));
  INSERT INTO public.subscription_free_entry_activations(intent_id,subscription_id,product_id,revision_id,subject,activated_at)
    VALUES(intent.id,sub,intent.product_id,revision,intent.subject,starts);
  policy:=canonical#>'{configuration,subscription_lifecycle}';
  state:=jsonb_build_object('id',sub,'subject',intent.subject,'planId',canonical->'id','revisionId',revision,'productId',intent.product_id,'version',1,
    'status','active','periodStartsAt',start_ms,'periodEndsAt',end_ms,'trialEndsAt',CASE WHEN entry->>'validity'='fixed_duration' THEN end_ms ELSE NULL END,
    'renewalEnabled',false,'cancelledAt',NULL,'paymentFailedAt',NULL,'scheduledChange',NULL);
  IF end_ms IS NULL THEN state:=state||jsonb_build_object('validity','perpetual'); END IF;
  IF policy ? 'readOnlyDurationMs' THEN state:=state||jsonb_build_object('downgradedAt',NULL); END IF;
  PERFORM public.initialize_subscription_lifecycle(operation,state,policy,intent.user_id,starts);
  RETURN sub;
END;
$function$

$mig_activate_published_free_subscription$;
END
$rw_activate_published_free_subscription$;
DO $rw_activate_subscription_commerce_contract$
BEGIN
  IF to_regprocedure('public.activate_subscription_commerce_contract(jsonb,uuid)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_activate_subscription_commerce_contract$
CREATE OR REPLACE FUNCTION public.activate_subscription_commerce_contract(p_identity jsonb, p_contract_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE c jsonb; old jsonb;
  existing public.subscriptions%ROWTYPE; publication jsonb; draft jsonb; policy jsonb; state jsonb; result jsonb; buyer_email text;
  op uuid:=(p_identity->>'operationId')::uuid; sub uuid:=(p_identity#>>'{request,subscriptionId}')::uuid;
  actor uuid:=(p_identity->>'actorId')::uuid; organization uuid; start_ms numeric; end_ms numeric;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  SELECT command INTO old FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op;
  IF FOUND THEN
    IF old->'identity' IS DISTINCT FROM p_identity OR old->'receipt' IS NULL OR old->'receipt'='null'::jsonb THEN RAISE EXCEPTION 'Activation replay differs or remains pending'; END IF;
    RETURN old->'receipt';
  END IF;
  SELECT command INTO c FROM public.subscription_operations WHERE kind='subscription_commerce_entry_contracts' AND (command->>'id')::uuid=p_contract_id FOR UPDATE;
  IF NOT FOUND OR p_identity#>>'{request,kind}' IS DISTINCT FROM 'activate'
    OR p_identity#>>'{request,contractId}' IS DISTINCT FROM c->>'id' OR p_identity#>'{request,expectedVersion}' IS DISTINCT FROM '0'::jsonb
    OR p_identity#>>'{request,expectedRevisionId}' IS DISTINCT FROM c->>'revision_id'
    OR p_identity->>'productId' IS DISTINCT FROM c->>'product_id' OR p_identity->'subject' IS DISTINCT FROM c->'subject'
    OR p_identity#>'{request,subject}' IS DISTINCT FROM c->'subject' OR p_identity->>'audience' IS DISTINCT FROM c->>'audience'
    OR clock_timestamp()<(c->>'starts_at')::timestamptz OR clock_timestamp()>=(c->>'ends_at')::timestamptz THEN RAISE EXCEPTION 'Live owner entry contract required'; END IF;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id WHERE e.revision_id=(c->>'revision_id')::uuid;
  IF publication IS NULL OR publication->>'productId' IS DISTINCT FROM c->>'product_id'
    OR (publication->'audiences' ? (c->>'audience')) IS DISTINCT FROM true THEN RAISE EXCEPTION 'Contract publication unavailable'; END IF;
  IF c->'subject'->>'kind'='organization' THEN organization:=(c->'subject'->>'id')::uuid;
  ELSIF c->'subject'->>'kind'<>'user' OR c->'subject'->>'id' IS DISTINCT FROM actor::text THEN RAISE EXCEPTION 'Contract purchaser differs'; END IF;
  SELECT email INTO buyer_email FROM public.users WHERE id=actor AND is_blocked=false AND is_email_verified=true;
  IF buyer_email IS NULL THEN RAISE EXCEPTION 'Live verified purchaser required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_purchase:'||(c->'subject')::text||':'||(c->>'product_id'),0));
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND command#>>'{identity,request,kind}'='activate' AND command#>'{evidence,contractId}' IS NOT DISTINCT FROM to_jsonb((c->>'id')::uuid)) THEN RAISE EXCEPTION 'Entry contract already consumed'; END IF;
  start_ms:=extract(epoch FROM (c->>'starts_at')::timestamptz)*1000; end_ms:=extract(epoch FROM (c->>'ends_at')::timestamptz)*1000;
  IF c->>'source_subscription_id' IS NULL THEN
    IF draft->>'purchaseMode' IS DISTINCT FROM 'free' OR draft->'prices' IS DISTINCT FROM '[]'::jsonb
      OR publication#>'{configuration,subscription_entry}' IS DISTINCT FROM jsonb_build_object('schemaVersion',1,'validity','owner_contract_required') THEN RAISE EXCEPTION 'Free owner entry unavailable'; END IF;
    IF EXISTS(SELECT 1 FROM public.subscriptions WHERE id=sub OR (product_id=(c->>'product_id')::uuid AND status IN ('active','pending','grace_period','paused')
      AND CASE WHEN organization IS NULL THEN user_id=actor AND is_organization_subscription IS NOT TRUE ELSE organization_id=organization AND is_organization_subscription IS TRUE END)) THEN RAISE EXCEPTION 'Existing subscription requires explicit transition'; END IF;
    INSERT INTO public.subscriptions(id,user_id,organization_id,is_organization_subscription,purchased_by,plan_id,product_id,email,plan_code,plan_type,
      plan_amount,billing_cycle,features,status,auto_renew,subscription_start_date,subscription_end_date,seat_count,metadata)
      VALUES(sub,actor,organization,organization IS NOT NULL,(c->>'recorded_by')::uuid,(publication->>'id')::uuid,(c->>'product_id')::uuid,buyer_email,publication->>'code',draft->>'name',
        0,'contract',draft->'features','active',false,(c->>'starts_at')::timestamptz,(c->>'ends_at')::timestamptz,(c->>'included_learner_capacity')::integer,
        jsonb_build_object('subscription_execution',jsonb_build_object('audience',c->>'audience','subscriptionEndsAt',end_ms),'subscription_entry_contract',(c->>'id')::uuid));
  ELSE
    IF sub<>(c->>'source_subscription_id')::uuid THEN RAISE EXCEPTION 'Negotiated activation must retain existing subscription identity'; END IF;
    SELECT * INTO existing FROM public.subscriptions WHERE id=sub FOR UPDATE;
    IF NOT FOUND OR existing.lifecycle_state IS NOT NULL OR draft->>'purchaseMode' IS DISTINCT FROM 'contact_sales'
      OR existing.plan_id::text IS DISTINCT FROM publication->>'id' OR existing.product_id<>(c->>'product_id')::uuid OR existing.status<>'active'
      OR existing.organization_id IS DISTINCT FROM organization OR existing.is_organization_subscription IS NOT TRUE
      OR existing.subscription_start_date IS DISTINCT FROM (c->>'starts_at')::timestamptz OR existing.subscription_end_date IS DISTINCT FROM (c->>'ends_at')::timestamptz
      OR existing.seat_count IS DISTINCT FROM (c->>'included_learner_capacity')::integer THEN RAISE EXCEPTION 'Existing negotiated terms changed'; END IF;
    UPDATE public.subscriptions SET metadata=metadata||jsonb_build_object('subscription_execution',jsonb_build_object('audience',c->>'audience','subscriptionEndsAt',end_ms),'subscription_entry_contract',(c->>'id')::uuid) WHERE id=sub;
  END IF;
  policy:=publication#>'{configuration,subscription_lifecycle}';
  state:=jsonb_build_object('id',sub,'subject',c->'subject','planId',publication->'id','revisionId',(c->>'revision_id')::uuid,'productId',(c->>'product_id')::uuid,
    'version',1,'status','active','periodStartsAt',start_ms,'periodEndsAt',end_ms,'trialEndsAt',NULL,
    'renewalEnabled',CASE WHEN c->>'source_subscription_id' IS NULL THEN false ELSE existing.auto_renew END,'cancelledAt',NULL,'paymentFailedAt',NULL,'scheduledChange',NULL);
  IF policy ? 'readOnlyDurationMs' THEN state:=state||jsonb_build_object('downgradedAt',NULL); END IF;
  PERFORM public.initialize_subscription_lifecycle(op,state,policy,actor,(c->>'starts_at')::timestamptz);
  result:=jsonb_build_object('kind','activation','operationId',op,'contractId',(c->>'id')::uuid,'subscriptionId',sub,'productId',(c->>'product_id')::uuid,'subject',c->'subject','revisionId',(c->>'revision_id')::uuid);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(c->>'product_id')::uuid,actor,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',jsonb_build_object('contractId',(c->>'id')::uuid),'receipt',result,'created_at',clock_timestamp()),
    result,'subscription_commerce_operations',op::text,clock_timestamp());
  RETURN result;
END;
$function$

$mig_activate_subscription_commerce_contract$;
END
$rw_activate_subscription_commerce_contract$;
DO $rw_commit_subscription_lifecycle$
BEGIN
  IF to_regprocedure('public.commit_subscription_lifecycle(jsonb,jsonb)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_commit_subscription_lifecycle$
CREATE OR REPLACE FUNCTION public.commit_subscription_lifecycle(p_identity jsonb, p_decision jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  v_op uuid; v_actor uuid; v_state jsonb; v_next jsonb; v_request jsonb; v_policy jsonb;
  v_row public.subscriptions%ROWTYPE; v_old jsonb;
  v_tx public.transactions%ROWTYPE; v_quote jsonb; v_settlement jsonb; v_transaction uuid;
  v_target jsonb; v_scheduled jsonb; v_currency jsonb; v_minor integer; v_amount numeric;
  v_receipt jsonb; v_at timestamptz; v_operation text; v_current_publication jsonb;
  v_expected_downgraded_at jsonb; v_effective_downgrade numeric; v_starts_paid_period boolean:=false; v_target_draft jsonb;
BEGIN
  IF jsonb_typeof(p_identity) IS DISTINCT FROM 'object' OR jsonb_typeof(p_decision) IS DISTINCT FROM 'object'
    OR NOT p_identity ?& ARRAY['operationId','state','request','policy','actorId','subject','quote','settlement','approval','revisionChanges']
    OR ((SELECT count(*) FROM jsonb_object_keys(p_identity)) <> 10
      AND NOT ((SELECT count(*) FROM jsonb_object_keys(p_identity))=11 AND p_identity ? 'capture'))
    OR NOT p_decision ?& ARRAY['expectedVersion','expectedRevisionId','next','access','retryAt','audit']
    OR (SELECT count(*) FROM jsonb_object_keys(p_decision)) <> 6
    OR jsonb_typeof(p_decision->'audit') IS DISTINCT FROM 'object'
    OR jsonb_typeof(p_decision->'retryAt') IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'Invalid lifecycle identity'; END IF;
  v_op := (p_identity->>'operationId')::uuid; v_actor := (p_identity->>'actorId')::uuid;
  v_state := p_identity->'state'; v_request := p_identity->'request'; v_policy := p_identity->'policy'; v_next := p_decision->'next';
  v_operation := v_request->>'operation';
  IF v_op IS NULL OR v_actor IS NULL THEN RAISE EXCEPTION 'Lifecycle identity required'; END IF;
  -- Operation lock precedes the subscription lock; exact replay is read before current-state CAS.
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_lifecycle_operation:' || v_op::text,0));
  SELECT command INTO v_old FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND operation_id = v_op;
  IF FOUND THEN
    IF v_old->>'kind' <> 'transition' OR v_old->'identity' IS DISTINCT FROM p_identity THEN RAISE EXCEPTION 'Lifecycle replay conflicts'; END IF;
    RETURN v_old->'receipt';
  END IF;
  SELECT * INTO v_row FROM public.subscriptions WHERE id = (v_state->>'id')::uuid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Existing lifecycle subscription required'; END IF;
  PERFORM public.assert_subscription_lifecycle_binding(v_row);
  SELECT canonical_plan INTO v_current_publication FROM public.subscription_plan_publication_events WHERE revision_id=v_row.plan_revision_id AND plan_id=v_row.plan_id;
  SELECT e.canonical_plan,d.snapshot INTO v_target,v_target_draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.plan_id=(v_next->>'planId')::uuid AND e.revision_id=(v_next->>'revisionId')::uuid;
  IF jsonb_typeof(p_identity->'revisionChanges') IS DISTINCT FROM 'array'
    OR EXISTS(SELECT value FROM jsonb_array_elements(p_identity->'revisionChanges')
      EXCEPT SELECT value FROM jsonb_array_elements(coalesce(v_current_publication#>'{configuration,subscription_revision_changes}','[]'::jsonb)
        ||coalesce(v_target#>'{configuration,subscription_revision_changes}','[]'::jsonb)))
    OR EXISTS(SELECT value FROM jsonb_array_elements(coalesce(v_current_publication#>'{configuration,subscription_revision_changes}','[]'::jsonb))
      EXCEPT SELECT value FROM jsonb_array_elements(p_identity->'revisionChanges')) THEN RAISE EXCEPTION 'Exact owner-published revision directions required'; END IF;
  v_starts_paid_period:=coalesce(v_operation='upgrade' AND v_policy->>'billing'='not_applicable'
    AND EXISTS(SELECT 1 FROM public.subscription_plan_drafts WHERE id=v_row.plan_revision_id AND snapshot->>'purchaseMode'='free')
    AND v_target_draft->>'purchaseMode'='self_service'
    AND jsonb_typeof(v_target#>'{configuration,subscription_lifecycle}')='object'
    AND v_target#>>'{configuration,subscription_lifecycle,productId}'=v_state->>'productId'
    AND v_target#>>'{configuration,subscription_lifecycle,billing}' IS DISTINCT FROM 'not_applicable',false);
  IF v_operation IN ('upgrade','downgrade') AND NOT EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_identity->'revisionChanges') change
      WHERE change->'fromRevisionId'=v_state->'revisionId' AND change->>'operation'=v_operation
        AND change->'toRevisionId'=CASE WHEN v_operation='upgrade' THEN p_identity#>'{quote,revisionId}' ELSE v_request->'targetRevisionId' END
  ) THEN RAISE EXCEPTION 'Owner-published transition direction required'; END IF;
  IF v_row.lifecycle_state IS DISTINCT FROM v_state OR v_row.lifecycle_policy IS DISTINCT FROM v_policy
    OR v_request->'subject' IS DISTINCT FROM v_state->'subject' OR p_identity->'subject' IS DISTINCT FROM v_state->'subject'
    OR v_request->'subscriptionId' IS DISTINCT FROM v_state->'id'
    OR v_request->'expectedVersion' IS DISTINCT FROM v_state->'version' OR v_request->'expectedRevisionId' IS DISTINCT FROM v_state->'revisionId'
    OR p_decision->'expectedVersion' IS DISTINCT FROM v_state->'version' OR p_decision->'expectedRevisionId' IS DISTINCT FROM v_state->'revisionId'
    OR v_next->'id' IS DISTINCT FROM v_state->'id' OR v_next->'subject' IS DISTINCT FROM v_state->'subject'
    OR v_next->'productId' IS DISTINCT FROM v_state->'productId'
    OR (v_next->>'version')::numeric IS DISTINCT FROM (v_state->>'version')::numeric + 1
    OR p_decision#>>'{audit,actorId}' IS DISTINCT FROM v_actor::text
    OR p_decision#>'{audit,policyId}' IS DISTINCT FROM v_policy->'id'
    OR p_decision#>'{audit,policyVersion}' IS DISTINCT FROM v_policy->'version'
    OR p_decision#>>'{audit,operation}' IS DISTINCT FROM v_operation
    OR p_decision#>'{audit,reason}' IS DISTINCT FROM v_request->'reason'
    OR length(btrim(v_request->>'reason')) = 0
    OR (p_decision#>>'{audit,at}')::numeric > extract(epoch FROM clock_timestamp()) * 1000
    OR v_operation NOT IN ('upgrade','renew','downgrade','cancel','expire','payment_failed','suspend','reactivate') THEN
    RAISE EXCEPTION 'Lifecycle CAS, subject, policy or audit differs';
  END IF;
  -- Owner decision (WS6): suspend/reactivate approval branches are removed.
  IF p_identity->'approval' IS DISTINCT FROM 'null'::jsonb OR v_request ? 'approvalId'
    THEN RAISE EXCEPTION 'Lifecycle approval evidence is not applicable'; END IF;
  SELECT canonical_plan INTO v_target FROM public.subscription_plan_publication_events
    WHERE plan_id=(v_next->>'planId')::uuid AND revision_id=(v_next->>'revisionId')::uuid;
  IF v_target IS NULL OR v_target->>'productId' IS DISTINCT FROM v_state->>'productId'
    OR v_target->>'id' IS DISTINCT FROM v_next->>'planId'
    OR (NOT v_starts_paid_period AND v_target#>'{configuration,subscription_lifecycle}' IS DISTINCT FROM v_policy) THEN RAISE EXCEPTION 'Published target and exact policy required'; END IF;
  IF v_next->'scheduledChange' IS DISTINCT FROM 'null'::jsonb THEN
    SELECT canonical_plan INTO v_scheduled FROM public.subscription_plan_publication_events
      WHERE plan_id=(v_next#>>'{scheduledChange,planId}')::uuid AND revision_id=(v_next#>>'{scheduledChange,revisionId}')::uuid;
    IF v_scheduled IS NULL OR v_scheduled->>'productId' IS DISTINCT FROM v_state->>'productId' THEN RAISE EXCEPTION 'Published scheduled target required'; END IF;
  END IF;
  IF v_starts_paid_period THEN
    IF v_next ? 'validity' OR v_next->'renewalEnabled' IS DISTINCT FROM 'true'::jsonb
      OR ((v_target#>'{configuration,subscription_lifecycle}' ? 'readOnlyDurationMs')
        AND v_next->'downgradedAt' IS DISTINCT FROM 'null'::jsonb)
      OR ((NOT (v_target#>'{configuration,subscription_lifecycle}' ? 'readOnlyDurationMs')) AND v_next ? 'downgradedAt')
      THEN RAISE EXCEPTION 'First paid period state differs'; END IF;
  ELSIF v_policy ? 'readOnlyDurationMs' THEN
    IF jsonb_typeof(p_decision#>'{audit,at}') IS DISTINCT FROM 'number' THEN RAISE EXCEPTION 'Invalid lifecycle retention event time'; END IF;
    IF (p_decision#>>'{audit,at}')::numeric NOT BETWEEN 0 AND 9007199254740991
      OR (p_decision#>>'{audit,at}')::numeric <> trunc((p_decision#>>'{audit,at}')::numeric) THEN RAISE EXCEPTION 'Invalid lifecycle retention event time'; END IF;
    v_expected_downgraded_at := v_state->'downgradedAt';
    IF v_operation='downgrade' AND v_request->>'timing'='immediate' THEN
      v_effective_downgrade := (p_decision#>>'{audit,at}')::numeric;
    ELSIF v_operation='renew' AND v_state->'scheduledChange' <> 'null'::jsonb THEN
      v_effective_downgrade := (v_state#>>'{scheduledChange,effectiveAt}')::numeric;
    END IF;
    IF v_effective_downgrade IS NOT NULL THEN
      IF v_expected_downgraded_at='null'::jsonb THEN v_expected_downgraded_at := to_jsonb(v_effective_downgrade);
      ELSE v_expected_downgraded_at := to_jsonb(least((v_expected_downgraded_at#>>'{}')::numeric,v_effective_downgrade)); END IF;
    END IF;
    IF v_next->'downgradedAt' IS DISTINCT FROM v_expected_downgraded_at THEN RAISE EXCEPTION 'Lifecycle retention clock differs'; END IF;
  END IF;
  IF p_identity ? 'capture' AND v_operation NOT IN ('upgrade','renew') THEN RAISE EXCEPTION 'Capture evidence applies only to paid lifecycle settlement'; END IF;
  IF v_operation IN ('upgrade','renew') THEN
    v_quote := p_identity->'quote'; v_settlement := p_identity->'settlement';
    -- JSON null/missing numerics produce SQL NULL in comparisons. Validate the exact
    -- payment envelopes before any binding/expiry comparison so malformed evidence
    -- cannot make a rejection predicate unknown and pass through PL/pgSQL IF.
    IF jsonb_typeof(v_quote) IS DISTINCT FROM 'object' OR jsonb_typeof(v_settlement) IS DISTINCT FROM 'object' THEN
      RAISE EXCEPTION 'Invalid lifecycle payment evidence';
    END IF;
    IF (SELECT count(*) FROM jsonb_object_keys(v_quote)) <> 13
      OR NOT v_quote ?& ARRAY['id','subscriptionId','subject','stateVersion','operation','planId','revisionId','productId','currency','amountMinor','periodStartsAt','periodEndsAt','validUntil']
      OR (SELECT count(*) FROM jsonb_object_keys(v_settlement)) <> 12
      OR NOT v_settlement ?& ARRAY['id','quoteId','subscriptionId','subject','stateVersion','revisionId','amountMinor','currency','operation','kind','recordedAt','validUntil']
      OR EXISTS (SELECT 1 FROM jsonb_each(v_quote) item WHERE item.key IN ('id','subscriptionId','operation','planId','revisionId','productId','currency') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
      OR EXISTS (SELECT 1 FROM jsonb_each(v_settlement) item WHERE item.key IN ('id','quoteId','subscriptionId','revisionId','currency','operation','kind') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
      OR EXISTS (SELECT 1 FROM jsonb_each(v_quote) item WHERE item.key IN ('stateVersion','amountMinor','periodStartsAt','periodEndsAt','validUntil')
        AND CASE WHEN jsonb_typeof(item.value)='number' THEN
          (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric <> trunc((item.value#>>'{}')::numeric) ELSE true END)
      OR EXISTS (SELECT 1 FROM jsonb_each(v_settlement) item WHERE item.key IN ('stateVersion','amountMinor','recordedAt','validUntil')
        AND NOT (item.key='validUntil' AND item.value='null'::jsonb)
        AND CASE WHEN jsonb_typeof(item.value)='number' THEN
          (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric <> trunc((item.value#>>'{}')::numeric) ELSE true END) THEN
      RAISE EXCEPTION 'Invalid lifecycle payment evidence';
    END IF;
    IF v_settlement->>'kind' IS DISTINCT FROM 'verified_payment' THEN RAISE EXCEPTION 'Approved invoice owner is unavailable'; END IF;
    IF p_identity ? 'capture' AND NOT EXISTS(
      SELECT 1 FROM public.subscription_operations c
      JOIN public.subscription_operations q ON q.kind='subscription_commerce_quotes' AND (q.command->>'id')::uuid=(c.command->>'quote_id')::uuid AND q.command->>'provider_order_id'=c.command->>'provider_order_id'
      JOIN public.subscription_operations s ON s.kind='subscription_commerce_settlements' AND (s.command->>'quote_id')::uuid=(q.command->>'id')::uuid AND s.command->>'provider_payment_id'=c.command->>'provider_payment_id'
      WHERE c.kind='subscription_commerce_captures' AND (s.command->>'id')::uuid=(v_settlement->>'id')::uuid AND (q.command->>'id')::uuid=(v_quote->>'id')::uuid
        AND q.command->'quote'->'actorId'=p_identity->'actorId'
        AND public.subscription_commerce_has_timely_capture(v_quote,c.command->>'provider_payment_id',(s.command->>'id')::uuid)
        AND p_identity->'capture'=jsonb_build_object('eventId',c.command->>'event_id','actorId',q.command->'quote'->'actorId','quoteId',(q.command->>'id')::uuid,'settlementId',(s.command->>'id')::uuid,
          'productId',q.command->'quote'->'productId','subscriptionId',q.command->'quote'->'subscriptionId','subject',q.command->'quote'->'subject','stateVersion',q.command->'quote'->'stateVersion',
          'revisionId',q.command->'quote'->'revisionId','amountMinor',(c.command->>'amount_minor')::bigint,'currency',c.command->>'currency','providerPaymentId',c.command->>'provider_payment_id',
          'providerOrderId',c.command->>'provider_order_id','capturedAt',(c.command->>'captured_at_ms')::bigint,'paymentCreatedAt',(c.command->>'payment_created_at_ms')::bigint,'quoteCreatedAt',q.command->'quote'->'createdAt')
    ) THEN RAISE EXCEPTION 'Lifecycle capture witness differs from immutable payment owner'; END IF;
    IF v_settlement->'quoteId' IS DISTINCT FROM v_quote->'id' OR v_request->'quoteId' IS DISTINCT FROM v_quote->'id'
      OR v_request->'settlementId' IS DISTINCT FROM v_settlement->'id'
      OR v_quote->'subscriptionId' IS DISTINCT FROM v_state->'id' OR v_settlement->'subscriptionId' IS DISTINCT FROM v_state->'id'
      OR v_quote->'subject' IS DISTINCT FROM v_state->'subject' OR v_settlement->'subject' IS DISTINCT FROM v_state->'subject'
      OR v_quote->'stateVersion' IS DISTINCT FROM v_state->'version' OR v_settlement->'stateVersion' IS DISTINCT FROM v_state->'version'
      OR v_quote->'productId' IS DISTINCT FROM v_state->'productId' OR v_quote->'revisionId' IS DISTINCT FROM v_next->'revisionId'
      OR v_quote->'planId' IS DISTINCT FROM v_next->'planId' OR v_settlement->'revisionId' IS DISTINCT FROM v_next->'revisionId'
      OR v_quote->>'operation' IS DISTINCT FROM v_operation OR v_settlement->>'operation' IS DISTINCT FROM v_operation
      OR v_quote->'currency' IS DISTINCT FROM v_settlement->'currency' OR v_quote->'amountMinor' IS DISTINCT FROM v_settlement->'amountMinor'
      OR v_quote->'periodStartsAt' IS DISTINCT FROM v_next->'periodStartsAt' OR v_quote->'periodEndsAt' IS DISTINCT FROM v_next->'periodEndsAt'
      OR ((v_quote->>'validUntil')::numeric <= extract(epoch FROM clock_timestamp()) * 1000
        AND (NOT (p_identity ? 'capture') OR NOT public.subscription_commerce_has_timely_capture(v_quote,NULL,(v_settlement->>'id')::uuid)))
      OR (v_settlement->>'recordedAt')::numeric > (p_decision#>>'{audit,at}')::numeric
      OR (v_settlement->'validUntil' <> 'null'::jsonb AND (v_settlement->>'validUntil')::numeric <= extract(epoch FROM clock_timestamp()) * 1000) THEN RAISE EXCEPTION 'Settlement lifecycle binding differs'; END IF;
    SELECT value INTO v_currency FROM jsonb_array_elements(v_target#>'{configuration,subscription_authoring,currencies}') WHERE value->>'code'=v_quote->>'currency';
    IF v_currency IS NULL THEN RAISE EXCEPTION 'Explicit published currency required'; END IF;
    v_minor := (v_currency->>'minorUnit')::integer;
    -- The decision engine exposes safe-integer minor amounts; higher precision cannot represent
    -- any nonzero numeric(10,2) owner amount in that public contract.
    IF v_minor IS NULL OR v_minor < 0 OR v_minor > length('9007199254740991') THEN RAISE EXCEPTION 'Currency precision exceeds exact execution bounds'; END IF;
    v_transaction := (v_settlement->>'id')::uuid;
    SELECT * INTO v_tx FROM public.transactions WHERE id=v_transaction FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Completed transaction owner required'; END IF;
    v_amount := v_tx.amount * power(10::numeric,v_minor);
    IF v_tx.status <> 'completed' OR v_tx.subscription_id IS DISTINCT FROM v_row.id OR v_tx.product_id IS DISTINCT FROM v_row.product_id
      OR v_tx.user_id IS DISTINCT FROM v_row.user_id OR v_tx.organization_id IS DISTINCT FROM v_row.organization_id
      OR v_tx.transaction_type IS DISTINCT FROM (CASE WHEN v_operation='upgrade' THEN 'upgrade' ELSE 'subscription' END)
      OR v_tx.currency IS DISTINCT FROM v_quote->>'currency' OR v_amount <> trunc(v_amount)
      OR v_amount IS DISTINCT FROM (v_quote->>'amountMinor')::numeric
      OR (v_state#>>'{subject,kind}'='organization' AND v_tx.organization_id IS DISTINCT FROM (v_state#>>'{subject,id}')::uuid)
      OR (v_state#>>'{subject,kind}'='user' AND v_tx.user_id IS DISTINCT FROM (v_state#>>'{subject,id}')::uuid)
      OR floor(extract(epoch FROM v_tx.updated_at)*1000) IS DISTINCT FROM (v_settlement->>'recordedAt')::numeric
      OR v_tx.metadata->'subscription_lifecycle' IS DISTINCT FROM jsonb_build_object('productId',v_state->'productId','quote',v_quote,'settlement',v_settlement,'currencyMinorUnit',v_minor) THEN
      RAISE EXCEPTION 'Completed transaction evidence differs';
    END IF;
    -- Unique transaction_id additionally serializes competing subscription/operation claims.
    IF EXISTS (SELECT 1 FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND (command->>'transaction_id')::uuid=v_transaction) THEN RAISE EXCEPTION 'Settlement already consumed'; END IF;
  ELSIF p_identity->'quote' IS DISTINCT FROM 'null'::jsonb OR p_identity->'settlement' IS DISTINCT FROM 'null'::jsonb THEN
    RAISE EXCEPTION 'Settlement is not applicable to lifecycle operation';
  END IF;
  -- The trusted worker's existing decision engine owns business transitions. SQL verifies owner
  -- evidence and an exact CAS; it does not add alternate business rules or silently recover errors.
  v_at := clock_timestamp();
  v_receipt := jsonb_build_object('operationId',v_op,'decision',p_decision,'committedAt',v_at);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(v_op,'subscription_lifecycle_operations',v_row.product_id,v_actor,
      jsonb_build_object('operation_id',v_op,'subscription_id',v_row.id,'actor_id',v_actor,'transaction_id',v_transaction,'kind','transition','identity',p_identity,'receipt',v_receipt,'committed_at',v_at),
      v_receipt,'subscription_lifecycle_operations',v_op::text,v_at);
  UPDATE public.subscriptions SET lifecycle_state=v_next,
    lifecycle_policy=CASE WHEN v_starts_paid_period THEN v_target#>'{configuration,subscription_lifecycle}' ELSE v_row.lifecycle_policy END,
    plan_code=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target->>'code' ELSE v_row.plan_code END,
    plan_type=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target_draft->>'name' ELSE v_row.plan_type END,
    features=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target_draft->'features' ELSE v_row.features END,
    plan_amount=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.amount ELSE v_row.plan_amount END,
    billing_cycle=CASE WHEN v_operation IN ('upgrade','renew') THEN
      (SELECT CASE value->>'intervalUnit' WHEN 'month' THEN 'monthly' WHEN 'year' THEN 'yearly' END
        FROM public.subscription_operations cq, LATERAL jsonb_array_elements(v_target_draft->'prices') value
        WHERE cq.kind='subscription_commerce_quotes' AND (cq.command->>'id')::uuid=(v_quote->>'id')::uuid AND value->'id'=cq.command->'quote'->'priceId') ELSE v_row.billing_cycle END,
    razorpay_order_id=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.razorpay_order_id ELSE v_row.razorpay_order_id END,
    razorpay_payment_id=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.razorpay_payment_id ELSE v_row.razorpay_payment_id END,
    plan_id=(v_next->>'planId')::uuid,
    metadata=CASE WHEN v_operation IN ('renew','upgrade')
      AND (v_starts_paid_period OR (v_quote->>'periodEndsAt')::numeric>(v_row.metadata#>>'{subscription_execution,subscriptionEndsAt}')::numeric)
      THEN jsonb_set(v_row.metadata,'{subscription_execution,subscriptionEndsAt}',v_quote->'periodEndsAt') ELSE v_row.metadata END,
    plan_revision_id=(v_next->>'revisionId')::uuid, status=v_next->>'status',auto_renew=(v_next->>'renewalEnabled')::boolean,
    paused_at=CASE WHEN v_operation='suspend' THEN to_timestamp((p_decision#>>'{audit,at}')::numeric/1000) WHEN v_operation='reactivate' THEN NULL ELSE v_row.paused_at END,
    cancellation_reason=CASE WHEN v_operation='cancel' THEN v_request->>'reason' ELSE v_row.cancellation_reason END,
    cancelled_by=CASE WHEN v_operation='cancel' THEN v_actor::text ELSE v_row.cancelled_by END,
    subscription_start_date=to_timestamp((v_next->>'periodStartsAt')::numeric/1000),
    subscription_end_date=to_timestamp((v_next->>'periodEndsAt')::numeric/1000),
    cancelled_at=CASE WHEN v_next->'cancelledAt'='null'::jsonb THEN NULL ELSE to_timestamp((v_next->>'cancelledAt')::numeric/1000) END
    WHERE id=v_row.id AND lifecycle_state=v_state AND plan_revision_id=(v_state->>'revisionId')::uuid;
  IF NOT FOUND THEN RAISE EXCEPTION 'Lifecycle compare-and-set failed'; END IF;
  RETURN v_receipt;
END;
$function$

$mig_commit_subscription_lifecycle$;
END
$rw_commit_subscription_lifecycle$;
DO $rw_confirm_subscription_commerce_refund$
BEGIN
  IF to_regprocedure('public.confirm_subscription_commerce_refund(jsonb,uuid,jsonb)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_confirm_subscription_commerce_refund$
CREATE OR REPLACE FUNCTION public.confirm_subscription_commerce_refund(p_identity jsonb, p_settlement_id uuid, p_refund jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE o jsonb; s jsonb;
  existing jsonb; confirmation jsonb;
  result jsonb; op uuid; command_id uuid:=(p_identity->>'operationId')::uuid; status text; cancelled timestamptz;
BEGIN
  IF p_identity#>>'{request,kind}' NOT IN ('refund','refund_confirm') OR p_identity#>>'{request,kind}' IS NULL
    OR p_identity#>>'{request,settlementId}' IS DISTINCT FROM p_settlement_id::text THEN RAISE EXCEPTION 'Explicit refund operation identity required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||command_id::text,0));
  IF p_identity#>>'{request,kind}'='refund_confirm' THEN
    SELECT command INTO confirmation FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=command_id FOR UPDATE;
    IF FOUND THEN
      IF confirmation->'identity' IS DISTINCT FROM p_identity THEN RAISE EXCEPTION 'Refund confirmation replay conflicts'; END IF;
      RETURN CASE WHEN confirmation->'receipt'='null'::jsonb OR confirmation->'receipt' IS NULL THEN NULL ELSE confirmation->'receipt' END;
    END IF;
  END IF;
  op:=(p_refund#>>'{notes,subscription_refund_operation_id}')::uuid;
  SELECT command INTO o FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op FOR UPDATE;
  SELECT command INTO s FROM public.subscription_operations WHERE kind='subscription_commerce_settlements' AND (command->>'id')::uuid=p_settlement_id FOR UPDATE;
  IF o IS NULL OR s IS NULL OR o->'identity'#>>'{request,kind}'<>'refund'
    OR o->'evidence'->>'settlementId' IS DISTINCT FROM s->>'id'
    OR o->'identity'->'actorId' IS DISTINCT FROM p_identity->'actorId' OR o->'identity'->'subject' IS DISTINCT FROM p_identity->'subject'
    OR o->'identity'->'productId' IS DISTINCT FROM p_identity->'productId' OR o->'identity'->'audience' IS DISTINCT FROM p_identity->'audience'
    OR o->'identity'#>'{request,subscriptionId}' IS DISTINCT FROM p_identity#>'{request,subscriptionId}'
    OR (p_identity#>>'{request,kind}'='refund' AND o->'identity' IS DISTINCT FROM p_identity)
    OR (p_identity#>>'{request,kind}'='refund_confirm' AND p_identity#>'{request,refundId}' IS DISTINCT FROM p_refund->'id')
    OR p_refund->>'payment_id' IS DISTINCT FROM s->>'provider_payment_id' OR p_refund->>'id'!~'^rfnd_[A-Za-z0-9]+$'
    OR p_refund->'amount' IS DISTINCT FROM o->'evidence'->'amountMinor' OR p_refund->>'currency' IS DISTINCT FROM s->>'currency'
    OR p_refund#>>'{notes,subscription_settlement_id}' IS DISTINCT FROM s->>'id' THEN RAISE EXCEPTION 'Refund owner evidence differs'; END IF;
  status:=p_refund->>'status';
  IF status NOT IN ('pending','processed','failed') OR status IS NULL THEN RAISE EXCEPTION 'Unknown provider refund state'; END IF;
  SELECT command INTO existing FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND command->>'provider_refund_id'=p_refund->>'id' FOR UPDATE;
  IF FOUND AND ((existing->>'operation_id')::uuid IS DISTINCT FROM op OR (existing->>'settlement_id')::uuid IS DISTINCT FROM (s->>'id')::uuid OR (existing->>'amount_minor')::bigint IS DISTINCT FROM (p_refund->>'amount')::bigint
    OR (existing->>'status'='processed' AND status<>'processed')) THEN RAISE EXCEPTION 'Refund identity or terminal state conflicts'; END IF;
  IF status='processed' THEN cancelled:=coalesce((existing->>'cancelled_at')::timestamptz,clock_timestamp()); END IF;
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(op,'subscription_commerce_refunds',(s->>'product_id')::uuid,(p_identity->>'actorId')::uuid,
      jsonb_build_object('provider_refund_id',p_refund->>'id','operation_id',op,'settlement_id',(s->>'id')::uuid,'subscription_id',(s->>'subscription_id')::uuid,'product_id',(s->>'product_id')::uuid,'subject',s->'subject','amount_minor',(p_refund->>'amount')::bigint,'status',status,'provider_evidence',p_refund,'cancelled_at',cancelled),
      jsonb_build_object('provider_refund_id',p_refund->>'id','operation_id',op,'settlement_id',(s->>'id')::uuid,'subscription_id',(s->>'subscription_id')::uuid,'product_id',(s->>'product_id')::uuid,'subject',s->'subject','amount_minor',(p_refund->>'amount')::bigint,'status',status,'provider_evidence',p_refund,'cancelled_at',cancelled),
      'subscription_commerce_refunds',p_refund->>'id',clock_timestamp())
    ON CONFLICT(kind,source_id) WHERE source_id IS NOT NULL DO UPDATE SET command=EXCLUDED.command,receipt=EXCLUDED.receipt,committed_at=clock_timestamp();
  result:=jsonb_build_object('kind','refund','operationId',op,'settlementId',(s->>'id')::uuid,'refundId',p_refund->'id','amountMinor',p_refund->'amount','status',status,'accessRevoked',status='processed');
  UPDATE public.subscription_operations SET receipt=result, command=jsonb_set(command,'{receipt}',result), committed_at=clock_timestamp() WHERE kind='subscription_commerce_operations' AND operation_id=op;
  IF p_identity#>>'{request,kind}'='refund_confirm' THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
      VALUES(command_id,'subscription_commerce_operations',(s->>'product_id')::uuid,(p_identity->>'actorId')::uuid,
        jsonb_build_object('operation_id',command_id,'identity',p_identity,'evidence',jsonb_build_object('originalOperationId',op,'settlementId',(s->>'id')::uuid,'refundId',p_refund->'id'),'receipt',result,'created_at',clock_timestamp()),
        result,'subscription_commerce_operations',command_id::text,clock_timestamp());
  END IF;
  RETURN result;
END;
$function$

$mig_confirm_subscription_commerce_refund$;
END
$rw_confirm_subscription_commerce_refund$;
DO $rw_freeze_subscription_commerce_refund$
BEGIN
  IF to_regprocedure('public.freeze_subscription_commerce_refund(jsonb)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_freeze_subscription_commerce_refund$
CREATE OR REPLACE FUNCTION public.freeze_subscription_commerce_refund(p_identity jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE s jsonb; r public.subscriptions%ROWTYPE; q jsonb; policy jsonb;
  op uuid:=(p_identity->>'operationId')::uuid; at_ms numeric; start_ms numeric; end_ms numeric; usage_minor numeric; refunded numeric; amount numeric;
  at_time timestamptz; valuation jsonb; usage jsonb;
BEGIN
  IF p_identity#>>'{request,kind}' IS DISTINCT FROM 'refund' THEN RAISE EXCEPTION 'Explicit refund identity required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op) THEN RAISE EXCEPTION 'Refund already reserved; reconcile existing provider operation'; END IF;
  SELECT * INTO r FROM public.subscriptions WHERE id=(p_identity#>>'{request,subscriptionId}')::uuid FOR UPDATE;
  SELECT command INTO s FROM public.subscription_operations WHERE kind='subscription_commerce_settlements' AND (command->>'id')::uuid=(p_identity#>>'{request,settlementId}')::uuid FOR UPDATE;
  IF r.id IS NULL OR s IS NULL OR (s->>'subscription_id')::uuid<>r.id OR s->>'purpose'='retake'
    OR s->>'product_id' IS DISTINCT FROM p_identity->>'productId' OR s->'subject' IS DISTINCT FROM p_identity->'subject'
    OR r.lifecycle_state->'subject' IS DISTINCT FROM s->'subject' THEN RAISE EXCEPTION 'Refund purchase owner differs'; END IF;
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refund_freezes' AND (command->>'subscription_id')::uuid=r.id) THEN RAISE EXCEPTION 'Purchase usage already frozen; reconcile refund'; END IF;
  SELECT cq.command->'quote',e.canonical_plan#>'{configuration,subscription_commerce_usage}' INTO q,policy
    FROM public.subscription_operations cq JOIN public.subscription_plan_publication_events e ON e.revision_id=(cq.command->'quote'->>'revisionId')::uuid WHERE cq.kind='subscription_commerce_quotes' AND (cq.command->>'id')::uuid=(s->>'quote_id')::uuid;
  at_ms:=floor(extract(epoch FROM clock_timestamp())*1000); at_time:=to_timestamp(at_ms/1000);
  IF policy=jsonb_build_object('schemaVersion',1,'basis','time_proportional_service') THEN
    start_ms:=(q->>'periodStartsAt')::numeric; end_ms:=(q->>'periodEndsAt')::numeric;
    IF s->>'purpose'='upgrade' THEN start_ms:=greatest(start_ms,extract(epoch FROM (s->>'settled_at')::timestamptz)*1000); END IF;
    IF start_ms IS NULL OR end_ms IS NULL OR start_ms>=end_ms OR at_time<(s->>'settled_at')::timestamptz THEN RAISE EXCEPTION 'Actual paid coverage required'; END IF;
    usage_minor:=floor((s->>'amount_minor')::numeric*greatest(0,least(end_ms-start_ms,at_ms-start_ms))/(end_ms-start_ms));
  ELSE RAISE EXCEPTION 'Explicit retained monetary usage basis required'; END IF;
  IF usage_minor NOT BETWEEN 0 AND 9007199254740991 THEN RAISE EXCEPTION 'Usage valuation outside exact currency range'; END IF;
  valuation:=jsonb_build_object('id',gen_random_uuid(),'settlement_id',(s->>'id')::uuid,'subscription_id',r.id,'product_id',(s->>'product_id')::uuid,'subject',s->'subject','currency',s->>'currency','amount_minor',usage_minor,'complete',true,'through_at',at_time,'source_evidence',jsonb_build_object('policy',policy,'quoteId',(s->>'quote_id')::uuid,'settlementId',(s->>'id')::uuid,'coverageStartsAt',start_ms,'coverageEndsAt',end_ms,'operationId',op));
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(NULL,'subscription_commerce_usage_valuations',(s->>'product_id')::uuid,(p_identity->>'actorId')::uuid,valuation,valuation,'subscription_commerce_usage_valuations',valuation->>'id',at_time);
  usage:=valuation-'id'-'source_evidence';
  SELECT coalesce(sum((command->>'amount_minor')::numeric),0) INTO refunded FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND (command->>'settlement_id')::uuid=(s->>'id')::uuid AND command->>'status'='processed';
  amount:=greatest(0,least((s->>'amount_minor')::numeric-refunded,(s->>'amount_minor')::numeric-usage_minor-refunded));
  -- The original owner validates live CAS, scope, refund window, uncertain prior
  -- refunds and exact frozen evidence. Failure rolls back this entire transaction.
  PERFORM public.reserve_subscription_commerce_operation(p_identity,jsonb_build_object('settlementId',(s->>'id')::uuid,'amountMinor',amount,'usage',usage,'requestedAt',at_ms));
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(op,'subscription_commerce_refund_freezes',(s->>'product_id')::uuid,(p_identity->>'actorId')::uuid,
      jsonb_build_object('operation_id',op,'settlement_id',(s->>'id')::uuid,'subscription_id',r.id,'product_id',(s->>'product_id')::uuid,'subject',s->'subject','through_at',at_time,'policy',policy,'valuation_id',(valuation->>'id')::uuid),
      jsonb_build_object('operation_id',op,'settlement_id',(s->>'id')::uuid,'subscription_id',r.id,'product_id',(s->>'product_id')::uuid,'subject',s->'subject','through_at',at_time,'policy',policy,'valuation_id',(valuation->>'id')::uuid),
      'subscription_commerce_refund_freezes',op::text,at_time);
  RETURN jsonb_build_object('amountMinor',amount,'usage',usage,'requestedAt',at_ms);
END;
$function$

$mig_freeze_subscription_commerce_refund$;
END
$rw_freeze_subscription_commerce_refund$;
DO $rw_issue_subscription_commerce_quote$
BEGIN
  IF to_regprocedure('public.issue_subscription_commerce_quote(jsonb,jsonb)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_issue_subscription_commerce_quote$
CREATE OR REPLACE FUNCTION public.issue_subscription_commerce_quote(p_identity jsonb, p_quote jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE op uuid:=(p_identity->>'operationId')::uuid; old jsonb;
  publication jsonb; draft jsonb; policy jsonb; selected jsonb; receipt jsonb; current_state jsonb; period_end numeric; source_publication jsonb; starts_paid_period boolean:=false; promo_adjustment numeric:=0; expected_amount numeric;
BEGIN
  IF jsonb_typeof(p_quote) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Complete commerce quote required'; END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(p_quote))<>20 OR NOT p_quote ?& ARRAY[
    'id','actorId','subscriptionId','productId','subject','audience','stateVersion','expectedRevisionId','planId','revisionId',
    'purpose','referenceId','priceId','amountMinor','currency','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil']
    OR EXISTS(SELECT 1 FROM jsonb_each(p_quote) item WHERE item.key IN ('id','actorId','subscriptionId','productId','audience','expectedRevisionId','planId','revisionId','purpose','currency') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
    OR EXISTS(SELECT 1 FROM jsonb_each(p_quote) item WHERE item.key IN ('stateVersion','amountMinor','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil')
      AND CASE WHEN jsonb_typeof(item.value)='number' THEN (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric<>trunc((item.value#>>'{}')::numeric) ELSE true END)
    OR p_quote->>'purpose' NOT IN ('purchase','renew','upgrade','retake') OR p_quote->>'currency'!~'^[A-Z]{3}$'
    OR (p_quote->>'amountMinor')::numeric<1 OR (p_quote->>'minorUnit')::numeric>length('9007199254740991')
    OR (p_quote->>'periodStartsAt')::numeric>=(p_quote->>'periodEndsAt')::numeric THEN RAISE EXCEPTION 'Malformed commerce quote'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  SELECT command INTO old FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op;
  IF FOUND THEN
    IF old->'identity' IS DISTINCT FROM p_identity OR old->'evidence' IS DISTINCT FROM p_quote THEN RAISE EXCEPTION 'Commerce quote replay conflicts'; END IF;
    RETURN CASE WHEN old->'receipt' IS NULL OR old->'receipt'='null'::jsonb THEN NULL ELSE old->'receipt' END;
  END IF;
  PERFORM public.assert_subscription_commerce_scope(p_identity,p_quote);
  IF p_quote->>'purpose'='purchase' THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_purchase:'||(p_quote->'subject')::text||':'||(p_quote->>'productId'),0));
    IF EXISTS(SELECT 1 FROM public.subscriptions r WHERE r.product_id=(p_quote->>'productId')::uuid
      AND r.status IN ('active','pending','grace_period','paused')
      AND CASE WHEN p_quote#>>'{subject,kind}'='organization'
        THEN r.organization_id=(p_quote#>>'{subject,id}')::uuid AND r.is_organization_subscription IS TRUE
        ELSE r.user_id=(p_quote#>>'{subject,id}')::uuid AND r.is_organization_subscription IS NOT TRUE END)
      THEN RAISE EXCEPTION 'Existing subscription requires explicit lifecycle transition'; END IF;
  END IF;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.revision_id=(p_quote->>'revisionId')::uuid AND e.plan_id=(p_quote->>'planId')::uuid;
  policy:=publication#>'{configuration,subscription_commerce}';
  IF publication IS NULL OR publication->'productId' IS DISTINCT FROM p_quote->'productId' OR draft->>'purchaseMode'<>'self_service'
    OR jsonb_typeof(publication#>'{configuration,subscription_lifecycle}') IS DISTINCT FROM 'object'
    OR publication#>'{configuration,subscription_lifecycle,productId}' IS DISTINCT FROM p_quote->'productId'
    OR publication#>>'{configuration,subscription_lifecycle,billing}'='not_applicable'
    OR (publication->'audiences' ? (p_quote->>'audience')) IS DISTINCT FROM true OR policy->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR p_quote->>'id' IS DISTINCT FROM op::text OR p_identity#>>'{request,kind}'<>'quote'
    OR p_identity#>'{request,revisionId}' IS DISTINCT FROM p_quote->'revisionId'
    OR p_identity#>'{request,purpose}' IS DISTINCT FROM p_quote->'purpose'
    OR (p_quote->>'amountMinor')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (p_quote->>'amountMinor')::numeric<>trunc((p_quote->>'amountMinor')::numeric)
    OR (p_quote->>'createdAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR (p_quote->>'validUntil')::numeric<>(p_quote->>'createdAt')::numeric+(policy->>'quoteValidityMs')::numeric THEN
    RAISE EXCEPTION 'Commerce quote publication or policy differs';
  END IF;
  IF p_quote->>'purpose'<>'purchase' THEN
    SELECT lifecycle_state INTO current_state FROM public.subscriptions WHERE id=(p_quote->>'subscriptionId')::uuid;
    SELECT e.canonical_plan INTO source_publication FROM public.subscription_plan_publication_events e
      WHERE e.revision_id=(current_state->>'revisionId')::uuid AND e.plan_id=(current_state->>'planId')::uuid;
    starts_paid_period:=coalesce(p_quote->>'purpose'='upgrade'
      AND source_publication#>>'{configuration,subscription_lifecycle,billing}'='not_applicable'
      AND EXISTS(SELECT 1 FROM public.subscription_plan_drafts d WHERE d.id=(current_state->>'revisionId')::uuid AND d.snapshot->>'purchaseMode'='free')
      AND jsonb_typeof(publication#>'{configuration,subscription_lifecycle}')='object'
      AND publication#>>'{configuration,subscription_lifecycle,productId}'=p_quote->>'productId'
      AND publication#>>'{configuration,subscription_lifecycle,billing}' IS DISTINCT FROM 'not_applicable',false);
    IF NOT starts_paid_period AND NOT EXISTS(SELECT 1 FROM public.subscriptions WHERE id=(p_quote->>'subscriptionId')::uuid
      AND lifecycle_policy=publication#>'{configuration,subscription_lifecycle}') THEN RAISE EXCEPTION 'Target lifecycle policy differs'; END IF;
  END IF;
  IF p_quote->>'purpose'='retake' THEN
    IF p_quote->'amountMinor' IS DISTINCT FROM policy#>'{retake,amountMinor}' OR p_quote->'currency' IS DISTINCT FROM policy#>'{retake,currency}'
      OR p_quote->'minorUnit' IS DISTINCT FROM policy#>'{retake,minorUnit}' OR policy#>'{retake,everyRetake}' IS DISTINCT FROM 'true'::jsonb
      OR p_quote->'priceId' IS DISTINCT FROM 'null'::jsonb OR p_quote->'referenceId' IS DISTINCT FROM p_identity#>'{request,referenceId}'
      OR current_state->>'status' IS DISTINCT FROM 'active' OR current_state->'planId' IS DISTINCT FROM p_quote->'planId'
      OR current_state->'revisionId' IS DISTINCT FROM p_quote->'revisionId'
      OR current_state->'periodStartsAt' IS DISTINCT FROM p_quote->'periodStartsAt' OR current_state->'periodEndsAt' IS DISTINCT FROM p_quote->'periodEndsAt'
      OR (p_quote->>'createdAt')::numeric>=(current_state->>'periodEndsAt')::numeric
      OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(draft->'prices') x WHERE (x->>'amountMinor')::numeric>0 AND x->'audiences' ? (p_quote->>'audience')) THEN RAISE EXCEPTION 'Retake policy differs'; END IF;
  ELSE
    SELECT value INTO selected FROM jsonb_array_elements(draft->'prices') WHERE value->'id'=p_quote->'priceId';
    -- The service-only identity records the BFF-authorized accepted-price delta.
    -- Derive the final amount from the immutable published price; never trust a quote amount alone.
    IF (p_identity->'request') ? 'priceAdjustmentMinor' THEN
      IF p_quote->>'purpose' NOT IN ('purchase','upgrade')
        OR jsonb_typeof(p_identity#>'{request,priceAdjustmentMinor}') IS DISTINCT FROM 'number' THEN
        RAISE EXCEPTION 'Invalid commerce promo adjustment';
      END IF;
      promo_adjustment:=(p_identity#>>'{request,priceAdjustmentMinor}')::numeric;
      IF promo_adjustment<>trunc(promo_adjustment) OR promo_adjustment NOT BETWEEN -9007199254740991 AND 1000000 THEN
        RAISE EXCEPTION 'Invalid commerce promo adjustment';
      END IF;
    END IF;
    expected_amount:=(selected->>'amountMinor')::numeric+promo_adjustment;
    IF expected_amount NOT BETWEEN 1 AND 9007199254740991 THEN RAISE EXCEPTION 'Invalid adjusted commerce price'; END IF;
    IF selected IS NULL OR selected->>'quantityBasis'<>'subscription' OR NOT (selected->'audiences' ? (p_quote->>'audience'))
      OR selected->'currency' IS DISTINCT FROM p_quote->'currency' OR selected->'minorUnit' IS DISTINCT FROM p_quote->'minorUnit'
      OR expected_amount IS DISTINCT FROM (p_quote->>'amountMinor')::numeric OR p_quote->'referenceId' IS DISTINCT FROM 'null'::jsonb
      OR p_quote->'priceId' IS DISTINCT FROM p_identity#>'{request,priceId}' THEN RAISE EXCEPTION 'Published price differs'; END IF;
    IF p_quote->>'purpose'='upgrade' THEN
      IF current_state->>'status' IS DISTINCT FROM 'active' OR current_state->'scheduledChange' IS DISTINCT FROM 'null'::jsonb
        OR current_state->'revisionId'=p_quote->'revisionId'
        OR (current_state->'periodEndsAt'<>'null'::jsonb AND (p_quote->>'createdAt')::numeric>=(current_state->>'periodEndsAt')::numeric)
        OR NOT EXISTS(SELECT 1 FROM public.subscription_plan_publication_events e,
          LATERAL jsonb_array_elements(e.canonical_plan#>'{configuration,subscription_revision_changes}') c
          WHERE e.revision_id IN ((current_state->>'revisionId')::uuid,(p_quote->>'revisionId')::uuid)
            AND e.canonical_plan->'productId'=p_quote->'productId' AND c->'fromRevisionId'=current_state->'revisionId'
            AND c->'toRevisionId'=p_quote->'revisionId' AND c->>'operation'='upgrade') THEN RAISE EXCEPTION 'Approved upgrade required'; END IF;
    END IF;
    IF p_quote->>'purpose'='upgrade' AND NOT starts_paid_period THEN
      IF current_state->'periodStartsAt' IS DISTINCT FROM p_quote->'periodStartsAt'
        OR current_state->'periodEndsAt' IS DISTINCT FROM p_quote->'periodEndsAt' THEN RAISE EXCEPTION 'Paid upgrade period differs'; END IF;
    ELSE
      period_end:=extract(epoch FROM ((to_timestamp((p_quote->>'periodStartsAt')::numeric/1000) AT TIME ZONE 'UTC'
        + CASE selected->>'intervalUnit' WHEN 'month' THEN make_interval(months=>(selected->>'intervalCount')::integer)
          WHEN 'year' THEN make_interval(years=>(selected->>'intervalCount')::integer) END) AT TIME ZONE 'UTC'))*1000;
      IF period_end IS DISTINCT FROM (p_quote->>'periodEndsAt')::numeric THEN RAISE EXCEPTION 'Configured billing period differs'; END IF;
      IF p_quote->>'purpose'='purchase' THEN
        IF p_quote->'periodStartsAt' IS DISTINCT FROM p_quote->'createdAt' OR p_quote->'expectedRevisionId' IS DISTINCT FROM p_quote->'revisionId' THEN RAISE EXCEPTION 'Initial purchase anchor differs'; END IF;
      ELSIF starts_paid_period THEN
        IF p_quote->'periodStartsAt' IS DISTINCT FROM p_quote->'createdAt' THEN RAISE EXCEPTION 'First paid period anchor differs'; END IF;
      ELSE
        IF p_quote->'periodStartsAt' IS DISTINCT FROM (CASE WHEN current_state->'trialEndsAt'='null'::jsonb THEN current_state->'periodEndsAt' ELSE current_state->'trialEndsAt' END)
          OR (p_quote->>'createdAt')::numeric<(p_quote->>'periodStartsAt')::numeric
          OR p_quote->'revisionId' IS DISTINCT FROM (CASE WHEN current_state->'scheduledChange'='null'::jsonb THEN current_state->'revisionId' ELSE current_state#>'{scheduledChange,revisionId}' END) THEN RAISE EXCEPTION 'Renewal anchor or scheduled revision differs'; END IF;
      END IF;
    END IF;
  END IF;
  receipt:=jsonb_build_object('kind','quote','operationId',op,'quote',p_quote);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(p_identity->>'productId')::uuid,(p_identity->>'actorId')::uuid,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',p_quote,'receipt',receipt,'created_at',clock_timestamp()),
    receipt,'subscription_commerce_operations',op::text,clock_timestamp());
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(NULL,'subscription_commerce_quotes',(p_quote->>'productId')::uuid,(p_quote->>'actorId')::uuid,
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    'subscription_commerce_quotes',op::text,clock_timestamp());
  RETURN receipt;
END;
$function$

$mig_issue_subscription_commerce_quote$;
END
$rw_issue_subscription_commerce_quote$;
DO $rw_issue_subscription_commerce_retake_quote$
BEGIN
  IF to_regprocedure('public.issue_subscription_commerce_retake_quote(jsonb,jsonb)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_issue_subscription_commerce_retake_quote$
CREATE OR REPLACE FUNCTION public.issue_subscription_commerce_retake_quote(p_identity jsonb, p_quote jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE op uuid:=(p_identity->>'operationId')::uuid; old jsonb;
  subscription public.subscriptions%ROWTYPE; publication jsonb; draft jsonb; policy jsonb; result jsonb;
BEGIN
  IF jsonb_typeof(p_quote) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(p_quote))<>20
    OR NOT p_quote ?& ARRAY['id','actorId','subscriptionId','productId','subject','audience','stateVersion','expectedRevisionId','planId','revisionId','purpose','referenceId','priceId','amountMinor','currency','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil']
    OR p_quote->>'purpose' IS DISTINCT FROM 'retake' OR p_identity#>>'{request,kind}' IS DISTINCT FROM 'quote'
    OR p_identity#>>'{request,purpose}' IS DISTINCT FROM 'retake' OR p_quote->>'id' IS DISTINCT FROM op::text
    OR p_identity#>'{request,revisionId}' IS DISTINCT FROM p_quote->'revisionId'
    OR p_identity#>'{request,referenceId}' IS DISTINCT FROM p_quote->'referenceId'
    OR jsonb_typeof(p_quote->'referenceId') IS DISTINCT FROM 'string' OR (p_quote->>'referenceId')::uuid IS NULL
    OR p_quote->'priceId' IS DISTINCT FROM 'null'::jsonb
    OR EXISTS(SELECT 1 FROM jsonb_each(p_quote) v WHERE v.key IN ('stateVersion','amountMinor','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil')
      AND CASE WHEN jsonb_typeof(v.value)='number' THEN (v.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (v.value#>>'{}')::numeric<>trunc((v.value#>>'{}')::numeric) ELSE true END)
    THEN RAISE EXCEPTION 'Exact retake quote required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  SELECT command INTO old FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op;
  IF FOUND THEN
    IF old->'identity' IS DISTINCT FROM p_identity OR old->'evidence' IS DISTINCT FROM p_quote THEN RAISE EXCEPTION 'Retake quote replay differs'; END IF;
    RETURN CASE WHEN old->'receipt' IS NULL OR old->'receipt'='null'::jsonb THEN NULL ELSE old->'receipt' END;
  END IF;
  PERFORM public.assert_subscription_commerce_scope(p_identity,p_quote);
  SELECT * INTO subscription FROM public.subscriptions WHERE id=(p_quote->>'subscriptionId')::uuid FOR UPDATE;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.revision_id=(p_quote->>'revisionId')::uuid AND e.plan_id=(p_quote->>'planId')::uuid;
  policy:=publication#>'{configuration,subscription_commerce}';
  IF publication IS NULL OR publication->'productId' IS DISTINCT FROM p_quote->'productId'
    OR (publication->'audiences' ? (p_quote->>'audience')) IS DISTINCT FROM true
    OR draft->>'purchaseMode' NOT IN ('self_service','contact_sales') OR draft->>'purchaseMode' IS NULL
    OR subscription.lifecycle_policy IS DISTINCT FROM publication#>'{configuration,subscription_lifecycle}'
    OR subscription.lifecycle_state->>'status' IS DISTINCT FROM 'active'
    OR subscription.lifecycle_state->'planId' IS DISTINCT FROM p_quote->'planId'
    OR subscription.lifecycle_state->'revisionId' IS DISTINCT FROM p_quote->'revisionId'
    OR subscription.lifecycle_state->'periodStartsAt' IS DISTINCT FROM p_quote->'periodStartsAt'
    OR subscription.lifecycle_state->'periodEndsAt' IS DISTINCT FROM p_quote->'periodEndsAt'
    OR (p_quote->>'createdAt')::numeric>=(subscription.lifecycle_state->>'periodEndsAt')::numeric
    OR (p_quote->>'createdAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR (p_quote->>'validUntil')::numeric IS DISTINCT FROM (p_quote->>'createdAt')::numeric+(policy->>'quoteValidityMs')::numeric
    OR policy->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR policy#>'{retake,everyRetake}' IS DISTINCT FROM 'true'::jsonb
    OR p_quote->'amountMinor' IS DISTINCT FROM policy#>'{retake,amountMinor}'
    OR (p_quote->>'amountMinor')::numeric<1 OR p_quote->'currency' IS DISTINCT FROM policy#>'{retake,currency}'
    OR p_quote->>'currency'!~'^[A-Z]{3}$' OR p_quote->'minorUnit' IS DISTINCT FROM policy#>'{retake,minorUnit}'
    OR (draft->>'purchaseMode'='contact_sales' AND (subscription.plan_amount IS NULL OR subscription.plan_amount<=0))
    OR (draft->>'purchaseMode'='self_service' AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(draft->'prices') p
      WHERE (p->>'amountMinor')::numeric>0 AND p->'audiences' ? (p_quote->>'audience')))
    THEN RAISE EXCEPTION 'Retained paid retake terms differ'; END IF;
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refund_freezes' AND (command->>'subscription_id')::uuid=subscription.id) THEN RAISE EXCEPTION 'Refund-frozen subscription cannot buy a retake'; END IF;
  result:=jsonb_build_object('kind','quote','operationId',op,'quote',p_quote);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(p_identity->>'productId')::uuid,(p_identity->>'actorId')::uuid,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',p_quote,'receipt',result,'created_at',clock_timestamp()),
    result,'subscription_commerce_operations',op::text,clock_timestamp());
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(NULL,'subscription_commerce_quotes',(p_quote->>'productId')::uuid,(p_quote->>'actorId')::uuid,
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    'subscription_commerce_quotes',op::text,clock_timestamp());
  RETURN result;
END;
$function$

$mig_issue_subscription_commerce_retake_quote$;
END
$rw_issue_subscription_commerce_retake_quote$;
DO $rw_record_subscription_commerce_capture$
BEGIN
  IF to_regprocedure('public.record_subscription_commerce_capture(jsonb)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_record_subscription_commerce_capture$
CREATE OR REPLACE FUNCTION public.record_subscription_commerce_capture(p_event jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE c jsonb:=p_event->'capture'; payment jsonb:=p_event#>'{payload,payload,payment,entity}';
  q jsonb; old jsonb;
  id text:=p_event->>'event_id'; captured numeric; created numeric; received numeric; result jsonb;
BEGIN
  IF jsonb_typeof(p_event) IS DISTINCT FROM 'object' OR p_event->>'event_type' IS DISTINCT FROM 'payment.captured'
    OR p_event#>>'{payload,event}' IS DISTINCT FROM 'payment.captured'
    OR p_event#>>'{verification,kind}' IS DISTINCT FROM 'razorpay_hmac_sha256'
    OR id IS NULL OR id!~'^[a-f0-9]{64}$' OR p_event#>>'{verification,bodySha256}' IS DISTINCT FROM id
    OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR jsonb_typeof(payment) IS DISTINCT FROM 'object'
    OR c->>'paymentId' IS DISTINCT FROM payment->>'id' OR c->>'orderId' IS DISTINCT FROM payment->>'order_id'
    OR c->'amountMinor' IS DISTINCT FROM payment->'amount' OR c->'currency' IS DISTINCT FROM payment->'currency'
    OR payment->>'entity' IS DISTINCT FROM 'payment' OR payment->>'status' IS DISTINCT FROM 'captured'
    OR payment->'captured' IS DISTINCT FROM 'true'::jsonb OR payment->'amount_refunded' IS DISTINCT FROM '0'::jsonb
    OR c->>'paymentId'!~'^pay_[A-Za-z0-9]+$' OR c->>'orderId'!~'^order_[A-Za-z0-9]+$'
    OR c->>'currency'!~'^[A-Z]{3}$'
    OR EXISTS(SELECT 1 FROM jsonb_each(c) v WHERE v.key IN ('capturedAt','paymentCreatedAt','amountMinor')
      AND CASE WHEN jsonb_typeof(v.value)='number' THEN (v.value#>>'{}')::numeric NOT BETWEEN 1 AND 9007199254740991 OR (v.value#>>'{}')::numeric<>trunc((v.value#>>'{}')::numeric) ELSE true END)
    THEN RAISE EXCEPTION 'Exact verified captured event required'; END IF;
  captured:=(c->>'capturedAt')::numeric;created:=(c->>'paymentCreatedAt')::numeric;received:=(p_event#>>'{verification,receivedAt}')::numeric;
  IF captured IS NULL OR created IS NULL OR received IS NULL OR created>captured OR captured>received
    OR received>extract(epoch FROM clock_timestamp())*1000
    OR captured IS DISTINCT FROM (p_event#>>'{payload,created_at}')::numeric*1000
    OR created IS DISTINCT FROM (payment->>'created_at')::numeric*1000 THEN RAISE EXCEPTION 'Capture event timestamp differs'; END IF;
  SELECT command INTO q FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND command->>'provider_order_id'=c->>'orderId' FOR UPDATE;
  IF NOT FOUND OR c->'amountMinor' IS DISTINCT FROM q->'quote'->'amountMinor' OR c->'currency' IS DISTINCT FROM q->'quote'->'currency'
    OR captured<(q->'quote'->>'createdAt')::numeric
    -- Provider timestamps have one-second precision. Require the whole event
    -- second inside the quote; never round a potentially late capture backwards.
    OR captured+999>=(q->'quote'->>'validUntil')::numeric THEN RAISE EXCEPTION 'Capture outside exact issued quote'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_capture:'||(c->>'paymentId'),0));
  SELECT command INTO old FROM public.subscription_operations WHERE kind='subscription_commerce_captures' AND (command->>'event_id'=id OR (command->>'quote_id')::uuid=(q->>'id')::uuid OR command->>'provider_payment_id'=c->>'paymentId');
  IF FOUND THEN
    IF old->>'event_id' IS DISTINCT FROM id OR old->>'quote_id' IS DISTINCT FROM q->>'id' OR old->>'provider_payment_id' IS DISTINCT FROM c->>'paymentId'
      OR old->>'provider_order_id' IS DISTINCT FROM c->>'orderId' OR (old->>'captured_at_ms')::numeric IS DISTINCT FROM captured
      OR (old->>'payment_created_at_ms')::numeric IS DISTINCT FROM created OR (old->>'amount_minor')::numeric IS DISTINCT FROM (c->>'amountMinor')::numeric
      OR old->>'currency' IS DISTINCT FROM c->>'currency' OR old->'envelope'->'payload' IS DISTINCT FROM p_event->'payload'
      THEN RAISE EXCEPTION 'Capture replay conflicts'; END IF;
  ELSE
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
      VALUES(NULL,'subscription_commerce_captures',(q->>'productId')::uuid,(q->'quote'->>'actorId')::uuid,
        jsonb_build_object('event_id',id,'quote_id',(q->>'id')::uuid,'provider_payment_id',c->>'paymentId','provider_order_id',c->>'orderId','captured_at_ms',captured,'payment_created_at_ms',created,'amount_minor',(c->>'amountMinor')::bigint,'currency',c->>'currency','envelope',p_event,'received_at',clock_timestamp()),
        jsonb_build_object('event_id',id,'quote_id',(q->>'id')::uuid,'provider_payment_id',c->>'paymentId','provider_order_id',c->>'orderId','captured_at_ms',captured,'payment_created_at_ms',created,'amount_minor',(c->>'amountMinor')::bigint,'currency',c->>'currency','envelope',p_event,'received_at',clock_timestamp()),
        'subscription_commerce_captures',id,clock_timestamp());
  END IF;
  result:=jsonb_build_object('eventId',id,'quoteId',(q->>'id')::uuid,'paymentId',c->>'paymentId','productId',q->'quote'->'productId','subscriptionId',q->'quote'->'subscriptionId','capturedAt',captured);
  RETURN result;
END;
$function$

$mig_record_subscription_commerce_capture$;
END
$rw_record_subscription_commerce_capture$;
DO $rw_record_subscription_commerce_entry_contract$
BEGIN
  IF to_regprocedure('public.record_subscription_commerce_entry_contract(jsonb,uuid)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_record_subscription_commerce_entry_contract$
CREATE OR REPLACE FUNCTION public.record_subscription_commerce_entry_contract(p_contract jsonb, p_actor_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE id uuid:=(p_contract->>'id')::uuid; old jsonb;
  source public.subscriptions%ROWTYPE; publication jsonb; draft jsonb; starts timestamptz; ends timestamptz;
BEGIN
  IF jsonb_typeof(p_contract) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(p_contract))<>11
    OR NOT p_contract ?& ARRAY['id','productId','revisionId','subject','audience','startsAt','endsAt','includedLearnerCapacity','sourceSubscriptionId','sourceEvidence','schemaVersion']
    OR p_contract->'schemaVersion' IS DISTINCT FROM '1'::jsonb OR p_actor_id IS NULL
    OR jsonb_typeof(p_contract->'sourceEvidence') IS DISTINCT FROM 'object' OR p_contract->'sourceEvidence'='{}'::jsonb
    OR jsonb_typeof(p_contract->'startsAt') IS DISTINCT FROM 'number' OR jsonb_typeof(p_contract->'endsAt') IS DISTINCT FROM 'number'
    OR (p_contract->>'startsAt')::numeric NOT BETWEEN 0 AND 9007199254740991
    OR (p_contract->>'endsAt')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (p_contract->>'startsAt')::numeric<>trunc((p_contract->>'startsAt')::numeric)
    OR (p_contract->>'endsAt')::numeric<>trunc((p_contract->>'endsAt')::numeric) THEN RAISE EXCEPTION 'Explicit entry contract required'; END IF;
  starts:=to_timestamp((p_contract->>'startsAt')::numeric/1000); ends:=to_timestamp((p_contract->>'endsAt')::numeric/1000);
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id WHERE e.revision_id=(p_contract->>'revisionId')::uuid;
  IF publication IS NULL OR publication->'productId' IS DISTINCT FROM p_contract->'productId'
    OR (publication->'audiences' ? (p_contract->>'audience')) IS DISTINCT FROM true THEN RAISE EXCEPTION 'Retained contract publication differs'; END IF;
  IF p_contract->'sourceSubscriptionId'='null'::jsonb THEN
    IF draft->>'purchaseMode' IS DISTINCT FROM 'free' OR draft->'prices' IS DISTINCT FROM '[]'::jsonb
      OR publication#>'{configuration,subscription_entry}' IS DISTINCT FROM jsonb_build_object('schemaVersion',1,'validity','owner_contract_required') THEN RAISE EXCEPTION 'Free entry requires explicit owner validity'; END IF;
  ELSE
    SELECT * INTO source FROM public.subscriptions WHERE subscriptions.id=(p_contract->>'sourceSubscriptionId')::uuid FOR UPDATE;
    IF NOT FOUND OR draft->>'purchaseMode' IS DISTINCT FROM 'contact_sales' OR source.plan_id::text IS DISTINCT FROM publication->>'id'
      OR source.product_id::text IS DISTINCT FROM p_contract->>'productId' OR source.status<>'active'
      OR source.subscription_start_date IS DISTINCT FROM starts OR source.subscription_end_date IS DISTINCT FROM ends
      OR source.is_organization_subscription IS NOT TRUE OR source.organization_id::text IS DISTINCT FROM p_contract#>>'{subject,id}'
      OR p_contract#>>'{subject,kind}' IS DISTINCT FROM 'organization'
      OR to_jsonb(source.seat_count) IS DISTINCT FROM p_contract->'includedLearnerCapacity' THEN RAISE EXCEPTION 'Existing negotiated owner terms differ'; END IF;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_entry_contract:'||id::text,0));
  SELECT command INTO old FROM public.subscription_operations c WHERE c.kind='subscription_commerce_entry_contracts' AND (c.command->>'id')::uuid=id;
  IF FOUND THEN
    IF old->>'product_id' IS DISTINCT FROM p_contract->>'productId' OR old->>'revision_id' IS DISTINCT FROM p_contract->>'revisionId'
      OR old->'subject' IS DISTINCT FROM p_contract->'subject' OR old->>'audience' IS DISTINCT FROM p_contract->>'audience'
      OR (old->>'starts_at')::timestamptz IS DISTINCT FROM starts OR (old->>'ends_at')::timestamptz IS DISTINCT FROM ends OR (old->>'recorded_by')::uuid IS DISTINCT FROM p_actor_id
      OR nullif(old->'included_learner_capacity','null'::jsonb) IS DISTINCT FROM nullif(p_contract->'includedLearnerCapacity','null'::jsonb)
      OR (old->>'source_subscription_id')::uuid IS DISTINCT FROM (p_contract->>'sourceSubscriptionId')::uuid OR old->'source_evidence' IS DISTINCT FROM p_contract->'sourceEvidence' THEN RAISE EXCEPTION 'Entry contract replay differs'; END IF;
    RETURN id;
  END IF;
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(id,'subscription_commerce_entry_contracts',(p_contract->>'productId')::uuid,p_actor_id,
      jsonb_build_object('id',id,'product_id',(p_contract->>'productId')::uuid,'revision_id',(p_contract->>'revisionId')::uuid,'subject',p_contract->'subject','audience',p_contract->>'audience','starts_at',starts,'ends_at',ends,'included_learner_capacity',(p_contract->>'includedLearnerCapacity')::integer,'source_subscription_id',(p_contract->>'sourceSubscriptionId')::uuid,'recorded_by',p_actor_id,'source_evidence',p_contract->'sourceEvidence','recorded_at',clock_timestamp()),
      jsonb_build_object('id',id,'product_id',(p_contract->>'productId')::uuid,'revision_id',(p_contract->>'revisionId')::uuid,'subject',p_contract->'subject','audience',p_contract->>'audience','starts_at',starts,'ends_at',ends,'included_learner_capacity',(p_contract->>'includedLearnerCapacity')::integer,'source_subscription_id',(p_contract->>'sourceSubscriptionId')::uuid,'recorded_by',p_actor_id,'source_evidence',p_contract->'sourceEvidence','recorded_at',clock_timestamp()),
      'subscription_commerce_entry_contracts',id::text,clock_timestamp());
  RETURN id;
END;
$function$

$mig_record_subscription_commerce_entry_contract$;
END
$rw_record_subscription_commerce_entry_contract$;
DO $rw_record_subscription_commerce_payment$
BEGIN
  IF to_regprocedure('public.record_subscription_commerce_payment(jsonb,jsonb,jsonb,jsonb)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_record_subscription_commerce_payment$
CREATE OR REPLACE FUNCTION public.record_subscription_commerce_payment(p_identity jsonb, p_settlement jsonb, p_order jsonb, p_payment jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE o jsonb; cq jsonb;
  q jsonb; s jsonb; publication jsonb; draft jsonb; policy jsonb; price jsonb; state jsonb; result jsonb; envelope jsonb;
  tx uuid:=(p_settlement->>'id')::uuid; owner_id uuid:=(p_identity->>'actorId')::uuid; org uuid;
  sub uuid; at_ms numeric; starts timestamptz; ends timestamptz; amount numeric; buyer_email text;
BEGIN
  SELECT command INTO o FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=(p_identity->>'operationId')::uuid FOR UPDATE;
  IF NOT FOUND OR o->'identity' IS DISTINCT FROM p_identity OR p_identity#>>'{request,kind}'<>'settle' THEN RAISE EXCEPTION 'Exact settlement reservation required'; END IF;
  IF o->'receipt' IS NOT NULL AND o->'receipt'<>'null'::jsonb THEN RETURN o->'receipt'; END IF;
  SELECT command INTO cq FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(o->'evidence'->>'quoteId')::uuid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Issued quote required'; END IF;
  q:=cq->'quote'; sub:=(q->>'subscriptionId')::uuid;
  PERFORM public.assert_subscription_commerce_scope(p_identity,q);
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_payment:'||(p_payment->>'id'),0));
  IF p_settlement->>'id' IS DISTINCT FROM o->>'operation_id' OR p_settlement->>'quoteId' IS DISTINCT FROM cq->>'id'
    OR p_settlement->'subscriptionId' IS DISTINCT FROM q->'subscriptionId' OR p_settlement->'productId' IS DISTINCT FROM q->'productId'
    OR p_settlement->'subject' IS DISTINCT FROM q->'subject' OR p_settlement->'purpose' IS DISTINCT FROM q->'purpose'
    OR p_settlement->'referenceId' IS DISTINCT FROM q->'referenceId' OR p_settlement->'amountMinor' IS DISTINCT FROM q->'amountMinor'
    OR p_settlement->'currency' IS DISTINCT FROM q->'currency' OR p_settlement->'providerPaymentId' IS DISTINCT FROM p_payment->'id'
    OR (CASE WHEN p_identity#>'{request,reconcile}'='true'::jsonb THEN (p_identity->'request') ? 'paymentId'
      ELSE (p_identity->'request') ? 'reconcile' OR p_identity#>'{request,paymentId}' IS DISTINCT FROM p_payment->'id' END)
    OR p_order->>'id' IS DISTINCT FROM cq->>'provider_order_id' OR p_payment->'order_id' IS DISTINCT FROM p_order->'id'
    OR p_payment->>'status' IS DISTINCT FROM 'captured' OR p_payment->'captured' IS DISTINCT FROM 'true'::jsonb
    OR p_payment->'amount' IS DISTINCT FROM q->'amountMinor' OR p_payment->'currency' IS DISTINCT FROM q->'currency'
    OR (p_payment ? 'amount_refunded' AND p_payment->'amount_refunded' IS DISTINCT FROM '0'::jsonb)
    OR p_order->>'status' IS DISTINCT FROM 'paid' OR p_order->'amount' IS DISTINCT FROM q->'amountMinor'
    OR p_order->'currency' IS DISTINCT FROM q->'currency' OR p_order->>'receipt' IS DISTINCT FROM cq->>'id'
    OR p_order#>>'{notes,subscription_quote_id}' IS DISTINCT FROM cq->>'id'
    OR p_order#>'{notes,subscription_id}' IS DISTINCT FROM q->'subscriptionId'
    OR (p_settlement->>'settledAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR (p_settlement->>'settledAt')::numeric<(q->>'createdAt')::numeric
    OR EXISTS(SELECT 1 FROM public.transactions WHERE razorpay_payment_id=p_payment->>'id') THEN RAISE EXCEPTION 'Verified captured payment identity differs or is consumed'; END IF;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id WHERE e.revision_id=(q->>'revisionId')::uuid AND e.plan_id=(q->>'planId')::uuid;
  IF publication IS NULL OR publication->'productId' IS DISTINCT FROM q->'productId' THEN RAISE EXCEPTION 'Retained publication required'; END IF;
  policy:=publication#>'{configuration,subscription_lifecycle}';
  at_ms:=(p_settlement->>'settledAt')::numeric;
  starts:=to_timestamp((q->>'periodStartsAt')::numeric/1000); ends:=to_timestamp((q->>'periodEndsAt')::numeric/1000);
  amount:=(q->>'amountMinor')::numeric/power(10::numeric,(q->>'minorUnit')::integer);
  IF amount<>round(amount,2) THEN RAISE EXCEPTION 'Transaction owner cannot represent currency precision'; END IF;
  IF q#>>'{subject,kind}'='organization' THEN org:=(q#>>'{subject,id}')::uuid;
  ELSIF q#>>'{subject,kind}'<>'user' OR q#>>'{subject,id}'<>owner_id::text THEN RAISE EXCEPTION 'Purchase subject differs'; END IF;
  IF q->>'purpose'='purchase' THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_purchase:'||(q->'subject')::text||':'||(q->>'productId'),0));
    IF EXISTS(SELECT 1 FROM public.subscriptions WHERE product_id=(q->>'productId')::uuid AND status IN ('active','pending','grace_period','paused')
      AND CASE WHEN org IS NULL THEN user_id=owner_id AND is_organization_subscription IS NOT TRUE ELSE organization_id=org AND is_organization_subscription IS TRUE END) THEN RAISE EXCEPTION 'Existing subscription requires explicit lifecycle transition'; END IF;
    SELECT email INTO buyer_email FROM public.users WHERE id=owner_id AND is_blocked=false AND is_email_verified=true;
    IF buyer_email IS NULL THEN RAISE EXCEPTION 'Live verified purchaser required'; END IF;
    SELECT value INTO price FROM jsonb_array_elements(draft->'prices') WHERE value->'id'=q->'priceId';
    INSERT INTO public.subscriptions(id,user_id,organization_id,is_organization_subscription,purchased_by,plan_id,product_id,email,
      plan_code,plan_type,plan_amount,billing_cycle,features,status,auto_renew,subscription_start_date,subscription_end_date,
      razorpay_order_id,razorpay_payment_id,metadata)
      VALUES(sub,owner_id,org,org IS NOT NULL,owner_id,(q->>'planId')::uuid,(q->>'productId')::uuid,buyer_email,
        publication->>'code',draft->>'name',amount,CASE price->>'intervalUnit' WHEN 'month' THEN 'monthly' WHEN 'year' THEN 'yearly' END,
        draft->'features','active',true,starts,ends,cq->>'provider_order_id',p_payment->>'id',
        jsonb_build_object('subscription_execution',jsonb_build_object('audience',q->'audience','subscriptionEndsAt',q->'periodEndsAt'),'subscription_purchase_quote',q));
    state:=jsonb_build_object('id',sub,'subject',q->'subject','planId',q->'planId','revisionId',q->'revisionId','productId',q->'productId',
      'version',1,'status','active','periodStartsAt',q->'periodStartsAt','periodEndsAt',q->'periodEndsAt',
      'trialEndsAt',NULL,'renewalEnabled',true,'cancelledAt',NULL,'paymentFailedAt',NULL,'scheduledChange',NULL);
    IF policy ? 'readOnlyDurationMs' THEN state:=state||jsonb_build_object('downgradedAt',NULL); END IF;
    PERFORM public.initialize_subscription_lifecycle((o->>'operation_id')::uuid,state,policy,owner_id,starts);
  END IF;
  envelope:=jsonb_build_object('subscription_commerce',jsonb_build_object('quote',q,'settlement',p_settlement));
  IF q->>'purpose' IN ('renew','upgrade') THEN
    s:=jsonb_build_object('id',tx,'quoteId',q->'id','subscriptionId',q->'subscriptionId','subject',q->'subject','stateVersion',q->'stateVersion',
      'revisionId',q->'revisionId','amountMinor',q->'amountMinor','currency',q->'currency','operation',q->'purpose',
      'kind','verified_payment','recordedAt',p_settlement->'settledAt','validUntil',NULL);
    envelope:=envelope||jsonb_build_object('subscription_lifecycle',jsonb_build_object('productId',q->'productId','quote',jsonb_build_object(
      'id',q->'id','planId',q->'planId','revisionId',q->'revisionId','productId',q->'productId','subscriptionId',q->'subscriptionId',
      'subject',q->'subject','stateVersion',q->'stateVersion','operation',q->'purpose','amountMinor',q->'amountMinor','currency',q->'currency',
      'periodStartsAt',q->'periodStartsAt','periodEndsAt',q->'periodEndsAt','validUntil',q->'validUntil'),'settlement',s,'currencyMinorUnit',q->'minorUnit'));
  END IF;
  INSERT INTO public.transactions(id,subscription_id,user_id,organization_id,product_id,razorpay_order_id,razorpay_payment_id,
    amount,currency,status,transaction_type,payment_method,metadata,updated_at)
    SELECT tx,sub,r.user_id,r.organization_id,r.product_id,cq->>'provider_order_id',p_payment->>'id',amount,q->>'currency','completed',
      CASE q->>'purpose' WHEN 'upgrade' THEN 'upgrade' WHEN 'retake' THEN 'addon' ELSE 'subscription' END,p_payment->>'method',envelope,to_timestamp(at_ms/1000)
      FROM public.subscriptions r WHERE r.id=sub;
  IF NOT FOUND THEN RAISE EXCEPTION 'Settlement subscription owner required'; END IF;
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(tx,'subscription_commerce_settlements',(q->>'productId')::uuid,owner_id,
      jsonb_build_object('id',tx,'quote_id',(cq->>'id')::uuid,'subscription_id',sub,'product_id',(q->>'productId')::uuid,'subject',q->'subject','purpose',q->>'purpose','reference_id',(q->>'referenceId')::uuid,'amount_minor',(q->>'amountMinor')::bigint,'currency',q->>'currency','provider_payment_id',p_payment->>'id','settled_at',to_timestamp(at_ms/1000),'evidence',p_settlement),
      jsonb_build_object('id',tx,'quote_id',(cq->>'id')::uuid,'subscription_id',sub,'product_id',(q->>'productId')::uuid,'subject',q->'subject','purpose',q->>'purpose','reference_id',(q->>'referenceId')::uuid,'amount_minor',(q->>'amountMinor')::bigint,'currency',q->>'currency','provider_payment_id',p_payment->>'id','settled_at',to_timestamp(at_ms/1000),'evidence',p_settlement),
      'subscription_commerce_settlements',tx::text,clock_timestamp());
  result:=jsonb_build_object('kind','settlement','operationId',(o->>'operation_id')::uuid,'quoteId',(cq->>'id')::uuid,'settlement',p_settlement);
  UPDATE public.subscription_operations SET receipt=result, command=jsonb_set(command,'{receipt}',result), committed_at=clock_timestamp() WHERE kind='subscription_commerce_operations' AND operation_id=(o->>'operation_id')::uuid;
  RETURN result;
END;
$function$

$mig_record_subscription_commerce_payment$;
END
$rw_record_subscription_commerce_payment$;
DO $rw_reserve_subscription_commerce_operation$
BEGIN
  IF to_regprocedure('public.reserve_subscription_commerce_operation(jsonb,jsonb)') IS NULL OR to_regclass('public.subscription_commerce_settlements') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_reserve_subscription_commerce_operation$
CREATE OR REPLACE FUNCTION public.reserve_subscription_commerce_operation(p_identity jsonb, p_evidence jsonb)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE op uuid:=(p_identity->>'operationId')::uuid; q jsonb;
  s jsonb; u jsonb; r public.subscriptions%ROWTYPE; refunded numeric; paid numeric; amount numeric; window_ms numeric;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op) THEN RAISE EXCEPTION 'Operation already reserved; reconcile without repeating external mutation'; END IF;
  IF p_identity#>>'{request,kind}' IN ('order','settle') THEN
    SELECT command INTO q FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(p_evidence->>'quoteId')::uuid FOR UPDATE;
    IF NOT FOUND OR p_identity#>'{request,quoteId}' IS DISTINCT FROM to_jsonb((q->>'id')::uuid) THEN RAISE EXCEPTION 'Issued quote required'; END IF;
    PERFORM public.assert_subscription_commerce_scope(p_identity,q->'quote');
    IF p_identity#>>'{request,kind}'='order' THEN
      IF q->>'order_operation_id' IS NOT NULL THEN RAISE EXCEPTION 'Order already reserved'; END IF;
      UPDATE public.subscription_operations SET command=jsonb_set(command,'{order_operation_id}',to_jsonb(op)), committed_at=clock_timestamp() WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(q->>'id')::uuid;
    ELSIF q->>'provider_order_id' IS NULL OR EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_settlements' AND (command->>'quote_id')::uuid=(q->>'id')::uuid) THEN RAISE EXCEPTION 'Unsettled issued order required';
    END IF;
  ELSIF p_identity#>>'{request,kind}'='refund' THEN
    SELECT command INTO s FROM public.subscription_operations WHERE kind='subscription_commerce_settlements' AND (command->>'id')::uuid=(p_evidence->>'settlementId')::uuid FOR UPDATE;
    IF NOT FOUND OR s->>'purpose'='retake' OR s->>'subscription_id' IS DISTINCT FROM p_identity#>>'{request,subscriptionId}'
      OR s->'subject' IS DISTINCT FROM p_identity->'subject' OR s->>'product_id' IS DISTINCT FROM p_identity->>'productId' THEN RAISE EXCEPTION 'Refund settlement owner differs'; END IF;
    SELECT * INTO r FROM public.subscriptions WHERE id=(s->>'subscription_id')::uuid FOR UPDATE;
    IF NOT FOUND OR r.lifecycle_state->'version' IS DISTINCT FROM p_identity#>'{request,expectedVersion}'
      OR r.lifecycle_state->'revisionId' IS DISTINCT FROM p_identity#>'{request,expectedRevisionId}'
      OR r.lifecycle_state->'subject' IS DISTINCT FROM s->'subject' THEN RAISE EXCEPTION 'Refund subscription CAS differs'; END IF;
    IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND command#>>'{identity,request,kind}'='refund' AND command#>'{evidence,settlementId}'=p_evidence->'settlementId' AND command->'receipt'='null'::jsonb)
      OR EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND (command->>'settlement_id')::uuid=(s->>'id')::uuid AND command->>'status'<>'processed') THEN RAISE EXCEPTION 'Prior refund is uncertain'; END IF;
    SELECT command INTO u FROM public.subscription_operations WHERE kind='subscription_commerce_usage_valuations' AND (command->>'settlement_id')::uuid=(s->>'id')::uuid ORDER BY (command->>'through_at')::timestamptz DESC LIMIT 1;
    IF NOT FOUND OR u->'complete' IS DISTINCT FROM 'true'::jsonb OR u->>'currency'<>s->>'currency' OR u->'subject'<>s->'subject' OR u->>'product_id'<>s->>'product_id' OR u->>'subscription_id'<>s->>'subscription_id'
      OR u-'id'-'source_evidence' IS DISTINCT FROM p_evidence->'usage'
      OR extract(epoch FROM (u->>'through_at')::timestamptz)*1000 IS DISTINCT FROM (p_evidence->>'requestedAt')::numeric
      OR (p_evidence->>'requestedAt')::numeric>extract(epoch FROM clock_timestamp())*1000 THEN RAISE EXCEPTION 'Current complete attributable usage required'; END IF;
    SELECT (e.canonical_plan#>>'{configuration,subscription_commerce,refundWindowMs}')::numeric INTO window_ms
      FROM public.subscription_operations cq JOIN public.subscription_plan_publication_events e ON e.revision_id=(cq.command->'quote'->>'revisionId')::uuid WHERE cq.kind='subscription_commerce_quotes' AND (cq.command->>'id')::uuid=(s->>'quote_id')::uuid;
    IF (p_evidence->>'requestedAt')::numeric<extract(epoch FROM (s->>'settled_at')::timestamptz)*1000
      OR (p_evidence->>'requestedAt')::numeric-extract(epoch FROM (s->>'settled_at')::timestamptz)*1000>window_ms THEN RAISE EXCEPTION 'Outside refund window'; END IF;
    SELECT coalesce(sum((command->>'amount_minor')::numeric),0) INTO refunded FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND (command->>'settlement_id')::uuid=(s->>'id')::uuid AND command->>'status'='processed';
    paid:=(s->>'amount_minor')::numeric; amount:=greatest(0,least(paid-refunded,paid-(u->>'amount_minor')::numeric-refunded));
    IF amount<=0 OR amount IS DISTINCT FROM (p_evidence->>'amountMinor')::numeric THEN RAISE EXCEPTION 'Refund amount differs'; END IF;
  ELSE RAISE EXCEPTION 'Unsupported commerce reservation'; END IF;
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(p_identity->>'productId')::uuid,(p_identity->>'actorId')::uuid,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',p_evidence,'receipt',NULL,'created_at',clock_timestamp()),
    'null'::jsonb,'subscription_commerce_operations',op::text,clock_timestamp());
END;
$function$

$mig_reserve_subscription_commerce_operation$;
END
$rw_reserve_subscription_commerce_operation$;

-- ===== re-applied from 20261208153558_subscription_operations_rpc_ambiguity_fix.sql =====
DO $fix_record_subscription_commerce_capture$
BEGIN
  IF to_regprocedure('public.record_subscription_commerce_capture(jsonb)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_record_subscription_commerce_capture$
CREATE OR REPLACE FUNCTION public.record_subscription_commerce_capture(p_event jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE c jsonb:=p_event->'capture'; payment jsonb:=p_event#>'{payload,payload,payment,entity}';
  q jsonb; old jsonb;
  id text:=p_event->>'event_id'; captured numeric; created numeric; received numeric; result jsonb;
BEGIN
  IF jsonb_typeof(p_event) IS DISTINCT FROM 'object' OR p_event->>'event_type' IS DISTINCT FROM 'payment.captured'
    OR p_event#>>'{payload,event}' IS DISTINCT FROM 'payment.captured'
    OR p_event#>>'{verification,kind}' IS DISTINCT FROM 'razorpay_hmac_sha256'
    OR id IS NULL OR id!~'^[a-f0-9]{64}$' OR p_event#>>'{verification,bodySha256}' IS DISTINCT FROM id
    OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR jsonb_typeof(payment) IS DISTINCT FROM 'object'
    OR c->>'paymentId' IS DISTINCT FROM payment->>'id' OR c->>'orderId' IS DISTINCT FROM payment->>'order_id'
    OR c->'amountMinor' IS DISTINCT FROM payment->'amount' OR c->'currency' IS DISTINCT FROM payment->'currency'
    OR payment->>'entity' IS DISTINCT FROM 'payment' OR payment->>'status' IS DISTINCT FROM 'captured'
    OR payment->'captured' IS DISTINCT FROM 'true'::jsonb OR payment->'amount_refunded' IS DISTINCT FROM '0'::jsonb
    OR c->>'paymentId'!~'^pay_[A-Za-z0-9]+$' OR c->>'orderId'!~'^order_[A-Za-z0-9]+$'
    OR c->>'currency'!~'^[A-Z]{3}$'
    OR EXISTS(SELECT 1 FROM jsonb_each(c) v WHERE v.key IN ('capturedAt','paymentCreatedAt','amountMinor')
      AND CASE WHEN jsonb_typeof(v.value)='number' THEN (v.value#>>'{}')::numeric NOT BETWEEN 1 AND 9007199254740991 OR (v.value#>>'{}')::numeric<>trunc((v.value#>>'{}')::numeric) ELSE true END)
    THEN RAISE EXCEPTION 'Exact verified captured event required'; END IF;
  captured:=(c->>'capturedAt')::numeric;created:=(c->>'paymentCreatedAt')::numeric;received:=(p_event#>>'{verification,receivedAt}')::numeric;
  IF captured IS NULL OR created IS NULL OR received IS NULL OR created>captured OR captured>received
    OR received>extract(epoch FROM clock_timestamp())*1000
    OR captured IS DISTINCT FROM (p_event#>>'{payload,created_at}')::numeric*1000
    OR created IS DISTINCT FROM (payment->>'created_at')::numeric*1000 THEN RAISE EXCEPTION 'Capture event timestamp differs'; END IF;
  SELECT command INTO q FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND command->>'provider_order_id'=c->>'orderId' FOR UPDATE;
  IF NOT FOUND OR c->'amountMinor' IS DISTINCT FROM q->'quote'->'amountMinor' OR c->'currency' IS DISTINCT FROM q->'quote'->'currency'
    OR captured<(q->'quote'->>'createdAt')::numeric
    -- Provider timestamps have one-second precision. Require the whole event
    -- second inside the quote; never round a potentially late capture backwards.
    OR captured+999>=(q->'quote'->>'validUntil')::numeric THEN RAISE EXCEPTION 'Capture outside exact issued quote'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_capture:'||(c->>'paymentId'),0));
  SELECT command INTO old FROM public.subscription_operations WHERE kind='subscription_commerce_captures' AND (command->>'event_id'=(p_event->>'event_id') OR (command->>'quote_id')::uuid=(q->>'id')::uuid OR command->>'provider_payment_id'=c->>'paymentId');
  IF FOUND THEN
    IF old->>'event_id' IS DISTINCT FROM id OR old->>'quote_id' IS DISTINCT FROM q->>'id' OR old->>'provider_payment_id' IS DISTINCT FROM c->>'paymentId'
      OR old->>'provider_order_id' IS DISTINCT FROM c->>'orderId' OR (old->>'captured_at_ms')::numeric IS DISTINCT FROM captured
      OR (old->>'payment_created_at_ms')::numeric IS DISTINCT FROM created OR (old->>'amount_minor')::numeric IS DISTINCT FROM (c->>'amountMinor')::numeric
      OR old->>'currency' IS DISTINCT FROM c->>'currency' OR old->'envelope'->'payload' IS DISTINCT FROM p_event->'payload'
      THEN RAISE EXCEPTION 'Capture replay conflicts'; END IF;
  ELSE
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
      VALUES(NULL,'subscription_commerce_captures',(q->>'productId')::uuid,(q->'quote'->>'actorId')::uuid,
        jsonb_build_object('event_id',id,'quote_id',(q->>'id')::uuid,'provider_payment_id',c->>'paymentId','provider_order_id',c->>'orderId','captured_at_ms',captured,'payment_created_at_ms',created,'amount_minor',(c->>'amountMinor')::bigint,'currency',c->>'currency','envelope',p_event,'received_at',clock_timestamp()),
        jsonb_build_object('event_id',id,'quote_id',(q->>'id')::uuid,'provider_payment_id',c->>'paymentId','provider_order_id',c->>'orderId','captured_at_ms',captured,'payment_created_at_ms',created,'amount_minor',(c->>'amountMinor')::bigint,'currency',c->>'currency','envelope',p_event,'received_at',clock_timestamp()),
        'subscription_commerce_captures',id,clock_timestamp());
  END IF;
  result:=jsonb_build_object('eventId',id,'quoteId',(q->>'id')::uuid,'paymentId',c->>'paymentId','productId',q->'quote'->'productId','subscriptionId',q->'quote'->'subscriptionId','capturedAt',captured);
  RETURN result;
END;
$function$

$mig_record_subscription_commerce_capture$;
END
$fix_record_subscription_commerce_capture$;
DO $fix_record_subscription_commerce_entry_contract$
BEGIN
  IF to_regprocedure('public.record_subscription_commerce_entry_contract(jsonb,uuid)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_record_subscription_commerce_entry_contract$
CREATE OR REPLACE FUNCTION public.record_subscription_commerce_entry_contract(p_contract jsonb, p_actor_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE id uuid:=(p_contract->>'id')::uuid; old jsonb;
  source public.subscriptions%ROWTYPE; publication jsonb; draft jsonb; starts timestamptz; ends timestamptz;
BEGIN
  IF jsonb_typeof(p_contract) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(p_contract))<>11
    OR NOT p_contract ?& ARRAY['id','productId','revisionId','subject','audience','startsAt','endsAt','includedLearnerCapacity','sourceSubscriptionId','sourceEvidence','schemaVersion']
    OR p_contract->'schemaVersion' IS DISTINCT FROM '1'::jsonb OR p_actor_id IS NULL
    OR jsonb_typeof(p_contract->'sourceEvidence') IS DISTINCT FROM 'object' OR p_contract->'sourceEvidence'='{}'::jsonb
    OR jsonb_typeof(p_contract->'startsAt') IS DISTINCT FROM 'number' OR jsonb_typeof(p_contract->'endsAt') IS DISTINCT FROM 'number'
    OR (p_contract->>'startsAt')::numeric NOT BETWEEN 0 AND 9007199254740991
    OR (p_contract->>'endsAt')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (p_contract->>'startsAt')::numeric<>trunc((p_contract->>'startsAt')::numeric)
    OR (p_contract->>'endsAt')::numeric<>trunc((p_contract->>'endsAt')::numeric) THEN RAISE EXCEPTION 'Explicit entry contract required'; END IF;
  starts:=to_timestamp((p_contract->>'startsAt')::numeric/1000); ends:=to_timestamp((p_contract->>'endsAt')::numeric/1000);
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id WHERE e.revision_id=(p_contract->>'revisionId')::uuid;
  IF publication IS NULL OR publication->'productId' IS DISTINCT FROM p_contract->'productId'
    OR (publication->'audiences' ? (p_contract->>'audience')) IS DISTINCT FROM true THEN RAISE EXCEPTION 'Retained contract publication differs'; END IF;
  IF p_contract->'sourceSubscriptionId'='null'::jsonb THEN
    IF draft->>'purchaseMode' IS DISTINCT FROM 'free' OR draft->'prices' IS DISTINCT FROM '[]'::jsonb
      OR publication#>'{configuration,subscription_entry}' IS DISTINCT FROM jsonb_build_object('schemaVersion',1,'validity','owner_contract_required') THEN RAISE EXCEPTION 'Free entry requires explicit owner validity'; END IF;
  ELSE
    SELECT * INTO source FROM public.subscriptions WHERE subscriptions.id=(p_contract->>'sourceSubscriptionId')::uuid FOR UPDATE;
    IF NOT FOUND OR draft->>'purchaseMode' IS DISTINCT FROM 'contact_sales' OR source.plan_id::text IS DISTINCT FROM publication->>'id'
      OR source.product_id::text IS DISTINCT FROM p_contract->>'productId' OR source.status<>'active'
      OR source.subscription_start_date IS DISTINCT FROM starts OR source.subscription_end_date IS DISTINCT FROM ends
      OR source.is_organization_subscription IS NOT TRUE OR source.organization_id::text IS DISTINCT FROM p_contract#>>'{subject,id}'
      OR p_contract#>>'{subject,kind}' IS DISTINCT FROM 'organization'
      OR to_jsonb(source.seat_count) IS DISTINCT FROM p_contract->'includedLearnerCapacity' THEN RAISE EXCEPTION 'Existing negotiated owner terms differ'; END IF;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_entry_contract:'||id::text,0));
  SELECT command INTO old FROM public.subscription_operations c WHERE c.kind='subscription_commerce_entry_contracts' AND (c.command->>'id')::uuid=(p_contract->>'id')::uuid;
  IF FOUND THEN
    IF old->>'product_id' IS DISTINCT FROM p_contract->>'productId' OR old->>'revision_id' IS DISTINCT FROM p_contract->>'revisionId'
      OR old->'subject' IS DISTINCT FROM p_contract->'subject' OR old->>'audience' IS DISTINCT FROM p_contract->>'audience'
      OR (old->>'starts_at')::timestamptz IS DISTINCT FROM starts OR (old->>'ends_at')::timestamptz IS DISTINCT FROM ends OR (old->>'recorded_by')::uuid IS DISTINCT FROM p_actor_id
      OR nullif(old->'included_learner_capacity','null'::jsonb) IS DISTINCT FROM nullif(p_contract->'includedLearnerCapacity','null'::jsonb)
      OR (old->>'source_subscription_id')::uuid IS DISTINCT FROM (p_contract->>'sourceSubscriptionId')::uuid OR old->'source_evidence' IS DISTINCT FROM p_contract->'sourceEvidence' THEN RAISE EXCEPTION 'Entry contract replay differs'; END IF;
    RETURN id;
  END IF;
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(id,'subscription_commerce_entry_contracts',(p_contract->>'productId')::uuid,p_actor_id,
      jsonb_build_object('id',id,'product_id',(p_contract->>'productId')::uuid,'revision_id',(p_contract->>'revisionId')::uuid,'subject',p_contract->'subject','audience',p_contract->>'audience','starts_at',starts,'ends_at',ends,'included_learner_capacity',(p_contract->>'includedLearnerCapacity')::integer,'source_subscription_id',(p_contract->>'sourceSubscriptionId')::uuid,'recorded_by',p_actor_id,'source_evidence',p_contract->'sourceEvidence','recorded_at',clock_timestamp()),
      jsonb_build_object('id',id,'product_id',(p_contract->>'productId')::uuid,'revision_id',(p_contract->>'revisionId')::uuid,'subject',p_contract->'subject','audience',p_contract->>'audience','starts_at',starts,'ends_at',ends,'included_learner_capacity',(p_contract->>'includedLearnerCapacity')::integer,'source_subscription_id',(p_contract->>'sourceSubscriptionId')::uuid,'recorded_by',p_actor_id,'source_evidence',p_contract->'sourceEvidence','recorded_at',clock_timestamp()),
      'subscription_commerce_entry_contracts',id::text,clock_timestamp());
  RETURN id;
END;
$function$

$mig_record_subscription_commerce_entry_contract$;
END
$fix_record_subscription_commerce_entry_contract$;

-- ===== re-applied from 20261208153840_subscription_evidence_tables_drop.sql =====
DO $patch_payment$
BEGIN
  IF to_regprocedure('public.record_subscription_commerce_payment(jsonb,jsonb,jsonb,jsonb)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig$
CREATE OR REPLACE FUNCTION public.record_subscription_commerce_payment(p_identity jsonb, p_settlement jsonb, p_order jsonb, p_payment jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE o jsonb; cq jsonb;
  q jsonb; s jsonb; publication jsonb; draft jsonb; policy jsonb; price jsonb; state jsonb; result jsonb; envelope jsonb; capture_payload jsonb;
  tx uuid:=(p_settlement->>'id')::uuid; owner_id uuid:=(p_identity->>'actorId')::uuid; org uuid;
  sub uuid; at_ms numeric; starts timestamptz; ends timestamptz; amount numeric; buyer_email text;
BEGIN
  SELECT command INTO o FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=(p_identity->>'operationId')::uuid FOR UPDATE;
  IF NOT FOUND OR o->'identity' IS DISTINCT FROM p_identity OR p_identity#>>'{request,kind}'<>'settle' THEN RAISE EXCEPTION 'Exact settlement reservation required'; END IF;
  IF o->'receipt' IS NOT NULL AND o->'receipt'<>'null'::jsonb THEN RETURN o->'receipt'; END IF;
  SELECT command INTO cq FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(o->'evidence'->>'quoteId')::uuid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Issued quote required'; END IF;
  q:=cq->'quote'; sub:=(q->>'subscriptionId')::uuid;
  PERFORM public.assert_subscription_commerce_scope(p_identity,q);
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_payment:'||(p_payment->>'id'),0));
  IF p_settlement->>'id' IS DISTINCT FROM o->>'operation_id' OR p_settlement->>'quoteId' IS DISTINCT FROM cq->>'id'
    OR p_settlement->'subscriptionId' IS DISTINCT FROM q->'subscriptionId' OR p_settlement->'productId' IS DISTINCT FROM q->'productId'
    OR p_settlement->'subject' IS DISTINCT FROM q->'subject' OR p_settlement->'purpose' IS DISTINCT FROM q->'purpose'
    OR p_settlement->'referenceId' IS DISTINCT FROM q->'referenceId' OR p_settlement->'amountMinor' IS DISTINCT FROM q->'amountMinor'
    OR p_settlement->'currency' IS DISTINCT FROM q->'currency' OR p_settlement->'providerPaymentId' IS DISTINCT FROM p_payment->'id'
    OR (CASE WHEN p_identity#>'{request,reconcile}'='true'::jsonb THEN (p_identity->'request') ? 'paymentId'
      ELSE (p_identity->'request') ? 'reconcile' OR p_identity#>'{request,paymentId}' IS DISTINCT FROM p_payment->'id' END)
    OR p_order->>'id' IS DISTINCT FROM cq->>'provider_order_id' OR p_payment->'order_id' IS DISTINCT FROM p_order->'id'
    OR p_payment->>'status' IS DISTINCT FROM 'captured' OR p_payment->'captured' IS DISTINCT FROM 'true'::jsonb
    OR p_payment->'amount' IS DISTINCT FROM q->'amountMinor' OR p_payment->'currency' IS DISTINCT FROM q->'currency'
    OR (p_payment ? 'amount_refunded' AND p_payment->'amount_refunded' IS DISTINCT FROM '0'::jsonb)
    OR p_order->>'status' IS DISTINCT FROM 'paid' OR p_order->'amount' IS DISTINCT FROM q->'amountMinor'
    OR p_order->'currency' IS DISTINCT FROM q->'currency' OR p_order->>'receipt' IS DISTINCT FROM cq->>'id'
    OR p_order#>>'{notes,subscription_quote_id}' IS DISTINCT FROM cq->>'id'
    OR p_order#>'{notes,subscription_id}' IS DISTINCT FROM q->'subscriptionId'
    OR (p_settlement->>'settledAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR (p_settlement->>'settledAt')::numeric<(q->>'createdAt')::numeric
    OR EXISTS(SELECT 1 FROM public.transactions WHERE razorpay_payment_id=p_payment->>'id') THEN RAISE EXCEPTION 'Verified captured payment identity differs or is consumed'; END IF;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id WHERE e.revision_id=(q->>'revisionId')::uuid AND e.plan_id=(q->>'planId')::uuid;
  IF publication IS NULL OR publication->'productId' IS DISTINCT FROM q->'productId' THEN RAISE EXCEPTION 'Retained publication required'; END IF;
  policy:=publication#>'{configuration,subscription_lifecycle}';
  at_ms:=(p_settlement->>'settledAt')::numeric;
  starts:=to_timestamp((q->>'periodStartsAt')::numeric/1000); ends:=to_timestamp((q->>'periodEndsAt')::numeric/1000);
  amount:=(q->>'amountMinor')::numeric/power(10::numeric,(q->>'minorUnit')::integer);
  IF amount<>round(amount,2) THEN RAISE EXCEPTION 'Transaction owner cannot represent currency precision'; END IF;
  IF q#>>'{subject,kind}'='organization' THEN org:=(q#>>'{subject,id}')::uuid;
  ELSIF q#>>'{subject,kind}'<>'user' OR q#>>'{subject,id}'<>owner_id::text THEN RAISE EXCEPTION 'Purchase subject differs'; END IF;
  IF q->>'purpose'='purchase' THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_purchase:'||(q->'subject')::text||':'||(q->>'productId'),0));
    IF EXISTS(SELECT 1 FROM public.subscriptions WHERE product_id=(q->>'productId')::uuid AND status IN ('active','pending','grace_period','paused')
      AND CASE WHEN org IS NULL THEN user_id=owner_id AND is_organization_subscription IS NOT TRUE ELSE organization_id=org AND is_organization_subscription IS TRUE END) THEN RAISE EXCEPTION 'Existing subscription requires explicit lifecycle transition'; END IF;
    SELECT email INTO buyer_email FROM public.users WHERE id=owner_id AND is_blocked=false AND is_email_verified=true;
    IF buyer_email IS NULL THEN RAISE EXCEPTION 'Live verified purchaser required'; END IF;
    SELECT value INTO price FROM jsonb_array_elements(draft->'prices') WHERE value->'id'=q->'priceId';
    INSERT INTO public.subscriptions(id,user_id,organization_id,is_organization_subscription,purchased_by,plan_id,product_id,email,
      plan_code,plan_type,plan_amount,billing_cycle,features,status,auto_renew,subscription_start_date,subscription_end_date,
      razorpay_order_id,razorpay_payment_id,metadata)
      VALUES(sub,owner_id,org,org IS NOT NULL,owner_id,(q->>'planId')::uuid,(q->>'productId')::uuid,buyer_email,
        publication->>'code',draft->>'name',amount,CASE price->>'intervalUnit' WHEN 'month' THEN 'monthly' WHEN 'year' THEN 'yearly' END,
        draft->'features','active',true,starts,ends,cq->>'provider_order_id',p_payment->>'id',
        jsonb_build_object('subscription_execution',jsonb_build_object('audience',q->'audience','subscriptionEndsAt',q->'periodEndsAt'),'subscription_purchase_quote',q));
    state:=jsonb_build_object('id',sub,'subject',q->'subject','planId',q->'planId','revisionId',q->'revisionId','productId',q->'productId',
      'version',1,'status','active','periodStartsAt',q->'periodStartsAt','periodEndsAt',q->'periodEndsAt',
      'trialEndsAt',NULL,'renewalEnabled',true,'cancelledAt',NULL,'paymentFailedAt',NULL,'scheduledChange',NULL);
    IF policy ? 'readOnlyDurationMs' THEN state:=state||jsonb_build_object('downgradedAt',NULL); END IF;
    PERFORM public.initialize_subscription_lifecycle((o->>'operation_id')::uuid,state,policy,owner_id,starts);
  END IF;
  envelope:=jsonb_build_object('subscription_commerce',jsonb_build_object('quote',q,'settlement',p_settlement));
  IF q->>'purpose' IN ('renew','upgrade') THEN
    s:=jsonb_build_object('id',tx,'quoteId',q->'id','subscriptionId',q->'subscriptionId','subject',q->'subject','stateVersion',q->'stateVersion',
      'revisionId',q->'revisionId','amountMinor',q->'amountMinor','currency',q->'currency','operation',q->'purpose',
      'kind','verified_payment','recordedAt',p_settlement->'settledAt','validUntil',NULL);
    envelope:=envelope||jsonb_build_object('subscription_lifecycle',jsonb_build_object('productId',q->'productId','quote',jsonb_build_object(
      'id',q->'id','planId',q->'planId','revisionId',q->'revisionId','productId',q->'productId','subscriptionId',q->'subscriptionId',
      'subject',q->'subject','stateVersion',q->'stateVersion','operation',q->'purpose','amountMinor',q->'amountMinor','currency',q->'currency',
      'periodStartsAt',q->'periodStartsAt','periodEndsAt',q->'periodEndsAt','validUntil',q->'validUntil'),'settlement',s,'currencyMinorUnit',q->'minorUnit'));
  END IF;
  INSERT INTO public.transactions(id,subscription_id,user_id,organization_id,product_id,razorpay_order_id,razorpay_payment_id,
    amount,currency,status,transaction_type,payment_method,metadata,updated_at)
    SELECT tx,sub,r.user_id,r.organization_id,r.product_id,cq->>'provider_order_id',p_payment->>'id',amount,q->>'currency','completed',
      CASE q->>'purpose' WHEN 'upgrade' THEN 'upgrade' WHEN 'retake' THEN 'addon' ELSE 'subscription' END,p_payment->>'method',envelope,to_timestamp(at_ms/1000)
      FROM public.subscriptions r WHERE r.id=sub;
  IF NOT FOUND THEN RAISE EXCEPTION 'Settlement subscription owner required'; END IF;
  SELECT command INTO capture_payload FROM public.subscription_operations WHERE kind='subscription_commerce_captures' AND (command->>'quote_id')::uuid=(cq->>'id')::uuid;
  IF FOUND THEN
    IF NOT public.subscription_commerce_has_timely_capture(q,p_payment->>'id',NULL)
      OR at_ms IS DISTINCT FROM (capture_payload->>'captured_at_ms')::numeric
      OR p_settlement->'settledAt' IS DISTINCT FROM to_jsonb((capture_payload->>'captured_at_ms')::bigint) THEN
      RAISE EXCEPTION 'Settlement must retain exact signed capture time and identity';
    END IF;
  ELSIF (q->>'validUntil')::numeric<=extract(epoch FROM clock_timestamp())*1000 THEN
    RAISE EXCEPTION 'Expired settlement requires exact retained signed capture';
  END IF;
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(tx,'subscription_commerce_settlements',(q->>'productId')::uuid,owner_id,
      jsonb_build_object('id',tx,'quote_id',(cq->>'id')::uuid,'subscription_id',sub,'product_id',(q->>'productId')::uuid,'subject',q->'subject','purpose',q->>'purpose','reference_id',(q->>'referenceId')::uuid,'amount_minor',(q->>'amountMinor')::bigint,'currency',q->>'currency','provider_payment_id',p_payment->>'id','settled_at',to_timestamp(at_ms/1000),'evidence',p_settlement),
      jsonb_build_object('id',tx,'quote_id',(cq->>'id')::uuid,'subscription_id',sub,'product_id',(q->>'productId')::uuid,'subject',q->'subject','purpose',q->>'purpose','reference_id',(q->>'referenceId')::uuid,'amount_minor',(q->>'amountMinor')::bigint,'currency',q->>'currency','provider_payment_id',p_payment->>'id','settled_at',to_timestamp(at_ms/1000),'evidence',p_settlement),
      'subscription_commerce_settlements',tx::text,clock_timestamp());
  result:=jsonb_build_object('kind','settlement','operationId',(o->>'operation_id')::uuid,'quoteId',(cq->>'id')::uuid,'settlement',p_settlement);
  UPDATE public.subscription_operations SET receipt=result, command=jsonb_set(command,'{receipt}',result), committed_at=clock_timestamp() WHERE kind='subscription_commerce_operations' AND operation_id=(o->>'operation_id')::uuid;
  RETURN result;
END;
$function$

$mig$;
END
$patch_payment$;
DO $drop$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'subscription_commerce_settlements','subscription_commerce_captures','subscription_commerce_refunds',
    'subscription_commerce_refund_freezes','subscription_commerce_quotes','subscription_commerce_entry_contracts',
    'subscription_commerce_usage_valuations','subscription_commerce_operations','subscription_lifecycle_operations',
    'subscription_catalog_installations','subscription_catalog_transition_operations'
  ] LOOP
    IF to_regclass('public.' || t) IS NOT NULL THEN
      EXECUTE format('DROP TABLE public.%I CASCADE', t);
    END IF;
  END LOOP;
END
$drop$;
DO $cleanup_fns$
BEGIN
  IF to_regprocedure('public.mirror_subscription_evidence()') IS NOT NULL THEN
    DROP FUNCTION public.mirror_subscription_evidence();
  END IF;
  IF to_regprocedure('public.guard_subscription_commerce_capture_settlement()') IS NOT NULL THEN
    DROP FUNCTION public.guard_subscription_commerce_capture_settlement();
  END IF;
  IF to_regprocedure('public.reject_subscription_catalog_installation_mutation()') IS NOT NULL THEN
    DROP FUNCTION public.reject_subscription_catalog_installation_mutation();
  END IF;
END
$cleanup_fns$;

-- ===== re-applied from 20261208154950_subscription_lifecycle_columns_dualwrite.sql =====
DO $backfill$
BEGIN
  IF to_regclass('public.subscriptions') IS NULL
     OR NOT EXISTS (SELECT 1 FROM information_schema.columns
                    WHERE table_schema = 'public' AND table_name = 'subscriptions' AND column_name = 'lifecycle_state') THEN
    RETURN;
  END IF;
  UPDATE public.subscriptions SET lifecycle_version=(lifecycle_state->>'version')::integer,trial_ends_at=CASE WHEN lifecycle_state->>'trialEndsAt' IS NULL THEN NULL ELSE to_timestamp((lifecycle_state->>'trialEndsAt')::numeric/1000) END,payment_failed_at=CASE WHEN lifecycle_state->>'paymentFailedAt' IS NULL THEN NULL ELSE to_timestamp((lifecycle_state->>'paymentFailedAt')::numeric/1000) END,scheduled_change=lifecycle_state->'scheduledChange',downgraded_at=CASE WHEN lifecycle_state->>'downgradedAt' IS NULL THEN NULL ELSE to_timestamp((lifecycle_state->>'downgradedAt')::numeric/1000) END,validity=lifecycle_state->>'validity' WHERE lifecycle_state IS NOT NULL;
END
$backfill$;
DO $rw_initialize$
BEGIN
  IF to_regprocedure('public.initialize_subscription_lifecycle(uuid,jsonb,jsonb,uuid,timestamptz)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig$
CREATE OR REPLACE FUNCTION public.initialize_subscription_lifecycle(p_operation_id uuid, p_state jsonb, p_policy jsonb, p_actor_id uuid, p_activated_at timestamp with time zone)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE v_row public.subscriptions%ROWTYPE; v_old jsonb;
  v_identity jsonb; v_receipt jsonb; v_at timestamptz := clock_timestamp();
BEGIN
  IF p_operation_id IS NULL OR p_actor_id IS NULL OR p_activated_at IS NULL OR jsonb_typeof(p_state) IS DISTINCT FROM 'object' OR jsonb_typeof(p_policy) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Explicit lifecycle initialization inputs required'; END IF;
  IF p_state->'version' IS DISTINCT FROM '1'::jsonb THEN RAISE EXCEPTION 'Initialization version must be one'; END IF;
  v_identity := jsonb_build_object('operationId',p_operation_id,'state',p_state,'policy',p_policy,'actorId',p_actor_id,'activatedAt',p_activated_at);
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_lifecycle_operation:' || p_operation_id::text,0));
  SELECT command INTO v_old FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND operation_id = p_operation_id;
  IF FOUND THEN
    IF v_old->>'kind' <> 'initialize' OR v_old->'identity' IS DISTINCT FROM v_identity THEN RAISE EXCEPTION 'Lifecycle initialization replay conflicts'; END IF;
    RETURN v_old->'receipt';
  END IF;
  SELECT * INTO v_row FROM public.subscriptions WHERE id = (p_state->>'id')::uuid FOR UPDATE;
  IF NOT FOUND OR v_row.lifecycle_state IS NOT NULL THEN RAISE EXCEPTION 'Exact existing unbound subscription required'; END IF;
  v_row.lifecycle_state := p_state; v_row.lifecycle_policy := p_policy;
  v_row.lifecycle_activated_at := p_activated_at; v_row.plan_revision_id := (p_state->>'revisionId')::uuid;
  PERFORM public.assert_subscription_lifecycle_binding(v_row);
  v_receipt := jsonb_build_object('operationId',p_operation_id,'state',p_state,'policy',p_policy,'activatedAt',p_activated_at);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(p_operation_id,'subscription_lifecycle_operations',NULL,p_actor_id,
      jsonb_build_object('operation_id',p_operation_id,'subscription_id',v_row.id,'actor_id',p_actor_id,'transaction_id',NULL,'kind','initialize','identity',v_identity,'receipt',v_receipt,'committed_at',v_at),
      v_receipt,'subscription_lifecycle_operations',p_operation_id::text,v_at);
  UPDATE public.subscriptions SET lifecycle_state=p_state,lifecycle_version=(p_state->>'version')::integer,trial_ends_at=CASE WHEN p_state->>'trialEndsAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'trialEndsAt')::numeric/1000) END,payment_failed_at=CASE WHEN p_state->>'paymentFailedAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'paymentFailedAt')::numeric/1000) END,scheduled_change=p_state->'scheduledChange',downgraded_at=CASE WHEN p_state->>'downgradedAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'downgradedAt')::numeric/1000) END,validity=p_state->>'validity',lifecycle_policy=p_policy,lifecycle_activated_at=p_activated_at,plan_revision_id=v_row.plan_revision_id WHERE id=v_row.id;
  RETURN v_receipt;
END;
$function$

$mig$;
END
$rw_initialize$;
DO $rw_commit$
BEGIN
  IF to_regprocedure('public.commit_subscription_lifecycle(jsonb,jsonb)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig$
CREATE OR REPLACE FUNCTION public.commit_subscription_lifecycle(p_identity jsonb, p_decision jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  v_op uuid; v_actor uuid; v_state jsonb; v_next jsonb; v_request jsonb; v_policy jsonb;
  v_row public.subscriptions%ROWTYPE; v_old jsonb;
  v_tx public.transactions%ROWTYPE; v_quote jsonb; v_settlement jsonb; v_transaction uuid;
  v_target jsonb; v_scheduled jsonb; v_currency jsonb; v_minor integer; v_amount numeric;
  v_receipt jsonb; v_at timestamptz; v_operation text; v_current_publication jsonb;
  v_expected_downgraded_at jsonb; v_effective_downgrade numeric; v_starts_paid_period boolean:=false; v_target_draft jsonb;
BEGIN
  IF jsonb_typeof(p_identity) IS DISTINCT FROM 'object' OR jsonb_typeof(p_decision) IS DISTINCT FROM 'object'
    OR NOT p_identity ?& ARRAY['operationId','state','request','policy','actorId','subject','quote','settlement','approval','revisionChanges']
    OR ((SELECT count(*) FROM jsonb_object_keys(p_identity)) <> 10
      AND NOT ((SELECT count(*) FROM jsonb_object_keys(p_identity))=11 AND p_identity ? 'capture'))
    OR NOT p_decision ?& ARRAY['expectedVersion','expectedRevisionId','next','access','retryAt','audit']
    OR (SELECT count(*) FROM jsonb_object_keys(p_decision)) <> 6
    OR jsonb_typeof(p_decision->'audit') IS DISTINCT FROM 'object'
    OR jsonb_typeof(p_decision->'retryAt') IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'Invalid lifecycle identity'; END IF;
  v_op := (p_identity->>'operationId')::uuid; v_actor := (p_identity->>'actorId')::uuid;
  v_state := p_identity->'state'; v_request := p_identity->'request'; v_policy := p_identity->'policy'; v_next := p_decision->'next';
  v_operation := v_request->>'operation';
  IF v_op IS NULL OR v_actor IS NULL THEN RAISE EXCEPTION 'Lifecycle identity required'; END IF;
  -- Operation lock precedes the subscription lock; exact replay is read before current-state CAS.
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_lifecycle_operation:' || v_op::text,0));
  SELECT command INTO v_old FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND operation_id = v_op;
  IF FOUND THEN
    IF v_old->>'kind' <> 'transition' OR v_old->'identity' IS DISTINCT FROM p_identity THEN RAISE EXCEPTION 'Lifecycle replay conflicts'; END IF;
    RETURN v_old->'receipt';
  END IF;
  SELECT * INTO v_row FROM public.subscriptions WHERE id = (v_state->>'id')::uuid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Existing lifecycle subscription required'; END IF;
  PERFORM public.assert_subscription_lifecycle_binding(v_row);
  SELECT canonical_plan INTO v_current_publication FROM public.subscription_plan_publication_events WHERE revision_id=v_row.plan_revision_id AND plan_id=v_row.plan_id;
  SELECT e.canonical_plan,d.snapshot INTO v_target,v_target_draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.plan_id=(v_next->>'planId')::uuid AND e.revision_id=(v_next->>'revisionId')::uuid;
  IF jsonb_typeof(p_identity->'revisionChanges') IS DISTINCT FROM 'array'
    OR EXISTS(SELECT value FROM jsonb_array_elements(p_identity->'revisionChanges')
      EXCEPT SELECT value FROM jsonb_array_elements(coalesce(v_current_publication#>'{configuration,subscription_revision_changes}','[]'::jsonb)
        ||coalesce(v_target#>'{configuration,subscription_revision_changes}','[]'::jsonb)))
    OR EXISTS(SELECT value FROM jsonb_array_elements(coalesce(v_current_publication#>'{configuration,subscription_revision_changes}','[]'::jsonb))
      EXCEPT SELECT value FROM jsonb_array_elements(p_identity->'revisionChanges')) THEN RAISE EXCEPTION 'Exact owner-published revision directions required'; END IF;
  v_starts_paid_period:=coalesce(v_operation='upgrade' AND v_policy->>'billing'='not_applicable'
    AND EXISTS(SELECT 1 FROM public.subscription_plan_drafts WHERE id=v_row.plan_revision_id AND snapshot->>'purchaseMode'='free')
    AND v_target_draft->>'purchaseMode'='self_service'
    AND jsonb_typeof(v_target#>'{configuration,subscription_lifecycle}')='object'
    AND v_target#>>'{configuration,subscription_lifecycle,productId}'=v_state->>'productId'
    AND v_target#>>'{configuration,subscription_lifecycle,billing}' IS DISTINCT FROM 'not_applicable',false);
  IF v_operation IN ('upgrade','downgrade') AND NOT EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_identity->'revisionChanges') change
      WHERE change->'fromRevisionId'=v_state->'revisionId' AND change->>'operation'=v_operation
        AND change->'toRevisionId'=CASE WHEN v_operation='upgrade' THEN p_identity#>'{quote,revisionId}' ELSE v_request->'targetRevisionId' END
  ) THEN RAISE EXCEPTION 'Owner-published transition direction required'; END IF;
  IF v_row.lifecycle_state IS DISTINCT FROM v_state OR v_row.lifecycle_policy IS DISTINCT FROM v_policy
    OR v_request->'subject' IS DISTINCT FROM v_state->'subject' OR p_identity->'subject' IS DISTINCT FROM v_state->'subject'
    OR v_request->'subscriptionId' IS DISTINCT FROM v_state->'id'
    OR v_request->'expectedVersion' IS DISTINCT FROM v_state->'version' OR v_request->'expectedRevisionId' IS DISTINCT FROM v_state->'revisionId'
    OR p_decision->'expectedVersion' IS DISTINCT FROM v_state->'version' OR p_decision->'expectedRevisionId' IS DISTINCT FROM v_state->'revisionId'
    OR v_next->'id' IS DISTINCT FROM v_state->'id' OR v_next->'subject' IS DISTINCT FROM v_state->'subject'
    OR v_next->'productId' IS DISTINCT FROM v_state->'productId'
    OR (v_next->>'version')::numeric IS DISTINCT FROM (v_state->>'version')::numeric + 1
    OR p_decision#>>'{audit,actorId}' IS DISTINCT FROM v_actor::text
    OR p_decision#>'{audit,policyId}' IS DISTINCT FROM v_policy->'id'
    OR p_decision#>'{audit,policyVersion}' IS DISTINCT FROM v_policy->'version'
    OR p_decision#>>'{audit,operation}' IS DISTINCT FROM v_operation
    OR p_decision#>'{audit,reason}' IS DISTINCT FROM v_request->'reason'
    OR length(btrim(v_request->>'reason')) = 0
    OR (p_decision#>>'{audit,at}')::numeric > extract(epoch FROM clock_timestamp()) * 1000
    OR v_operation NOT IN ('upgrade','renew','downgrade','cancel','expire','payment_failed','suspend','reactivate') THEN
    RAISE EXCEPTION 'Lifecycle CAS, subject, policy or audit differs';
  END IF;
  -- Owner decision (WS6): suspend/reactivate approval branches are removed.
  IF p_identity->'approval' IS DISTINCT FROM 'null'::jsonb OR v_request ? 'approvalId'
    THEN RAISE EXCEPTION 'Lifecycle approval evidence is not applicable'; END IF;
  SELECT canonical_plan INTO v_target FROM public.subscription_plan_publication_events
    WHERE plan_id=(v_next->>'planId')::uuid AND revision_id=(v_next->>'revisionId')::uuid;
  IF v_target IS NULL OR v_target->>'productId' IS DISTINCT FROM v_state->>'productId'
    OR v_target->>'id' IS DISTINCT FROM v_next->>'planId'
    OR (NOT v_starts_paid_period AND v_target#>'{configuration,subscription_lifecycle}' IS DISTINCT FROM v_policy) THEN RAISE EXCEPTION 'Published target and exact policy required'; END IF;
  IF v_next->'scheduledChange' IS DISTINCT FROM 'null'::jsonb THEN
    SELECT canonical_plan INTO v_scheduled FROM public.subscription_plan_publication_events
      WHERE plan_id=(v_next#>>'{scheduledChange,planId}')::uuid AND revision_id=(v_next#>>'{scheduledChange,revisionId}')::uuid;
    IF v_scheduled IS NULL OR v_scheduled->>'productId' IS DISTINCT FROM v_state->>'productId' THEN RAISE EXCEPTION 'Published scheduled target required'; END IF;
  END IF;
  IF v_starts_paid_period THEN
    IF v_next ? 'validity' OR v_next->'renewalEnabled' IS DISTINCT FROM 'true'::jsonb
      OR ((v_target#>'{configuration,subscription_lifecycle}' ? 'readOnlyDurationMs')
        AND v_next->'downgradedAt' IS DISTINCT FROM 'null'::jsonb)
      OR ((NOT (v_target#>'{configuration,subscription_lifecycle}' ? 'readOnlyDurationMs')) AND v_next ? 'downgradedAt')
      THEN RAISE EXCEPTION 'First paid period state differs'; END IF;
  ELSIF v_policy ? 'readOnlyDurationMs' THEN
    IF jsonb_typeof(p_decision#>'{audit,at}') IS DISTINCT FROM 'number' THEN RAISE EXCEPTION 'Invalid lifecycle retention event time'; END IF;
    IF (p_decision#>>'{audit,at}')::numeric NOT BETWEEN 0 AND 9007199254740991
      OR (p_decision#>>'{audit,at}')::numeric <> trunc((p_decision#>>'{audit,at}')::numeric) THEN RAISE EXCEPTION 'Invalid lifecycle retention event time'; END IF;
    v_expected_downgraded_at := v_state->'downgradedAt';
    IF v_operation='downgrade' AND v_request->>'timing'='immediate' THEN
      v_effective_downgrade := (p_decision#>>'{audit,at}')::numeric;
    ELSIF v_operation='renew' AND v_state->'scheduledChange' <> 'null'::jsonb THEN
      v_effective_downgrade := (v_state#>>'{scheduledChange,effectiveAt}')::numeric;
    END IF;
    IF v_effective_downgrade IS NOT NULL THEN
      IF v_expected_downgraded_at='null'::jsonb THEN v_expected_downgraded_at := to_jsonb(v_effective_downgrade);
      ELSE v_expected_downgraded_at := to_jsonb(least((v_expected_downgraded_at#>>'{}')::numeric,v_effective_downgrade)); END IF;
    END IF;
    IF v_next->'downgradedAt' IS DISTINCT FROM v_expected_downgraded_at THEN RAISE EXCEPTION 'Lifecycle retention clock differs'; END IF;
  END IF;
  IF p_identity ? 'capture' AND v_operation NOT IN ('upgrade','renew') THEN RAISE EXCEPTION 'Capture evidence applies only to paid lifecycle settlement'; END IF;
  IF v_operation IN ('upgrade','renew') THEN
    v_quote := p_identity->'quote'; v_settlement := p_identity->'settlement';
    -- JSON null/missing numerics produce SQL NULL in comparisons. Validate the exact
    -- payment envelopes before any binding/expiry comparison so malformed evidence
    -- cannot make a rejection predicate unknown and pass through PL/pgSQL IF.
    IF jsonb_typeof(v_quote) IS DISTINCT FROM 'object' OR jsonb_typeof(v_settlement) IS DISTINCT FROM 'object' THEN
      RAISE EXCEPTION 'Invalid lifecycle payment evidence';
    END IF;
    IF (SELECT count(*) FROM jsonb_object_keys(v_quote)) <> 13
      OR NOT v_quote ?& ARRAY['id','subscriptionId','subject','stateVersion','operation','planId','revisionId','productId','currency','amountMinor','periodStartsAt','periodEndsAt','validUntil']
      OR (SELECT count(*) FROM jsonb_object_keys(v_settlement)) <> 12
      OR NOT v_settlement ?& ARRAY['id','quoteId','subscriptionId','subject','stateVersion','revisionId','amountMinor','currency','operation','kind','recordedAt','validUntil']
      OR EXISTS (SELECT 1 FROM jsonb_each(v_quote) item WHERE item.key IN ('id','subscriptionId','operation','planId','revisionId','productId','currency') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
      OR EXISTS (SELECT 1 FROM jsonb_each(v_settlement) item WHERE item.key IN ('id','quoteId','subscriptionId','revisionId','currency','operation','kind') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
      OR EXISTS (SELECT 1 FROM jsonb_each(v_quote) item WHERE item.key IN ('stateVersion','amountMinor','periodStartsAt','periodEndsAt','validUntil')
        AND CASE WHEN jsonb_typeof(item.value)='number' THEN
          (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric <> trunc((item.value#>>'{}')::numeric) ELSE true END)
      OR EXISTS (SELECT 1 FROM jsonb_each(v_settlement) item WHERE item.key IN ('stateVersion','amountMinor','recordedAt','validUntil')
        AND NOT (item.key='validUntil' AND item.value='null'::jsonb)
        AND CASE WHEN jsonb_typeof(item.value)='number' THEN
          (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric <> trunc((item.value#>>'{}')::numeric) ELSE true END) THEN
      RAISE EXCEPTION 'Invalid lifecycle payment evidence';
    END IF;
    IF v_settlement->>'kind' IS DISTINCT FROM 'verified_payment' THEN RAISE EXCEPTION 'Approved invoice owner is unavailable'; END IF;
    IF p_identity ? 'capture' AND NOT EXISTS(
      SELECT 1 FROM public.subscription_operations c
      JOIN public.subscription_operations q ON q.kind='subscription_commerce_quotes' AND (q.command->>'id')::uuid=(c.command->>'quote_id')::uuid AND q.command->>'provider_order_id'=c.command->>'provider_order_id'
      JOIN public.subscription_operations s ON s.kind='subscription_commerce_settlements' AND (s.command->>'quote_id')::uuid=(q.command->>'id')::uuid AND s.command->>'provider_payment_id'=c.command->>'provider_payment_id'
      WHERE c.kind='subscription_commerce_captures' AND (s.command->>'id')::uuid=(v_settlement->>'id')::uuid AND (q.command->>'id')::uuid=(v_quote->>'id')::uuid
        AND q.command->'quote'->'actorId'=p_identity->'actorId'
        AND public.subscription_commerce_has_timely_capture(v_quote,c.command->>'provider_payment_id',(s.command->>'id')::uuid)
        AND p_identity->'capture'=jsonb_build_object('eventId',c.command->>'event_id','actorId',q.command->'quote'->'actorId','quoteId',(q.command->>'id')::uuid,'settlementId',(s.command->>'id')::uuid,
          'productId',q.command->'quote'->'productId','subscriptionId',q.command->'quote'->'subscriptionId','subject',q.command->'quote'->'subject','stateVersion',q.command->'quote'->'stateVersion',
          'revisionId',q.command->'quote'->'revisionId','amountMinor',(c.command->>'amount_minor')::bigint,'currency',c.command->>'currency','providerPaymentId',c.command->>'provider_payment_id',
          'providerOrderId',c.command->>'provider_order_id','capturedAt',(c.command->>'captured_at_ms')::bigint,'paymentCreatedAt',(c.command->>'payment_created_at_ms')::bigint,'quoteCreatedAt',q.command->'quote'->'createdAt')
    ) THEN RAISE EXCEPTION 'Lifecycle capture witness differs from immutable payment owner'; END IF;
    IF v_settlement->'quoteId' IS DISTINCT FROM v_quote->'id' OR v_request->'quoteId' IS DISTINCT FROM v_quote->'id'
      OR v_request->'settlementId' IS DISTINCT FROM v_settlement->'id'
      OR v_quote->'subscriptionId' IS DISTINCT FROM v_state->'id' OR v_settlement->'subscriptionId' IS DISTINCT FROM v_state->'id'
      OR v_quote->'subject' IS DISTINCT FROM v_state->'subject' OR v_settlement->'subject' IS DISTINCT FROM v_state->'subject'
      OR v_quote->'stateVersion' IS DISTINCT FROM v_state->'version' OR v_settlement->'stateVersion' IS DISTINCT FROM v_state->'version'
      OR v_quote->'productId' IS DISTINCT FROM v_state->'productId' OR v_quote->'revisionId' IS DISTINCT FROM v_next->'revisionId'
      OR v_quote->'planId' IS DISTINCT FROM v_next->'planId' OR v_settlement->'revisionId' IS DISTINCT FROM v_next->'revisionId'
      OR v_quote->>'operation' IS DISTINCT FROM v_operation OR v_settlement->>'operation' IS DISTINCT FROM v_operation
      OR v_quote->'currency' IS DISTINCT FROM v_settlement->'currency' OR v_quote->'amountMinor' IS DISTINCT FROM v_settlement->'amountMinor'
      OR v_quote->'periodStartsAt' IS DISTINCT FROM v_next->'periodStartsAt' OR v_quote->'periodEndsAt' IS DISTINCT FROM v_next->'periodEndsAt'
      OR ((v_quote->>'validUntil')::numeric <= extract(epoch FROM clock_timestamp()) * 1000
        AND (NOT (p_identity ? 'capture') OR NOT public.subscription_commerce_has_timely_capture(v_quote,NULL,(v_settlement->>'id')::uuid)))
      OR (v_settlement->>'recordedAt')::numeric > (p_decision#>>'{audit,at}')::numeric
      OR (v_settlement->'validUntil' <> 'null'::jsonb AND (v_settlement->>'validUntil')::numeric <= extract(epoch FROM clock_timestamp()) * 1000) THEN RAISE EXCEPTION 'Settlement lifecycle binding differs'; END IF;
    SELECT value INTO v_currency FROM jsonb_array_elements(v_target#>'{configuration,subscription_authoring,currencies}') WHERE value->>'code'=v_quote->>'currency';
    IF v_currency IS NULL THEN RAISE EXCEPTION 'Explicit published currency required'; END IF;
    v_minor := (v_currency->>'minorUnit')::integer;
    -- The decision engine exposes safe-integer minor amounts; higher precision cannot represent
    -- any nonzero numeric(10,2) owner amount in that public contract.
    IF v_minor IS NULL OR v_minor < 0 OR v_minor > length('9007199254740991') THEN RAISE EXCEPTION 'Currency precision exceeds exact execution bounds'; END IF;
    v_transaction := (v_settlement->>'id')::uuid;
    SELECT * INTO v_tx FROM public.transactions WHERE id=v_transaction FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Completed transaction owner required'; END IF;
    v_amount := v_tx.amount * power(10::numeric,v_minor);
    IF v_tx.status <> 'completed' OR v_tx.subscription_id IS DISTINCT FROM v_row.id OR v_tx.product_id IS DISTINCT FROM v_row.product_id
      OR v_tx.user_id IS DISTINCT FROM v_row.user_id OR v_tx.organization_id IS DISTINCT FROM v_row.organization_id
      OR v_tx.transaction_type IS DISTINCT FROM (CASE WHEN v_operation='upgrade' THEN 'upgrade' ELSE 'subscription' END)
      OR v_tx.currency IS DISTINCT FROM v_quote->>'currency' OR v_amount <> trunc(v_amount)
      OR v_amount IS DISTINCT FROM (v_quote->>'amountMinor')::numeric
      OR (v_state#>>'{subject,kind}'='organization' AND v_tx.organization_id IS DISTINCT FROM (v_state#>>'{subject,id}')::uuid)
      OR (v_state#>>'{subject,kind}'='user' AND v_tx.user_id IS DISTINCT FROM (v_state#>>'{subject,id}')::uuid)
      OR floor(extract(epoch FROM v_tx.updated_at)*1000) IS DISTINCT FROM (v_settlement->>'recordedAt')::numeric
      OR v_tx.metadata->'subscription_lifecycle' IS DISTINCT FROM jsonb_build_object('productId',v_state->'productId','quote',v_quote,'settlement',v_settlement,'currencyMinorUnit',v_minor) THEN
      RAISE EXCEPTION 'Completed transaction evidence differs';
    END IF;
    -- Unique transaction_id additionally serializes competing subscription/operation claims.
    IF EXISTS (SELECT 1 FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND (command->>'transaction_id')::uuid=v_transaction) THEN RAISE EXCEPTION 'Settlement already consumed'; END IF;
  ELSIF p_identity->'quote' IS DISTINCT FROM 'null'::jsonb OR p_identity->'settlement' IS DISTINCT FROM 'null'::jsonb THEN
    RAISE EXCEPTION 'Settlement is not applicable to lifecycle operation';
  END IF;
  -- The trusted worker's existing decision engine owns business transitions. SQL verifies owner
  -- evidence and an exact CAS; it does not add alternate business rules or silently recover errors.
  v_at := clock_timestamp();
  v_receipt := jsonb_build_object('operationId',v_op,'decision',p_decision,'committedAt',v_at);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(v_op,'subscription_lifecycle_operations',v_row.product_id,v_actor,
      jsonb_build_object('operation_id',v_op,'subscription_id',v_row.id,'actor_id',v_actor,'transaction_id',v_transaction,'kind','transition','identity',p_identity,'receipt',v_receipt,'committed_at',v_at),
      v_receipt,'subscription_lifecycle_operations',v_op::text,v_at);
  UPDATE public.subscriptions SET lifecycle_state=v_next,lifecycle_version=(v_next->>'version')::integer,trial_ends_at=CASE WHEN v_next->>'trialEndsAt' IS NULL THEN NULL ELSE to_timestamp((v_next->>'trialEndsAt')::numeric/1000) END,payment_failed_at=CASE WHEN v_next->>'paymentFailedAt' IS NULL THEN NULL ELSE to_timestamp((v_next->>'paymentFailedAt')::numeric/1000) END,scheduled_change=v_next->'scheduledChange',downgraded_at=CASE WHEN v_next->>'downgradedAt' IS NULL THEN NULL ELSE to_timestamp((v_next->>'downgradedAt')::numeric/1000) END,validity=v_next->>'validity',
    lifecycle_policy=CASE WHEN v_starts_paid_period THEN v_target#>'{configuration,subscription_lifecycle}' ELSE v_row.lifecycle_policy END,
    plan_code=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target->>'code' ELSE v_row.plan_code END,
    plan_type=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target_draft->>'name' ELSE v_row.plan_type END,
    features=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target_draft->'features' ELSE v_row.features END,
    plan_amount=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.amount ELSE v_row.plan_amount END,
    billing_cycle=CASE WHEN v_operation IN ('upgrade','renew') THEN
      (SELECT CASE value->>'intervalUnit' WHEN 'month' THEN 'monthly' WHEN 'year' THEN 'yearly' END
        FROM public.subscription_operations cq, LATERAL jsonb_array_elements(v_target_draft->'prices') value
        WHERE cq.kind='subscription_commerce_quotes' AND (cq.command->>'id')::uuid=(v_quote->>'id')::uuid AND value->'id'=cq.command->'quote'->'priceId') ELSE v_row.billing_cycle END,
    razorpay_order_id=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.razorpay_order_id ELSE v_row.razorpay_order_id END,
    razorpay_payment_id=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.razorpay_payment_id ELSE v_row.razorpay_payment_id END,
    plan_id=(v_next->>'planId')::uuid,
    metadata=CASE WHEN v_operation IN ('renew','upgrade')
      AND (v_starts_paid_period OR (v_quote->>'periodEndsAt')::numeric>(v_row.metadata#>>'{subscription_execution,subscriptionEndsAt}')::numeric)
      THEN jsonb_set(v_row.metadata,'{subscription_execution,subscriptionEndsAt}',v_quote->'periodEndsAt') ELSE v_row.metadata END,
    plan_revision_id=(v_next->>'revisionId')::uuid, status=v_next->>'status',auto_renew=(v_next->>'renewalEnabled')::boolean,
    paused_at=CASE WHEN v_operation='suspend' THEN to_timestamp((p_decision#>>'{audit,at}')::numeric/1000) WHEN v_operation='reactivate' THEN NULL ELSE v_row.paused_at END,
    cancellation_reason=CASE WHEN v_operation='cancel' THEN v_request->>'reason' ELSE v_row.cancellation_reason END,
    cancelled_by=CASE WHEN v_operation='cancel' THEN v_actor::text ELSE v_row.cancelled_by END,
    subscription_start_date=to_timestamp((v_next->>'periodStartsAt')::numeric/1000),
    subscription_end_date=to_timestamp((v_next->>'periodEndsAt')::numeric/1000),
    cancelled_at=CASE WHEN v_next->'cancelledAt'='null'::jsonb THEN NULL ELSE to_timestamp((v_next->>'cancelledAt')::numeric/1000) END
    WHERE id=v_row.id AND lifecycle_state=v_state AND plan_revision_id=(v_state->>'revisionId')::uuid;
  IF NOT FOUND THEN RAISE EXCEPTION 'Lifecycle compare-and-set failed'; END IF;
  RETURN v_receipt;
END;
$function$

$mig$;
END
$rw_commit$;

-- ===== re-applied from 20261208155655_subscription_lifecycle_state_columns_switch.sql =====
CREATE OR REPLACE FUNCTION public.subscription_lifecycle_state_from_columns(p_row jsonb, p_policy jsonb)
RETURNS jsonb LANGUAGE sql STABLE SET search_path TO 'pg_catalog', 'public' AS $function$
  SELECT CASE WHEN p_row->>'lifecycle_version' IS NULL THEN NULL::jsonb ELSE
    jsonb_build_object(
      'id', p_row->>'id',
      'subject', CASE WHEN (p_row->>'is_organization_subscription')::boolean IS TRUE
        THEN jsonb_build_object('kind','organization','id',p_row->>'organization_id')
        ELSE jsonb_build_object('kind','user','id',p_row->>'user_id') END,
      'planId', p_row->>'plan_id', 'revisionId', p_row->>'plan_revision_id', 'productId', p_row->>'product_id',
      'version', (p_row->>'lifecycle_version')::integer,
      'status', p_row->>'status',
      'periodStartsAt', floor(extract(epoch FROM (p_row->>'subscription_start_date')::timestamptz)*1000)::bigint,
      'periodEndsAt', CASE WHEN p_row->>'subscription_end_date' IS NULL THEN NULL ELSE floor(extract(epoch FROM (p_row->>'subscription_end_date')::timestamptz)*1000)::bigint END,
      'trialEndsAt', CASE WHEN p_row->>'trial_ends_at' IS NULL THEN NULL ELSE floor(extract(epoch FROM (p_row->>'trial_ends_at')::timestamptz)*1000)::bigint END,
      'renewalEnabled', (p_row->>'auto_renew')::boolean,
      'cancelledAt', CASE WHEN p_row->>'cancelled_at' IS NULL THEN NULL ELSE floor(extract(epoch FROM (p_row->>'cancelled_at')::timestamptz)*1000)::bigint END,
      'paymentFailedAt', CASE WHEN p_row->>'payment_failed_at' IS NULL THEN NULL ELSE floor(extract(epoch FROM (p_row->>'payment_failed_at')::timestamptz)*1000)::bigint END,
      'scheduledChange', coalesce(p_row->'scheduled_change','null'::jsonb))
    || CASE WHEN p_policy IS NOT NULL AND p_policy ? 'readOnlyDurationMs'
        THEN jsonb_build_object('downgradedAt', CASE WHEN p_row->>'downgraded_at' IS NULL THEN NULL ELSE floor(extract(epoch FROM (p_row->>'downgraded_at')::timestamptz)*1000)::bigint END)
        ELSE '{}'::jsonb END
    || CASE WHEN p_row->>'validity' IS NOT NULL THEN jsonb_build_object('validity', p_row->>'validity') ELSE '{}'::jsonb END
  END;
$function$;
REVOKE ALL ON FUNCTION public.subscription_lifecycle_state_from_columns(jsonb,jsonb) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.subscription_lifecycle_state_from_columns(jsonb,jsonb) TO service_role;
DO $rw_activate_published_free_subscription$
BEGIN
  IF to_regprocedure('public.activate_published_free_subscription(uuid)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_activate_published_free_subscription$
CREATE OR REPLACE FUNCTION public.activate_published_free_subscription(p_intent_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE intent public.subscription_free_entry_intents%ROWTYPE; prior public.subscription_free_entry_activations%ROWTYPE;
  purchaser public.users%ROWTYPE; membership uuid; publications jsonb; selected jsonb; canonical jsonb; draft jsonb; entry jsonb;
  revision uuid; sub uuid:=gen_random_uuid(); operation uuid:=gen_random_uuid(); organization uuid; starts timestamptz;
  start_ms numeric; end_ms numeric; ends timestamptz; policy jsonb; state jsonb; capacity integer; features jsonb; grant_value jsonb;
BEGIN
  SELECT * INTO STRICT intent FROM public.subscription_free_entry_intents WHERE id=p_intent_id;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_purchase:'||intent.subject::text||':'||intent.product_id::text,0));
  SELECT * INTO STRICT purchaser FROM public.users WHERE id=intent.user_id AND is_email_verified=true AND is_blocked=false;
  IF purchaser.user_metadata->>'must_change_password'='true' THEN RAISE EXCEPTION 'Account activation required'; END IF;
  IF intent.subject->>'kind'='organization' THEN
    organization:=(intent.subject->>'id')::uuid;
    IF NOT EXISTS(SELECT 1 FROM public.organizations o WHERE o.id=organization AND o.deleted_at IS NULL
      AND o.created_by=intent.user_id AND o.metadata->>'organization_type'=intent.organization_type) THEN RAISE EXCEPTION 'Live signup organization required'; END IF;
    SELECT m.id INTO membership FROM public.memberships m WHERE m.user_id=intent.user_id AND m.org_id=organization AND m.status='active';
  ELSE
    IF intent.subject->>'id' IS DISTINCT FROM intent.user_id::text THEN RAISE EXCEPTION 'Personal signup subject differs'; END IF;
    IF NOT EXISTS(SELECT 1 FROM public.memberships m JOIN public.organizations o ON o.id=m.org_id
      WHERE m.user_id=intent.user_id AND m.status='active' AND o.deleted_at IS NULL) THEN RAISE EXCEPTION 'Active personal signup membership required'; END IF;
  END IF;
  IF organization IS NOT NULL AND membership IS NULL THEN RAISE EXCEPTION 'Active signup membership required'; END IF;
  SELECT * INTO prior FROM public.subscription_free_entry_activations WHERE intent_id=intent.id;
  IF FOUND THEN
    IF NOT EXISTS(SELECT 1 FROM public.subscriptions s WHERE s.id=prior.subscription_id AND s.product_id=intent.product_id
      AND public.subscription_lifecycle_state_from_columns(to_jsonb(s), s.lifecycle_policy)->'subject'=intent.subject)
      OR NOT EXISTS(SELECT 1 FROM public.subscription_operations o WHERE o.kind='subscription_lifecycle_operations' AND (o.command->>'subscription_id')::uuid=prior.subscription_id AND o.command->>'kind'='initialize'
        AND o.command->'receipt'#>>'{state,revisionId}'=prior.revision_id::text AND o.command->'receipt'#>'{state,subject}'=intent.subject) THEN RAISE EXCEPTION 'Free activation replay evidence differs'; END IF;
    RETURN prior.subscription_id;
  END IF;
  -- Select only the latest publication for each available plan. Multiple eligible
  -- free offers are an error, never a first-row choice or a legacy-cache substitute.
  SELECT jsonb_agg(jsonb_build_object('canonical',e.canonical_plan,'draft',d.snapshot,'revision',e.revision_id)) INTO publications
    FROM public.subscription_plan_publication_events e JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    JOIN public.plans p ON p.id=e.plan_id AND p.product_id=intent.product_id AND p.is_active=true
    WHERE e.canonical_plan->>'productId'=intent.product_id::text AND e.canonical_plan->'audiences' ? intent.audience
      AND d.snapshot->>'purchaseMode'='free' AND d.snapshot->'prices'='[]'::jsonb
      AND NOT EXISTS(SELECT 1 FROM public.subscription_plan_publication_events newer JOIN public.subscription_plan_drafts nd ON nd.id=newer.revision_id
        WHERE newer.plan_id=e.plan_id AND (nd.snapshot->>'revisionNumber')::integer>(d.snapshot->>'revisionNumber')::integer);
  IF publications IS NULL OR jsonb_array_length(publications)<>1 THEN RAISE EXCEPTION 'Exactly one published free offer required'; END IF;
  selected:=publications->0; canonical:=selected->'canonical'; draft:=selected->'draft'; revision:=(selected->>'revision')::uuid;
  IF canonical->>'id' IS DISTINCT FROM draft#>>'{plan,id}' OR canonical->>'productId' IS DISTINCT FROM draft#>>'{plan,productId}'
    OR draft->>'id' IS DISTINCT FROM revision::text THEN RAISE EXCEPTION 'Free publication identity differs'; END IF;
  IF NOT EXISTS(SELECT 1 FROM jsonb_array_elements(canonical#>'{configuration,subscription_commerce_eligibility,bindings}') b
    WHERE b->>'audience'=intent.audience AND b->>'subjectKind'=intent.subject->>'kind'
      AND EXISTS(SELECT 1 FROM public.membership_roles mr JOIN public.roles r ON r.id=mr.role_id JOIN public.memberships m ON m.id=mr.membership_id
        WHERE m.user_id=intent.user_id AND m.status='active' AND (organization IS NULL OR m.org_id=organization) AND b->'roles' ? r.name)) THEN RAISE EXCEPTION 'Free signup role is no longer eligible'; END IF;
  entry:=canonical#>'{configuration,subscription_entry}';
  starts:=date_trunc('milliseconds',clock_timestamp()); start_ms:=extract(epoch FROM starts)*1000;
  IF entry='{"schemaVersion":1,"validity":"perpetual"}'::jsonb THEN end_ms:=NULL; ends:=NULL;
  ELSIF entry->'schemaVersion'='1'::jsonb AND entry->>'validity'='fixed_duration'
    AND (SELECT count(*) FROM jsonb_object_keys(entry))=3 AND jsonb_typeof(entry->'durationDays')='number'
    AND (entry->>'durationDays')::numeric BETWEEN 1 AND 3650 AND (entry->>'durationDays')::numeric=trunc((entry->>'durationDays')::numeric) THEN
    end_ms:=start_ms+(entry->>'durationDays')::numeric*24*60*60*1000; ends:=to_timestamp(end_ms/1000);
  ELSE RAISE EXCEPTION 'Published free validity required'; END IF;
  IF EXISTS(SELECT 1 FROM public.subscriptions s WHERE s.product_id=intent.product_id AND s.status IN ('active','pending','paused','grace_period')
    AND CASE WHEN organization IS NULL THEN s.user_id=intent.user_id AND s.is_organization_subscription IS NOT TRUE
      ELSE s.organization_id=organization AND s.is_organization_subscription IS TRUE END) THEN RAISE EXCEPTION 'Existing subscription requires an explicit transition'; END IF;
  features:=draft->'features';
  IF organization IS NOT NULL AND EXISTS(SELECT 1 FROM jsonb_array_elements(features) g WHERE g->>'key'='included_learner_capacity') THEN
    IF (SELECT count(*) FROM jsonb_array_elements(features) g WHERE g->>'key'='included_learner_capacity')<>1 THEN RAISE EXCEPTION 'Ambiguous trial capacity'; END IF;
    SELECT g INTO grant_value FROM jsonb_array_elements(features) g WHERE g->>'key'='included_learner_capacity';
    IF grant_value->>'type' IS DISTINCT FROM 'numeric_limit' OR grant_value->'enabled' IS DISTINCT FROM 'true'::jsonb
      OR grant_value#>>'{limit,kind}' IS DISTINCT FROM 'finite' OR jsonb_typeof(grant_value#>'{limit,value}') IS DISTINCT FROM 'number'
      OR (grant_value#>>'{limit,value}')::numeric NOT BETWEEN 1 AND 2147483647
      OR (grant_value#>>'{limit,value}')::numeric<>trunc((grant_value#>>'{limit,value}')::numeric) THEN RAISE EXCEPTION 'Published trial capacity required'; END IF;
    capacity:=(grant_value#>>'{limit,value}')::integer;
  END IF;
  INSERT INTO public.subscriptions(id,user_id,organization_id,is_organization_subscription,purchased_by,plan_id,product_id,email,plan_code,plan_type,
    plan_amount,billing_cycle,features,status,auto_renew,subscription_start_date,subscription_end_date,seat_count,metadata)
    VALUES(sub,intent.user_id,organization,organization IS NOT NULL,intent.user_id,(canonical->>'id')::uuid,intent.product_id,purchaser.email,canonical->>'code',draft->>'name',
      0,'free',features,'active',false,starts,ends,capacity,jsonb_build_object('subscription_execution',jsonb_build_object('audience',intent.audience,'subscriptionEndsAt',end_ms)));
  INSERT INTO public.subscription_free_entry_activations(intent_id,subscription_id,product_id,revision_id,subject,activated_at)
    VALUES(intent.id,sub,intent.product_id,revision,intent.subject,starts);
  policy:=canonical#>'{configuration,subscription_lifecycle}';
  state:=jsonb_build_object('id',sub,'subject',intent.subject,'planId',canonical->'id','revisionId',revision,'productId',intent.product_id,'version',1,
    'status','active','periodStartsAt',start_ms,'periodEndsAt',end_ms,'trialEndsAt',CASE WHEN entry->>'validity'='fixed_duration' THEN end_ms ELSE NULL END,
    'renewalEnabled',false,'cancelledAt',NULL,'paymentFailedAt',NULL,'scheduledChange',NULL);
  IF end_ms IS NULL THEN state:=state||jsonb_build_object('validity','perpetual'); END IF;
  IF policy ? 'readOnlyDurationMs' THEN state:=state||jsonb_build_object('downgradedAt',NULL); END IF;
  PERFORM public.initialize_subscription_lifecycle(operation,state,policy,intent.user_id,starts);
  RETURN sub;
END;
$function$

$mig_activate_published_free_subscription$;
END
$rw_activate_published_free_subscription$;
DO $rw_activate_subscription_commerce_contract$
BEGIN
  IF to_regprocedure('public.activate_subscription_commerce_contract(jsonb,uuid)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_activate_subscription_commerce_contract$
CREATE OR REPLACE FUNCTION public.activate_subscription_commerce_contract(p_identity jsonb, p_contract_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE c jsonb; old jsonb;
  existing public.subscriptions%ROWTYPE; publication jsonb; draft jsonb; policy jsonb; state jsonb; result jsonb; buyer_email text;
  op uuid:=(p_identity->>'operationId')::uuid; sub uuid:=(p_identity#>>'{request,subscriptionId}')::uuid;
  actor uuid:=(p_identity->>'actorId')::uuid; organization uuid; start_ms numeric; end_ms numeric;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  SELECT command INTO old FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op;
  IF FOUND THEN
    IF old->'identity' IS DISTINCT FROM p_identity OR old->'receipt' IS NULL OR old->'receipt'='null'::jsonb THEN RAISE EXCEPTION 'Activation replay differs or remains pending'; END IF;
    RETURN old->'receipt';
  END IF;
  SELECT command INTO c FROM public.subscription_operations WHERE kind='subscription_commerce_entry_contracts' AND (command->>'id')::uuid=p_contract_id FOR UPDATE;
  IF NOT FOUND OR p_identity#>>'{request,kind}' IS DISTINCT FROM 'activate'
    OR p_identity#>>'{request,contractId}' IS DISTINCT FROM c->>'id' OR p_identity#>'{request,expectedVersion}' IS DISTINCT FROM '0'::jsonb
    OR p_identity#>>'{request,expectedRevisionId}' IS DISTINCT FROM c->>'revision_id'
    OR p_identity->>'productId' IS DISTINCT FROM c->>'product_id' OR p_identity->'subject' IS DISTINCT FROM c->'subject'
    OR p_identity#>'{request,subject}' IS DISTINCT FROM c->'subject' OR p_identity->>'audience' IS DISTINCT FROM c->>'audience'
    OR clock_timestamp()<(c->>'starts_at')::timestamptz OR clock_timestamp()>=(c->>'ends_at')::timestamptz THEN RAISE EXCEPTION 'Live owner entry contract required'; END IF;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id WHERE e.revision_id=(c->>'revision_id')::uuid;
  IF publication IS NULL OR publication->>'productId' IS DISTINCT FROM c->>'product_id'
    OR (publication->'audiences' ? (c->>'audience')) IS DISTINCT FROM true THEN RAISE EXCEPTION 'Contract publication unavailable'; END IF;
  IF c->'subject'->>'kind'='organization' THEN organization:=(c->'subject'->>'id')::uuid;
  ELSIF c->'subject'->>'kind'<>'user' OR c->'subject'->>'id' IS DISTINCT FROM actor::text THEN RAISE EXCEPTION 'Contract purchaser differs'; END IF;
  SELECT email INTO buyer_email FROM public.users WHERE id=actor AND is_blocked=false AND is_email_verified=true;
  IF buyer_email IS NULL THEN RAISE EXCEPTION 'Live verified purchaser required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_purchase:'||(c->'subject')::text||':'||(c->>'product_id'),0));
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND command#>>'{identity,request,kind}'='activate' AND command#>'{evidence,contractId}' IS NOT DISTINCT FROM to_jsonb((c->>'id')::uuid)) THEN RAISE EXCEPTION 'Entry contract already consumed'; END IF;
  start_ms:=extract(epoch FROM (c->>'starts_at')::timestamptz)*1000; end_ms:=extract(epoch FROM (c->>'ends_at')::timestamptz)*1000;
  IF c->>'source_subscription_id' IS NULL THEN
    IF draft->>'purchaseMode' IS DISTINCT FROM 'free' OR draft->'prices' IS DISTINCT FROM '[]'::jsonb
      OR publication#>'{configuration,subscription_entry}' IS DISTINCT FROM jsonb_build_object('schemaVersion',1,'validity','owner_contract_required') THEN RAISE EXCEPTION 'Free owner entry unavailable'; END IF;
    IF EXISTS(SELECT 1 FROM public.subscriptions WHERE id=sub OR (product_id=(c->>'product_id')::uuid AND status IN ('active','pending','grace_period','paused')
      AND CASE WHEN organization IS NULL THEN user_id=actor AND is_organization_subscription IS NOT TRUE ELSE organization_id=organization AND is_organization_subscription IS TRUE END)) THEN RAISE EXCEPTION 'Existing subscription requires explicit transition'; END IF;
    INSERT INTO public.subscriptions(id,user_id,organization_id,is_organization_subscription,purchased_by,plan_id,product_id,email,plan_code,plan_type,
      plan_amount,billing_cycle,features,status,auto_renew,subscription_start_date,subscription_end_date,seat_count,metadata)
      VALUES(sub,actor,organization,organization IS NOT NULL,(c->>'recorded_by')::uuid,(publication->>'id')::uuid,(c->>'product_id')::uuid,buyer_email,publication->>'code',draft->>'name',
        0,'contract',draft->'features','active',false,(c->>'starts_at')::timestamptz,(c->>'ends_at')::timestamptz,(c->>'included_learner_capacity')::integer,
        jsonb_build_object('subscription_execution',jsonb_build_object('audience',c->>'audience','subscriptionEndsAt',end_ms),'subscription_entry_contract',(c->>'id')::uuid));
  ELSE
    IF sub<>(c->>'source_subscription_id')::uuid THEN RAISE EXCEPTION 'Negotiated activation must retain existing subscription identity'; END IF;
    SELECT * INTO existing FROM public.subscriptions WHERE id=sub FOR UPDATE;
    IF NOT FOUND OR existing.lifecycle_version IS NOT NULL OR draft->>'purchaseMode' IS DISTINCT FROM 'contact_sales'
      OR existing.plan_id::text IS DISTINCT FROM publication->>'id' OR existing.product_id<>(c->>'product_id')::uuid OR existing.status<>'active'
      OR existing.organization_id IS DISTINCT FROM organization OR existing.is_organization_subscription IS NOT TRUE
      OR existing.subscription_start_date IS DISTINCT FROM (c->>'starts_at')::timestamptz OR existing.subscription_end_date IS DISTINCT FROM (c->>'ends_at')::timestamptz
      OR existing.seat_count IS DISTINCT FROM (c->>'included_learner_capacity')::integer THEN RAISE EXCEPTION 'Existing negotiated terms changed'; END IF;
    UPDATE public.subscriptions SET metadata=metadata||jsonb_build_object('subscription_execution',jsonb_build_object('audience',c->>'audience','subscriptionEndsAt',end_ms),'subscription_entry_contract',(c->>'id')::uuid) WHERE id=sub;
  END IF;
  policy:=publication#>'{configuration,subscription_lifecycle}';
  state:=jsonb_build_object('id',sub,'subject',c->'subject','planId',publication->'id','revisionId',(c->>'revision_id')::uuid,'productId',(c->>'product_id')::uuid,
    'version',1,'status','active','periodStartsAt',start_ms,'periodEndsAt',end_ms,'trialEndsAt',NULL,
    'renewalEnabled',CASE WHEN c->>'source_subscription_id' IS NULL THEN false ELSE existing.auto_renew END,'cancelledAt',NULL,'paymentFailedAt',NULL,'scheduledChange',NULL);
  IF policy ? 'readOnlyDurationMs' THEN state:=state||jsonb_build_object('downgradedAt',NULL); END IF;
  PERFORM public.initialize_subscription_lifecycle(op,state,policy,actor,(c->>'starts_at')::timestamptz);
  result:=jsonb_build_object('kind','activation','operationId',op,'contractId',(c->>'id')::uuid,'subscriptionId',sub,'productId',(c->>'product_id')::uuid,'subject',c->'subject','revisionId',(c->>'revision_id')::uuid);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(c->>'product_id')::uuid,actor,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',jsonb_build_object('contractId',(c->>'id')::uuid),'receipt',result,'created_at',clock_timestamp()),
    result,'subscription_commerce_operations',op::text,clock_timestamp());
  RETURN result;
END;
$function$

$mig_activate_subscription_commerce_contract$;
END
$rw_activate_subscription_commerce_contract$;
DO $rw_assert_subscription_commerce_scope$
BEGIN
  IF to_regprocedure('public.assert_subscription_commerce_scope(jsonb,jsonb)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_assert_subscription_commerce_scope$
CREATE OR REPLACE FUNCTION public.assert_subscription_commerce_scope(p_identity jsonb, p_quote jsonb)
 RETURNS void
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE r public.subscriptions%ROWTYPE; req jsonb:=p_identity->'request';
BEGIN
  IF jsonb_typeof(p_identity) IS DISTINCT FROM 'object' OR jsonb_typeof(req) IS DISTINCT FROM 'object'
    OR p_identity->'actorId' IS DISTINCT FROM p_quote->'actorId' OR p_identity->'subject' IS DISTINCT FROM p_quote->'subject'
    OR p_identity->'productId' IS DISTINCT FROM p_quote->'productId' OR p_identity->'audience' IS DISTINCT FROM p_quote->'audience'
    OR req->'subject' IS DISTINCT FROM p_quote->'subject' OR req->'subscriptionId' IS DISTINCT FROM p_quote->'subscriptionId'
    OR req->'expectedVersion' IS DISTINCT FROM p_quote->'stateVersion' OR req->'expectedRevisionId' IS DISTINCT FROM p_quote->'expectedRevisionId'
    OR ((p_quote->>'validUntil')::numeric<=extract(epoch FROM clock_timestamp())*1000
      AND (req->>'kind' IS DISTINCT FROM 'settle'
        OR NOT public.subscription_commerce_has_timely_capture(p_quote,req->>'paymentId',NULL))) THEN
    RAISE EXCEPTION 'Commerce scope CAS or expiry differs';
  END IF;
  SELECT * INTO r FROM public.subscriptions WHERE id=(p_quote->>'subscriptionId')::uuid FOR UPDATE;
  IF p_quote->>'purpose'='purchase' THEN
    IF FOUND OR p_quote->'stateVersion'<>'0'::jsonb THEN RAISE EXCEPTION 'Purchase requires unused subscription identity'; END IF;
  ELSE
    IF NOT FOUND OR r.product_id::text IS DISTINCT FROM p_quote->>'productId'
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(r), r.lifecycle_policy)->'version' IS DISTINCT FROM p_quote->'stateVersion'
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(r), r.lifecycle_policy)->'revisionId' IS DISTINCT FROM p_quote->'expectedRevisionId'
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(r), r.lifecycle_policy)->'subject' IS DISTINCT FROM p_quote->'subject' THEN RAISE EXCEPTION 'Commerce subscription state differs'; END IF;
    PERFORM public.assert_subscription_lifecycle_binding(r);
    IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refund_freezes' AND (command->>'subscription_id')::uuid=r.id)
      OR EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND (command->>'subscription_id')::uuid=r.id AND command->>'status'='processed') THEN
      RAISE EXCEPTION 'Refund-frozen or cancelled subscription has no mutation authority';
    END IF;
  END IF;
END;
$function$

$mig_assert_subscription_commerce_scope$;
END
$rw_assert_subscription_commerce_scope$;
DO $rw_assert_subscription_lifecycle_binding$
BEGIN
  IF to_regprocedure('public.assert_subscription_lifecycle_binding(public.subscriptions)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_assert_subscription_lifecycle_binding$
CREATE OR REPLACE FUNCTION public.assert_subscription_lifecycle_binding(p_row subscriptions)
 RETURNS void
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE s jsonb := public.subscription_lifecycle_state_from_columns(to_jsonb(p_row), p_row.lifecycle_policy); v_publication jsonb; v_subject jsonb; v_execution jsonb; v_change jsonb;
  v_retention_start numeric; v_retention_duration numeric;
BEGIN
  IF s IS NULL THEN RAISE EXCEPTION 'Subscription lifecycle is not initialized'; END IF;
  IF jsonb_typeof(s) IS DISTINCT FROM 'object' OR jsonb_typeof(p_row.lifecycle_policy) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Lifecycle objects required'; END IF;
  IF (s ? 'downgradedAt') IS DISTINCT FROM (p_row.lifecycle_policy ? 'readOnlyDurationMs') THEN
    RAISE EXCEPTION 'Lifecycle retention state marker differs';
  END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(s)) <> (14 + CASE WHEN s ? 'downgradedAt' THEN 1 ELSE 0 END + CASE WHEN s ? 'validity' THEN 1 ELSE 0 END)
    OR NOT s ?& ARRAY['id','subject','planId','revisionId','productId','version','status','periodStartsAt','periodEndsAt','trialEndsAt','renewalEnabled','cancelledAt','paymentFailedAt','scheduledChange']
    OR jsonb_typeof(s->'subject') IS DISTINCT FROM 'object'
    OR jsonb_typeof(s->'renewalEnabled') IS DISTINCT FROM 'boolean'
    OR jsonb_typeof(s->'version') IS DISTINCT FROM 'number'
    OR jsonb_typeof(s->'periodStartsAt') IS DISTINCT FROM 'number'
    OR jsonb_typeof(s->'periodEndsAt') NOT IN ('number','null')
    OR EXISTS (SELECT 1 FROM jsonb_each(s) item WHERE item.key IN ('trialEndsAt','cancelledAt','paymentFailedAt','downgradedAt') AND jsonb_typeof(item.value) NOT IN ('number','null'))
    OR (s->'scheduledChange' <> 'null'::jsonb AND jsonb_typeof(s->'scheduledChange') IS DISTINCT FROM 'object')
    OR (s->'cancelledAt' <> 'null'::jsonb) IS DISTINCT FROM (s->>'status'='cancelled') THEN
    RAISE EXCEPTION 'Complete lifecycle state shape required';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_each(s) item WHERE item.key IN ('version','periodStartsAt','periodEndsAt','trialEndsAt','cancelledAt','paymentFailedAt','downgradedAt')
    AND item.value <> 'null'::jsonb AND ((item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric <> trunc((item.value#>>'{}')::numeric)))
    OR (s->>'periodStartsAt')::numeric > extract(epoch FROM clock_timestamp())*1000
    OR (s->'trialEndsAt' <> 'null'::jsonb AND ((s->>'trialEndsAt')::numeric <= (s->>'periodStartsAt')::numeric OR (s->>'trialEndsAt')::numeric > (s->>'periodEndsAt')::numeric))
    OR EXISTS (SELECT 1 FROM jsonb_each(s) item WHERE item.key IN ('cancelledAt','paymentFailedAt') AND item.value <> 'null'::jsonb
      AND ((item.value#>>'{}')::numeric < (s->>'periodStartsAt')::numeric OR (item.value#>>'{}')::numeric > extract(epoch FROM clock_timestamp())*1000))
    OR (s->'cancelledAt' <> 'null'::jsonb AND s->'renewalEnabled' <> 'false'::jsonb) THEN RAISE EXCEPTION 'Lifecycle event or integer bounds differ'; END IF;
  IF s ? 'downgradedAt' AND s->'downgradedAt' <> 'null'::jsonb AND
    ((s->>'downgradedAt')::numeric < extract(epoch FROM p_row.lifecycle_activated_at)*1000
      OR (s->>'downgradedAt')::numeric > extract(epoch FROM clock_timestamp())*1000) THEN
    RAISE EXCEPTION 'Lifecycle downgrade event outside activation bounds';
  END IF;
  IF p_row.lifecycle_policy ? 'readOnlyDurationMs' THEN
    IF jsonb_typeof(p_row.lifecycle_policy->'readOnlyDurationMs') IS DISTINCT FROM 'number'
      OR jsonb_typeof(p_row.lifecycle_policy->'graceDurationMs') IS DISTINCT FROM 'number'
      OR p_row.lifecycle_policy->>'graceAccess' IS DISTINCT FROM 'read_only'
      OR p_row.lifecycle_policy->>'expiredAccess' IS DISTINCT FROM 'read_only' THEN
      RAISE EXCEPTION 'Invalid finite lifecycle retention policy';
    END IF;
    v_retention_duration := (p_row.lifecycle_policy->>'readOnlyDurationMs')::numeric;
    v_retention_start := CASE WHEN s->'trialEndsAt'='null'::jsonb THEN (s->>'periodEndsAt')::numeric ELSE (s->>'trialEndsAt')::numeric END;
    IF s->'downgradedAt' <> 'null'::jsonb THEN v_retention_start := least(v_retention_start,(s->>'downgradedAt')::numeric); END IF;
    IF v_retention_duration NOT BETWEEN 1 AND 9007199254740991 OR v_retention_duration <> trunc(v_retention_duration)
      OR (p_row.lifecycle_policy->>'graceDurationMs')::numeric NOT BETWEEN 0 AND v_retention_duration
      OR (p_row.lifecycle_policy->>'graceDurationMs')::numeric <> trunc((p_row.lifecycle_policy->>'graceDurationMs')::numeric)
      OR v_retention_start + v_retention_duration > 9007199254740991 THEN
      RAISE EXCEPTION 'Invalid finite lifecycle retention policy';
    END IF;
  END IF;
  v_change := s->'scheduledChange';
  IF v_change <> 'null'::jsonb THEN
    IF (SELECT count(*) FROM jsonb_object_keys(v_change)) <> 4 OR NOT v_change ?& ARRAY['planId','revisionId','productId','effectiveAt']
      OR v_change->'productId' IS DISTINCT FROM s->'productId' OR v_change->'revisionId' = s->'revisionId'
      OR v_change->'effectiveAt' IS DISTINCT FROM (CASE WHEN s->'trialEndsAt'='null'::jsonb THEN s->'periodEndsAt' ELSE s->'trialEndsAt' END)
      OR NOT EXISTS (SELECT 1 FROM public.subscription_plan_publication_events WHERE plan_id=(v_change->>'planId')::uuid AND revision_id=(v_change->>'revisionId')::uuid AND canonical_plan->>'productId'=s->>'productId') THEN RAISE EXCEPTION 'Lifecycle scheduled publication or boundary differs'; END IF;
  END IF;
  SELECT e.canonical_plan INTO v_publication
    FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id = e.revision_id AND d.plan_id = e.plan_id
    JOIN public.plans p ON p.id = e.plan_id
    WHERE e.revision_id = p_row.plan_revision_id AND e.plan_id = p_row.plan_id
      AND p.product_id::text = s->>'productId'
      AND d.snapshot#>>'{plan,productId}' = s->>'productId';
  v_subject := CASE WHEN p_row.is_organization_subscription IS TRUE
    THEN jsonb_build_object('kind','organization','id',p_row.organization_id)
    ELSE jsonb_build_object('kind','user','id',p_row.user_id) END;
  IF v_publication IS NULL OR v_publication->>'id' IS DISTINCT FROM p_row.plan_id::text
    OR v_publication->>'productId' IS DISTINCT FROM s->>'productId'
    OR v_publication#>'{configuration,subscription_lifecycle}' IS DISTINCT FROM p_row.lifecycle_policy
    OR jsonb_typeof(s) IS DISTINCT FROM 'object'
    OR s->>'id' IS DISTINCT FROM p_row.id::text
    OR s->>'productId' IS DISTINCT FROM p_row.product_id::text
    OR s->'subject' IS DISTINCT FROM v_subject
    OR s->>'planId' IS DISTINCT FROM p_row.plan_id::text
    OR s->>'revisionId' IS DISTINCT FROM p_row.plan_revision_id::text
    OR s->>'status' IS DISTINCT FROM p_row.status
    OR s->'renewalEnabled' IS DISTINCT FROM to_jsonb(p_row.auto_renew)
    OR (s->>'periodStartsAt')::numeric IS DISTINCT FROM extract(epoch FROM p_row.subscription_start_date) * 1000
    OR (s->>'periodEndsAt')::numeric IS DISTINCT FROM extract(epoch FROM p_row.subscription_end_date) * 1000
    OR (s->>'cancelledAt')::numeric IS DISTINCT FROM extract(epoch FROM p_row.cancelled_at) * 1000
    OR (s->>'periodStartsAt')::numeric >= (s->>'periodEndsAt')::numeric
    OR (s->>'version')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (s->>'version')::numeric <> trunc((s->>'version')::numeric)
    OR (s->>'productId')::uuid IS NULL
    OR p_row.lifecycle_policy->>'productId' IS DISTINCT FROM s->>'productId' THEN
    RAISE EXCEPTION 'Subscription lifecycle binding or retained policy differs';
  END IF;
  IF s->'periodEndsAt'='null'::jsonb THEN
    IF s->>'validity' IS DISTINCT FROM 'perpetual'
      OR v_publication#>'{configuration,subscription_entry}' IS DISTINCT FROM '{"schemaVersion":1,"validity":"perpetual"}'::jsonb
      OR s->'renewalEnabled' IS DISTINCT FROM 'false'::jsonb OR s->'trialEndsAt' IS DISTINCT FROM 'null'::jsonb
      OR s->'scheduledChange' IS DISTINCT FROM 'null'::jsonb OR s->'paymentFailedAt' IS DISTINCT FROM 'null'::jsonb
      OR s->>'status' IN ('expired','grace_period') OR p_row.subscription_end_date IS NOT NULL
      OR NOT EXISTS (SELECT 1 FROM public.subscription_plan_drafts d WHERE d.id=p_row.plan_revision_id AND d.snapshot->>'purchaseMode'='free' AND d.snapshot->'prices'='[]'::jsonb)
      OR NOT EXISTS (SELECT 1 FROM public.subscription_free_entry_activations a WHERE a.subscription_id=p_row.id
        AND a.product_id=p_row.product_id AND a.revision_id=p_row.plan_revision_id AND a.subject=s->'subject') THEN
      RAISE EXCEPTION 'Perpetual lifecycle requires exact free activation evidence';
    END IF;
  ELSIF s ? 'validity' THEN RAISE EXCEPTION 'Finite lifecycle cannot claim perpetual validity'; END IF;
  v_execution := p_row.metadata->'subscription_execution';
  IF jsonb_typeof(v_execution) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Explicit subscription commercial binding required'; END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(v_execution)) <> 2 OR NOT v_execution ?& ARRAY['audience','subscriptionEndsAt']
    OR jsonb_typeof(v_execution->'audience') IS DISTINCT FROM 'string' OR length(btrim(v_execution->>'audience'))=0
    OR ((v_publication->'audiences') ? (v_execution->>'audience')) IS DISTINCT FROM true
    OR (s->'periodEndsAt'='null'::jsonb AND v_execution->'subscriptionEndsAt' IS DISTINCT FROM 'null'::jsonb)
    OR (s->'periodEndsAt'<>'null'::jsonb AND jsonb_typeof(v_execution->'subscriptionEndsAt') IS DISTINCT FROM 'number')
    OR (v_execution->>'subscriptionEndsAt')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (v_execution->>'subscriptionEndsAt')::numeric <> trunc((v_execution->>'subscriptionEndsAt')::numeric)
    OR (v_execution->>'subscriptionEndsAt')::numeric < (s->>'periodEndsAt')::numeric
    OR NOT isfinite(p_row.lifecycle_activated_at)
    OR extract(epoch FROM p_row.lifecycle_activated_at)*1000 NOT BETWEEN 0 AND (s->>'periodStartsAt')::numeric
    OR extract(epoch FROM p_row.lifecycle_activated_at)*1000 <> trunc(extract(epoch FROM p_row.lifecycle_activated_at)*1000)
    OR p_row.lifecycle_activated_at > clock_timestamp() THEN RAISE EXCEPTION 'Subscription commercial binding or activation anchor differs'; END IF;
END;
$function$

$mig_assert_subscription_lifecycle_binding$;
END
$rw_assert_subscription_lifecycle_binding$;
DO $rw_bind_subscription_included_learner_capacity$
BEGIN
  IF to_regprocedure('public.bind_subscription_included_learner_capacity()') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_bind_subscription_included_learner_capacity$
CREATE OR REPLACE FUNCTION public.bind_subscription_included_learner_capacity()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE quote jsonb; publication jsonb; draft jsonb; grant_value jsonb;
  revision uuid; matches integer; capacity numeric; contract jsonb;
BEGIN
  IF NEW.is_organization_subscription IS NOT TRUE THEN RETURN NEW; END IF;
  IF TG_OP='INSERT' AND NEW.metadata ? 'subscription_purchase_quote' THEN
    SELECT q.command->'quote' INTO quote FROM public.subscription_operations q
      WHERE q.kind='subscription_commerce_quotes' AND (q.command->>'id')::uuid=(NEW.metadata#>>'{subscription_purchase_quote,id}')::uuid;
    IF quote IS NULL OR quote IS DISTINCT FROM NEW.metadata->'subscription_purchase_quote'
      OR quote->>'purpose' IS DISTINCT FROM 'purchase' OR quote->>'subscriptionId' IS DISTINCT FROM NEW.id::text
      OR quote->>'productId' IS DISTINCT FROM NEW.product_id::text OR quote->>'planId' IS DISTINCT FROM NEW.plan_id::text
      OR quote#>>'{subject,kind}' IS DISTINCT FROM 'organization'
      OR quote#>>'{subject,id}' IS DISTINCT FROM NEW.organization_id::text THEN RAISE EXCEPTION 'Included capacity requires exact purchased organization terms'; END IF;
    revision:=(quote->>'revisionId')::uuid;
  ELSIF NEW.plan_revision_id IS NOT NULL THEN
    revision:=NEW.plan_revision_id;
    IF public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)->>'revisionId' IS DISTINCT FROM revision::text
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)->>'planId' IS DISTINCT FROM NEW.plan_id::text
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)->>'productId' IS DISTINCT FROM NEW.product_id::text
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)#>>'{subject,kind}' IS DISTINCT FROM 'organization'
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)#>>'{subject,id}' IS DISTINCT FROM NEW.organization_id::text THEN RAISE EXCEPTION 'Included capacity lifecycle owner differs'; END IF;
  ELSE RETURN NEW;
  END IF;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.revision_id=revision AND e.plan_id=NEW.plan_id;
  IF publication IS NULL OR publication->>'productId' IS DISTINCT FROM NEW.product_id::text
    OR jsonb_typeof(draft->'features') IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'Included capacity publication unavailable'; END IF;
  SELECT count(*) INTO matches FROM jsonb_array_elements(draft->'features') g WHERE g->>'key'='included_learner_capacity';
  -- Other organization offerings have their own seat owner, not learner capacity.
  IF matches=0 THEN RETURN NEW; END IF;
  IF matches<>1 THEN RAISE EXCEPTION 'Ambiguous included learner capacity'; END IF;
  SELECT g INTO grant_value FROM jsonb_array_elements(draft->'features') g WHERE g->>'key'='included_learner_capacity';
  IF grant_value->>'type' IS DISTINCT FROM 'numeric_limit' OR grant_value->'enabled' IS DISTINCT FROM 'true'::jsonb THEN RAISE EXCEPTION 'Enabled included learner capacity required'; END IF;
  IF grant_value#>>'{limit,kind}'='contract_required' THEN
    SELECT command INTO contract FROM public.subscription_operations c
      WHERE c.kind='subscription_commerce_entry_contracts' AND (c.command->>'id')::uuid=(NEW.metadata->>'subscription_entry_contract')::uuid AND (c.command->>'source_subscription_id')::uuid=NEW.id
        AND (c.command->>'revision_id')::uuid=revision AND (c.command->>'product_id')::uuid=NEW.product_id
        AND c.command->'subject'=jsonb_build_object('kind','organization','id',NEW.organization_id);
    IF NOT FOUND OR draft->>'purchaseMode' IS DISTINCT FROM 'contact_sales'
      OR (contract->>'included_learner_capacity')::integer IS DISTINCT FROM NEW.seat_count
      OR (contract->>'starts_at')::timestamptz IS DISTINCT FROM NEW.subscription_start_date OR (contract->>'ends_at')::timestamptz IS DISTINCT FROM NEW.subscription_end_date THEN
      RAISE EXCEPTION 'Exact negotiated learner capacity owner required';
    END IF;
    capacity:=(contract->>'included_learner_capacity')::numeric;
  ELSE
    IF grant_value#>>'{limit,kind}' IS DISTINCT FROM 'finite' OR jsonb_typeof(grant_value#>'{limit,value}') IS DISTINCT FROM 'number' THEN RAISE EXCEPTION 'Finite included learner capacity required'; END IF;
    capacity:=(grant_value#>>'{limit,value}')::numeric;
  END IF;
  IF capacity IS NULL OR capacity<>trunc(capacity) OR capacity NOT BETWEEN 1 AND 2147483647 THEN RAISE EXCEPTION 'Included learner capacity outside persisted range'; END IF;
  IF TG_OP='UPDATE' AND OLD.seat_count IS NOT NULL AND capacity<OLD.seat_count THEN
    -- App usage is in another DB. A reduction requires its coordinated resource
    -- owner; silently retaining old seats or reducing occupied seats is invalid.
    RAISE EXCEPTION 'Learner capacity reduction requires coordinated resource ownership';
  END IF;
  NEW.seat_count:=capacity::integer;
  IF jsonb_typeof(NEW.metadata) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Subscription capacity metadata owner required'; END IF;
  NEW.metadata:=jsonb_set(NEW.metadata,'{subscription_included_learner_capacity}',jsonb_build_object('revisionId',revision,'quantity',capacity,'source','published_revision'));
  RETURN NEW;
END;
$function$

$mig_bind_subscription_included_learner_capacity$;
END
$rw_bind_subscription_included_learner_capacity$;
DO $rw_commit_subscription_catalog_transition$
BEGIN
  IF to_regprocedure('public.commit_subscription_catalog_transition(jsonb)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_commit_subscription_catalog_transition$
CREATE OR REPLACE FUNCTION public.commit_subscription_catalog_transition(p_command jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE op uuid; product uuid; prior public.subscription_operations%ROWTYPE;
  expected jsonb; actual jsonb; replacement jsonb; receipt jsonb; ids uuid[];
BEGIN
  IF jsonb_typeof(p_command) IS DISTINCT FROM 'object'
    OR (SELECT count(*) FROM jsonb_object_keys(p_command))<>10
    OR NOT p_command ?& ARRAY['schemaVersion','operationId','productId','actorId','approvalReference','effectiveAt',
      'expectedPlans','replacements','retainedSubscriptions','preservation']
    OR p_command->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR p_command->>'preservation' IS DISTINCT FROM 'retain_original_purchases_and_history'
    OR jsonb_typeof(p_command->'approvalReference') IS DISTINCT FROM 'string'
    OR btrim(p_command->>'approvalReference')='' THEN RAISE EXCEPTION 'Explicit transition identity and preservation required'; END IF;
  op:=(p_command->>'operationId')::uuid; product:=(p_command->>'productId')::uuid;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_transition:'||op::text,0));
  SELECT * INTO prior FROM public.subscription_operations WHERE operation_id=op AND kind='catalog_transition';
  IF FOUND THEN
    IF prior.command IS DISTINCT FROM p_command THEN RAISE EXCEPTION 'Catalog transition replay conflicts'; END IF;
    RETURN prior.receipt;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_product:'||product::text,0));
  IF jsonb_typeof(p_command->'effectiveAt') IS DISTINCT FROM 'number'
    OR (p_command->>'effectiveAt')::numeric<>trunc((p_command->>'effectiveAt')::numeric)
    OR (p_command->>'effectiveAt')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (p_command->>'effectiveAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR jsonb_typeof(p_command->'expectedPlans') IS DISTINCT FROM 'array'
    OR jsonb_typeof(p_command->'replacements') IS DISTINCT FROM 'array'
    OR jsonb_array_length(p_command->'replacements')=0
    OR jsonb_typeof(p_command->'retainedSubscriptions') IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'Explicit effective cohort required'; END IF;
  IF EXISTS(SELECT 1 FROM jsonb_array_elements(p_command->'expectedPlans') x
      WHERE jsonb_typeof(x) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(x))<>3
        OR NOT x ?& ARRAY['id','code','active'] OR jsonb_typeof(x->'active') IS DISTINCT FROM 'boolean')
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'expectedPlans'))<>(SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(p_command->'expectedPlans') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'retainedSubscriptions'))<>(SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(p_command->'retainedSubscriptions') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'replacements'))<>(SELECT count(DISTINCT x->>'legacyPlanId') FROM jsonb_array_elements(p_command->'replacements') x)
    THEN RAISE EXCEPTION 'Duplicate or malformed transition cohort'; END IF;
  SELECT array_agg((x->>'id')::uuid) INTO ids FROM jsonb_array_elements(p_command->'expectedPlans') x;
  -- Lock source/target/Hybrid and all purchase rows in deterministic order. No
  -- purchase table UPDATE occurs anywhere in this operation.
  PERFORM id FROM public.plans WHERE id=ANY(ids) ORDER BY id FOR UPDATE;
  SELECT jsonb_agg(jsonb_build_object('id',id,'code',plan_code,'active',is_active) ORDER BY id)
    INTO actual FROM public.plans WHERE product_id=product AND id=ANY(ids);
  SELECT jsonb_agg(x ORDER BY x->>'id') INTO expected FROM jsonb_array_elements(p_command->'expectedPlans') x;
  IF actual IS DISTINCT FROM expected THEN RAISE EXCEPTION 'Fresh exact plan baseline required'; END IF;
  PERFORM id FROM public.subscriptions WHERE product_id=product AND plan_id=ANY(ids) ORDER BY id FOR UPDATE;
  SELECT coalesce(jsonb_agg(jsonb_build_object('id',id,'planId',plan_id,'purchasedTerms',jsonb_build_object(
      'planCode',plan_code,'planType',plan_type,'amount',plan_amount,'billingCycle',billing_cycle,'features',features,
      'startsAt',subscription_start_date,'endsAt',subscription_end_date,'revisionId',plan_revision_id,
      'lifecycleState',public.subscription_lifecycle_state_from_columns(to_jsonb(subscriptions), lifecycle_policy),'lifecyclePolicy',lifecycle_policy,'metadata',metadata)) ORDER BY id),'[]'::jsonb)
    INTO actual FROM public.subscriptions WHERE product_id=product AND plan_id=ANY(ids);
  SELECT coalesce(jsonb_agg(x ORDER BY x->>'id'),'[]'::jsonb) INTO expected FROM jsonb_array_elements(p_command->'retainedSubscriptions') x;
  IF actual IS DISTINCT FROM expected THEN RAISE EXCEPTION 'Purchase cohort changed; immutable terms must be preserved'; END IF;
  FOR replacement IN SELECT value FROM jsonb_array_elements(p_command->'replacements') LOOP
    IF jsonb_typeof(replacement) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(replacement))<>3
      OR NOT replacement ?& ARRAY['legacyPlanId','planId','revisionId']
      OR replacement->'legacyPlanId'=replacement->'planId'
      OR NOT (replacement->>'legacyPlanId')::uuid=ANY(ids) OR NOT (replacement->>'planId')::uuid=ANY(ids)
      OR EXISTS(SELECT 1 FROM jsonb_array_elements(p_command->'replacements') x WHERE x->'legacyPlanId'=replacement->'planId')
      OR NOT EXISTS(SELECT 1 FROM public.plans WHERE id=(replacement->>'legacyPlanId')::uuid AND product_id=product AND is_active)
      OR NOT EXISTS(SELECT 1 FROM public.plans WHERE id=(replacement->>'planId')::uuid AND product_id=product AND is_active)
      OR NOT EXISTS(SELECT 1 FROM public.subscription_plan_publications p JOIN public.plans t ON t.id=p.plan_id
        WHERE p.plan_id=(replacement->>'planId')::uuid AND p.revision_id=(replacement->>'revisionId')::uuid AND t.product_id=product)
      THEN RAISE EXCEPTION 'Exact published replacement required'; END IF;
  END LOOP;
  UPDATE public.plans SET is_active=false WHERE id IN (SELECT (x->>'legacyPlanId')::uuid FROM jsonb_array_elements(p_command->'replacements') x);
  receipt:=jsonb_build_object('operationId',op,'command',p_command,
    'retiredPlanIds',(SELECT jsonb_agg(x->'legacyPlanId' ORDER BY ordinal) FROM jsonb_array_elements(p_command->'replacements') WITH ORDINALITY r(x,ordinal)),
    'preservedSubscriptionIds',(SELECT coalesce(jsonb_agg(x->'id' ORDER BY ordinal),'[]'::jsonb) FROM jsonb_array_elements(p_command->'retainedSubscriptions') WITH ORDINALITY r(x,ordinal)));
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt)
    VALUES(op,'catalog_transition',op,product,(p_command->>'actorId')::uuid,p_command,receipt);
  RETURN receipt;
END;
$function$

$mig_commit_subscription_catalog_transition$;
END
$rw_commit_subscription_catalog_transition$;
DO $rw_commit_subscription_lifecycle$
BEGIN
  IF to_regprocedure('public.commit_subscription_lifecycle(jsonb,jsonb)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_commit_subscription_lifecycle$
CREATE OR REPLACE FUNCTION public.commit_subscription_lifecycle(p_identity jsonb, p_decision jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  v_op uuid; v_actor uuid; v_state jsonb; v_next jsonb; v_request jsonb; v_policy jsonb;
  v_row public.subscriptions%ROWTYPE; v_old jsonb;
  v_tx public.transactions%ROWTYPE; v_quote jsonb; v_settlement jsonb; v_transaction uuid;
  v_target jsonb; v_scheduled jsonb; v_currency jsonb; v_minor integer; v_amount numeric;
  v_receipt jsonb; v_at timestamptz; v_operation text; v_current_publication jsonb;
  v_expected_downgraded_at jsonb; v_effective_downgrade numeric; v_starts_paid_period boolean:=false; v_target_draft jsonb;
BEGIN
  IF jsonb_typeof(p_identity) IS DISTINCT FROM 'object' OR jsonb_typeof(p_decision) IS DISTINCT FROM 'object'
    OR NOT p_identity ?& ARRAY['operationId','state','request','policy','actorId','subject','quote','settlement','approval','revisionChanges']
    OR ((SELECT count(*) FROM jsonb_object_keys(p_identity)) <> 10
      AND NOT ((SELECT count(*) FROM jsonb_object_keys(p_identity))=11 AND p_identity ? 'capture'))
    OR NOT p_decision ?& ARRAY['expectedVersion','expectedRevisionId','next','access','retryAt','audit']
    OR (SELECT count(*) FROM jsonb_object_keys(p_decision)) <> 6
    OR jsonb_typeof(p_decision->'audit') IS DISTINCT FROM 'object'
    OR jsonb_typeof(p_decision->'retryAt') IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'Invalid lifecycle identity'; END IF;
  v_op := (p_identity->>'operationId')::uuid; v_actor := (p_identity->>'actorId')::uuid;
  v_state := p_identity->'state'; v_request := p_identity->'request'; v_policy := p_identity->'policy'; v_next := p_decision->'next';
  v_operation := v_request->>'operation';
  IF v_op IS NULL OR v_actor IS NULL THEN RAISE EXCEPTION 'Lifecycle identity required'; END IF;
  -- Operation lock precedes the subscription lock; exact replay is read before current-state CAS.
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_lifecycle_operation:' || v_op::text,0));
  SELECT command INTO v_old FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND operation_id = v_op;
  IF FOUND THEN
    IF v_old->>'kind' <> 'transition' OR v_old->'identity' IS DISTINCT FROM p_identity THEN RAISE EXCEPTION 'Lifecycle replay conflicts'; END IF;
    RETURN v_old->'receipt';
  END IF;
  SELECT * INTO v_row FROM public.subscriptions WHERE id = (v_state->>'id')::uuid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Existing lifecycle subscription required'; END IF;
  PERFORM public.assert_subscription_lifecycle_binding(v_row);
  SELECT canonical_plan INTO v_current_publication FROM public.subscription_plan_publication_events WHERE revision_id=v_row.plan_revision_id AND plan_id=v_row.plan_id;
  SELECT e.canonical_plan,d.snapshot INTO v_target,v_target_draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.plan_id=(v_next->>'planId')::uuid AND e.revision_id=(v_next->>'revisionId')::uuid;
  IF jsonb_typeof(p_identity->'revisionChanges') IS DISTINCT FROM 'array'
    OR EXISTS(SELECT value FROM jsonb_array_elements(p_identity->'revisionChanges')
      EXCEPT SELECT value FROM jsonb_array_elements(coalesce(v_current_publication#>'{configuration,subscription_revision_changes}','[]'::jsonb)
        ||coalesce(v_target#>'{configuration,subscription_revision_changes}','[]'::jsonb)))
    OR EXISTS(SELECT value FROM jsonb_array_elements(coalesce(v_current_publication#>'{configuration,subscription_revision_changes}','[]'::jsonb))
      EXCEPT SELECT value FROM jsonb_array_elements(p_identity->'revisionChanges')) THEN RAISE EXCEPTION 'Exact owner-published revision directions required'; END IF;
  v_starts_paid_period:=coalesce(v_operation='upgrade' AND v_policy->>'billing'='not_applicable'
    AND EXISTS(SELECT 1 FROM public.subscription_plan_drafts WHERE id=v_row.plan_revision_id AND snapshot->>'purchaseMode'='free')
    AND v_target_draft->>'purchaseMode'='self_service'
    AND jsonb_typeof(v_target#>'{configuration,subscription_lifecycle}')='object'
    AND v_target#>>'{configuration,subscription_lifecycle,productId}'=v_state->>'productId'
    AND v_target#>>'{configuration,subscription_lifecycle,billing}' IS DISTINCT FROM 'not_applicable',false);
  IF v_operation IN ('upgrade','downgrade') AND NOT EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_identity->'revisionChanges') change
      WHERE change->'fromRevisionId'=v_state->'revisionId' AND change->>'operation'=v_operation
        AND change->'toRevisionId'=CASE WHEN v_operation='upgrade' THEN p_identity#>'{quote,revisionId}' ELSE v_request->'targetRevisionId' END
  ) THEN RAISE EXCEPTION 'Owner-published transition direction required'; END IF;
  IF public.subscription_lifecycle_state_from_columns(to_jsonb(v_row), v_row.lifecycle_policy) IS DISTINCT FROM v_state OR v_row.lifecycle_policy IS DISTINCT FROM v_policy
    OR v_request->'subject' IS DISTINCT FROM v_state->'subject' OR p_identity->'subject' IS DISTINCT FROM v_state->'subject'
    OR v_request->'subscriptionId' IS DISTINCT FROM v_state->'id'
    OR v_request->'expectedVersion' IS DISTINCT FROM v_state->'version' OR v_request->'expectedRevisionId' IS DISTINCT FROM v_state->'revisionId'
    OR p_decision->'expectedVersion' IS DISTINCT FROM v_state->'version' OR p_decision->'expectedRevisionId' IS DISTINCT FROM v_state->'revisionId'
    OR v_next->'id' IS DISTINCT FROM v_state->'id' OR v_next->'subject' IS DISTINCT FROM v_state->'subject'
    OR v_next->'productId' IS DISTINCT FROM v_state->'productId'
    OR (v_next->>'version')::numeric IS DISTINCT FROM (v_state->>'version')::numeric + 1
    OR p_decision#>>'{audit,actorId}' IS DISTINCT FROM v_actor::text
    OR p_decision#>'{audit,policyId}' IS DISTINCT FROM v_policy->'id'
    OR p_decision#>'{audit,policyVersion}' IS DISTINCT FROM v_policy->'version'
    OR p_decision#>>'{audit,operation}' IS DISTINCT FROM v_operation
    OR p_decision#>'{audit,reason}' IS DISTINCT FROM v_request->'reason'
    OR length(btrim(v_request->>'reason')) = 0
    OR (p_decision#>>'{audit,at}')::numeric > extract(epoch FROM clock_timestamp()) * 1000
    OR v_operation NOT IN ('upgrade','renew','downgrade','cancel','expire','payment_failed','suspend','reactivate') THEN
    RAISE EXCEPTION 'Lifecycle CAS, subject, policy or audit differs';
  END IF;
  -- Owner decision (WS6): suspend/reactivate approval branches are removed.
  IF p_identity->'approval' IS DISTINCT FROM 'null'::jsonb OR v_request ? 'approvalId'
    THEN RAISE EXCEPTION 'Lifecycle approval evidence is not applicable'; END IF;
  SELECT canonical_plan INTO v_target FROM public.subscription_plan_publication_events
    WHERE plan_id=(v_next->>'planId')::uuid AND revision_id=(v_next->>'revisionId')::uuid;
  IF v_target IS NULL OR v_target->>'productId' IS DISTINCT FROM v_state->>'productId'
    OR v_target->>'id' IS DISTINCT FROM v_next->>'planId'
    OR (NOT v_starts_paid_period AND v_target#>'{configuration,subscription_lifecycle}' IS DISTINCT FROM v_policy) THEN RAISE EXCEPTION 'Published target and exact policy required'; END IF;
  IF v_next->'scheduledChange' IS DISTINCT FROM 'null'::jsonb THEN
    SELECT canonical_plan INTO v_scheduled FROM public.subscription_plan_publication_events
      WHERE plan_id=(v_next#>>'{scheduledChange,planId}')::uuid AND revision_id=(v_next#>>'{scheduledChange,revisionId}')::uuid;
    IF v_scheduled IS NULL OR v_scheduled->>'productId' IS DISTINCT FROM v_state->>'productId' THEN RAISE EXCEPTION 'Published scheduled target required'; END IF;
  END IF;
  IF v_starts_paid_period THEN
    IF v_next ? 'validity' OR v_next->'renewalEnabled' IS DISTINCT FROM 'true'::jsonb
      OR ((v_target#>'{configuration,subscription_lifecycle}' ? 'readOnlyDurationMs')
        AND v_next->'downgradedAt' IS DISTINCT FROM 'null'::jsonb)
      OR ((NOT (v_target#>'{configuration,subscription_lifecycle}' ? 'readOnlyDurationMs')) AND v_next ? 'downgradedAt')
      THEN RAISE EXCEPTION 'First paid period state differs'; END IF;
  ELSIF v_policy ? 'readOnlyDurationMs' THEN
    IF jsonb_typeof(p_decision#>'{audit,at}') IS DISTINCT FROM 'number' THEN RAISE EXCEPTION 'Invalid lifecycle retention event time'; END IF;
    IF (p_decision#>>'{audit,at}')::numeric NOT BETWEEN 0 AND 9007199254740991
      OR (p_decision#>>'{audit,at}')::numeric <> trunc((p_decision#>>'{audit,at}')::numeric) THEN RAISE EXCEPTION 'Invalid lifecycle retention event time'; END IF;
    v_expected_downgraded_at := v_state->'downgradedAt';
    IF v_operation='downgrade' AND v_request->>'timing'='immediate' THEN
      v_effective_downgrade := (p_decision#>>'{audit,at}')::numeric;
    ELSIF v_operation='renew' AND v_state->'scheduledChange' <> 'null'::jsonb THEN
      v_effective_downgrade := (v_state#>>'{scheduledChange,effectiveAt}')::numeric;
    END IF;
    IF v_effective_downgrade IS NOT NULL THEN
      IF v_expected_downgraded_at='null'::jsonb THEN v_expected_downgraded_at := to_jsonb(v_effective_downgrade);
      ELSE v_expected_downgraded_at := to_jsonb(least((v_expected_downgraded_at#>>'{}')::numeric,v_effective_downgrade)); END IF;
    END IF;
    IF v_next->'downgradedAt' IS DISTINCT FROM v_expected_downgraded_at THEN RAISE EXCEPTION 'Lifecycle retention clock differs'; END IF;
  END IF;
  IF p_identity ? 'capture' AND v_operation NOT IN ('upgrade','renew') THEN RAISE EXCEPTION 'Capture evidence applies only to paid lifecycle settlement'; END IF;
  IF v_operation IN ('upgrade','renew') THEN
    v_quote := p_identity->'quote'; v_settlement := p_identity->'settlement';
    -- JSON null/missing numerics produce SQL NULL in comparisons. Validate the exact
    -- payment envelopes before any binding/expiry comparison so malformed evidence
    -- cannot make a rejection predicate unknown and pass through PL/pgSQL IF.
    IF jsonb_typeof(v_quote) IS DISTINCT FROM 'object' OR jsonb_typeof(v_settlement) IS DISTINCT FROM 'object' THEN
      RAISE EXCEPTION 'Invalid lifecycle payment evidence';
    END IF;
    IF (SELECT count(*) FROM jsonb_object_keys(v_quote)) <> 13
      OR NOT v_quote ?& ARRAY['id','subscriptionId','subject','stateVersion','operation','planId','revisionId','productId','currency','amountMinor','periodStartsAt','periodEndsAt','validUntil']
      OR (SELECT count(*) FROM jsonb_object_keys(v_settlement)) <> 12
      OR NOT v_settlement ?& ARRAY['id','quoteId','subscriptionId','subject','stateVersion','revisionId','amountMinor','currency','operation','kind','recordedAt','validUntil']
      OR EXISTS (SELECT 1 FROM jsonb_each(v_quote) item WHERE item.key IN ('id','subscriptionId','operation','planId','revisionId','productId','currency') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
      OR EXISTS (SELECT 1 FROM jsonb_each(v_settlement) item WHERE item.key IN ('id','quoteId','subscriptionId','revisionId','currency','operation','kind') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
      OR EXISTS (SELECT 1 FROM jsonb_each(v_quote) item WHERE item.key IN ('stateVersion','amountMinor','periodStartsAt','periodEndsAt','validUntil')
        AND CASE WHEN jsonb_typeof(item.value)='number' THEN
          (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric <> trunc((item.value#>>'{}')::numeric) ELSE true END)
      OR EXISTS (SELECT 1 FROM jsonb_each(v_settlement) item WHERE item.key IN ('stateVersion','amountMinor','recordedAt','validUntil')
        AND NOT (item.key='validUntil' AND item.value='null'::jsonb)
        AND CASE WHEN jsonb_typeof(item.value)='number' THEN
          (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric <> trunc((item.value#>>'{}')::numeric) ELSE true END) THEN
      RAISE EXCEPTION 'Invalid lifecycle payment evidence';
    END IF;
    IF v_settlement->>'kind' IS DISTINCT FROM 'verified_payment' THEN RAISE EXCEPTION 'Approved invoice owner is unavailable'; END IF;
    IF p_identity ? 'capture' AND NOT EXISTS(
      SELECT 1 FROM public.subscription_operations c
      JOIN public.subscription_operations q ON q.kind='subscription_commerce_quotes' AND (q.command->>'id')::uuid=(c.command->>'quote_id')::uuid AND q.command->>'provider_order_id'=c.command->>'provider_order_id'
      JOIN public.subscription_operations s ON s.kind='subscription_commerce_settlements' AND (s.command->>'quote_id')::uuid=(q.command->>'id')::uuid AND s.command->>'provider_payment_id'=c.command->>'provider_payment_id'
      WHERE c.kind='subscription_commerce_captures' AND (s.command->>'id')::uuid=(v_settlement->>'id')::uuid AND (q.command->>'id')::uuid=(v_quote->>'id')::uuid
        AND q.command->'quote'->'actorId'=p_identity->'actorId'
        AND public.subscription_commerce_has_timely_capture(v_quote,c.command->>'provider_payment_id',(s.command->>'id')::uuid)
        AND p_identity->'capture'=jsonb_build_object('eventId',c.command->>'event_id','actorId',q.command->'quote'->'actorId','quoteId',(q.command->>'id')::uuid,'settlementId',(s.command->>'id')::uuid,
          'productId',q.command->'quote'->'productId','subscriptionId',q.command->'quote'->'subscriptionId','subject',q.command->'quote'->'subject','stateVersion',q.command->'quote'->'stateVersion',
          'revisionId',q.command->'quote'->'revisionId','amountMinor',(c.command->>'amount_minor')::bigint,'currency',c.command->>'currency','providerPaymentId',c.command->>'provider_payment_id',
          'providerOrderId',c.command->>'provider_order_id','capturedAt',(c.command->>'captured_at_ms')::bigint,'paymentCreatedAt',(c.command->>'payment_created_at_ms')::bigint,'quoteCreatedAt',q.command->'quote'->'createdAt')
    ) THEN RAISE EXCEPTION 'Lifecycle capture witness differs from immutable payment owner'; END IF;
    IF v_settlement->'quoteId' IS DISTINCT FROM v_quote->'id' OR v_request->'quoteId' IS DISTINCT FROM v_quote->'id'
      OR v_request->'settlementId' IS DISTINCT FROM v_settlement->'id'
      OR v_quote->'subscriptionId' IS DISTINCT FROM v_state->'id' OR v_settlement->'subscriptionId' IS DISTINCT FROM v_state->'id'
      OR v_quote->'subject' IS DISTINCT FROM v_state->'subject' OR v_settlement->'subject' IS DISTINCT FROM v_state->'subject'
      OR v_quote->'stateVersion' IS DISTINCT FROM v_state->'version' OR v_settlement->'stateVersion' IS DISTINCT FROM v_state->'version'
      OR v_quote->'productId' IS DISTINCT FROM v_state->'productId' OR v_quote->'revisionId' IS DISTINCT FROM v_next->'revisionId'
      OR v_quote->'planId' IS DISTINCT FROM v_next->'planId' OR v_settlement->'revisionId' IS DISTINCT FROM v_next->'revisionId'
      OR v_quote->>'operation' IS DISTINCT FROM v_operation OR v_settlement->>'operation' IS DISTINCT FROM v_operation
      OR v_quote->'currency' IS DISTINCT FROM v_settlement->'currency' OR v_quote->'amountMinor' IS DISTINCT FROM v_settlement->'amountMinor'
      OR v_quote->'periodStartsAt' IS DISTINCT FROM v_next->'periodStartsAt' OR v_quote->'periodEndsAt' IS DISTINCT FROM v_next->'periodEndsAt'
      OR ((v_quote->>'validUntil')::numeric <= extract(epoch FROM clock_timestamp()) * 1000
        AND (NOT (p_identity ? 'capture') OR NOT public.subscription_commerce_has_timely_capture(v_quote,NULL,(v_settlement->>'id')::uuid)))
      OR (v_settlement->>'recordedAt')::numeric > (p_decision#>>'{audit,at}')::numeric
      OR (v_settlement->'validUntil' <> 'null'::jsonb AND (v_settlement->>'validUntil')::numeric <= extract(epoch FROM clock_timestamp()) * 1000) THEN RAISE EXCEPTION 'Settlement lifecycle binding differs'; END IF;
    SELECT value INTO v_currency FROM jsonb_array_elements(v_target#>'{configuration,subscription_authoring,currencies}') WHERE value->>'code'=v_quote->>'currency';
    IF v_currency IS NULL THEN RAISE EXCEPTION 'Explicit published currency required'; END IF;
    v_minor := (v_currency->>'minorUnit')::integer;
    -- The decision engine exposes safe-integer minor amounts; higher precision cannot represent
    -- any nonzero numeric(10,2) owner amount in that public contract.
    IF v_minor IS NULL OR v_minor < 0 OR v_minor > length('9007199254740991') THEN RAISE EXCEPTION 'Currency precision exceeds exact execution bounds'; END IF;
    v_transaction := (v_settlement->>'id')::uuid;
    SELECT * INTO v_tx FROM public.transactions WHERE id=v_transaction FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Completed transaction owner required'; END IF;
    v_amount := v_tx.amount * power(10::numeric,v_minor);
    IF v_tx.status <> 'completed' OR v_tx.subscription_id IS DISTINCT FROM v_row.id OR v_tx.product_id IS DISTINCT FROM v_row.product_id
      OR v_tx.user_id IS DISTINCT FROM v_row.user_id OR v_tx.organization_id IS DISTINCT FROM v_row.organization_id
      OR v_tx.transaction_type IS DISTINCT FROM (CASE WHEN v_operation='upgrade' THEN 'upgrade' ELSE 'subscription' END)
      OR v_tx.currency IS DISTINCT FROM v_quote->>'currency' OR v_amount <> trunc(v_amount)
      OR v_amount IS DISTINCT FROM (v_quote->>'amountMinor')::numeric
      OR (v_state#>>'{subject,kind}'='organization' AND v_tx.organization_id IS DISTINCT FROM (v_state#>>'{subject,id}')::uuid)
      OR (v_state#>>'{subject,kind}'='user' AND v_tx.user_id IS DISTINCT FROM (v_state#>>'{subject,id}')::uuid)
      OR floor(extract(epoch FROM v_tx.updated_at)*1000) IS DISTINCT FROM (v_settlement->>'recordedAt')::numeric
      OR v_tx.metadata->'subscription_lifecycle' IS DISTINCT FROM jsonb_build_object('productId',v_state->'productId','quote',v_quote,'settlement',v_settlement,'currencyMinorUnit',v_minor) THEN
      RAISE EXCEPTION 'Completed transaction evidence differs';
    END IF;
    -- Unique transaction_id additionally serializes competing subscription/operation claims.
    IF EXISTS (SELECT 1 FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND (command->>'transaction_id')::uuid=v_transaction) THEN RAISE EXCEPTION 'Settlement already consumed'; END IF;
  ELSIF p_identity->'quote' IS DISTINCT FROM 'null'::jsonb OR p_identity->'settlement' IS DISTINCT FROM 'null'::jsonb THEN
    RAISE EXCEPTION 'Settlement is not applicable to lifecycle operation';
  END IF;
  -- The trusted worker's existing decision engine owns business transitions. SQL verifies owner
  -- evidence and an exact CAS; it does not add alternate business rules or silently recover errors.
  v_at := clock_timestamp();
  v_receipt := jsonb_build_object('operationId',v_op,'decision',p_decision,'committedAt',v_at);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(v_op,'subscription_lifecycle_operations',v_row.product_id,v_actor,
      jsonb_build_object('operation_id',v_op,'subscription_id',v_row.id,'actor_id',v_actor,'transaction_id',v_transaction,'kind','transition','identity',p_identity,'receipt',v_receipt,'committed_at',v_at),
      v_receipt,'subscription_lifecycle_operations',v_op::text,v_at);
  UPDATE public.subscriptions SET lifecycle_version=(v_next->>'version')::integer,trial_ends_at=CASE WHEN v_next->>'trialEndsAt' IS NULL THEN NULL ELSE to_timestamp((v_next->>'trialEndsAt')::numeric/1000) END,payment_failed_at=CASE WHEN v_next->>'paymentFailedAt' IS NULL THEN NULL ELSE to_timestamp((v_next->>'paymentFailedAt')::numeric/1000) END,scheduled_change=v_next->'scheduledChange',downgraded_at=CASE WHEN v_next->>'downgradedAt' IS NULL THEN NULL ELSE to_timestamp((v_next->>'downgradedAt')::numeric/1000) END,validity=v_next->>'validity',
    lifecycle_policy=CASE WHEN v_starts_paid_period THEN v_target#>'{configuration,subscription_lifecycle}' ELSE v_row.lifecycle_policy END,
    plan_code=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target->>'code' ELSE v_row.plan_code END,
    plan_type=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target_draft->>'name' ELSE v_row.plan_type END,
    features=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target_draft->'features' ELSE v_row.features END,
    plan_amount=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.amount ELSE v_row.plan_amount END,
    billing_cycle=CASE WHEN v_operation IN ('upgrade','renew') THEN
      (SELECT CASE value->>'intervalUnit' WHEN 'month' THEN 'monthly' WHEN 'year' THEN 'yearly' END
        FROM public.subscription_operations cq, LATERAL jsonb_array_elements(v_target_draft->'prices') value
        WHERE cq.kind='subscription_commerce_quotes' AND (cq.command->>'id')::uuid=(v_quote->>'id')::uuid AND value->'id'=cq.command->'quote'->'priceId') ELSE v_row.billing_cycle END,
    razorpay_order_id=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.razorpay_order_id ELSE v_row.razorpay_order_id END,
    razorpay_payment_id=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.razorpay_payment_id ELSE v_row.razorpay_payment_id END,
    plan_id=(v_next->>'planId')::uuid,
    metadata=CASE WHEN v_operation IN ('renew','upgrade')
      AND (v_starts_paid_period OR (v_quote->>'periodEndsAt')::numeric>(v_row.metadata#>>'{subscription_execution,subscriptionEndsAt}')::numeric)
      THEN jsonb_set(v_row.metadata,'{subscription_execution,subscriptionEndsAt}',v_quote->'periodEndsAt') ELSE v_row.metadata END,
    plan_revision_id=(v_next->>'revisionId')::uuid, status=v_next->>'status',auto_renew=(v_next->>'renewalEnabled')::boolean,
    paused_at=CASE WHEN v_operation='suspend' THEN to_timestamp((p_decision#>>'{audit,at}')::numeric/1000) WHEN v_operation='reactivate' THEN NULL ELSE v_row.paused_at END,
    cancellation_reason=CASE WHEN v_operation='cancel' THEN v_request->>'reason' ELSE v_row.cancellation_reason END,
    cancelled_by=CASE WHEN v_operation='cancel' THEN v_actor::text ELSE v_row.cancelled_by END,
    subscription_start_date=to_timestamp((v_next->>'periodStartsAt')::numeric/1000),
    subscription_end_date=to_timestamp((v_next->>'periodEndsAt')::numeric/1000),
    cancelled_at=CASE WHEN v_next->'cancelledAt'='null'::jsonb THEN NULL ELSE to_timestamp((v_next->>'cancelledAt')::numeric/1000) END
    WHERE id=v_row.id AND lifecycle_version=(v_state->>'version')::integer AND plan_revision_id=(v_state->>'revisionId')::uuid;
  IF NOT FOUND THEN RAISE EXCEPTION 'Lifecycle compare-and-set failed'; END IF;
  RETURN v_receipt;
END;
$function$

$mig_commit_subscription_lifecycle$;
END
$rw_commit_subscription_lifecycle$;
DO $rw_freeze_subscription_commerce_refund$
BEGIN
  IF to_regprocedure('public.freeze_subscription_commerce_refund(jsonb)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_freeze_subscription_commerce_refund$
CREATE OR REPLACE FUNCTION public.freeze_subscription_commerce_refund(p_identity jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE s jsonb; r public.subscriptions%ROWTYPE; q jsonb; policy jsonb;
  op uuid:=(p_identity->>'operationId')::uuid; at_ms numeric; start_ms numeric; end_ms numeric; usage_minor numeric; refunded numeric; amount numeric;
  at_time timestamptz; valuation jsonb; usage jsonb;
BEGIN
  IF p_identity#>>'{request,kind}' IS DISTINCT FROM 'refund' THEN RAISE EXCEPTION 'Explicit refund identity required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op) THEN RAISE EXCEPTION 'Refund already reserved; reconcile existing provider operation'; END IF;
  SELECT * INTO r FROM public.subscriptions WHERE id=(p_identity#>>'{request,subscriptionId}')::uuid FOR UPDATE;
  SELECT command INTO s FROM public.subscription_operations WHERE kind='subscription_commerce_settlements' AND (command->>'id')::uuid=(p_identity#>>'{request,settlementId}')::uuid FOR UPDATE;
  IF r.id IS NULL OR s IS NULL OR (s->>'subscription_id')::uuid<>r.id OR s->>'purpose'='retake'
    OR s->>'product_id' IS DISTINCT FROM p_identity->>'productId' OR s->'subject' IS DISTINCT FROM p_identity->'subject'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(r), r.lifecycle_policy)->'subject' IS DISTINCT FROM s->'subject' THEN RAISE EXCEPTION 'Refund purchase owner differs'; END IF;
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refund_freezes' AND (command->>'subscription_id')::uuid=r.id) THEN RAISE EXCEPTION 'Purchase usage already frozen; reconcile refund'; END IF;
  SELECT cq.command->'quote',e.canonical_plan#>'{configuration,subscription_commerce_usage}' INTO q,policy
    FROM public.subscription_operations cq JOIN public.subscription_plan_publication_events e ON e.revision_id=(cq.command->'quote'->>'revisionId')::uuid WHERE cq.kind='subscription_commerce_quotes' AND (cq.command->>'id')::uuid=(s->>'quote_id')::uuid;
  at_ms:=floor(extract(epoch FROM clock_timestamp())*1000); at_time:=to_timestamp(at_ms/1000);
  IF policy=jsonb_build_object('schemaVersion',1,'basis','time_proportional_service') THEN
    start_ms:=(q->>'periodStartsAt')::numeric; end_ms:=(q->>'periodEndsAt')::numeric;
    IF s->>'purpose'='upgrade' THEN start_ms:=greatest(start_ms,extract(epoch FROM (s->>'settled_at')::timestamptz)*1000); END IF;
    IF start_ms IS NULL OR end_ms IS NULL OR start_ms>=end_ms OR at_time<(s->>'settled_at')::timestamptz THEN RAISE EXCEPTION 'Actual paid coverage required'; END IF;
    usage_minor:=floor((s->>'amount_minor')::numeric*greatest(0,least(end_ms-start_ms,at_ms-start_ms))/(end_ms-start_ms));
  ELSE RAISE EXCEPTION 'Explicit retained monetary usage basis required'; END IF;
  IF usage_minor NOT BETWEEN 0 AND 9007199254740991 THEN RAISE EXCEPTION 'Usage valuation outside exact currency range'; END IF;
  valuation:=jsonb_build_object('id',gen_random_uuid(),'settlement_id',(s->>'id')::uuid,'subscription_id',r.id,'product_id',(s->>'product_id')::uuid,'subject',s->'subject','currency',s->>'currency','amount_minor',usage_minor,'complete',true,'through_at',at_time,'source_evidence',jsonb_build_object('policy',policy,'quoteId',(s->>'quote_id')::uuid,'settlementId',(s->>'id')::uuid,'coverageStartsAt',start_ms,'coverageEndsAt',end_ms,'operationId',op));
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(NULL,'subscription_commerce_usage_valuations',(s->>'product_id')::uuid,(p_identity->>'actorId')::uuid,valuation,valuation,'subscription_commerce_usage_valuations',valuation->>'id',at_time);
  usage:=valuation-'id'-'source_evidence';
  SELECT coalesce(sum((command->>'amount_minor')::numeric),0) INTO refunded FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND (command->>'settlement_id')::uuid=(s->>'id')::uuid AND command->>'status'='processed';
  amount:=greatest(0,least((s->>'amount_minor')::numeric-refunded,(s->>'amount_minor')::numeric-usage_minor-refunded));
  -- The original owner validates live CAS, scope, refund window, uncertain prior
  -- refunds and exact frozen evidence. Failure rolls back this entire transaction.
  PERFORM public.reserve_subscription_commerce_operation(p_identity,jsonb_build_object('settlementId',(s->>'id')::uuid,'amountMinor',amount,'usage',usage,'requestedAt',at_ms));
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(op,'subscription_commerce_refund_freezes',(s->>'product_id')::uuid,(p_identity->>'actorId')::uuid,
      jsonb_build_object('operation_id',op,'settlement_id',(s->>'id')::uuid,'subscription_id',r.id,'product_id',(s->>'product_id')::uuid,'subject',s->'subject','through_at',at_time,'policy',policy,'valuation_id',(valuation->>'id')::uuid),
      jsonb_build_object('operation_id',op,'settlement_id',(s->>'id')::uuid,'subscription_id',r.id,'product_id',(s->>'product_id')::uuid,'subject',s->'subject','through_at',at_time,'policy',policy,'valuation_id',(valuation->>'id')::uuid),
      'subscription_commerce_refund_freezes',op::text,at_time);
  RETURN jsonb_build_object('amountMinor',amount,'usage',usage,'requestedAt',at_ms);
END;
$function$

$mig_freeze_subscription_commerce_refund$;
END
$rw_freeze_subscription_commerce_refund$;
DO $rw_guard_free_subscription_lifecycle_policy$
BEGIN
  IF to_regprocedure('public.guard_free_subscription_lifecycle_policy()') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_guard_free_subscription_lifecycle_policy$
CREATE OR REPLACE FUNCTION public.guard_free_subscription_lifecycle_policy()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public'
AS $function$
BEGIN
  IF TG_TABLE_NAME='subscription_plan_publication_events' THEN
    IF EXISTS(SELECT 1 FROM public.subscription_plan_drafts d WHERE d.id=NEW.revision_id AND d.plan_id=NEW.plan_id
      AND d.snapshot->>'purchaseMode'='free') THEN
      PERFORM public.assert_free_subscription_lifecycle_policy(NEW.canonical_plan#>'{configuration,subscription_lifecycle}',
        (NEW.canonical_plan->>'productId')::uuid);
    END IF;
  ELSIF NEW.lifecycle_policy->>'billing'='not_applicable' THEN
    PERFORM public.assert_free_subscription_lifecycle_policy(NEW.lifecycle_policy,NEW.product_id);
    IF NEW.auto_renew IS DISTINCT FROM false OR public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)->'paymentFailedAt' IS DISTINCT FROM 'null'::jsonb
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)->'scheduledChange' IS DISTINCT FROM 'null'::jsonb
      OR NOT EXISTS(SELECT 1 FROM public.subscription_plan_drafts d WHERE d.id=NEW.plan_revision_id AND d.plan_id=NEW.plan_id
        AND d.snapshot->>'purchaseMode'='free' AND d.snapshot->'prices'='[]'::jsonb) THEN
      RAISE EXCEPTION 'Billing operations are inapplicable to a free offer';
    END IF;
    IF TG_OP='UPDATE' AND OLD.lifecycle_policy->>'billing'='not_applicable'
      AND (NEW.subscription_start_date IS DISTINCT FROM OLD.subscription_start_date
        OR NEW.subscription_end_date IS DISTINCT FROM OLD.subscription_end_date
        OR NEW.plan_revision_id IS DISTINCT FROM OLD.plan_revision_id) THEN
      RAISE EXCEPTION 'Free offer requires an explicit commercial transition owner';
    END IF;
  END IF;
  RETURN NEW;
END;
$function$

$mig_guard_free_subscription_lifecycle_policy$;
END
$rw_guard_free_subscription_lifecycle_policy$;
DO $rw_guard_subscription_lifecycle_binding$
BEGIN
  IF to_regprocedure('public.guard_subscription_lifecycle_binding()') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_guard_subscription_lifecycle_binding$
CREATE OR REPLACE FUNCTION public.guard_subscription_lifecycle_binding()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
BEGIN
  IF TG_OP = 'TRUNCATE' THEN
    IF EXISTS (SELECT 1 FROM public.subscriptions WHERE lifecycle_version IS NOT NULL) THEN RAISE EXCEPTION 'Bound subscriptions cannot be truncated'; END IF;
    RETURN NULL;
  END IF;
  IF TG_OP = 'DELETE' THEN
    IF OLD.lifecycle_version IS NOT NULL THEN RAISE EXCEPTION 'Bound subscription cannot be deleted'; END IF;
    RETURN OLD;
  END IF;
  IF NEW.lifecycle_version IS NULL THEN
    IF TG_OP = 'UPDATE' AND OLD.lifecycle_version IS NOT NULL THEN RAISE EXCEPTION 'Lifecycle binding cannot be removed'; END IF;
    RETURN NEW;
  END IF;
  PERFORM public.assert_subscription_lifecycle_binding(NEW);
  IF TG_OP = 'INSERT' THEN RAISE EXCEPTION 'Lifecycle initialization requires an existing subscription'; END IF;
  IF OLD.lifecycle_version IS NULL THEN
    IF NOT EXISTS (SELECT 1 FROM public.subscription_operations o WHERE o.kind='subscription_lifecycle_operations' AND (o.command->>'subscription_id')::uuid = NEW.id AND o.command->>'kind' = 'initialize'
      AND o.command->'receipt'->'state' = public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy) AND o.command->'receipt'->'policy' = NEW.lifecycle_policy
      AND (o.command->'receipt'->>'activatedAt')::timestamptz = NEW.lifecycle_activated_at) THEN
      RAISE EXCEPTION 'Explicit initialization evidence required';
    END IF;
  ELSE
    IF NEW.lifecycle_activated_at IS DISTINCT FROM OLD.lifecycle_activated_at THEN RAISE EXCEPTION 'Lifecycle activation is immutable'; END IF;
    IF NEW.user_id IS DISTINCT FROM OLD.user_id OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
      OR NEW.is_organization_subscription IS DISTINCT FROM OLD.is_organization_subscription OR NEW.product_id IS DISTINCT FROM OLD.product_id THEN RAISE EXCEPTION 'Lifecycle subscriber identity is immutable'; END IF;
    IF NEW.metadata->'subscription_execution' IS DISTINCT FROM OLD.metadata->'subscription_execution' THEN
      -- A paid renewal/upgrade may extend, never shorten or reassign, purchased coverage.
      -- The immutable operation is inserted by the settlement-verifying commit in this transaction.
      IF NOT EXISTS (SELECT 1 FROM public.subscription_operations o
        WHERE o.kind='subscription_lifecycle_operations' AND (o.command->>'subscription_id')::uuid=NEW.id AND o.command->>'kind'='transition' AND o.command->>'transaction_id' IS NOT NULL
          AND o.command->'identity'->'state'=public.subscription_lifecycle_state_from_columns(to_jsonb(OLD), OLD.lifecycle_policy) AND o.command->'receipt'#>'{decision,next}'=public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)
          AND o.command->'receipt'#>>'{decision,audit,operation}' IN ('renew','upgrade')
          AND o.command->'identity'#>'{quote,periodEndsAt}'=NEW.metadata#>'{subscription_execution,subscriptionEndsAt}'
          AND ((NEW.metadata#>>'{subscription_execution,subscriptionEndsAt}')::numeric>(OLD.metadata#>>'{subscription_execution,subscriptionEndsAt}')::numeric
            OR (OLD.lifecycle_policy->>'billing'='not_applicable' AND o.command->'receipt'#>>'{decision,audit,operation}'='upgrade'
              AND OLD.metadata#>'{subscription_execution,subscriptionEndsAt}'='null'::jsonb))
          AND NEW.metadata->'subscription_execution'=jsonb_set(OLD.metadata->'subscription_execution','{subscriptionEndsAt}',o.command->'identity'#>'{quote,periodEndsAt}')) THEN
        RAISE EXCEPTION 'Paid contract amendment evidence required';
      END IF;
    END IF;
    IF public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy) IS DISTINCT FROM public.subscription_lifecycle_state_from_columns(to_jsonb(OLD), OLD.lifecycle_policy) OR NEW.lifecycle_policy IS DISTINCT FROM OLD.lifecycle_policy THEN
      IF NOT EXISTS (SELECT 1 FROM public.subscription_operations o WHERE o.kind='subscription_lifecycle_operations' AND (o.command->>'subscription_id')::uuid = NEW.id AND o.command->>'kind' = 'transition'
        AND o.command->'identity'->'state' = public.subscription_lifecycle_state_from_columns(to_jsonb(OLD), OLD.lifecycle_policy) AND o.command->'identity'->'policy' = OLD.lifecycle_policy
        AND o.command->'receipt'#>'{decision,next}' = public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)
        AND o.command->'receipt'#>'{decision,audit,policyId}' = OLD.lifecycle_policy->'id'
        AND (NEW.lifecycle_policy = OLD.lifecycle_policy OR (OLD.lifecycle_policy->>'billing'='not_applicable'
          AND o.command->'receipt'#>>'{decision,audit,operation}'='upgrade' AND o.command->>'transaction_id' IS NOT NULL
          AND NEW.lifecycle_policy->>'billing' IS DISTINCT FROM 'not_applicable'
          AND EXISTS(SELECT 1 FROM public.subscription_plan_publication_events e
            WHERE e.revision_id=NEW.plan_revision_id AND e.plan_id=NEW.plan_id
              AND e.canonical_plan#>'{configuration,subscription_lifecycle}'=NEW.lifecycle_policy)))) THEN
        RAISE EXCEPTION 'Atomic lifecycle transition evidence required';
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$function$

$mig_guard_subscription_lifecycle_binding$;
END
$rw_guard_subscription_lifecycle_binding$;
DO $rw_initialize_subscription_lifecycle$
BEGIN
  IF to_regprocedure('public.initialize_subscription_lifecycle(uuid,jsonb,jsonb,uuid,timestamptz)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_initialize_subscription_lifecycle$
CREATE OR REPLACE FUNCTION public.initialize_subscription_lifecycle(p_operation_id uuid, p_state jsonb, p_policy jsonb, p_actor_id uuid, p_activated_at timestamp with time zone)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE v_row public.subscriptions%ROWTYPE; v_old jsonb;
  v_identity jsonb; v_receipt jsonb; v_at timestamptz := clock_timestamp();
BEGIN
  IF p_operation_id IS NULL OR p_actor_id IS NULL OR p_activated_at IS NULL OR jsonb_typeof(p_state) IS DISTINCT FROM 'object' OR jsonb_typeof(p_policy) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Explicit lifecycle initialization inputs required'; END IF;
  IF p_state->'version' IS DISTINCT FROM '1'::jsonb THEN RAISE EXCEPTION 'Initialization version must be one'; END IF;
  v_identity := jsonb_build_object('operationId',p_operation_id,'state',p_state,'policy',p_policy,'actorId',p_actor_id,'activatedAt',p_activated_at);
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_lifecycle_operation:' || p_operation_id::text,0));
  SELECT command INTO v_old FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND operation_id = p_operation_id;
  IF FOUND THEN
    IF v_old->>'kind' <> 'initialize' OR v_old->'identity' IS DISTINCT FROM v_identity THEN RAISE EXCEPTION 'Lifecycle initialization replay conflicts'; END IF;
    RETURN v_old->'receipt';
  END IF;
  SELECT * INTO v_row FROM public.subscriptions WHERE id = (p_state->>'id')::uuid FOR UPDATE;
  IF NOT FOUND OR v_row.lifecycle_version IS NOT NULL THEN RAISE EXCEPTION 'Exact existing unbound subscription required'; END IF;
  v_row.lifecycle_policy := p_policy;
  v_row.lifecycle_version := (p_state->>'version')::integer;
  v_row.trial_ends_at := CASE WHEN p_state->>'trialEndsAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'trialEndsAt')::numeric/1000) END;
  v_row.payment_failed_at := CASE WHEN p_state->>'paymentFailedAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'paymentFailedAt')::numeric/1000) END;
  v_row.scheduled_change := p_state->'scheduledChange';
  v_row.downgraded_at := CASE WHEN p_state->>'downgradedAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'downgradedAt')::numeric/1000) END;
  v_row.validity := p_state->>'validity';
  v_row.lifecycle_activated_at := p_activated_at; v_row.plan_revision_id := (p_state->>'revisionId')::uuid;
  PERFORM public.assert_subscription_lifecycle_binding(v_row);
  v_receipt := jsonb_build_object('operationId',p_operation_id,'state',p_state,'policy',p_policy,'activatedAt',p_activated_at);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(p_operation_id,'subscription_lifecycle_operations',NULL,p_actor_id,
      jsonb_build_object('operation_id',p_operation_id,'subscription_id',v_row.id,'actor_id',p_actor_id,'transaction_id',NULL,'kind','initialize','identity',v_identity,'receipt',v_receipt,'committed_at',v_at),
      v_receipt,'subscription_lifecycle_operations',p_operation_id::text,v_at);
  UPDATE public.subscriptions SET lifecycle_version=(p_state->>'version')::integer,trial_ends_at=CASE WHEN p_state->>'trialEndsAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'trialEndsAt')::numeric/1000) END,payment_failed_at=CASE WHEN p_state->>'paymentFailedAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'paymentFailedAt')::numeric/1000) END,scheduled_change=p_state->'scheduledChange',downgraded_at=CASE WHEN p_state->>'downgradedAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'downgradedAt')::numeric/1000) END,validity=p_state->>'validity',lifecycle_policy=p_policy,lifecycle_activated_at=p_activated_at,plan_revision_id=v_row.plan_revision_id WHERE id=v_row.id;
  RETURN v_receipt;
END;
$function$

$mig_initialize_subscription_lifecycle$;
END
$rw_initialize_subscription_lifecycle$;
DO $rw_issue_subscription_commerce_quote$
BEGIN
  IF to_regprocedure('public.issue_subscription_commerce_quote(jsonb,jsonb)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_issue_subscription_commerce_quote$
CREATE OR REPLACE FUNCTION public.issue_subscription_commerce_quote(p_identity jsonb, p_quote jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE op uuid:=(p_identity->>'operationId')::uuid; old jsonb;
  publication jsonb; draft jsonb; policy jsonb; selected jsonb; receipt jsonb; current_state jsonb; period_end numeric; source_publication jsonb; starts_paid_period boolean:=false; promo_adjustment numeric:=0; expected_amount numeric;
BEGIN
  IF jsonb_typeof(p_quote) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Complete commerce quote required'; END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(p_quote))<>20 OR NOT p_quote ?& ARRAY[
    'id','actorId','subscriptionId','productId','subject','audience','stateVersion','expectedRevisionId','planId','revisionId',
    'purpose','referenceId','priceId','amountMinor','currency','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil']
    OR EXISTS(SELECT 1 FROM jsonb_each(p_quote) item WHERE item.key IN ('id','actorId','subscriptionId','productId','audience','expectedRevisionId','planId','revisionId','purpose','currency') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
    OR EXISTS(SELECT 1 FROM jsonb_each(p_quote) item WHERE item.key IN ('stateVersion','amountMinor','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil')
      AND CASE WHEN jsonb_typeof(item.value)='number' THEN (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric<>trunc((item.value#>>'{}')::numeric) ELSE true END)
    OR p_quote->>'purpose' NOT IN ('purchase','renew','upgrade','retake') OR p_quote->>'currency'!~'^[A-Z]{3}$'
    OR (p_quote->>'amountMinor')::numeric<1 OR (p_quote->>'minorUnit')::numeric>length('9007199254740991')
    OR (p_quote->>'periodStartsAt')::numeric>=(p_quote->>'periodEndsAt')::numeric THEN RAISE EXCEPTION 'Malformed commerce quote'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  SELECT command INTO old FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op;
  IF FOUND THEN
    IF old->'identity' IS DISTINCT FROM p_identity OR old->'evidence' IS DISTINCT FROM p_quote THEN RAISE EXCEPTION 'Commerce quote replay conflicts'; END IF;
    RETURN CASE WHEN old->'receipt' IS NULL OR old->'receipt'='null'::jsonb THEN NULL ELSE old->'receipt' END;
  END IF;
  PERFORM public.assert_subscription_commerce_scope(p_identity,p_quote);
  IF p_quote->>'purpose'='purchase' THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_purchase:'||(p_quote->'subject')::text||':'||(p_quote->>'productId'),0));
    IF EXISTS(SELECT 1 FROM public.subscriptions r WHERE r.product_id=(p_quote->>'productId')::uuid
      AND r.status IN ('active','pending','grace_period','paused')
      AND CASE WHEN p_quote#>>'{subject,kind}'='organization'
        THEN r.organization_id=(p_quote#>>'{subject,id}')::uuid AND r.is_organization_subscription IS TRUE
        ELSE r.user_id=(p_quote#>>'{subject,id}')::uuid AND r.is_organization_subscription IS NOT TRUE END)
      THEN RAISE EXCEPTION 'Existing subscription requires explicit lifecycle transition'; END IF;
  END IF;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.revision_id=(p_quote->>'revisionId')::uuid AND e.plan_id=(p_quote->>'planId')::uuid;
  policy:=publication#>'{configuration,subscription_commerce}';
  IF publication IS NULL OR publication->'productId' IS DISTINCT FROM p_quote->'productId' OR draft->>'purchaseMode'<>'self_service'
    OR jsonb_typeof(publication#>'{configuration,subscription_lifecycle}') IS DISTINCT FROM 'object'
    OR publication#>'{configuration,subscription_lifecycle,productId}' IS DISTINCT FROM p_quote->'productId'
    OR publication#>>'{configuration,subscription_lifecycle,billing}'='not_applicable'
    OR (publication->'audiences' ? (p_quote->>'audience')) IS DISTINCT FROM true OR policy->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR p_quote->>'id' IS DISTINCT FROM op::text OR p_identity#>>'{request,kind}'<>'quote'
    OR p_identity#>'{request,revisionId}' IS DISTINCT FROM p_quote->'revisionId'
    OR p_identity#>'{request,purpose}' IS DISTINCT FROM p_quote->'purpose'
    OR (p_quote->>'amountMinor')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (p_quote->>'amountMinor')::numeric<>trunc((p_quote->>'amountMinor')::numeric)
    OR (p_quote->>'createdAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR (p_quote->>'validUntil')::numeric<>(p_quote->>'createdAt')::numeric+(policy->>'quoteValidityMs')::numeric THEN
    RAISE EXCEPTION 'Commerce quote publication or policy differs';
  END IF;
  IF p_quote->>'purpose'<>'purchase' THEN
    SELECT public.subscription_lifecycle_state_from_columns(to_jsonb(s), s.lifecycle_policy) INTO current_state FROM public.subscriptions s WHERE s.id=(p_quote->>'subscriptionId')::uuid;
    SELECT e.canonical_plan INTO source_publication FROM public.subscription_plan_publication_events e
      WHERE e.revision_id=(current_state->>'revisionId')::uuid AND e.plan_id=(current_state->>'planId')::uuid;
    starts_paid_period:=coalesce(p_quote->>'purpose'='upgrade'
      AND source_publication#>>'{configuration,subscription_lifecycle,billing}'='not_applicable'
      AND EXISTS(SELECT 1 FROM public.subscription_plan_drafts d WHERE d.id=(current_state->>'revisionId')::uuid AND d.snapshot->>'purchaseMode'='free')
      AND jsonb_typeof(publication#>'{configuration,subscription_lifecycle}')='object'
      AND publication#>>'{configuration,subscription_lifecycle,productId}'=p_quote->>'productId'
      AND publication#>>'{configuration,subscription_lifecycle,billing}' IS DISTINCT FROM 'not_applicable',false);
    IF NOT starts_paid_period AND NOT EXISTS(SELECT 1 FROM public.subscriptions WHERE id=(p_quote->>'subscriptionId')::uuid
      AND lifecycle_policy=publication#>'{configuration,subscription_lifecycle}') THEN RAISE EXCEPTION 'Target lifecycle policy differs'; END IF;
  END IF;
  IF p_quote->>'purpose'='retake' THEN
    IF p_quote->'amountMinor' IS DISTINCT FROM policy#>'{retake,amountMinor}' OR p_quote->'currency' IS DISTINCT FROM policy#>'{retake,currency}'
      OR p_quote->'minorUnit' IS DISTINCT FROM policy#>'{retake,minorUnit}' OR policy#>'{retake,everyRetake}' IS DISTINCT FROM 'true'::jsonb
      OR p_quote->'priceId' IS DISTINCT FROM 'null'::jsonb OR p_quote->'referenceId' IS DISTINCT FROM p_identity#>'{request,referenceId}'
      OR current_state->>'status' IS DISTINCT FROM 'active' OR current_state->'planId' IS DISTINCT FROM p_quote->'planId'
      OR current_state->'revisionId' IS DISTINCT FROM p_quote->'revisionId'
      OR current_state->'periodStartsAt' IS DISTINCT FROM p_quote->'periodStartsAt' OR current_state->'periodEndsAt' IS DISTINCT FROM p_quote->'periodEndsAt'
      OR (p_quote->>'createdAt')::numeric>=(current_state->>'periodEndsAt')::numeric
      OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(draft->'prices') x WHERE (x->>'amountMinor')::numeric>0 AND x->'audiences' ? (p_quote->>'audience')) THEN RAISE EXCEPTION 'Retake policy differs'; END IF;
  ELSE
    SELECT value INTO selected FROM jsonb_array_elements(draft->'prices') WHERE value->'id'=p_quote->'priceId';
    -- The service-only identity records the BFF-authorized accepted-price delta.
    -- Derive the final amount from the immutable published price; never trust a quote amount alone.
    IF (p_identity->'request') ? 'priceAdjustmentMinor' THEN
      IF p_quote->>'purpose' NOT IN ('purchase','upgrade')
        OR jsonb_typeof(p_identity#>'{request,priceAdjustmentMinor}') IS DISTINCT FROM 'number' THEN
        RAISE EXCEPTION 'Invalid commerce promo adjustment';
      END IF;
      promo_adjustment:=(p_identity#>>'{request,priceAdjustmentMinor}')::numeric;
      IF promo_adjustment<>trunc(promo_adjustment) OR promo_adjustment NOT BETWEEN -9007199254740991 AND 1000000 THEN
        RAISE EXCEPTION 'Invalid commerce promo adjustment';
      END IF;
    END IF;
    expected_amount:=(selected->>'amountMinor')::numeric+promo_adjustment;
    IF expected_amount NOT BETWEEN 1 AND 9007199254740991 THEN RAISE EXCEPTION 'Invalid adjusted commerce price'; END IF;
    IF selected IS NULL OR selected->>'quantityBasis'<>'subscription' OR NOT (selected->'audiences' ? (p_quote->>'audience'))
      OR selected->'currency' IS DISTINCT FROM p_quote->'currency' OR selected->'minorUnit' IS DISTINCT FROM p_quote->'minorUnit'
      OR expected_amount IS DISTINCT FROM (p_quote->>'amountMinor')::numeric OR p_quote->'referenceId' IS DISTINCT FROM 'null'::jsonb
      OR p_quote->'priceId' IS DISTINCT FROM p_identity#>'{request,priceId}' THEN RAISE EXCEPTION 'Published price differs'; END IF;
    IF p_quote->>'purpose'='upgrade' THEN
      IF current_state->>'status' IS DISTINCT FROM 'active' OR current_state->'scheduledChange' IS DISTINCT FROM 'null'::jsonb
        OR current_state->'revisionId'=p_quote->'revisionId'
        OR (current_state->'periodEndsAt'<>'null'::jsonb AND (p_quote->>'createdAt')::numeric>=(current_state->>'periodEndsAt')::numeric)
        OR NOT EXISTS(SELECT 1 FROM public.subscription_plan_publication_events e,
          LATERAL jsonb_array_elements(e.canonical_plan#>'{configuration,subscription_revision_changes}') c
          WHERE e.revision_id IN ((current_state->>'revisionId')::uuid,(p_quote->>'revisionId')::uuid)
            AND e.canonical_plan->'productId'=p_quote->'productId' AND c->'fromRevisionId'=current_state->'revisionId'
            AND c->'toRevisionId'=p_quote->'revisionId' AND c->>'operation'='upgrade') THEN RAISE EXCEPTION 'Approved upgrade required'; END IF;
    END IF;
    IF p_quote->>'purpose'='upgrade' AND NOT starts_paid_period THEN
      IF current_state->'periodStartsAt' IS DISTINCT FROM p_quote->'periodStartsAt'
        OR current_state->'periodEndsAt' IS DISTINCT FROM p_quote->'periodEndsAt' THEN RAISE EXCEPTION 'Paid upgrade period differs'; END IF;
    ELSE
      period_end:=extract(epoch FROM ((to_timestamp((p_quote->>'periodStartsAt')::numeric/1000) AT TIME ZONE 'UTC'
        + CASE selected->>'intervalUnit' WHEN 'month' THEN make_interval(months=>(selected->>'intervalCount')::integer)
          WHEN 'year' THEN make_interval(years=>(selected->>'intervalCount')::integer) END) AT TIME ZONE 'UTC'))*1000;
      IF period_end IS DISTINCT FROM (p_quote->>'periodEndsAt')::numeric THEN RAISE EXCEPTION 'Configured billing period differs'; END IF;
      IF p_quote->>'purpose'='purchase' THEN
        IF p_quote->'periodStartsAt' IS DISTINCT FROM p_quote->'createdAt' OR p_quote->'expectedRevisionId' IS DISTINCT FROM p_quote->'revisionId' THEN RAISE EXCEPTION 'Initial purchase anchor differs'; END IF;
      ELSIF starts_paid_period THEN
        IF p_quote->'periodStartsAt' IS DISTINCT FROM p_quote->'createdAt' THEN RAISE EXCEPTION 'First paid period anchor differs'; END IF;
      ELSE
        IF p_quote->'periodStartsAt' IS DISTINCT FROM (CASE WHEN current_state->'trialEndsAt'='null'::jsonb THEN current_state->'periodEndsAt' ELSE current_state->'trialEndsAt' END)
          OR (p_quote->>'createdAt')::numeric<(p_quote->>'periodStartsAt')::numeric
          OR p_quote->'revisionId' IS DISTINCT FROM (CASE WHEN current_state->'scheduledChange'='null'::jsonb THEN current_state->'revisionId' ELSE current_state#>'{scheduledChange,revisionId}' END) THEN RAISE EXCEPTION 'Renewal anchor or scheduled revision differs'; END IF;
      END IF;
    END IF;
  END IF;
  receipt:=jsonb_build_object('kind','quote','operationId',op,'quote',p_quote);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(p_identity->>'productId')::uuid,(p_identity->>'actorId')::uuid,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',p_quote,'receipt',receipt,'created_at',clock_timestamp()),
    receipt,'subscription_commerce_operations',op::text,clock_timestamp());
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(NULL,'subscription_commerce_quotes',(p_quote->>'productId')::uuid,(p_quote->>'actorId')::uuid,
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    'subscription_commerce_quotes',op::text,clock_timestamp());
  RETURN receipt;
END;
$function$

$mig_issue_subscription_commerce_quote$;
END
$rw_issue_subscription_commerce_quote$;
DO $rw_issue_subscription_commerce_retake_quote$
BEGIN
  IF to_regprocedure('public.issue_subscription_commerce_retake_quote(jsonb,jsonb)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_issue_subscription_commerce_retake_quote$
CREATE OR REPLACE FUNCTION public.issue_subscription_commerce_retake_quote(p_identity jsonb, p_quote jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE op uuid:=(p_identity->>'operationId')::uuid; old jsonb;
  subscription public.subscriptions%ROWTYPE; publication jsonb; draft jsonb; policy jsonb; result jsonb;
BEGIN
  IF jsonb_typeof(p_quote) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(p_quote))<>20
    OR NOT p_quote ?& ARRAY['id','actorId','subscriptionId','productId','subject','audience','stateVersion','expectedRevisionId','planId','revisionId','purpose','referenceId','priceId','amountMinor','currency','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil']
    OR p_quote->>'purpose' IS DISTINCT FROM 'retake' OR p_identity#>>'{request,kind}' IS DISTINCT FROM 'quote'
    OR p_identity#>>'{request,purpose}' IS DISTINCT FROM 'retake' OR p_quote->>'id' IS DISTINCT FROM op::text
    OR p_identity#>'{request,revisionId}' IS DISTINCT FROM p_quote->'revisionId'
    OR p_identity#>'{request,referenceId}' IS DISTINCT FROM p_quote->'referenceId'
    OR jsonb_typeof(p_quote->'referenceId') IS DISTINCT FROM 'string' OR (p_quote->>'referenceId')::uuid IS NULL
    OR p_quote->'priceId' IS DISTINCT FROM 'null'::jsonb
    OR EXISTS(SELECT 1 FROM jsonb_each(p_quote) v WHERE v.key IN ('stateVersion','amountMinor','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil')
      AND CASE WHEN jsonb_typeof(v.value)='number' THEN (v.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (v.value#>>'{}')::numeric<>trunc((v.value#>>'{}')::numeric) ELSE true END)
    THEN RAISE EXCEPTION 'Exact retake quote required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  SELECT command INTO old FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op;
  IF FOUND THEN
    IF old->'identity' IS DISTINCT FROM p_identity OR old->'evidence' IS DISTINCT FROM p_quote THEN RAISE EXCEPTION 'Retake quote replay differs'; END IF;
    RETURN CASE WHEN old->'receipt' IS NULL OR old->'receipt'='null'::jsonb THEN NULL ELSE old->'receipt' END;
  END IF;
  PERFORM public.assert_subscription_commerce_scope(p_identity,p_quote);
  SELECT * INTO subscription FROM public.subscriptions WHERE id=(p_quote->>'subscriptionId')::uuid FOR UPDATE;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.revision_id=(p_quote->>'revisionId')::uuid AND e.plan_id=(p_quote->>'planId')::uuid;
  policy:=publication#>'{configuration,subscription_commerce}';
  IF publication IS NULL OR publication->'productId' IS DISTINCT FROM p_quote->'productId'
    OR (publication->'audiences' ? (p_quote->>'audience')) IS DISTINCT FROM true
    OR draft->>'purchaseMode' NOT IN ('self_service','contact_sales') OR draft->>'purchaseMode' IS NULL
    OR subscription.lifecycle_policy IS DISTINCT FROM publication#>'{configuration,subscription_lifecycle}'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->>'status' IS DISTINCT FROM 'active'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->'planId' IS DISTINCT FROM p_quote->'planId'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->'revisionId' IS DISTINCT FROM p_quote->'revisionId'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->'periodStartsAt' IS DISTINCT FROM p_quote->'periodStartsAt'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->'periodEndsAt' IS DISTINCT FROM p_quote->'periodEndsAt'
    OR (p_quote->>'createdAt')::numeric>=(public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->>'periodEndsAt')::numeric
    OR (p_quote->>'createdAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR (p_quote->>'validUntil')::numeric IS DISTINCT FROM (p_quote->>'createdAt')::numeric+(policy->>'quoteValidityMs')::numeric
    OR policy->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR policy#>'{retake,everyRetake}' IS DISTINCT FROM 'true'::jsonb
    OR p_quote->'amountMinor' IS DISTINCT FROM policy#>'{retake,amountMinor}'
    OR (p_quote->>'amountMinor')::numeric<1 OR p_quote->'currency' IS DISTINCT FROM policy#>'{retake,currency}'
    OR p_quote->>'currency'!~'^[A-Z]{3}$' OR p_quote->'minorUnit' IS DISTINCT FROM policy#>'{retake,minorUnit}'
    OR (draft->>'purchaseMode'='contact_sales' AND (subscription.plan_amount IS NULL OR subscription.plan_amount<=0))
    OR (draft->>'purchaseMode'='self_service' AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(draft->'prices') p
      WHERE (p->>'amountMinor')::numeric>0 AND p->'audiences' ? (p_quote->>'audience')))
    THEN RAISE EXCEPTION 'Retained paid retake terms differ'; END IF;
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refund_freezes' AND (command->>'subscription_id')::uuid=subscription.id) THEN RAISE EXCEPTION 'Refund-frozen subscription cannot buy a retake'; END IF;
  result:=jsonb_build_object('kind','quote','operationId',op,'quote',p_quote);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(p_identity->>'productId')::uuid,(p_identity->>'actorId')::uuid,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',p_quote,'receipt',result,'created_at',clock_timestamp()),
    result,'subscription_commerce_operations',op::text,clock_timestamp());
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(NULL,'subscription_commerce_quotes',(p_quote->>'productId')::uuid,(p_quote->>'actorId')::uuid,
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    'subscription_commerce_quotes',op::text,clock_timestamp());
  RETURN result;
END;
$function$

$mig_issue_subscription_commerce_retake_quote$;
END
$rw_issue_subscription_commerce_retake_quote$;
DO $rw_reserve_subscription_commerce_operation$
BEGIN
  IF to_regprocedure('public.reserve_subscription_commerce_operation(jsonb,jsonb)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_reserve_subscription_commerce_operation$
CREATE OR REPLACE FUNCTION public.reserve_subscription_commerce_operation(p_identity jsonb, p_evidence jsonb)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE op uuid:=(p_identity->>'operationId')::uuid; q jsonb;
  s jsonb; u jsonb; r public.subscriptions%ROWTYPE; refunded numeric; paid numeric; amount numeric; window_ms numeric;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op) THEN RAISE EXCEPTION 'Operation already reserved; reconcile without repeating external mutation'; END IF;
  IF p_identity#>>'{request,kind}' IN ('order','settle') THEN
    SELECT command INTO q FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(p_evidence->>'quoteId')::uuid FOR UPDATE;
    IF NOT FOUND OR p_identity#>'{request,quoteId}' IS DISTINCT FROM to_jsonb((q->>'id')::uuid) THEN RAISE EXCEPTION 'Issued quote required'; END IF;
    PERFORM public.assert_subscription_commerce_scope(p_identity,q->'quote');
    IF p_identity#>>'{request,kind}'='order' THEN
      IF q->>'order_operation_id' IS NOT NULL THEN RAISE EXCEPTION 'Order already reserved'; END IF;
      UPDATE public.subscription_operations SET command=jsonb_set(command,'{order_operation_id}',to_jsonb(op)), committed_at=clock_timestamp() WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(q->>'id')::uuid;
    ELSIF q->>'provider_order_id' IS NULL OR EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_settlements' AND (command->>'quote_id')::uuid=(q->>'id')::uuid) THEN RAISE EXCEPTION 'Unsettled issued order required';
    END IF;
  ELSIF p_identity#>>'{request,kind}'='refund' THEN
    SELECT command INTO s FROM public.subscription_operations WHERE kind='subscription_commerce_settlements' AND (command->>'id')::uuid=(p_evidence->>'settlementId')::uuid FOR UPDATE;
    IF NOT FOUND OR s->>'purpose'='retake' OR s->>'subscription_id' IS DISTINCT FROM p_identity#>>'{request,subscriptionId}'
      OR s->'subject' IS DISTINCT FROM p_identity->'subject' OR s->>'product_id' IS DISTINCT FROM p_identity->>'productId' THEN RAISE EXCEPTION 'Refund settlement owner differs'; END IF;
    SELECT * INTO r FROM public.subscriptions WHERE id=(s->>'subscription_id')::uuid FOR UPDATE;
    IF NOT FOUND OR public.subscription_lifecycle_state_from_columns(to_jsonb(r), r.lifecycle_policy)->'version' IS DISTINCT FROM p_identity#>'{request,expectedVersion}'
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(r), r.lifecycle_policy)->'revisionId' IS DISTINCT FROM p_identity#>'{request,expectedRevisionId}'
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(r), r.lifecycle_policy)->'subject' IS DISTINCT FROM s->'subject' THEN RAISE EXCEPTION 'Refund subscription CAS differs'; END IF;
    IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND command#>>'{identity,request,kind}'='refund' AND command#>'{evidence,settlementId}'=p_evidence->'settlementId' AND command->'receipt'='null'::jsonb)
      OR EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND (command->>'settlement_id')::uuid=(s->>'id')::uuid AND command->>'status'<>'processed') THEN RAISE EXCEPTION 'Prior refund is uncertain'; END IF;
    SELECT command INTO u FROM public.subscription_operations WHERE kind='subscription_commerce_usage_valuations' AND (command->>'settlement_id')::uuid=(s->>'id')::uuid ORDER BY (command->>'through_at')::timestamptz DESC LIMIT 1;
    IF NOT FOUND OR u->'complete' IS DISTINCT FROM 'true'::jsonb OR u->>'currency'<>s->>'currency' OR u->'subject'<>s->'subject' OR u->>'product_id'<>s->>'product_id' OR u->>'subscription_id'<>s->>'subscription_id'
      OR u-'id'-'source_evidence' IS DISTINCT FROM p_evidence->'usage'
      OR extract(epoch FROM (u->>'through_at')::timestamptz)*1000 IS DISTINCT FROM (p_evidence->>'requestedAt')::numeric
      OR (p_evidence->>'requestedAt')::numeric>extract(epoch FROM clock_timestamp())*1000 THEN RAISE EXCEPTION 'Current complete attributable usage required'; END IF;
    SELECT (e.canonical_plan#>>'{configuration,subscription_commerce,refundWindowMs}')::numeric INTO window_ms
      FROM public.subscription_operations cq JOIN public.subscription_plan_publication_events e ON e.revision_id=(cq.command->'quote'->>'revisionId')::uuid WHERE cq.kind='subscription_commerce_quotes' AND (cq.command->>'id')::uuid=(s->>'quote_id')::uuid;
    IF (p_evidence->>'requestedAt')::numeric<extract(epoch FROM (s->>'settled_at')::timestamptz)*1000
      OR (p_evidence->>'requestedAt')::numeric-extract(epoch FROM (s->>'settled_at')::timestamptz)*1000>window_ms THEN RAISE EXCEPTION 'Outside refund window'; END IF;
    SELECT coalesce(sum((command->>'amount_minor')::numeric),0) INTO refunded FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND (command->>'settlement_id')::uuid=(s->>'id')::uuid AND command->>'status'='processed';
    paid:=(s->>'amount_minor')::numeric; amount:=greatest(0,least(paid-refunded,paid-(u->>'amount_minor')::numeric-refunded));
    IF amount<=0 OR amount IS DISTINCT FROM (p_evidence->>'amountMinor')::numeric THEN RAISE EXCEPTION 'Refund amount differs'; END IF;
  ELSE RAISE EXCEPTION 'Unsupported commerce reservation'; END IF;
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(p_identity->>'productId')::uuid,(p_identity->>'actorId')::uuid,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',p_evidence,'receipt',NULL,'created_at',clock_timestamp()),
    'null'::jsonb,'subscription_commerce_operations',op::text,clock_timestamp());
END;
$function$

$mig_reserve_subscription_commerce_operation$;
END
$rw_reserve_subscription_commerce_operation$;
DO $drop_state$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_validate_status_transition' AND tgrelid = 'public.subscriptions'::regclass)
     AND EXISTS (SELECT 1 FROM information_schema.columns
             WHERE table_schema = 'public' AND table_name = 'subscriptions' AND column_name = 'lifecycle_version') THEN
    DROP TRIGGER trg_validate_status_transition ON public.subscriptions;
    CREATE TRIGGER trg_validate_status_transition BEFORE UPDATE ON public.subscriptions FOR EACH ROW WHEN ((old.lifecycle_version IS NULL)) EXECUTE FUNCTION public.validate_subscription_status_transition();
  END IF;
  IF EXISTS (SELECT 1 FROM information_schema.columns
             WHERE table_schema = 'public' AND table_name = 'subscriptions' AND column_name = 'lifecycle_state') THEN
    ALTER TABLE public.subscriptions DROP COLUMN lifecycle_state;
  END IF;
END
$drop_state$;

-- ===== re-applied from 20261208173220_curriculum_builder_grant.sql =====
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

-- ===== re-applied from 20261208190506_retire_lifecycle_retry_at.sql =====
DO $mig_commit$
BEGIN
  IF to_regprocedure('public.commit_subscription_lifecycle(jsonb,jsonb)') IS NULL THEN RETURN; END IF;
  EXECUTE $migdef$
CREATE OR REPLACE FUNCTION public.commit_subscription_lifecycle(p_identity jsonb, p_decision jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  v_op uuid; v_actor uuid; v_state jsonb; v_next jsonb; v_request jsonb; v_policy jsonb;
  v_row public.subscriptions%ROWTYPE; v_old jsonb;
  v_tx public.transactions%ROWTYPE; v_quote jsonb; v_settlement jsonb; v_transaction uuid;
  v_target jsonb; v_scheduled jsonb; v_currency jsonb; v_minor integer; v_amount numeric;
  v_receipt jsonb; v_at timestamptz; v_operation text; v_current_publication jsonb;
  v_expected_downgraded_at jsonb; v_effective_downgrade numeric; v_starts_paid_period boolean:=false; v_target_draft jsonb;
BEGIN
  -- Manual payment follow-up (owner decision 2026-12-09): no retry schedule exists.
  -- Strip the retired retryAt field so pre-retirement callers/receipts remain compatible.
  p_decision := p_decision - 'retryAt';
  IF jsonb_typeof(p_identity) IS DISTINCT FROM 'object' OR jsonb_typeof(p_decision) IS DISTINCT FROM 'object'
    OR NOT p_identity ?& ARRAY['operationId','state','request','policy','actorId','subject','quote','settlement','approval','revisionChanges']
    OR ((SELECT count(*) FROM jsonb_object_keys(p_identity)) <> 10
      AND NOT ((SELECT count(*) FROM jsonb_object_keys(p_identity))=11 AND p_identity ? 'capture'))
    OR NOT p_decision ?& ARRAY['expectedVersion','expectedRevisionId','next','access','audit']
    OR (SELECT count(*) FROM jsonb_object_keys(p_decision)) <> 5
    OR jsonb_typeof(p_decision->'audit') IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Invalid lifecycle identity'; END IF;
  v_op := (p_identity->>'operationId')::uuid; v_actor := (p_identity->>'actorId')::uuid;
  v_state := p_identity->'state'; v_request := p_identity->'request'; v_policy := p_identity->'policy'; v_next := p_decision->'next';
  v_operation := v_request->>'operation';
  IF v_op IS NULL OR v_actor IS NULL THEN RAISE EXCEPTION 'Lifecycle identity required'; END IF;
  -- Operation lock precedes the subscription lock; exact replay is read before current-state CAS.
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_lifecycle_operation:' || v_op::text,0));
  SELECT command INTO v_old FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND operation_id = v_op;
  IF FOUND THEN
    IF v_old->>'kind' <> 'transition' OR v_old->'identity' IS DISTINCT FROM p_identity THEN RAISE EXCEPTION 'Lifecycle replay conflicts'; END IF;
    RETURN v_old->'receipt';
  END IF;
  SELECT * INTO v_row FROM public.subscriptions WHERE id = (v_state->>'id')::uuid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Existing lifecycle subscription required'; END IF;
  PERFORM public.assert_subscription_lifecycle_binding(v_row);
  SELECT canonical_plan INTO v_current_publication FROM public.subscription_plan_publication_events WHERE revision_id=v_row.plan_revision_id AND plan_id=v_row.plan_id;
  SELECT e.canonical_plan,d.snapshot INTO v_target,v_target_draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.plan_id=(v_next->>'planId')::uuid AND e.revision_id=(v_next->>'revisionId')::uuid;
  IF jsonb_typeof(p_identity->'revisionChanges') IS DISTINCT FROM 'array'
    OR EXISTS(SELECT value FROM jsonb_array_elements(p_identity->'revisionChanges')
      EXCEPT SELECT value FROM jsonb_array_elements(coalesce(v_current_publication#>'{configuration,subscription_revision_changes}','[]'::jsonb)
        ||coalesce(v_target#>'{configuration,subscription_revision_changes}','[]'::jsonb)))
    OR EXISTS(SELECT value FROM jsonb_array_elements(coalesce(v_current_publication#>'{configuration,subscription_revision_changes}','[]'::jsonb))
      EXCEPT SELECT value FROM jsonb_array_elements(p_identity->'revisionChanges')) THEN RAISE EXCEPTION 'Exact owner-published revision directions required'; END IF;
  v_starts_paid_period:=coalesce(v_operation='upgrade' AND v_policy->>'billing'='not_applicable'
    AND EXISTS(SELECT 1 FROM public.subscription_plan_drafts WHERE id=v_row.plan_revision_id AND snapshot->>'purchaseMode'='free')
    AND v_target_draft->>'purchaseMode'='self_service'
    AND jsonb_typeof(v_target#>'{configuration,subscription_lifecycle}')='object'
    AND v_target#>>'{configuration,subscription_lifecycle,productId}'=v_state->>'productId'
    AND v_target#>>'{configuration,subscription_lifecycle,billing}' IS DISTINCT FROM 'not_applicable',false);
  IF v_operation IN ('upgrade','downgrade') AND NOT EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_identity->'revisionChanges') change
      WHERE change->'fromRevisionId'=v_state->'revisionId' AND change->>'operation'=v_operation
        AND change->'toRevisionId'=CASE WHEN v_operation='upgrade' THEN p_identity#>'{quote,revisionId}' ELSE v_request->'targetRevisionId' END
  ) THEN RAISE EXCEPTION 'Owner-published transition direction required'; END IF;
  IF public.subscription_lifecycle_state_from_columns(to_jsonb(v_row), v_row.lifecycle_policy) IS DISTINCT FROM v_state OR v_row.lifecycle_policy IS DISTINCT FROM v_policy
    OR v_request->'subject' IS DISTINCT FROM v_state->'subject' OR p_identity->'subject' IS DISTINCT FROM v_state->'subject'
    OR v_request->'subscriptionId' IS DISTINCT FROM v_state->'id'
    OR v_request->'expectedVersion' IS DISTINCT FROM v_state->'version' OR v_request->'expectedRevisionId' IS DISTINCT FROM v_state->'revisionId'
    OR p_decision->'expectedVersion' IS DISTINCT FROM v_state->'version' OR p_decision->'expectedRevisionId' IS DISTINCT FROM v_state->'revisionId'
    OR v_next->'id' IS DISTINCT FROM v_state->'id' OR v_next->'subject' IS DISTINCT FROM v_state->'subject'
    OR v_next->'productId' IS DISTINCT FROM v_state->'productId'
    OR (v_next->>'version')::numeric IS DISTINCT FROM (v_state->>'version')::numeric + 1
    OR p_decision#>>'{audit,actorId}' IS DISTINCT FROM v_actor::text
    OR p_decision#>'{audit,policyId}' IS DISTINCT FROM v_policy->'id'
    OR p_decision#>'{audit,policyVersion}' IS DISTINCT FROM v_policy->'version'
    OR p_decision#>>'{audit,operation}' IS DISTINCT FROM v_operation
    OR p_decision#>'{audit,reason}' IS DISTINCT FROM v_request->'reason'
    OR length(btrim(v_request->>'reason')) = 0
    OR (p_decision#>>'{audit,at}')::numeric > extract(epoch FROM clock_timestamp()) * 1000
    OR v_operation NOT IN ('upgrade','renew','downgrade','cancel','expire','payment_failed','suspend','reactivate') THEN
    RAISE EXCEPTION 'Lifecycle CAS, subject, policy or audit differs';
  END IF;
  -- Owner decision (WS6): suspend/reactivate approval branches are removed.
  IF p_identity->'approval' IS DISTINCT FROM 'null'::jsonb OR v_request ? 'approvalId'
    THEN RAISE EXCEPTION 'Lifecycle approval evidence is not applicable'; END IF;
  SELECT canonical_plan INTO v_target FROM public.subscription_plan_publication_events
    WHERE plan_id=(v_next->>'planId')::uuid AND revision_id=(v_next->>'revisionId')::uuid;
  IF v_target IS NULL OR v_target->>'productId' IS DISTINCT FROM v_state->>'productId'
    OR v_target->>'id' IS DISTINCT FROM v_next->>'planId'
    OR (NOT v_starts_paid_period AND v_target#>'{configuration,subscription_lifecycle}' IS DISTINCT FROM v_policy) THEN RAISE EXCEPTION 'Published target and exact policy required'; END IF;
  IF v_next->'scheduledChange' IS DISTINCT FROM 'null'::jsonb THEN
    SELECT canonical_plan INTO v_scheduled FROM public.subscription_plan_publication_events
      WHERE plan_id=(v_next#>>'{scheduledChange,planId}')::uuid AND revision_id=(v_next#>>'{scheduledChange,revisionId}')::uuid;
    IF v_scheduled IS NULL OR v_scheduled->>'productId' IS DISTINCT FROM v_state->>'productId' THEN RAISE EXCEPTION 'Published scheduled target required'; END IF;
  END IF;
  IF v_starts_paid_period THEN
    IF v_next ? 'validity' OR v_next->'renewalEnabled' IS DISTINCT FROM 'true'::jsonb
      OR ((v_target#>'{configuration,subscription_lifecycle}' ? 'readOnlyDurationMs')
        AND v_next->'downgradedAt' IS DISTINCT FROM 'null'::jsonb)
      OR ((NOT (v_target#>'{configuration,subscription_lifecycle}' ? 'readOnlyDurationMs')) AND v_next ? 'downgradedAt')
      THEN RAISE EXCEPTION 'First paid period state differs'; END IF;
  ELSIF v_policy ? 'readOnlyDurationMs' THEN
    IF jsonb_typeof(p_decision#>'{audit,at}') IS DISTINCT FROM 'number' THEN RAISE EXCEPTION 'Invalid lifecycle retention event time'; END IF;
    IF (p_decision#>>'{audit,at}')::numeric NOT BETWEEN 0 AND 9007199254740991
      OR (p_decision#>>'{audit,at}')::numeric <> trunc((p_decision#>>'{audit,at}')::numeric) THEN RAISE EXCEPTION 'Invalid lifecycle retention event time'; END IF;
    v_expected_downgraded_at := v_state->'downgradedAt';
    IF v_operation='downgrade' AND v_request->>'timing'='immediate' THEN
      v_effective_downgrade := (p_decision#>>'{audit,at}')::numeric;
    ELSIF v_operation='renew' AND v_state->'scheduledChange' <> 'null'::jsonb THEN
      v_effective_downgrade := (v_state#>>'{scheduledChange,effectiveAt}')::numeric;
    END IF;
    IF v_effective_downgrade IS NOT NULL THEN
      IF v_expected_downgraded_at='null'::jsonb THEN v_expected_downgraded_at := to_jsonb(v_effective_downgrade);
      ELSE v_expected_downgraded_at := to_jsonb(least((v_expected_downgraded_at#>>'{}')::numeric,v_effective_downgrade)); END IF;
    END IF;
    IF v_next->'downgradedAt' IS DISTINCT FROM v_expected_downgraded_at THEN RAISE EXCEPTION 'Lifecycle retention clock differs'; END IF;
  END IF;
  IF p_identity ? 'capture' AND v_operation NOT IN ('upgrade','renew') THEN RAISE EXCEPTION 'Capture evidence applies only to paid lifecycle settlement'; END IF;
  IF v_operation IN ('upgrade','renew') THEN
    v_quote := p_identity->'quote'; v_settlement := p_identity->'settlement';
    -- JSON null/missing numerics produce SQL NULL in comparisons. Validate the exact
    -- payment envelopes before any binding/expiry comparison so malformed evidence
    -- cannot make a rejection predicate unknown and pass through PL/pgSQL IF.
    IF jsonb_typeof(v_quote) IS DISTINCT FROM 'object' OR jsonb_typeof(v_settlement) IS DISTINCT FROM 'object' THEN
      RAISE EXCEPTION 'Invalid lifecycle payment evidence';
    END IF;
    IF (SELECT count(*) FROM jsonb_object_keys(v_quote)) <> 13
      OR NOT v_quote ?& ARRAY['id','subscriptionId','subject','stateVersion','operation','planId','revisionId','productId','currency','amountMinor','periodStartsAt','periodEndsAt','validUntil']
      OR (SELECT count(*) FROM jsonb_object_keys(v_settlement)) <> 12
      OR NOT v_settlement ?& ARRAY['id','quoteId','subscriptionId','subject','stateVersion','revisionId','amountMinor','currency','operation','kind','recordedAt','validUntil']
      OR EXISTS (SELECT 1 FROM jsonb_each(v_quote) item WHERE item.key IN ('id','subscriptionId','operation','planId','revisionId','productId','currency') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
      OR EXISTS (SELECT 1 FROM jsonb_each(v_settlement) item WHERE item.key IN ('id','quoteId','subscriptionId','revisionId','currency','operation','kind') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
      OR EXISTS (SELECT 1 FROM jsonb_each(v_quote) item WHERE item.key IN ('stateVersion','amountMinor','periodStartsAt','periodEndsAt','validUntil')
        AND CASE WHEN jsonb_typeof(item.value)='number' THEN
          (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric <> trunc((item.value#>>'{}')::numeric) ELSE true END)
      OR EXISTS (SELECT 1 FROM jsonb_each(v_settlement) item WHERE item.key IN ('stateVersion','amountMinor','recordedAt','validUntil')
        AND NOT (item.key='validUntil' AND item.value='null'::jsonb)
        AND CASE WHEN jsonb_typeof(item.value)='number' THEN
          (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric <> trunc((item.value#>>'{}')::numeric) ELSE true END) THEN
      RAISE EXCEPTION 'Invalid lifecycle payment evidence';
    END IF;
    IF v_settlement->>'kind' IS DISTINCT FROM 'verified_payment' THEN RAISE EXCEPTION 'Approved invoice owner is unavailable'; END IF;
    IF p_identity ? 'capture' AND NOT EXISTS(
      SELECT 1 FROM public.subscription_operations c
      JOIN public.subscription_operations q ON q.kind='subscription_commerce_quotes' AND (q.command->>'id')::uuid=(c.command->>'quote_id')::uuid AND q.command->>'provider_order_id'=c.command->>'provider_order_id'
      JOIN public.subscription_operations s ON s.kind='subscription_commerce_settlements' AND (s.command->>'quote_id')::uuid=(q.command->>'id')::uuid AND s.command->>'provider_payment_id'=c.command->>'provider_payment_id'
      WHERE c.kind='subscription_commerce_captures' AND (s.command->>'id')::uuid=(v_settlement->>'id')::uuid AND (q.command->>'id')::uuid=(v_quote->>'id')::uuid
        AND q.command->'quote'->'actorId'=p_identity->'actorId'
        AND public.subscription_commerce_has_timely_capture(v_quote,c.command->>'provider_payment_id',(s.command->>'id')::uuid)
        AND p_identity->'capture'=jsonb_build_object('eventId',c.command->>'event_id','actorId',q.command->'quote'->'actorId','quoteId',(q.command->>'id')::uuid,'settlementId',(s.command->>'id')::uuid,
          'productId',q.command->'quote'->'productId','subscriptionId',q.command->'quote'->'subscriptionId','subject',q.command->'quote'->'subject','stateVersion',q.command->'quote'->'stateVersion',
          'revisionId',q.command->'quote'->'revisionId','amountMinor',(c.command->>'amount_minor')::bigint,'currency',c.command->>'currency','providerPaymentId',c.command->>'provider_payment_id',
          'providerOrderId',c.command->>'provider_order_id','capturedAt',(c.command->>'captured_at_ms')::bigint,'paymentCreatedAt',(c.command->>'payment_created_at_ms')::bigint,'quoteCreatedAt',q.command->'quote'->'createdAt')
    ) THEN RAISE EXCEPTION 'Lifecycle capture witness differs from immutable payment owner'; END IF;
    IF v_settlement->'quoteId' IS DISTINCT FROM v_quote->'id' OR v_request->'quoteId' IS DISTINCT FROM v_quote->'id'
      OR v_request->'settlementId' IS DISTINCT FROM v_settlement->'id'
      OR v_quote->'subscriptionId' IS DISTINCT FROM v_state->'id' OR v_settlement->'subscriptionId' IS DISTINCT FROM v_state->'id'
      OR v_quote->'subject' IS DISTINCT FROM v_state->'subject' OR v_settlement->'subject' IS DISTINCT FROM v_state->'subject'
      OR v_quote->'stateVersion' IS DISTINCT FROM v_state->'version' OR v_settlement->'stateVersion' IS DISTINCT FROM v_state->'version'
      OR v_quote->'productId' IS DISTINCT FROM v_state->'productId' OR v_quote->'revisionId' IS DISTINCT FROM v_next->'revisionId'
      OR v_quote->'planId' IS DISTINCT FROM v_next->'planId' OR v_settlement->'revisionId' IS DISTINCT FROM v_next->'revisionId'
      OR v_quote->>'operation' IS DISTINCT FROM v_operation OR v_settlement->>'operation' IS DISTINCT FROM v_operation
      OR v_quote->'currency' IS DISTINCT FROM v_settlement->'currency' OR v_quote->'amountMinor' IS DISTINCT FROM v_settlement->'amountMinor'
      OR v_quote->'periodStartsAt' IS DISTINCT FROM v_next->'periodStartsAt' OR v_quote->'periodEndsAt' IS DISTINCT FROM v_next->'periodEndsAt'
      OR ((v_quote->>'validUntil')::numeric <= extract(epoch FROM clock_timestamp()) * 1000
        AND (NOT (p_identity ? 'capture') OR NOT public.subscription_commerce_has_timely_capture(v_quote,NULL,(v_settlement->>'id')::uuid)))
      OR (v_settlement->>'recordedAt')::numeric > (p_decision#>>'{audit,at}')::numeric
      OR (v_settlement->'validUntil' <> 'null'::jsonb AND (v_settlement->>'validUntil')::numeric <= extract(epoch FROM clock_timestamp()) * 1000) THEN RAISE EXCEPTION 'Settlement lifecycle binding differs'; END IF;
    SELECT value INTO v_currency FROM jsonb_array_elements(v_target#>'{configuration,subscription_authoring,currencies}') WHERE value->>'code'=v_quote->>'currency';
    IF v_currency IS NULL THEN RAISE EXCEPTION 'Explicit published currency required'; END IF;
    v_minor := (v_currency->>'minorUnit')::integer;
    -- The decision engine exposes safe-integer minor amounts; higher precision cannot represent
    -- any nonzero numeric(10,2) owner amount in that public contract.
    IF v_minor IS NULL OR v_minor < 0 OR v_minor > length('9007199254740991') THEN RAISE EXCEPTION 'Currency precision exceeds exact execution bounds'; END IF;
    v_transaction := (v_settlement->>'id')::uuid;
    SELECT * INTO v_tx FROM public.transactions WHERE id=v_transaction FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Completed transaction owner required'; END IF;
    v_amount := v_tx.amount * power(10::numeric,v_minor);
    IF v_tx.status <> 'completed' OR v_tx.subscription_id IS DISTINCT FROM v_row.id OR v_tx.product_id IS DISTINCT FROM v_row.product_id
      OR v_tx.user_id IS DISTINCT FROM v_row.user_id OR v_tx.organization_id IS DISTINCT FROM v_row.organization_id
      OR v_tx.transaction_type IS DISTINCT FROM (CASE WHEN v_operation='upgrade' THEN 'upgrade' ELSE 'subscription' END)
      OR v_tx.currency IS DISTINCT FROM v_quote->>'currency' OR v_amount <> trunc(v_amount)
      OR v_amount IS DISTINCT FROM (v_quote->>'amountMinor')::numeric
      OR (v_state#>>'{subject,kind}'='organization' AND v_tx.organization_id IS DISTINCT FROM (v_state#>>'{subject,id}')::uuid)
      OR (v_state#>>'{subject,kind}'='user' AND v_tx.user_id IS DISTINCT FROM (v_state#>>'{subject,id}')::uuid)
      OR floor(extract(epoch FROM v_tx.updated_at)*1000) IS DISTINCT FROM (v_settlement->>'recordedAt')::numeric
      OR v_tx.metadata->'subscription_lifecycle' IS DISTINCT FROM jsonb_build_object('productId',v_state->'productId','quote',v_quote,'settlement',v_settlement,'currencyMinorUnit',v_minor) THEN
      RAISE EXCEPTION 'Completed transaction evidence differs';
    END IF;
    -- Unique transaction_id additionally serializes competing subscription/operation claims.
    IF EXISTS (SELECT 1 FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND (command->>'transaction_id')::uuid=v_transaction) THEN RAISE EXCEPTION 'Settlement already consumed'; END IF;
  ELSIF p_identity->'quote' IS DISTINCT FROM 'null'::jsonb OR p_identity->'settlement' IS DISTINCT FROM 'null'::jsonb THEN
    RAISE EXCEPTION 'Settlement is not applicable to lifecycle operation';
  END IF;
  -- The trusted worker's existing decision engine owns business transitions. SQL verifies owner
  -- evidence and an exact CAS; it does not add alternate business rules or silently recover errors.
  v_at := clock_timestamp();
  v_receipt := jsonb_build_object('operationId',v_op,'decision',p_decision,'committedAt',v_at);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(v_op,'subscription_lifecycle_operations',v_row.product_id,v_actor,
      jsonb_build_object('operation_id',v_op,'subscription_id',v_row.id,'actor_id',v_actor,'transaction_id',v_transaction,'kind','transition','identity',p_identity,'receipt',v_receipt,'committed_at',v_at),
      v_receipt,'subscription_lifecycle_operations',v_op::text,v_at);
  UPDATE public.subscriptions SET lifecycle_version=(v_next->>'version')::integer,trial_ends_at=CASE WHEN v_next->>'trialEndsAt' IS NULL THEN NULL ELSE to_timestamp((v_next->>'trialEndsAt')::numeric/1000) END,payment_failed_at=CASE WHEN v_next->>'paymentFailedAt' IS NULL THEN NULL ELSE to_timestamp((v_next->>'paymentFailedAt')::numeric/1000) END,scheduled_change=v_next->'scheduledChange',downgraded_at=CASE WHEN v_next->>'downgradedAt' IS NULL THEN NULL ELSE to_timestamp((v_next->>'downgradedAt')::numeric/1000) END,validity=v_next->>'validity',
    lifecycle_policy=CASE WHEN v_starts_paid_period THEN v_target#>'{configuration,subscription_lifecycle}' ELSE v_row.lifecycle_policy END,
    plan_code=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target->>'code' ELSE v_row.plan_code END,
    plan_type=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target_draft->>'name' ELSE v_row.plan_type END,
    features=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target_draft->'features' ELSE v_row.features END,
    plan_amount=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.amount ELSE v_row.plan_amount END,
    billing_cycle=CASE WHEN v_operation IN ('upgrade','renew') THEN
      (SELECT CASE value->>'intervalUnit' WHEN 'month' THEN 'monthly' WHEN 'year' THEN 'yearly' END
        FROM public.subscription_operations cq, LATERAL jsonb_array_elements(v_target_draft->'prices') value
        WHERE cq.kind='subscription_commerce_quotes' AND (cq.command->>'id')::uuid=(v_quote->>'id')::uuid AND value->'id'=cq.command->'quote'->'priceId') ELSE v_row.billing_cycle END,
    razorpay_order_id=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.razorpay_order_id ELSE v_row.razorpay_order_id END,
    razorpay_payment_id=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.razorpay_payment_id ELSE v_row.razorpay_payment_id END,
    plan_id=(v_next->>'planId')::uuid,
    metadata=CASE WHEN v_operation IN ('renew','upgrade')
      AND (v_starts_paid_period OR (v_quote->>'periodEndsAt')::numeric>(v_row.metadata#>>'{subscription_execution,subscriptionEndsAt}')::numeric)
      THEN jsonb_set(v_row.metadata,'{subscription_execution,subscriptionEndsAt}',v_quote->'periodEndsAt') ELSE v_row.metadata END,
    plan_revision_id=(v_next->>'revisionId')::uuid, status=v_next->>'status',auto_renew=(v_next->>'renewalEnabled')::boolean,
    paused_at=CASE WHEN v_operation='suspend' THEN to_timestamp((p_decision#>>'{audit,at}')::numeric/1000) WHEN v_operation='reactivate' THEN NULL ELSE v_row.paused_at END,
    cancellation_reason=CASE WHEN v_operation='cancel' THEN v_request->>'reason' ELSE v_row.cancellation_reason END,
    cancelled_by=CASE WHEN v_operation='cancel' THEN v_actor::text ELSE v_row.cancelled_by END,
    subscription_start_date=to_timestamp((v_next->>'periodStartsAt')::numeric/1000),
    subscription_end_date=to_timestamp((v_next->>'periodEndsAt')::numeric/1000),
    cancelled_at=CASE WHEN v_next->'cancelledAt'='null'::jsonb THEN NULL ELSE to_timestamp((v_next->>'cancelledAt')::numeric/1000) END
    WHERE id=v_row.id AND lifecycle_version=(v_state->>'version')::integer AND plan_revision_id=(v_state->>'revisionId')::uuid;
  IF NOT FOUND THEN RAISE EXCEPTION 'Lifecycle compare-and-set failed'; END IF;
  RETURN v_receipt;
END;
$function$
$migdef$;
END
$mig_commit$;
DO $clean_receipts$
BEGIN
  IF to_regclass('public.subscription_operations') IS NULL THEN RETURN; END IF;
  UPDATE public.subscription_operations
     SET receipt = receipt || jsonb_build_object('decision', (receipt->'decision')::jsonb - 'retryAt')
   WHERE kind = 'subscription_lifecycle_operations' AND receipt->'decision' ? 'retryAt';
  UPDATE public.subscription_operations
     SET command = command || jsonb_build_object('receipt', (command->'receipt')::jsonb || jsonb_build_object('decision', (command->'receipt'->'decision')::jsonb - 'retryAt'))
   WHERE kind = 'subscription_lifecycle_operations' AND command->'receipt'->'decision' ? 'retryAt';
END
$clean_receipts$;

-- ===== re-applied from 20261208193817_commerce_quote_tax_adjustment.sql =====
DO $mig_issue$
BEGIN
  IF to_regprocedure('public.issue_subscription_commerce_quote(jsonb,jsonb)') IS NULL THEN RETURN; END IF;
  EXECUTE $migdef$
CREATE OR REPLACE FUNCTION public.issue_subscription_commerce_quote(p_identity jsonb, p_quote jsonb, p_quote_adjustment numeric DEFAULT 0)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE op uuid:=(p_identity->>'operationId')::uuid; old jsonb;
  publication jsonb; draft jsonb; policy jsonb; selected jsonb; receipt jsonb; current_state jsonb; period_end numeric; source_publication jsonb; starts_paid_period boolean:=false; promo_adjustment numeric:=0; expected_amount numeric;
BEGIN
  IF jsonb_typeof(p_quote) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Complete commerce quote required'; END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(p_quote))<>20 OR NOT p_quote ?& ARRAY[
    'id','actorId','subscriptionId','productId','subject','audience','stateVersion','expectedRevisionId','planId','revisionId',
    'purpose','referenceId','priceId','amountMinor','currency','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil']
    OR EXISTS(SELECT 1 FROM jsonb_each(p_quote) item WHERE item.key IN ('id','actorId','subscriptionId','productId','audience','expectedRevisionId','planId','revisionId','purpose','currency') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
    OR EXISTS(SELECT 1 FROM jsonb_each(p_quote) item WHERE item.key IN ('stateVersion','amountMinor','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil')
      AND CASE WHEN jsonb_typeof(item.value)='number' THEN (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric<>trunc((item.value#>>'{}')::numeric) ELSE true END)
    OR p_quote->>'purpose' NOT IN ('purchase','renew','upgrade','retake') OR p_quote->>'currency'!~'^[A-Z]{3}$'
    OR (p_quote->>'amountMinor')::numeric<1 OR (p_quote->>'minorUnit')::numeric>length('9007199254740991')
    OR (p_quote->>'periodStartsAt')::numeric>=(p_quote->>'periodEndsAt')::numeric THEN RAISE EXCEPTION 'Malformed commerce quote'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  SELECT command INTO old FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op;
  IF FOUND THEN
    IF old->'identity' IS DISTINCT FROM p_identity OR old->'evidence' IS DISTINCT FROM p_quote THEN RAISE EXCEPTION 'Commerce quote replay conflicts'; END IF;
    RETURN CASE WHEN old->'receipt' IS NULL OR old->'receipt'='null'::jsonb THEN NULL ELSE old->'receipt' END;
  END IF;
  PERFORM public.assert_subscription_commerce_scope(p_identity,p_quote);
  IF p_quote->>'purpose'='purchase' THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_purchase:'||(p_quote->'subject')::text||':'||(p_quote->>'productId'),0));
    IF EXISTS(SELECT 1 FROM public.subscriptions r WHERE r.product_id=(p_quote->>'productId')::uuid
      AND r.status IN ('active','pending','grace_period','paused')
      AND CASE WHEN p_quote#>>'{subject,kind}'='organization'
        THEN r.organization_id=(p_quote#>>'{subject,id}')::uuid AND r.is_organization_subscription IS TRUE
        ELSE r.user_id=(p_quote#>>'{subject,id}')::uuid AND r.is_organization_subscription IS NOT TRUE END)
      THEN RAISE EXCEPTION 'Existing subscription requires explicit lifecycle transition'; END IF;
  END IF;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.revision_id=(p_quote->>'revisionId')::uuid AND e.plan_id=(p_quote->>'planId')::uuid;
  policy:=publication#>'{configuration,subscription_commerce}';
  IF publication IS NULL OR publication->'productId' IS DISTINCT FROM p_quote->'productId' OR draft->>'purchaseMode'<>'self_service'
    OR jsonb_typeof(publication#>'{configuration,subscription_lifecycle}') IS DISTINCT FROM 'object'
    OR publication#>'{configuration,subscription_lifecycle,productId}' IS DISTINCT FROM p_quote->'productId'
    OR publication#>>'{configuration,subscription_lifecycle,billing}'='not_applicable'
    OR (publication->'audiences' ? (p_quote->>'audience')) IS DISTINCT FROM true OR policy->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR p_quote->>'id' IS DISTINCT FROM op::text OR p_identity#>>'{request,kind}'<>'quote'
    OR p_identity#>'{request,revisionId}' IS DISTINCT FROM p_quote->'revisionId'
    OR p_identity#>'{request,purpose}' IS DISTINCT FROM p_quote->'purpose'
    OR (p_quote->>'amountMinor')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (p_quote->>'amountMinor')::numeric<>trunc((p_quote->>'amountMinor')::numeric)
    OR (p_quote->>'createdAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR (p_quote->>'validUntil')::numeric<>(p_quote->>'createdAt')::numeric+(policy->>'quoteValidityMs')::numeric THEN
    RAISE EXCEPTION 'Commerce quote publication or policy differs';
  END IF;
  IF p_quote->>'purpose'<>'purchase' THEN
    SELECT public.subscription_lifecycle_state_from_columns(to_jsonb(s), s.lifecycle_policy) INTO current_state FROM public.subscriptions s WHERE s.id=(p_quote->>'subscriptionId')::uuid;
    SELECT e.canonical_plan INTO source_publication FROM public.subscription_plan_publication_events e
      WHERE e.revision_id=(current_state->>'revisionId')::uuid AND e.plan_id=(current_state->>'planId')::uuid;
    starts_paid_period:=coalesce(p_quote->>'purpose'='upgrade'
      AND source_publication#>>'{configuration,subscription_lifecycle,billing}'='not_applicable'
      AND EXISTS(SELECT 1 FROM public.subscription_plan_drafts d WHERE d.id=(current_state->>'revisionId')::uuid AND d.snapshot->>'purchaseMode'='free')
      AND jsonb_typeof(publication#>'{configuration,subscription_lifecycle}')='object'
      AND publication#>>'{configuration,subscription_lifecycle,productId}'=p_quote->>'productId'
      AND publication#>>'{configuration,subscription_lifecycle,billing}' IS DISTINCT FROM 'not_applicable',false);
    IF NOT starts_paid_period AND NOT EXISTS(SELECT 1 FROM public.subscriptions WHERE id=(p_quote->>'subscriptionId')::uuid
      AND lifecycle_policy=publication#>'{configuration,subscription_lifecycle}') THEN RAISE EXCEPTION 'Target lifecycle policy differs'; END IF;
  END IF;
  IF p_quote->>'purpose'='retake' THEN
    IF p_quote->'amountMinor' IS DISTINCT FROM policy#>'{retake,amountMinor}' OR p_quote->'currency' IS DISTINCT FROM policy#>'{retake,currency}'
      OR p_quote->'minorUnit' IS DISTINCT FROM policy#>'{retake,minorUnit}' OR policy#>'{retake,everyRetake}' IS DISTINCT FROM 'true'::jsonb
      OR p_quote->'priceId' IS DISTINCT FROM 'null'::jsonb OR p_quote->'referenceId' IS DISTINCT FROM p_identity#>'{request,referenceId}'
      OR current_state->>'status' IS DISTINCT FROM 'active' OR current_state->'planId' IS DISTINCT FROM p_quote->'planId'
      OR current_state->'revisionId' IS DISTINCT FROM p_quote->'revisionId'
      OR current_state->'periodStartsAt' IS DISTINCT FROM p_quote->'periodStartsAt' OR current_state->'periodEndsAt' IS DISTINCT FROM p_quote->'periodEndsAt'
      OR (p_quote->>'createdAt')::numeric>=(current_state->>'periodEndsAt')::numeric
      OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(draft->'prices') x WHERE (x->>'amountMinor')::numeric>0 AND x->'audiences' ? (p_quote->>'audience')) THEN RAISE EXCEPTION 'Retake policy differs'; END IF;
  ELSE
    SELECT value INTO selected FROM jsonb_array_elements(draft->'prices') WHERE value->'id'=p_quote->'priceId';
    -- The service-only identity records the BFF-authorized accepted-price delta.
    -- Derive the final amount from the immutable published price; never trust a quote amount alone.
    IF (p_identity->'request') ? 'priceAdjustmentMinor' THEN
      IF p_quote->>'purpose' NOT IN ('purchase','upgrade')
        OR jsonb_typeof(p_identity#>'{request,priceAdjustmentMinor}') IS DISTINCT FROM 'number' THEN
        RAISE EXCEPTION 'Invalid commerce promo adjustment';
      END IF;
      promo_adjustment:=(p_identity#>>'{request,priceAdjustmentMinor}')::numeric;
      IF promo_adjustment<>trunc(promo_adjustment) OR promo_adjustment NOT BETWEEN -9007199254740991 AND 1000000 THEN
        RAISE EXCEPTION 'Invalid commerce promo adjustment';
      END IF;
    END IF;
    IF p_quote_adjustment IS NULL OR p_quote_adjustment<>trunc(p_quote_adjustment)
      OR p_quote_adjustment NOT BETWEEN -9007199254740991 AND 9007199254740991 THEN RAISE EXCEPTION 'Invalid commerce quote adjustment'; END IF;
    expected_amount:=(selected->>'amountMinor')::numeric+promo_adjustment+p_quote_adjustment;
    IF expected_amount NOT BETWEEN 1 AND 9007199254740991 THEN RAISE EXCEPTION 'Invalid adjusted commerce price'; END IF;
    IF selected IS NULL OR selected->>'quantityBasis'<>'subscription' OR NOT (selected->'audiences' ? (p_quote->>'audience'))
      OR selected->'currency' IS DISTINCT FROM p_quote->'currency' OR selected->'minorUnit' IS DISTINCT FROM p_quote->'minorUnit'
      OR expected_amount IS DISTINCT FROM (p_quote->>'amountMinor')::numeric OR p_quote->'referenceId' IS DISTINCT FROM 'null'::jsonb
      OR p_quote->'priceId' IS DISTINCT FROM p_identity#>'{request,priceId}' THEN RAISE EXCEPTION 'Published price differs'; END IF;
    IF p_quote->>'purpose'='upgrade' THEN
      IF current_state->>'status' IS DISTINCT FROM 'active' OR current_state->'scheduledChange' IS DISTINCT FROM 'null'::jsonb
        OR current_state->'revisionId'=p_quote->'revisionId'
        OR (current_state->'periodEndsAt'<>'null'::jsonb AND (p_quote->>'createdAt')::numeric>=(current_state->>'periodEndsAt')::numeric)
        OR NOT EXISTS(SELECT 1 FROM public.subscription_plan_publication_events e,
          LATERAL jsonb_array_elements(e.canonical_plan#>'{configuration,subscription_revision_changes}') c
          WHERE e.revision_id IN ((current_state->>'revisionId')::uuid,(p_quote->>'revisionId')::uuid)
            AND e.canonical_plan->'productId'=p_quote->'productId' AND c->'fromRevisionId'=current_state->'revisionId'
            AND c->'toRevisionId'=p_quote->'revisionId' AND c->>'operation'='upgrade') THEN RAISE EXCEPTION 'Approved upgrade required'; END IF;
    END IF;
    IF p_quote->>'purpose'='upgrade' AND NOT starts_paid_period THEN
      IF current_state->'periodStartsAt' IS DISTINCT FROM p_quote->'periodStartsAt'
        OR current_state->'periodEndsAt' IS DISTINCT FROM p_quote->'periodEndsAt' THEN RAISE EXCEPTION 'Paid upgrade period differs'; END IF;
    ELSE
      period_end:=extract(epoch FROM ((to_timestamp((p_quote->>'periodStartsAt')::numeric/1000) AT TIME ZONE 'UTC'
        + CASE selected->>'intervalUnit' WHEN 'month' THEN make_interval(months=>(selected->>'intervalCount')::integer)
          WHEN 'year' THEN make_interval(years=>(selected->>'intervalCount')::integer) END) AT TIME ZONE 'UTC'))*1000;
      IF period_end IS DISTINCT FROM (p_quote->>'periodEndsAt')::numeric THEN RAISE EXCEPTION 'Configured billing period differs'; END IF;
      IF p_quote->>'purpose'='purchase' THEN
        IF p_quote->'periodStartsAt' IS DISTINCT FROM p_quote->'createdAt' OR p_quote->'expectedRevisionId' IS DISTINCT FROM p_quote->'revisionId' THEN RAISE EXCEPTION 'Initial purchase anchor differs'; END IF;
      ELSIF starts_paid_period THEN
        IF p_quote->'periodStartsAt' IS DISTINCT FROM p_quote->'createdAt' THEN RAISE EXCEPTION 'First paid period anchor differs'; END IF;
      ELSE
        IF p_quote->'periodStartsAt' IS DISTINCT FROM (CASE WHEN current_state->'trialEndsAt'='null'::jsonb THEN current_state->'periodEndsAt' ELSE current_state->'trialEndsAt' END)
          OR (p_quote->>'createdAt')::numeric<(p_quote->>'periodStartsAt')::numeric
          OR p_quote->'revisionId' IS DISTINCT FROM (CASE WHEN current_state->'scheduledChange'='null'::jsonb THEN current_state->'revisionId' ELSE current_state#>'{scheduledChange,revisionId}' END) THEN RAISE EXCEPTION 'Renewal anchor or scheduled revision differs'; END IF;
      END IF;
    END IF;
  END IF;
  receipt:=jsonb_build_object('kind','quote','operationId',op,'quote',p_quote);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(p_identity->>'productId')::uuid,(p_identity->>'actorId')::uuid,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',p_quote,'receipt',receipt,'created_at',clock_timestamp()),
    receipt,'subscription_commerce_operations',op::text,clock_timestamp());
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(NULL,'subscription_commerce_quotes',(p_quote->>'productId')::uuid,(p_quote->>'actorId')::uuid,
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    'subscription_commerce_quotes',op::text,clock_timestamp());
  RETURN receipt;
END;
$function$
$migdef$;
  EXECUTE 'DROP FUNCTION IF EXISTS public.issue_subscription_commerce_quote(jsonb,jsonb)';
END
$mig_issue$;
DO $mig_retake$
BEGIN
  IF to_regprocedure('public.issue_subscription_commerce_retake_quote(jsonb,jsonb)') IS NULL THEN RETURN; END IF;
  EXECUTE $migdef$
CREATE OR REPLACE FUNCTION public.issue_subscription_commerce_retake_quote(p_identity jsonb, p_quote jsonb, p_quote_adjustment numeric DEFAULT 0)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE op uuid:=(p_identity->>'operationId')::uuid; old jsonb;
  subscription public.subscriptions%ROWTYPE; publication jsonb; draft jsonb; policy jsonb; result jsonb;
BEGIN
  IF jsonb_typeof(p_quote) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(p_quote))<>20
    OR NOT p_quote ?& ARRAY['id','actorId','subscriptionId','productId','subject','audience','stateVersion','expectedRevisionId','planId','revisionId','purpose','referenceId','priceId','amountMinor','currency','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil']
    OR p_quote->>'purpose' IS DISTINCT FROM 'retake' OR p_identity#>>'{request,kind}' IS DISTINCT FROM 'quote'
    OR p_identity#>>'{request,purpose}' IS DISTINCT FROM 'retake' OR p_quote->>'id' IS DISTINCT FROM op::text
    OR p_identity#>'{request,revisionId}' IS DISTINCT FROM p_quote->'revisionId'
    OR p_identity#>'{request,referenceId}' IS DISTINCT FROM p_quote->'referenceId'
    OR jsonb_typeof(p_quote->'referenceId') IS DISTINCT FROM 'string' OR (p_quote->>'referenceId')::uuid IS NULL
    OR p_quote->'priceId' IS DISTINCT FROM 'null'::jsonb
    OR EXISTS(SELECT 1 FROM jsonb_each(p_quote) v WHERE v.key IN ('stateVersion','amountMinor','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil')
      AND CASE WHEN jsonb_typeof(v.value)='number' THEN (v.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (v.value#>>'{}')::numeric<>trunc((v.value#>>'{}')::numeric) ELSE true END)
    THEN RAISE EXCEPTION 'Exact retake quote required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  SELECT command INTO old FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op;
  IF FOUND THEN
    IF old->'identity' IS DISTINCT FROM p_identity OR old->'evidence' IS DISTINCT FROM p_quote THEN RAISE EXCEPTION 'Retake quote replay differs'; END IF;
    RETURN CASE WHEN old->'receipt' IS NULL OR old->'receipt'='null'::jsonb THEN NULL ELSE old->'receipt' END;
  END IF;
  PERFORM public.assert_subscription_commerce_scope(p_identity,p_quote);
  SELECT * INTO subscription FROM public.subscriptions WHERE id=(p_quote->>'subscriptionId')::uuid FOR UPDATE;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.revision_id=(p_quote->>'revisionId')::uuid AND e.plan_id=(p_quote->>'planId')::uuid;
  policy:=publication#>'{configuration,subscription_commerce}';
  IF p_quote_adjustment IS NULL OR p_quote_adjustment<>trunc(p_quote_adjustment)
    OR p_quote_adjustment NOT BETWEEN -9007199254740991 AND 9007199254740991 THEN RAISE EXCEPTION 'Invalid retake quote adjustment'; END IF;
  IF publication IS NULL OR publication->'productId' IS DISTINCT FROM p_quote->'productId'
    OR (publication->'audiences' ? (p_quote->>'audience')) IS DISTINCT FROM true
    OR draft->>'purchaseMode' NOT IN ('self_service','contact_sales') OR draft->>'purchaseMode' IS NULL
    OR subscription.lifecycle_policy IS DISTINCT FROM publication#>'{configuration,subscription_lifecycle}'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->>'status' IS DISTINCT FROM 'active'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->'planId' IS DISTINCT FROM p_quote->'planId'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->'revisionId' IS DISTINCT FROM p_quote->'revisionId'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->'periodStartsAt' IS DISTINCT FROM p_quote->'periodStartsAt'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->'periodEndsAt' IS DISTINCT FROM p_quote->'periodEndsAt'
    OR (p_quote->>'createdAt')::numeric>=(public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->>'periodEndsAt')::numeric
    OR (p_quote->>'createdAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR (p_quote->>'validUntil')::numeric IS DISTINCT FROM (p_quote->>'createdAt')::numeric+(policy->>'quoteValidityMs')::numeric
    OR policy->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR policy#>'{retake,everyRetake}' IS DISTINCT FROM 'true'::jsonb
    OR (p_quote->>'amountMinor')::numeric IS DISTINCT FROM (policy#>>'{retake,amountMinor}')::numeric+p_quote_adjustment
    OR (p_quote->>'amountMinor')::numeric<1 OR p_quote->'currency' IS DISTINCT FROM policy#>'{retake,currency}'
    OR p_quote->>'currency'!~'^[A-Z]{3}$' OR p_quote->'minorUnit' IS DISTINCT FROM policy#>'{retake,minorUnit}'
    OR (draft->>'purchaseMode'='contact_sales' AND (subscription.plan_amount IS NULL OR subscription.plan_amount<=0))
    OR (draft->>'purchaseMode'='self_service' AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(draft->'prices') p
      WHERE (p->>'amountMinor')::numeric>0 AND p->'audiences' ? (p_quote->>'audience')))
    THEN RAISE EXCEPTION 'Retained paid retake terms differ'; END IF;
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refund_freezes' AND (command->>'subscription_id')::uuid=subscription.id) THEN RAISE EXCEPTION 'Refund-frozen subscription cannot buy a retake'; END IF;
  result:=jsonb_build_object('kind','quote','operationId',op,'quote',p_quote);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(p_identity->>'productId')::uuid,(p_identity->>'actorId')::uuid,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',p_quote,'receipt',result,'created_at',clock_timestamp()),
    result,'subscription_commerce_operations',op::text,clock_timestamp());
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(NULL,'subscription_commerce_quotes',(p_quote->>'productId')::uuid,(p_quote->>'actorId')::uuid,
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    'subscription_commerce_quotes',op::text,clock_timestamp());
  RETURN result;
END;
$function$
$migdef$;
  EXECUTE 'DROP FUNCTION IF EXISTS public.issue_subscription_commerce_retake_quote(jsonb,jsonb)';
END
$mig_retake$;
NOTIFY pgrst, 'reload schema';

COMMIT;
