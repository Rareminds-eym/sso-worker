-- WS3 phase 1: consolidate catalog operation ledgers into subscription_operations.
-- The installation/transition/availability RPCs now read/write the unified table
-- (kind-filtered replay checks preserved); historical rows are copied with kind
-- classified by command shape. Legacy ledger tables are retained frozen for seed
-- compatibility (existing seed files insert into them on fresh resets) and dropped
-- in a later phase. Guarded: on a fresh database the catalog functions do not exist
-- yet, so the replacements are skipped there and the creating migrations own them.
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '15s';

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
COMMIT;
