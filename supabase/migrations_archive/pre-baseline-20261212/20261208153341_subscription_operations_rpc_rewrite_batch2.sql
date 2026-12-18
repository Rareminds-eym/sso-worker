-- WS3 RPC rewrite batch 2: the remaining commerce/lifecycle RPCs now read/write the
-- unified subscription_operations table. Adds the (kind, source_id) unique index backing
-- refund ON CONFLICT replay and the lifecycle transaction_id unique index (previously on
-- the legacy lifecycle operations table).
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '15s';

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
  IF p_identity->'approval' IS DISTINCT FROM 'null'::jsonb OR v_request ? 'approvalId'
    OR (v_operation='suspend' AND (v_policy->>'suspensionApprovalRequired')::boolean)
    OR (v_operation='reactivate' AND (v_policy->>'reactivationApprovalRequired')::boolean) THEN RAISE EXCEPTION 'Lifecycle approval owner is unavailable'; END IF;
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
COMMIT;
