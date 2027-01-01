-- New negotiated Hybrid entries have explicit operator-owned terms but no legacy subscription.
-- Keep free entries and retained negotiated subscriptions on their existing validation paths.
BEGIN;
SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='15s';
CREATE OR REPLACE FUNCTION public.is_new_hybrid_owner_contract(publication jsonb,draft jsonb,subject jsonb,evidence jsonb,actor uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $$
  SELECT coalesce(
    draft->>'purchaseMode'='contact_sales' AND draft->'prices'='[]'::jsonb
    AND publication#>'{configuration,subscription_entry}'=jsonb_build_object('schemaVersion',1,'validity','owner_contract_required')
    AND subject->>'kind'='organization'
    AND evidence->>'activation_source'='admin_grant' AND evidence->>'activatedBy'=actor::text
    AND jsonb_typeof(evidence->'negotiatedAmount')='number'
    AND CASE WHEN jsonb_typeof(evidence->'negotiatedAmount')='number' THEN (evidence->>'negotiatedAmount')::numeric>=0 ELSE false END
    AND evidence->>'billingCycle' IN ('monthly','quarterly','half_yearly','annual','yearly','lifetime')
    AND jsonb_typeof(evidence->'features')='array'
    AND EXISTS(SELECT 1 FROM public.subscription_hybrid_offer_adoptions a WHERE a.receipt#>>'{plan,id}'=publication->>'id')
    AND EXISTS(SELECT 1 FROM public.plans p WHERE p.id=(publication->>'id')::uuid AND p.is_active=true)
    AND EXISTS(SELECT 1 FROM public.organizations o WHERE o.id=(subject->>'id')::uuid)
    AND EXISTS(SELECT 1 FROM public.users u WHERE u.id=actor AND u.is_blocked=false AND u.is_email_verified=true)
    AND public.get_jwt_claims(actor,'00000000-0000-0000-0000-000000000001'::uuid)->>'membership_status'='active'
    AND (public.get_jwt_claims(actor,'00000000-0000-0000-0000-000000000001'::uuid)->'roles') ?| ARRAY['super_admin','rm_admin']
  ,false);
$$;
REVOKE ALL ON FUNCTION public.is_new_hybrid_owner_contract(jsonb,jsonb,jsonb,jsonb,uuid) FROM PUBLIC,anon,authenticated,service_role;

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
    IF NOT public.is_new_hybrid_owner_contract(publication,draft,p_contract->'subject',p_contract->'sourceEvidence',p_actor_id) AND (draft->>'purchaseMode' IS DISTINCT FROM 'free' OR draft->'prices' IS DISTINCT FROM '[]'::jsonb
      OR publication#>'{configuration,subscription_entry}' IS DISTINCT FROM jsonb_build_object('schemaVersion',1,'validity','owner_contract_required') ) THEN RAISE EXCEPTION 'Free entry requires explicit owner validity'; END IF;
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
$function$;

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
    IF NOT public.is_new_hybrid_owner_contract(publication,draft,c->'subject',c->'source_evidence',(c->>'recorded_by')::uuid) AND (draft->>'purchaseMode' IS DISTINCT FROM 'free' OR draft->'prices' IS DISTINCT FROM '[]'::jsonb
      OR publication#>'{configuration,subscription_entry}' IS DISTINCT FROM jsonb_build_object('schemaVersion',1,'validity','owner_contract_required') ) THEN RAISE EXCEPTION 'Free owner entry unavailable'; END IF;
    IF EXISTS(SELECT 1 FROM public.subscriptions WHERE id=sub OR (product_id=(c->>'product_id')::uuid AND status IN ('active','pending','grace_period','paused')
      AND CASE WHEN organization IS NULL THEN user_id=actor AND is_organization_subscription IS NOT TRUE ELSE organization_id=organization AND is_organization_subscription IS TRUE END)) THEN RAISE EXCEPTION 'Existing subscription requires explicit transition'; END IF;
    INSERT INTO public.subscriptions(id,user_id,organization_id,is_organization_subscription,purchased_by,plan_id,product_id,email,plan_code,plan_type,
      plan_amount,billing_cycle,features,status,auto_renew,subscription_start_date,subscription_end_date,seat_count,metadata)
      VALUES(sub,actor,organization,organization IS NOT NULL,(c->>'recorded_by')::uuid,(publication->>'id')::uuid,(c->>'product_id')::uuid,buyer_email,publication->>'code',draft->>'name',
        CASE WHEN draft->>'purchaseMode'='contact_sales' THEN (c#>>'{source_evidence,negotiatedAmount}')::numeric ELSE 0 END,
        CASE WHEN draft->>'purchaseMode'='contact_sales' THEN c#>>'{source_evidence,billingCycle}' ELSE 'contract' END,
        CASE WHEN draft->>'purchaseMode'='contact_sales' THEN c#>'{source_evidence,features}' ELSE draft->'features' END,'active',false,(c->>'starts_at')::timestamptz,(c->>'ends_at')::timestamptz,(c->>'included_learner_capacity')::integer,
        jsonb_build_object('notes',c#>'{source_evidence,notes}','subscription_execution',jsonb_build_object('audience',c->>'audience','subscriptionEndsAt',end_ms),'subscription_entry_contract',(c->>'id')::uuid));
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
  -- Sales-led publications may intentionally have no lifecycle policy. Their explicit
  -- negotiated window remains authoritative; do not invent a policy or rewrite publication history.
  IF policy IS NOT NULL THEN
    PERFORM public.initialize_subscription_lifecycle(op,state,policy,actor,(c->>'starts_at')::timestamptz);
  ELSIF NOT public.is_new_hybrid_owner_contract(publication,draft,c->'subject',c->'source_evidence',(c->>'recorded_by')::uuid) THEN
    RAISE EXCEPTION 'Published lifecycle policy required';
  END IF;
  result:=jsonb_build_object('kind','activation','operationId',op,'contractId',(c->>'id')::uuid,'subscriptionId',sub,'productId',(c->>'product_id')::uuid,'subject',c->'subject','revisionId',(c->>'revision_id')::uuid);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(c->>'product_id')::uuid,actor,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',jsonb_build_object('contractId',(c->>'id')::uuid),'receipt',result,'created_at',clock_timestamp()),
    result,'subscription_commerce_operations',op::text,clock_timestamp());
  RETURN result;
END;
$function$;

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
  ELSIF TG_OP='INSERT' AND NEW.metadata ? 'subscription_entry_contract' THEN
    SELECT (c.command->>'revision_id')::uuid INTO revision FROM public.subscription_operations c
      WHERE c.kind='subscription_commerce_entry_contracts'
        AND (c.command->>'id')::uuid=(NEW.metadata->>'subscription_entry_contract')::uuid
        AND c.command->'subject'=jsonb_build_object('kind','organization','id',NEW.organization_id)
        AND c.command->>'source_subscription_id' IS NULL;
    IF revision IS NULL THEN RAISE EXCEPTION 'Exact negotiated entry contract required'; END IF;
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
      WHERE c.kind='subscription_commerce_entry_contracts' AND (c.command->>'id')::uuid=(NEW.metadata->>'subscription_entry_contract')::uuid AND ((c.command->>'source_subscription_id')::uuid=NEW.id OR (c.command->>'source_subscription_id' IS NULL
          AND public.is_new_hybrid_owner_contract(publication,draft,c.command->'subject',c.command->'source_evidence',(c.command->>'recorded_by')::uuid)))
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
$function$;
COMMIT;
