-- Publish a successor Hybrid revision with the existing approved paid lifecycle.
-- Historical publications and contracts remain immutable. Repair only uninitialized
-- admin-granted Hybrid subscriptions with explicit persisted contract evidence.
BEGIN;
SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='15s';
DO $migration$
DECLARE plan uuid; prior public.subscription_plan_publications%ROWTYPE;
  old_draft public.subscription_plan_drafts%ROWTYPE; canonical jsonb; policy jsonb;
  revision uuid; revision_number bigint; actor uuid; item public.subscriptions%ROWTYPE;
  contract jsonb; contract_id uuid; state jsonb; started bigint; finished bigint;
BEGIN
  FOR plan IN SELECT (receipt#>>'{plan,id}')::uuid FROM public.subscription_hybrid_offer_adoptions LOOP
    SELECT * INTO prior FROM public.subscription_plan_publications WHERE plan_id=plan FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Published adopted Hybrid required'; END IF;
    SELECT * INTO old_draft FROM public.subscription_plan_drafts WHERE id=prior.revision_id;
    SELECT canonical_plan INTO canonical FROM public.subscription_plan_publication_events WHERE revision_id=prior.revision_id;
    policy:=canonical#>'{configuration,subscription_lifecycle}';
    IF policy IS NULL THEN
      IF old_draft.snapshot->>'purchaseMode' IS DISTINCT FROM 'contact_sales' THEN RAISE EXCEPTION 'Negotiated Hybrid required'; END IF;
      policy:='{"id":"ed485367-7184-4e63-ace1-06682caa1301","version":1,"cancellationAccess":"until_period_end","immediateDowngradeAllowed":false,"paymentFailureRestrictedMs":1296000000,"paymentFailureAfterAccess":"read_only","paymentRetryOffsetsMs":[86400000,259200000,604800000],"suspensionApprovalRequired":false,"reactivationApprovalRequired":false,"graceDurationMs":1296000000,"graceAccess":"read_only","expiredAccess":"read_only","readOnlyDurationMs":7776000000}'::jsonb||jsonb_build_object('productId',canonical->'productId');
      revision:='3524ad15-298b-4142-a090-7d410bb916bf'::uuid;
      SELECT max(d.revision_number)+1 INTO revision_number FROM public.subscription_plan_drafts d WHERE d.plan_id=plan;
      INSERT INTO public.subscription_plan_drafts(id,plan_id,revision_number,snapshot,included_credits,staged_by)
        VALUES(revision,plan,revision_number,old_draft.snapshot||jsonb_build_object('id',revision,'revisionNumber',revision_number),
          jsonb_set(old_draft.included_credits,'{revisionId}',to_jsonb(revision)),prior.published_by);
      canonical:=jsonb_set(canonical,'{configuration,subscription_lifecycle}',policy);
      INSERT INTO public.subscription_plan_publication_events(plan_id,revision_id,previous_revision_id,published_by,published_at,canonical_plan)
        VALUES(plan,revision,prior.revision_id,prior.published_by,clock_timestamp(),canonical);
      INSERT INTO public.plan_role_permissions(plan_id,revision_id,permission_key,role_id)
        SELECT plan_id,revision,permission_key,role_id FROM public.plan_role_permissions WHERE revision_id=prior.revision_id;
      UPDATE public.plans SET entity_config=canonical->'configuration' WHERE id=plan;
      UPDATE public.subscription_plan_publications SET revision_id=revision,previous_revision_id=prior.revision_id,published_at=clock_timestamp() WHERE plan_id=plan;
    ELSE revision:=prior.revision_id;
    END IF;
    FOR item IN SELECT * FROM public.subscriptions WHERE plan_id=plan AND lifecycle_version IS NULL
      AND status='active' AND metadata ? 'subscription_entry_contract' FOR UPDATE LOOP
      SELECT command INTO contract FROM public.subscription_operations c WHERE kind='subscription_commerce_entry_contracts'
        AND (c.command->>'id')::uuid=(item.metadata->>'subscription_entry_contract')::uuid;
      IF contract IS NULL OR contract#>>'{source_evidence,activation_source}' IS DISTINCT FROM 'admin_grant'
        OR contract->'subject' IS DISTINCT FROM jsonb_build_object('kind','organization','id',item.organization_id)
        THEN RAISE EXCEPTION 'Exact admin-granted Hybrid contract required for repair'; END IF;
      actor:=(contract->>'recorded_by')::uuid; contract_id:=gen_random_uuid();
      started:=floor(extract(epoch FROM item.subscription_start_date)*1000); finished:=floor(extract(epoch FROM item.subscription_end_date)*1000);
      PERFORM public.record_subscription_commerce_entry_contract(jsonb_build_object('schemaVersion',1,'id',contract_id,
        'productId',item.product_id,'revisionId',revision,'subject',contract->'subject','audience',contract->'audience',
        'startsAt',started,'endsAt',finished,'includedLearnerCapacity',item.seat_count,'sourceSubscriptionId',item.id,
        'sourceEvidence',contract->'source_evidence'||jsonb_build_object('repairSourceContractId',contract->'id')),actor);
      UPDATE public.subscriptions SET metadata=metadata||jsonb_build_object('subscription_entry_contract',contract_id) WHERE id=item.id;
      state:=jsonb_build_object('id',item.id,'subject',contract->'subject','planId',plan,'revisionId',revision,'productId',item.product_id,
        'version',1,'status','active','periodStartsAt',started,'periodEndsAt',finished,'trialEndsAt',NULL,'renewalEnabled',item.auto_renew,
        'cancelledAt',NULL,'paymentFailedAt',NULL,'scheduledChange',NULL,'downgradedAt',NULL);
      PERFORM public.initialize_subscription_lifecycle(gen_random_uuid(),state,policy,actor,item.subscription_start_date);
    END LOOP;
  END LOOP;
END;
$migration$;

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
  PERFORM public.initialize_subscription_lifecycle(op,state,policy,actor,(c->>'starts_at')::timestamptz);
  result:=jsonb_build_object('kind','activation','operationId',op,'contractId',(c->>'id')::uuid,'subscriptionId',sub,'productId',(c->>'product_id')::uuid,'subject',c->'subject','revisionId',(c->>'revision_id')::uuid);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(c->>'product_id')::uuid,actor,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',jsonb_build_object('contractId',(c->>'id')::uuid),'receipt',result,'created_at',clock_timestamp()),
    result,'subscription_commerce_operations',op::text,clock_timestamp());
  RETURN result;
END;
$function$;
COMMIT;
