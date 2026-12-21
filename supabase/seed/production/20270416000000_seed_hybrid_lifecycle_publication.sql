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
COMMIT;
