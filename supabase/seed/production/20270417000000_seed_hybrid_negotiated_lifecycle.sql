-- Publish a successor Hybrid revision with the negotiated lifecycle (owner decision 2026-12-24):
-- negotiated contracts are invoiced offline, so no grace period and no payment retries; 30 days read-only after expiry.
-- Mirrors ownerInputs.negotiatedLifecycle in sso-worker/config/subscriptions/owner-inputs.json.
-- Runs after 20270416000000_seed_hybrid_lifecycle_publication. Historical revisions, contracts and already-initialized
-- subscriptions stay immutable; only new activations use this revision. Re-running is a no-op.
BEGIN;
SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='15s';
DO $seed$
DECLARE plan uuid; prior public.subscription_plan_publications%ROWTYPE;
  old_draft public.subscription_plan_drafts%ROWTYPE; canonical jsonb; policy jsonb;
  revision uuid:='288a868b-180b-46ea-aef0-72e274b04a3d'::uuid; revision_number bigint;
BEGIN
  FOR plan IN SELECT (receipt#>>'{plan,id}')::uuid FROM public.subscription_hybrid_offer_adoptions LOOP
    SELECT * INTO prior FROM public.subscription_plan_publications WHERE plan_id=plan FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Published adopted Hybrid required'; END IF;
    SELECT * INTO old_draft FROM public.subscription_plan_drafts WHERE id=prior.revision_id;
    IF old_draft.snapshot->>'purchaseMode' IS DISTINCT FROM 'contact_sales' THEN RAISE EXCEPTION 'Negotiated Hybrid required'; END IF;
    SELECT canonical_plan INTO canonical FROM public.subscription_plan_publication_events WHERE revision_id=prior.revision_id;
    policy:='{"id":"133702b1-8a91-4a17-b1a4-0823bb090f5a","version":1,"billing":"not_applicable","graceDurationMs":0,"graceAccess":"read_only","expiredAccess":"read_only","readOnlyDurationMs":2592000000,"cancellationAccess":"read_only","immediateDowngradeAllowed":false,"paymentFailureRestrictedMs":null,"paymentFailureAfterAccess":null,"paymentRetryOffsetsMs":[],"suspensionApprovalRequired":false,"reactivationApprovalRequired":false}'::jsonb
      ||jsonb_build_object('productId',canonical->'productId');
    CONTINUE WHEN canonical#>'{configuration,subscription_lifecycle}' IS NOT DISTINCT FROM policy;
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
  END LOOP;
END;
$seed$;
COMMIT;
