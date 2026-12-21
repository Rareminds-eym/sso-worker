-- Run against a seeded local SSO DB with psql -v ON_ERROR_STOP=1.
-- Every fixture, contract, subscription and operation is rolled back.
BEGIN;
DO $test$
DECLARE actor uuid; org uuid:=gen_random_uuid(); sub uuid:=gen_random_uuid(); contract_id uuid:=gen_random_uuid();
  op uuid:=gen_random_uuid(); publication jsonb; draft jsonb; revision uuid; product uuid; contract jsonb; identity jsonb; receipt jsonb;
  audience text; starts bigint:=floor(extract(epoch FROM clock_timestamp())*1000)-1000; finishes bigint; wrong jsonb;
BEGIN
  SELECT id INTO actor FROM public.users u WHERE is_email_verified AND NOT is_blocked
    AND public.get_jwt_claims(u.id,'00000000-0000-0000-0000-000000000001'::uuid)->'roles' ? 'super_admin' LIMIT 1;
  IF actor IS NULL THEN RAISE EXCEPTION 'Seeded local super_admin required'; END IF;
  SELECT e.canonical_plan,d.snapshot,r.revision_id,p.product_id INTO publication,draft,revision,product
    FROM public.subscription_hybrid_offer_adoptions a JOIN public.plans p ON p.id=(a.receipt#>>'{plan,id}')::uuid
    JOIN public.subscription_plan_publications r ON r.plan_id=p.id
    JOIN public.subscription_plan_publication_events e ON e.revision_id=r.revision_id
    JOIN public.subscription_plan_drafts d ON d.id=r.revision_id;
  IF publication IS NULL THEN RAISE EXCEPTION 'Seeded adopted Hybrid required'; END IF;
  finishes:=starts+86400000;
  FOREACH audience IN ARRAY ARRAY['school','college','university'] LOOP
  org:=gen_random_uuid(); sub:=gen_random_uuid(); contract_id:=gen_random_uuid(); op:=gen_random_uuid();
  INSERT INTO public.organizations(id,name,slug,created_by,metadata)
    VALUES(org,'Hybrid regression rollback',org::text,actor,jsonb_build_object('organization_type',audience));
  contract:=jsonb_build_object('schemaVersion',1,'id',contract_id,'productId',product,'revisionId',revision,
    'subject',jsonb_build_object('kind','organization','id',org),'audience',audience,'startsAt',starts,'endsAt',finishes,
    'includedLearnerCapacity',25,'sourceSubscriptionId',NULL,'sourceEvidence',jsonb_build_object(
      'activation_source','admin_grant','negotiatedAmount',17700,'billingCycle','annual','notes','regression',
      'features',jsonb_build_array('courses'),'activatedBy',actor));
  -- A missing/invalid owner grant must never qualify as a new negotiated contract.
  FOREACH wrong IN ARRAY ARRAY[(contract->'sourceEvidence') - 'activatedBy',
    jsonb_set(contract->'sourceEvidence','{negotiatedAmount}','-1'),
    jsonb_set(contract->'sourceEvidence','{activation_source}','"signup"')] LOOP
    BEGIN
      PERFORM public.record_subscription_commerce_entry_contract(jsonb_set(contract,'{sourceEvidence}',wrong),actor);
      RAISE EXCEPTION 'TEST: invalid evidence accepted';
    EXCEPTION WHEN raise_exception THEN
      IF SQLERRM='TEST: invalid evidence accepted' THEN RAISE; END IF;
    END;
  END LOOP;
  PERFORM public.record_subscription_commerce_entry_contract(contract,actor);
  PERFORM public.record_subscription_commerce_entry_contract(contract,actor); -- exact replay
  identity:=jsonb_build_object('operationId',op,'actorId',actor,'subject',contract->'subject','audience',audience,'productId',product,
    'request',jsonb_build_object('kind','activate','subscriptionId',sub,'subject',contract->'subject',
      'expectedVersion',0,'expectedRevisionId',revision,'contractId',contract_id));
  receipt:=public.activate_subscription_commerce_contract(identity,contract_id);
  IF public.activate_subscription_commerce_contract(identity,contract_id) IS DISTINCT FROM receipt THEN RAISE EXCEPTION 'Replay differs'; END IF;
  IF NOT EXISTS(SELECT 1 FROM public.subscriptions WHERE id=sub AND status='active' AND plan_revision_id=revision AND lifecycle_version=1 AND seat_count=25 AND plan_amount=17700 AND billing_cycle='annual' AND features='["courses"]'::jsonb AND metadata->>'notes'='regression')
    THEN RAISE EXCEPTION 'Negotiated subscription terms or lifecycle differ'; END IF;
  BEGIN
    PERFORM public.activate_subscription_commerce_contract(jsonb_set(identity,'{operationId}',to_jsonb(gen_random_uuid())),contract_id);
    RAISE EXCEPTION 'TEST: consumed contract reused';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM='TEST: consumed contract reused' THEN RAISE; END IF;
  END;
  BEGIN
    UPDATE public.subscriptions SET seat_count=24 WHERE id=sub;
    RAISE EXCEPTION 'TEST: seat reduction accepted';
  EXCEPTION WHEN check_violation OR raise_exception THEN
    IF SQLERRM='TEST: seat reduction accepted' THEN RAISE; END IF;
  END;
  END LOOP;
  RAISE NOTICE 'School, college and university Hybrid creation, negotiated terms, capacity, invalid grants and replay passed';
END;
$test$;
ROLLBACK;

