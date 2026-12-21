-- WS3: drop the legacy commerce/lifecycle evidence tables and frozen catalog ledgers.
-- All RPCs and TS readers were switched to subscription_operations in earlier slices
-- (verified: zero legacy references in live function definitions). The settlements
-- capture-timing trigger guard is folded into record_subscription_commerce_payment
-- first, preserving its exact validation. Mirror triggers/functions are removed with
-- the tables. Guarded per-table for databases where a table is already absent.
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '15s';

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

COMMIT;
