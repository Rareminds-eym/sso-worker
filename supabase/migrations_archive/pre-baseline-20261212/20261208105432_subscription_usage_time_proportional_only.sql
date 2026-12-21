-- WS3: simplify commerce usage valuation to the time-proportional basis.
-- Every published plan (22/22 in the retained catalog bundle) uses
-- basis='time_proportional_service'; the recorded_usage branch has no writers
-- (open/record RPCs have no callers in any codebase). The freeze RPC is replaced
-- without that branch, then the account/event tables and their RPCs are dropped.
-- Valuations and refund freezes tables are retained (refund audit). Guarded: on a
-- fresh database the usage schema is created by a later migration; no-op there.
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '15s';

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
COMMIT;
