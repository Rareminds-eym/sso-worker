-- WS3 RPC rewrite batch 1: guards, scope assert, quote-order completion/void,
-- lifecycle initialize, timely-capture probe, capacity binding, and the settle wrapper now
-- read/write the unified subscription_operations table (kind-filtered payload access).
-- Legacy evidence tables remain for the not-yet-rewritten RPCs (mirrored by trigger).
-- Guarded blocks: each replacement is skipped where the function does not exist.
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '15s';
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
COMMIT;
