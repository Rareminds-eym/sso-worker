-- Captured-money recovery (WS2-2): operator refund-without-settlement evidence and
-- stuck commerce reservation sweeping.
--
-- Stranded captures arise when Razorpay captured a payment but settlement never
-- completed (expired quote with unrecorded order, second concurrent purchase).
-- The normal refund path requires a settlement row, so these payments had no
-- refund route. record_subscription_commerce_refund_without_settlement records
-- the operator refund as its own evidence kind (never matched by the settled
-- refund readers, which key on settlement_id) and is idempotent per payment.
--
-- sweep_stuck_commerce_reservations voids reservations whose receipt never
-- arrived and whose external mutation provably never happened (no quote row,
-- no issued order past quote expiry, no capture/settlement). Refund
-- reservations are deliberately not swept: the provider mutation may have
-- happened without durable local evidence.
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE public.subscription_operations DROP CONSTRAINT IF EXISTS subscription_operations_kind_check;
ALTER TABLE public.subscription_operations ADD CONSTRAINT subscription_operations_kind_check
  CHECK (kind = ANY (ARRAY['catalog_installation','catalog_transition','catalog_availability',
    'subscription_commerce_operations','subscription_commerce_quotes','subscription_commerce_settlements',
    'subscription_commerce_captures','subscription_commerce_refunds','subscription_commerce_refund_freezes',
    'subscription_commerce_entry_contracts','subscription_commerce_usage_valuations',
    'subscription_lifecycle_operations','subscription_commerce_capture_refunds']));

CREATE OR REPLACE FUNCTION public.record_subscription_commerce_refund_without_settlement(
  p_identity jsonb, p_refund jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  v_operation uuid := (p_identity->>'operationId')::uuid;
  v_payment text := p_refund->>'provider_payment_id';
  v_existing jsonb;
  v_receipt jsonb;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_recovery_refund:' || v_payment, 0));
  SELECT receipt INTO v_existing FROM public.subscription_operations
   WHERE kind = 'subscription_commerce_capture_refunds'
     AND (command->>'provider_payment_id') = v_payment
   LIMIT 1;
  IF FOUND THEN RETURN v_existing; END IF;
  IF EXISTS (SELECT 1 FROM public.subscription_operations
              WHERE kind = 'subscription_commerce_settlements'
                AND (command->>'provider_payment_id') = v_payment)
     OR EXISTS (SELECT 1 FROM public.subscription_operations
                 WHERE kind = 'subscription_commerce_refunds'
                AND (command->>'provider_payment_id') = v_payment) THEN
    RAISE EXCEPTION 'Payment already settled or refunded through the normal path';
  END IF;
  v_receipt := jsonb_build_object(
    'kind', 'refund_without_settlement',
    'operationId', v_operation,
    'refundId', p_refund->>'refund_id',
    'providerPaymentId', v_payment,
    'amountMinor', (p_refund->>'amount_minor')::numeric,
    'currency', p_refund->>'currency');
  INSERT INTO public.subscription_operations(operation_id, kind, product_id, actor_id, command, receipt, source_table, source_id, committed_at)
  VALUES (v_operation, 'subscription_commerce_capture_refunds',
          (p_refund->>'product_id')::uuid, (p_identity->>'actorId')::uuid,
          p_refund || jsonb_build_object('operation_id', v_operation, 'operator_id', p_identity->>'actorId'),
          v_receipt, 'subscription_commerce_capture_refunds', v_payment, clock_timestamp());
  RETURN v_receipt;
END;
$function$;

REVOKE ALL ON FUNCTION public.record_subscription_commerce_refund_without_settlement(jsonb, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.record_subscription_commerce_refund_without_settlement(jsonb, jsonb) TO service_role;

CREATE OR REPLACE FUNCTION public.sweep_stuck_commerce_reservations(p_before timestamptz)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  v_quote_count integer := 0;
  v_order_count integer := 0;
  v_settle_count integer := 0;
  v_rows integer;
BEGIN
  PERFORM set_config('lock_timeout', '2s', true);

  -- Quote reservations with no issued quote row: the mutation never completed.
  DELETE FROM public.subscription_operations o
   WHERE o.kind = 'subscription_commerce_operations'
     AND (o.receipt IS NULL OR o.receipt = 'null'::jsonb)
     AND (o.command#>>'{identity,request,kind}') = 'quote'
     AND o.committed_at < p_before
     AND NOT EXISTS (SELECT 1 FROM public.subscription_operations q
                      WHERE q.kind = 'subscription_commerce_quotes'
                        AND (q.command->>'id')::uuid = o.operation_id);
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_quote_count := v_rows;

  -- Order reservations past quote expiry with no issued provider order and no
  -- capture: release the quote's order slot so a fresh checkout can proceed.
  UPDATE public.subscription_operations q
     SET command = jsonb_set(q.command, '{order_operation_id}', 'null'::jsonb),
         committed_at = clock_timestamp()
   WHERE q.kind = 'subscription_commerce_quotes'
     AND (q.command->>'provider_order_id') IS NULL
     AND (q.command->>'order_operation_id') IS NOT NULL
     AND (q.command#>'{quote,validUntil}')::numeric < extract(epoch FROM clock_timestamp()) * 1000
     AND EXISTS (SELECT 1 FROM public.subscription_operations o
                  WHERE o.kind = 'subscription_commerce_operations'
                    AND o.operation_id = (q.command->>'order_operation_id')::uuid
                    AND (o.receipt IS NULL OR o.receipt = 'null'::jsonb)
                    AND (o.command#>>'{identity,request,kind}') = 'order'
                    AND o.committed_at < p_before)
     AND NOT EXISTS (SELECT 1 FROM public.subscription_operations c
                      WHERE c.kind = 'subscription_commerce_captures'
                        AND (c.command->>'quote_id')::uuid = (q.command->>'id')::uuid);
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_order_count := v_rows;

  DELETE FROM public.subscription_operations o
   WHERE o.kind = 'subscription_commerce_operations'
     AND (o.receipt IS NULL OR o.receipt = 'null'::jsonb)
     AND (o.command#>>'{identity,request,kind}') = 'order'
     AND o.committed_at < p_before
     AND NOT EXISTS (SELECT 1 FROM public.subscription_operations q
                      WHERE q.kind = 'subscription_commerce_quotes'
                        AND (q.command->>'order_operation_id')::uuid = o.operation_id)
     AND NOT EXISTS (SELECT 1 FROM public.subscription_operations c
                      WHERE c.kind = 'subscription_commerce_captures'
                        AND (c.command->>'quote_id')::uuid = (o.command#>>'{evidence,quoteId}')::uuid);
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_order_count := v_order_count + v_rows;

  -- Settle reservations with no settlement and no capture evidence: payment
  -- never reached capture recording, so the reservation holds nothing.
  DELETE FROM public.subscription_operations o
   WHERE o.kind = 'subscription_commerce_operations'
     AND (o.receipt IS NULL OR o.receipt = 'null'::jsonb)
     AND (o.command#>>'{identity,request,kind}') = 'settle'
     AND o.committed_at < p_before
     AND NOT EXISTS (SELECT 1 FROM public.subscription_operations s
                      WHERE s.kind = 'subscription_commerce_settlements'
                        AND (s.command->>'id')::uuid = o.operation_id)
     AND NOT EXISTS (SELECT 1 FROM public.subscription_operations c
                      WHERE c.kind = 'subscription_commerce_captures'
                        AND (c.command->>'quote_id')::uuid = (o.command#>>'{evidence,quoteId}')::uuid);
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_settle_count := v_rows;

  RETURN jsonb_build_object('quote', v_quote_count, 'order', v_order_count, 'settle', v_settle_count);
END;
$function$;

REVOKE ALL ON FUNCTION public.sweep_stuck_commerce_reservations(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.sweep_stuck_commerce_reservations(timestamptz) TO service_role;

COMMIT;
