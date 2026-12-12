-- Void an issued-but-unpaid commerce order (WS2-2 follow-up).
-- The order fence blocks a second order while an issued order is live, but
-- there was no way to abandon an issued order before quote expiry: discard
-- only cleared the browser journal. This function voids the retained order
-- reservation when no payment evidence exists (no settlement, no capture),
-- releases the quote's order slot, and records the outcome on the original
-- reservation identity. Expired quotes are already ignored by the fence and
-- by the scope guard below (kind 'order' has no expiry exception).
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '30s';

CREATE OR REPLACE FUNCTION public.void_issued_unpaid_subscription_commerce_order(p_identity jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE o jsonb; q jsonb; result jsonb;
BEGIN
  SELECT command INTO o FROM public.subscription_operations
   WHERE kind = 'subscription_commerce_operations' AND operation_id = (p_identity->>'operationId')::uuid
   FOR UPDATE;
  IF NOT FOUND OR o->'identity' IS DISTINCT FROM p_identity OR p_identity#>>'{request,kind}' <> 'order' THEN
    RAISE EXCEPTION 'Exact reserved order required';
  END IF;
  IF o->'receipt'->>'kind' <> 'order' THEN
    RAISE EXCEPTION 'Issued order reservation required';
  END IF;
  SELECT command INTO q FROM public.subscription_operations
   WHERE kind = 'subscription_commerce_quotes' AND (command->>'id')::uuid = (o->'evidence'->>'quoteId')::uuid
   FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Issued quote required'; END IF;
  PERFORM public.assert_subscription_commerce_scope(p_identity, q->'quote');
  IF (q->>'order_operation_id')::uuid <> (o->>'operation_id')::uuid
     OR q->>'provider_order_id' IS NULL
     OR (o->'receipt'->'order'->>'id') IS DISTINCT FROM q->>'provider_order_id'
     OR EXISTS (SELECT 1 FROM public.subscription_operations
                 WHERE kind = 'subscription_commerce_settlements'
                   AND (command->>'quote_id')::uuid = (q->>'id')::uuid)
     OR EXISTS (SELECT 1 FROM public.subscription_operations
                 WHERE kind = 'subscription_commerce_captures'
                   AND (command->>'quote_id')::uuid = (q->>'id')::uuid) THEN
    RAISE EXCEPTION 'Voidable issued order differs';
  END IF;
  result := jsonb_build_object('kind', 'voided_unpaid',
    'operationId', (o->>'operation_id')::uuid,
    'quoteId', q->>'id',
    'voidedAt', (extract(epoch FROM clock_timestamp()) * 1000)::bigint);
  UPDATE public.subscription_operations
     SET receipt = result,
         command = jsonb_set(command, '{receipt}', result),
         committed_at = clock_timestamp()
   WHERE kind = 'subscription_commerce_operations' AND operation_id = (o->>'operation_id')::uuid;
  UPDATE public.subscription_operations
     SET command = jsonb_set(jsonb_set(command, '{provider_order_id}', 'null'::jsonb), '{order_operation_id}', 'null'::jsonb),
         committed_at = clock_timestamp()
   WHERE kind = 'subscription_commerce_quotes' AND (command->>'id')::uuid = (q->>'id')::uuid;
  RETURN result;
END;
$function$;

REVOKE ALL ON FUNCTION public.void_issued_unpaid_subscription_commerce_order(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.void_issued_unpaid_subscription_commerce_order(jsonb) TO service_role;

COMMIT;
