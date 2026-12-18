-- WS3 phase 2 fix: correct nested JSON access in the evidence mirror trigger.
-- The phase-2 mirror function used ->> on the object-valued identity/quote fields
-- (which returns text), failing with "operator does not exist: text ->> unknown"
-- whenever a commerce operation or quote was inserted. Replace the function with
-- -> traversal for nested objects. Guarded: no-op where the mirror function is absent.
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '15s';

DO $fix$
BEGIN
  IF to_regprocedure('public.mirror_subscription_evidence()') IS NULL THEN
    RETURN;
  END IF;
  EXECUTE $mig$
CREATE OR REPLACE FUNCTION public.mirror_subscription_evidence()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  payload jsonb := to_jsonb(NEW);
  op uuid;
  prod uuid;
  actor uuid;
  committed timestamptz;
BEGIN
  CASE TG_TABLE_NAME
    WHEN 'subscription_commerce_settlements' THEN
      op := (payload->>'id')::uuid; prod := (payload->>'product_id')::uuid;
      committed := (payload->>'settled_at')::timestamptz;
    WHEN 'subscription_commerce_refunds' THEN
      op := (payload->>'operation_id')::uuid; prod := (payload->>'product_id')::uuid;
      committed := (payload->>'cancelled_at')::timestamptz;
    WHEN 'subscription_commerce_refund_freezes' THEN
      op := (payload->>'operation_id')::uuid; prod := (payload->>'product_id')::uuid;
      committed := (payload->>'through_at')::timestamptz;
    WHEN 'subscription_commerce_quotes' THEN
      op := (payload->>'order_operation_id')::uuid; prod := (payload->'quote'->>'productId')::uuid;
    WHEN 'subscription_commerce_entry_contracts' THEN
      op := (payload->>'id')::uuid; prod := (payload->>'product_id')::uuid;
      actor := (payload->>'recorded_by')::uuid; committed := (payload->>'recorded_at')::timestamptz;
    WHEN 'subscription_commerce_usage_valuations' THEN
      prod := (payload->>'product_id')::uuid; committed := (payload->>'through_at')::timestamptz;
    WHEN 'subscription_commerce_operations' THEN
      op := (payload->>'operation_id')::uuid; prod := (payload->'identity'->>'productId')::uuid;
      actor := (payload->'identity'->>'actorId')::uuid; committed := (payload->>'created_at')::timestamptz;
    WHEN 'subscription_lifecycle_operations' THEN
      op := (payload->>'operation_id')::uuid; actor := (payload->>'actor_id')::uuid;
      committed := (payload->>'committed_at')::timestamptz;
    ELSE
      op := NULL; prod := NULL;
  END CASE;
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op, TG_TABLE_NAME, prod, actor, payload, payload, TG_TABLE_NAME,
         COALESCE(payload->>'id', payload->>'operation_id', payload->>'event_id'),
         COALESCE(committed, clock_timestamp()))
  ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL
  DO UPDATE SET command = EXCLUDED.command, receipt = EXCLUDED.receipt,
                committed_at = EXCLUDED.committed_at, source_id = EXCLUDED.source_id;
  RETURN NEW;
END;
$$;
$mig$;
END
$fix$;

COMMIT;
