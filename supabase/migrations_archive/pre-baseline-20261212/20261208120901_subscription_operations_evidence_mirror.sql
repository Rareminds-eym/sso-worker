-- WS3 phase 2: commerce evidence mirror into subscription_operations.
-- Phase 1 unified the catalog ledgers. This phase extends the same table to the
-- commerce/lifecycle evidence records (quotes, settlements, captures, refunds,
-- freezes, entry contracts, usage valuations, commerce operations, lifecycle
-- operations) as a dual-write mirror: historical rows are copied with full row
-- payloads, and AFTER INSERT OR UPDATE triggers keep the mirror current while the
-- legacy tables remain the systems of record for existing readers/RPCs. A later
-- phase switches RPCs/readers to the unified table and drops the legacy tables.
-- Guarded per-table: on a fresh database the evidence tables are created by later
-- migrations, so only already-existing tables are mirrored here.
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '15s';

ALTER TABLE public.subscription_operations
  ADD COLUMN IF NOT EXISTS id uuid NOT NULL DEFAULT gen_random_uuid(),
  ADD COLUMN IF NOT EXISTS source_table text,
  ADD COLUMN IF NOT EXISTS source_id text;
ALTER TABLE public.subscription_operations
  ALTER COLUMN product_id DROP NOT NULL,
  ALTER COLUMN actor_id DROP NOT NULL;
ALTER TABLE public.subscription_operations DROP CONSTRAINT IF EXISTS subscription_operations_pkey;
ALTER TABLE public.subscription_operations DROP CONSTRAINT IF EXISTS subscription_operations_kind_check;
ALTER TABLE public.subscription_operations ADD CONSTRAINT subscription_operations_pkey PRIMARY KEY (id);
ALTER TABLE public.subscription_operations ADD CONSTRAINT subscription_operations_kind_check CHECK (kind IN (
  'catalog_installation','catalog_transition','catalog_availability',
  'subscription_commerce_operations','subscription_commerce_quotes','subscription_commerce_settlements',
  'subscription_commerce_captures','subscription_commerce_refunds','subscription_commerce_refund_freezes',
  'subscription_commerce_entry_contracts','subscription_commerce_usage_valuations','subscription_lifecycle_operations'));
CREATE UNIQUE INDEX IF NOT EXISTS subscription_operations_kind_operation_idx
  ON public.subscription_operations(kind, operation_id) WHERE operation_id IS NOT NULL;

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
      op := (payload->>'order_operation_id')::uuid; prod := (payload->>'quote'->>'productId')::uuid;
    WHEN 'subscription_commerce_entry_contracts' THEN
      op := (payload->>'id')::uuid; prod := (payload->>'product_id')::uuid;
      actor := (payload->>'recorded_by')::uuid; committed := (payload->>'recorded_at')::timestamptz;
    WHEN 'subscription_commerce_usage_valuations' THEN
      prod := (payload->>'product_id')::uuid; committed := (payload->>'through_at')::timestamptz;
    WHEN 'subscription_commerce_operations' THEN
      op := (payload->>'operation_id')::uuid; prod := (payload->>'identity'->>'productId')::uuid;
      actor := (payload->>'identity'->>'actorId')::uuid; committed := (payload->>'created_at')::timestamptz;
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

DO $mirror$
DECLARE target text;
BEGIN
  FOREACH target IN ARRAY ARRAY[
    'subscription_commerce_settlements','subscription_commerce_captures','subscription_commerce_refunds',
    'subscription_commerce_refund_freezes','subscription_commerce_quotes','subscription_commerce_entry_contracts',
    'subscription_commerce_usage_valuations','subscription_commerce_operations','subscription_lifecycle_operations'
  ] LOOP
    IF to_regclass('public.' || target) IS NULL THEN
      CONTINUE;
    END IF;
    EXECUTE format('DROP TRIGGER IF EXISTS subscription_operations_mirror ON public.%I', target);
    EXECUTE format('CREATE TRIGGER subscription_operations_mirror AFTER INSERT OR UPDATE ON public.%I FOR EACH ROW EXECUTE FUNCTION public.mirror_subscription_evidence()', target);
  END LOOP;

  -- Historical copy with per-table identity/product extraction (same rules as the trigger).
  IF to_regclass('public.subscription_commerce_settlements') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT id,'subscription_commerce_settlements',product_id,NULL,to_jsonb(t),to_jsonb(t),'subscription_commerce_settlements',id::text,settled_at
      FROM public.subscription_commerce_settlements t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_commerce_captures') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT NULL,'subscription_commerce_captures',NULL,NULL,to_jsonb(t),to_jsonb(t),'subscription_commerce_captures',event_id,received_at
      FROM public.subscription_commerce_captures t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_commerce_refunds') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT operation_id,'subscription_commerce_refunds',product_id,NULL,to_jsonb(t),to_jsonb(t),'subscription_commerce_refunds',provider_refund_id,COALESCE(cancelled_at,clock_timestamp())
      FROM public.subscription_commerce_refunds t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_commerce_refund_freezes') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT operation_id,'subscription_commerce_refund_freezes',product_id,NULL,to_jsonb(t),to_jsonb(t),'subscription_commerce_refund_freezes',operation_id::text,through_at
      FROM public.subscription_commerce_refund_freezes t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_commerce_quotes') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT order_operation_id,'subscription_commerce_quotes',(quote->>'productId')::uuid,NULL,to_jsonb(t),to_jsonb(t),'subscription_commerce_quotes',id::text,clock_timestamp()
      FROM public.subscription_commerce_quotes t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_commerce_entry_contracts') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT id,'subscription_commerce_entry_contracts',product_id,recorded_by,to_jsonb(t),to_jsonb(t),'subscription_commerce_entry_contracts',id::text,recorded_at
      FROM public.subscription_commerce_entry_contracts t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_commerce_usage_valuations') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT NULL,'subscription_commerce_usage_valuations',product_id,NULL,to_jsonb(t),to_jsonb(t),'subscription_commerce_usage_valuations',id::text,through_at
      FROM public.subscription_commerce_usage_valuations t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_commerce_operations') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT operation_id,'subscription_commerce_operations',(identity->>'productId')::uuid,(identity->>'actorId')::uuid,to_jsonb(t),to_jsonb(t),'subscription_commerce_operations',operation_id::text,created_at
      FROM public.subscription_commerce_operations t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
  IF to_regclass('public.subscription_lifecycle_operations') IS NOT NULL THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    SELECT operation_id,'subscription_lifecycle_operations',NULL,actor_id,to_jsonb(t),to_jsonb(t),'subscription_lifecycle_operations',operation_id::text,committed_at
      FROM public.subscription_lifecycle_operations t ON CONFLICT (kind, operation_id) WHERE operation_id IS NOT NULL DO NOTHING;
  END IF;
END
$mirror$;

REVOKE ALL ON FUNCTION public.mirror_subscription_evidence() FROM PUBLIC,anon,authenticated,service_role;
COMMIT;
