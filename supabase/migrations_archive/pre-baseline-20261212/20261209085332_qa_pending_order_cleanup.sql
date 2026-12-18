-- One-off QA cleanup for 2026-12-09 browser E2E attempts (owner-directed):
-- remove pending order reservations and release order slots for the QA test
-- college organization purchase quotes created today. Every affected quote
-- is unsettled and has no capture (verified: QA captures table empty), so no
-- payment evidence is touched. Quote rows are retained with order fields
-- nulled. No-op on databases without those rows.
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '60s';

DELETE FROM public.subscription_operations o
WHERE o.kind = 'subscription_commerce_operations'
  AND (o.receipt IS NULL OR o.receipt = 'null'::jsonb)
  AND (o.command#>>'{identity,request,kind}') = 'order'
  AND (o.command#>>'{evidence,quoteId}') IN (
    SELECT command->>'id' FROM public.subscription_operations
    WHERE kind = 'subscription_commerce_quotes'
      AND command->'quote'->>'purpose' = 'purchase'
      AND command->'quote'->'subject'->>'id' = 'cf9beec4-4969-4a44-b841-25851dff5d1f'
      AND committed_at >= '2026-12-09 06:40:00+00');

UPDATE public.subscription_operations q
SET command = jsonb_set(jsonb_set(q.command, '{provider_order_id}', 'null'::jsonb),
                        '{order_operation_id}', 'null'::jsonb),
    committed_at = clock_timestamp()
WHERE q.kind = 'subscription_commerce_quotes'
  AND q.command->'quote'->>'purpose' = 'purchase'
  AND q.command->'quote'->'subject'->>'id' = 'cf9beec4-4969-4a44-b841-25851dff5d1f'
  AND q.committed_at >= '2026-12-09 06:40:00+00'
  AND NOT EXISTS (SELECT 1 FROM public.subscription_operations s
                   WHERE s.kind = 'subscription_commerce_settlements'
                     AND (s.command->>'quote_id') = (q.command->>'id'))
  AND NOT EXISTS (SELECT 1 FROM public.subscription_operations c
                   WHERE c.kind = 'subscription_commerce_captures'
                     AND (c.command->>'quote_id') = (q.command->>'id'));

COMMIT;
