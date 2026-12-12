-- WS3 phase-2 correction: evidence kinds without a natural operation id
-- (captures keyed by event_id, usage valuations) must allow NULL operation_id.
-- The column kept its NOT NULL from the original operation_id primary key;
-- the surrogate id PK and partial unique index superseded it.
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '15s';

DO $nnull$
BEGIN
  IF to_regclass('public.subscription_operations') IS NULL THEN RETURN; END IF;
  EXECUTE 'ALTER TABLE public.subscription_operations ALTER COLUMN operation_id DROP NOT NULL';
END
$nnull$;

COMMIT;
