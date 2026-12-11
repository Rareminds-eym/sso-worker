-- WS3 phase 1 (additive): lifecycle columns backfilled from lifecycle_state JSONB.
-- Code still reads lifecycle_state today; a later slice switches reads to columns and
-- drops lifecycle_state/lifecycle_policy JSONB. Guarded: on a fresh database the
-- lifecycle columns do not exist yet at this timestamp, so this is a no-op there.
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '15s';

DO $phase1$
BEGIN
  IF to_regclass('public.subscriptions') IS NULL
     OR NOT EXISTS (SELECT 1 FROM information_schema.columns
                    WHERE table_schema = 'public' AND table_name = 'subscriptions' AND column_name = 'lifecycle_state') THEN
    RETURN;
  END IF;

  ALTER TABLE public.subscriptions
    ADD COLUMN IF NOT EXISTS lifecycle_version integer,
    ADD COLUMN IF NOT EXISTS trial_ends_at timestamptz,
    ADD COLUMN IF NOT EXISTS payment_failed_at timestamptz,
    ADD COLUMN IF NOT EXISTS scheduled_change jsonb,
    ADD COLUMN IF NOT EXISTS downgraded_at timestamptz,
    ADD COLUMN IF NOT EXISTS validity text;

  UPDATE public.subscriptions SET
    lifecycle_version = (lifecycle_state->>'version')::numeric::integer,
    trial_ends_at = CASE WHEN lifecycle_state->>'trialEndsAt' IS NULL THEN NULL
      ELSE to_timestamp((lifecycle_state->>'trialEndsAt')::numeric / 1000.0) END,
    payment_failed_at = CASE WHEN lifecycle_state->>'paymentFailedAt' IS NULL THEN NULL
      ELSE to_timestamp((lifecycle_state->>'paymentFailedAt')::numeric / 1000.0) END,
    scheduled_change = lifecycle_state->'scheduledChange',
    downgraded_at = CASE WHEN lifecycle_state->>'downgradedAt' IS NULL THEN NULL
      ELSE to_timestamp((lifecycle_state->>'downgradedAt')::numeric / 1000.0) END,
    validity = lifecycle_state->>'validity'
  WHERE lifecycle_state IS NOT NULL;
END
$phase1$;

COMMIT;
