-- WS3 cleanup (SSO side): one-active org subscription backstop + unique Razorpay order id.
-- QA application (2026-12-09) found pre-existing duplicate active organization
-- subscriptions in the shared dev/QA database, so deterministic dedupe runs first,
-- atomically with index creation: the earliest row per organization (then per Razorpay
-- order id) is kept; later duplicates are cancelled (org) or have the order id moved to
-- metadata and nulled (order). Rows are never deleted; payment/audit evidence is retained.
-- On a clean database both UPDATEs are no-ops.
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '60s';

-- Keeper selection prefers lifecycle-bound rows (lifecycle_state NOT NULL) over legacy
-- unbound rows: bound rows cannot be cancelled by direct column update because their
-- lifecycle_state JSON must stay in sync and transition evidence is required, while
-- unbound duplicates cancel cleanly. The column only exists on upgraded databases
-- (fresh chains reach this migration before it is added), hence the guarded branches.
-- An organization with two bound active duplicates still fails safe at index creation.
DO $dedupe$
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.columns
              WHERE table_schema = 'public' AND table_name = 'subscriptions' AND column_name = 'lifecycle_state') THEN
    EXECUTE $q$
      UPDATE public.subscriptions AS dup
         SET status = 'cancelled',
             cancelled_at = COALESCE(dup.cancelled_at, clock_timestamp()),
             auto_renew = false,
             cancellation_reason = COALESCE(dup.cancellation_reason, 'Duplicate active subscription removed by dedupe before unique index')
       WHERE dup.is_organization_subscription
         AND dup.organization_id IS NOT NULL
         AND dup.status IN ('active', 'pending', 'grace_period')
         AND EXISTS (
           SELECT 1 FROM public.subscriptions AS keeper
            WHERE keeper.organization_id = dup.organization_id
              AND keeper.is_organization_subscription
              AND keeper.status IN ('active', 'pending', 'grace_period')
              AND (
                    (keeper.lifecycle_state IS NOT NULL AND dup.lifecycle_state IS NULL)
                    OR (
                      (keeper.lifecycle_state IS NOT NULL) IS NOT DISTINCT FROM (dup.lifecycle_state IS NOT NULL)
                      AND (
                        keeper.created_at < dup.created_at
                        OR (keeper.created_at = dup.created_at AND keeper.id < dup.id)
                      )
                    )
                  )) 
    $q$;
  ELSE
    EXECUTE $q$
      UPDATE public.subscriptions AS dup
         SET status = 'cancelled',
             cancelled_at = COALESCE(dup.cancelled_at, clock_timestamp()),
             auto_renew = false,
             cancellation_reason = COALESCE(dup.cancellation_reason, 'Duplicate active subscription removed by dedupe before unique index')
       WHERE dup.is_organization_subscription
         AND dup.organization_id IS NOT NULL
         AND dup.status IN ('active', 'pending', 'grace_period')
         AND EXISTS (
           SELECT 1 FROM public.subscriptions AS keeper
            WHERE keeper.organization_id = dup.organization_id
              AND keeper.is_organization_subscription
              AND keeper.status IN ('active', 'pending', 'grace_period')
              AND (keeper.created_at < dup.created_at
                   OR (keeper.created_at = dup.created_at AND keeper.id < dup.id)))
    $q$;
  END IF;
END
$dedupe$;

UPDATE public.subscriptions AS dup
   SET razorpay_order_id = NULL,
       metadata = COALESCE(dup.metadata, '{}'::jsonb)
                  || jsonb_build_object('dedupedRazorpayOrderId', dup.razorpay_order_id)
 WHERE dup.razorpay_order_id IS NOT NULL
   AND EXISTS (
     SELECT 1 FROM public.subscriptions AS keeper
      WHERE keeper.razorpay_order_id = dup.razorpay_order_id
        AND (keeper.created_at < dup.created_at
             OR (keeper.created_at = dup.created_at AND keeper.id < dup.id)));

CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_active_org_subscription
  ON public.subscriptions (organization_id)
  WHERE is_organization_subscription AND status IN ('active', 'pending', 'grace_period')
    AND organization_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_subscription_order
  ON public.subscriptions (razorpay_order_id)
  WHERE razorpay_order_id IS NOT NULL;

COMMIT;
