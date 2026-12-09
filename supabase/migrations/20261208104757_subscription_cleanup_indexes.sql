-- WS3 cleanup (SSO side): one-active org subscription backstop + unique Razorpay order id.
-- Local probes before this migration: 0 duplicate active org subscriptions, 0 duplicate
-- razorpay_order_id values. On a database where duplicates exist this migration FAILS at
-- index creation by design — dedupe first, do not force.
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '15s';

CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_active_org_subscription
  ON public.subscriptions (organization_id)
  WHERE is_organization_subscription AND status IN ('active', 'pending', 'grace_period')
    AND organization_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_subscription_order
  ON public.subscriptions (razorpay_order_id)
  WHERE razorpay_order_id IS NOT NULL;

COMMIT;
