-- Generic AI wallet. Additive foundation; no existing Career account is changed.
-- No browser access and no automatic runtime billing cutover.
BEGIN;

ALTER TABLE public.user_ai_credit_accounts
  ADD COLUMN reserved_credits numeric(24,12) NOT NULL DEFAULT 0 CHECK (reserved_credits >= 0),
  ADD COLUMN migrated_to_account_id uuid REFERENCES public.user_ai_credit_accounts(id);

CREATE TABLE public.ai_credit_wallet_settings (
  product_id uuid PRIMARY KEY REFERENCES public.products(id),
  starter_credits numeric(24,12) NOT NULL DEFAULT 30 CHECK (starter_credits >= 0),
  -- Explicit migration configuration, not a feature list in the accounting engine.
  legacy_scopes text[] NOT NULL DEFAULT '{}'
    CHECK (NOT legacy_scopes && ARRAY['ai_shared']::text[] AND array_position(legacy_scopes,NULL) IS NULL)
);

CREATE TABLE public.ai_credit_funding_policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  product_id uuid NOT NULL REFERENCES public.products(id),
  feature_key text NOT NULL CHECK (feature_key ~ '^[a-z0-9][a-z0-9._-]{0,95}$'),
  mode text NOT NULL CHECK (mode IN ('shared','feature_specific','combined')),
  conversion_policy_id uuid NOT NULL REFERENCES public.ai_credit_policies(id),
  active boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX ai_credit_funding_policies_active
  ON public.ai_credit_funding_policies(product_id,feature_key) WHERE active;

CREATE TABLE public.ai_credit_wallet_operations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES public.users(id),
  product_id uuid NOT NULL REFERENCES public.products(id),
  feature_key text NOT NULL,
  operation_id text NOT NULL CHECK (length(operation_id) BETWEEN 1 AND 128),
  execution_id text NOT NULL CHECK (length(execution_id) BETWEEN 1 AND 128),
  payload_hash text NOT NULL CHECK (length(payload_hash) BETWEEN 1 AND 256),
  funding_policy_id uuid NOT NULL REFERENCES public.ai_credit_funding_policies(id),
  reserved_credits numeric(24,12) NOT NULL CHECK (reserved_credits > 0),
  settled_credits numeric(24,12),
  state text NOT NULL DEFAULT 'reserved'
    CHECK (state IN ('reserved','dispatched','pending_cost','settled','released')),
  created_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  UNIQUE(user_id,product_id,operation_id),
  UNIQUE(user_id,product_id,execution_id)
);

CREATE TABLE public.ai_credit_wallet_allocations (
  operation_id uuid NOT NULL REFERENCES public.ai_credit_wallet_operations(id),
  account_id uuid NOT NULL REFERENCES public.user_ai_credit_accounts(id),
  priority smallint NOT NULL CHECK (priority IN (1,2)),
  reserved_credits numeric(24,12) NOT NULL CHECK (reserved_credits > 0),
  spent_credits numeric(24,12),
  PRIMARY KEY(operation_id,account_id),
  UNIQUE(operation_id,priority)
);

CREATE TABLE public.ai_credit_wallet_invocations (
  id uuid PRIMARY KEY,
  operation_id uuid NOT NULL REFERENCES public.ai_credit_wallet_operations(id),
  model text NOT NULL CHECK (length(model) BETWEEN 1 AND 256),
  state text NOT NULL DEFAULT 'prepared' CHECK (state IN ('prepared','dispatched','resolved','not_dispatched')),
  -- A verified provider log cannot fund two invocations or two operations.
  log_id text UNIQUE CHECK (length(log_id) BETWEEN 1 AND 256),
  cost_usd numeric(24,12) CHECK (cost_usd >= 0 AND cost_usd <> 'NaN'::numeric),
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((state = 'resolved' AND log_id IS NOT NULL AND cost_usd IS NOT NULL)
      OR (state <> 'resolved' AND log_id IS NULL AND cost_usd IS NULL))
);
CREATE INDEX ai_credit_wallet_invocations_operation ON public.ai_credit_wallet_invocations(operation_id);

ALTER TABLE public.ai_credit_ledger ADD COLUMN wallet_operation_id uuid
  REFERENCES public.ai_credit_wallet_operations(id);

ALTER TABLE public.ai_credit_wallet_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_credit_funding_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_credit_wallet_operations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_credit_wallet_allocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_credit_wallet_invocations ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.ai_credit_wallet_settings, public.ai_credit_funding_policies,
  public.ai_credit_wallet_operations, public.ai_credit_wallet_allocations,
  public.ai_credit_wallet_invocations FROM PUBLIC, anon, authenticated;
GRANT ALL ON public.ai_credit_wallet_settings, public.ai_credit_funding_policies,
  public.ai_credit_wallet_operations, public.ai_credit_wallet_allocations,
  public.ai_credit_wallet_invocations TO service_role;

CREATE FUNCTION public.guard_ai_funding_policy_terms()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
  IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Funding policies are retained'; END IF;
  IF ROW(NEW.id,NEW.product_id,NEW.feature_key,NEW.mode,NEW.conversion_policy_id,NEW.created_at)
    IS DISTINCT FROM ROW(OLD.id,OLD.product_id,OLD.feature_key,OLD.mode,OLD.conversion_policy_id,OLD.created_at) THEN
    RAISE EXCEPTION 'Funding policy terms are immutable; rotate the policy';
  END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.guard_ai_funding_policy_terms() FROM PUBLIC;
CREATE TRIGGER ai_funding_policy_terms_immutable BEFORE UPDATE OR DELETE
  ON public.ai_credit_funding_policies FOR EACH ROW EXECUTE FUNCTION public.guard_ai_funding_policy_terms();

-- Migration configuration only. No accounts or grants created by this seed.
INSERT INTO public.ai_credit_wallet_settings(product_id,starter_credits,legacy_scopes)
SELECT id,30,ARRAY['career_ai'] FROM public.products WHERE code='skillpassport'
ON CONFLICT(product_id) DO NOTHING;
COMMIT;
