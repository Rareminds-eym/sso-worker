-- Connect generic execution billing. Holds are provisional, not per-request prices.
BEGIN;
ALTER TABLE public.ai_credit_funding_policies
  ADD COLUMN reservation_credits numeric(24,12) NOT NULL DEFAULT 1 CHECK (reservation_credits>0),
  ADD COLUMN expand_on_settlement boolean NOT NULL DEFAULT false;
CREATE OR REPLACE FUNCTION public.guard_ai_funding_policy_terms()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
  IF TG_OP='DELETE' THEN RAISE EXCEPTION 'Funding policies are retained'; END IF;
  IF (to_jsonb(NEW)-'active') IS DISTINCT FROM (to_jsonb(OLD)-'active') THEN
    RAISE EXCEPTION 'Funding policy terms are immutable; rotate the policy'; END IF;
  RETURN NEW;
END $$;

-- SSO chooses the hold from a pinned feature policy, never the browser.
CREATE FUNCTION public.begin_ai_wallet_execution(p_user_id uuid,p_product_id uuid,p_feature_key text,
  p_operation_id text,p_execution_id text,p_payload_hash text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE f public.ai_credit_funding_policies%ROWTYPE; o public.ai_credit_wallet_operations%ROWTYPE;
  r jsonb; available numeric; scopes text[];
BEGIN
  IF p_user_id IS NULL OR p_product_id IS NULL THEN RETURN jsonb_build_object('ok',false,'error','INVALID_INPUT'); END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(p_user_id::text||':'||p_product_id::text,0));
  SELECT * INTO o FROM public.ai_credit_wallet_operations WHERE user_id=p_user_id AND product_id=p_product_id AND operation_id=p_operation_id;
  IF FOUND THEN
    IF o.feature_key IS DISTINCT FROM p_feature_key OR o.execution_id IS DISTINCT FROM p_execution_id OR o.payload_hash IS DISTINCT FROM p_payload_hash THEN
      RETURN jsonb_build_object('ok',false,'error','IDENTITY_CONFLICT'); END IF;
    RETURN jsonb_build_object('ok',true,'duplicate',true,'operation_record_id',o.id,'state',o.state);
  END IF;
  SELECT * INTO f FROM public.ai_credit_funding_policies WHERE product_id=p_product_id AND feature_key=p_feature_key AND active FOR SHARE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'error','NO_FUNDING_POLICY'); END IF;
  r:=public.get_ai_wallet(p_user_id,p_product_id);
  IF r->>'error'='LEGACY_MIGRATION_REQUIRED' THEN
    r:=public.migrate_ai_wallet_legacy_user(p_user_id,p_product_id);
    IF r->>'ok'<>'true' THEN RETURN r; END IF;
    r:=public.get_ai_wallet(p_user_id,p_product_id);
  END IF;
  IF r->>'ok'<>'true' THEN RETURN r; END IF;
  scopes:=CASE f.mode WHEN 'shared' THEN ARRAY['ai_shared'] WHEN 'feature_specific' THEN ARRAY['feature:'||p_feature_key]
    ELSE ARRAY['feature:'||p_feature_key,'ai_shared'] END;
  SELECT coalesce(sum(greatest(0,granted_credits-spent_credits-reserved_credits)),0) INTO available
    FROM public.user_ai_credit_accounts WHERE user_id=p_user_id AND product_id=p_product_id AND scope=ANY(scopes);
  IF available<=0 THEN RETURN jsonb_build_object('ok',false,'error','EXHAUSTED'); END IF;
  RETURN public.reserve_ai_wallet_operation(p_user_id,p_product_id,p_feature_key,p_operation_id,p_execution_id,p_payload_hash,least(f.reservation_credits,available));
END $$;
REVOKE ALL ON FUNCTION public.begin_ai_wallet_execution(uuid,uuid,text,text,text,text) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.begin_ai_wallet_execution(uuid,uuid,text,text,text,text) TO service_role;

CREATE OR REPLACE FUNCTION public.finalize_ai_wallet_operation(p_operation_id uuid,p_no_dispatch boolean DEFAULT false)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE o public.ai_credit_wallet_operations%ROWTYPE; c public.ai_credit_policies%ROWTYPE;
  a public.ai_credit_wallet_allocations%ROWTYPE; credits numeric; cost numeric; remaining numeric; charge numeric;
  f public.ai_credit_funding_policies%ROWTYPE; acct public.user_ai_credit_accounts%ROWTYPE;
  scopes text[]; available numeric; extra numeric; portion numeric;
BEGIN
  IF p_operation_id IS NULL OR p_no_dispatch IS NULL THEN RETURN jsonb_build_object('ok',false,'error','INVALID_INPUT'); END IF;
  SELECT * INTO o FROM public.ai_credit_wallet_operations WHERE id=p_operation_id;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'error','NO_OPERATION'); END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(o.user_id::text||':'||o.product_id::text,0));
  SELECT * INTO o FROM public.ai_credit_wallet_operations WHERE id=p_operation_id FOR UPDATE;
  IF o.state IN ('settled','released') THEN RETURN jsonb_build_object('ok',true,'duplicate',true,
    'state',o.state,'credits_used',o.settled_credits::text); END IF;
  UPDATE public.ai_credit_wallet_operations SET state='pending_cost' WHERE id=o.id;
  IF p_no_dispatch THEN
    IF EXISTS(SELECT 1 FROM public.ai_credit_wallet_invocations WHERE operation_id=o.id AND state IN ('dispatched','resolved')) THEN
      RETURN jsonb_build_object('ok',false,'error','DISPATCHED'); END IF;
    UPDATE public.ai_credit_wallet_invocations SET state='not_dispatched' WHERE operation_id=o.id AND state='prepared';
    credits:=0;
  ELSE
    IF EXISTS(SELECT 1 FROM public.ai_credit_wallet_invocations WHERE operation_id=o.id AND state IN ('prepared','dispatched')) THEN
      RETURN jsonb_build_object('ok',false,'error','PENDING_COST'); END IF;
    SELECT c0.* INTO c FROM public.ai_credit_policies c0 JOIN public.ai_credit_funding_policies fp
      ON fp.conversion_policy_id=c0.id WHERE fp.id=o.funding_policy_id;
    SELECT coalesce(sum(cost_usd),0) INTO cost FROM public.ai_credit_wallet_invocations WHERE operation_id=o.id AND state='resolved';
    -- Scale before division so very small nonzero costs cannot round to zero
    -- before rounding the charge up to the smallest supported credit unit.
    credits:=ceil(cost*(100+c.markup_percent)*1000000000000/(100*c.usd_per_credit))/1000000000000;
    IF credits>o.reserved_credits THEN
      SELECT * INTO f FROM public.ai_credit_funding_policies WHERE id=o.funding_policy_id;
      IF NOT f.expand_on_settlement THEN RETURN jsonb_build_object('ok',false,'error','RESERVATION_EXCEEDED','required_credits',credits::text); END IF;
      scopes:=CASE f.mode WHEN 'shared' THEN ARRAY['ai_shared'] WHEN 'feature_specific' THEN ARRAY['feature:'||o.feature_key]
        ELSE ARRAY['feature:'||o.feature_key,'ai_shared'] END;
      PERFORM 1 FROM public.user_ai_credit_accounts WHERE user_id=o.user_id AND product_id=o.product_id AND scope=ANY(scopes) ORDER BY id FOR UPDATE;
      SELECT coalesce(sum(greatest(0,granted_credits-spent_credits-reserved_credits)),0) INTO available
        FROM public.user_ai_credit_accounts WHERE user_id=o.user_id AND product_id=o.product_id AND scope=ANY(scopes);
      extra:=credits-o.reserved_credits;
      IF available<extra THEN RETURN jsonb_build_object('ok',false,'error','RESERVATION_EXCEEDED','required_credits',credits::text); END IF;
      FOR acct IN SELECT * FROM public.user_ai_credit_accounts WHERE user_id=o.user_id AND product_id=o.product_id AND scope=ANY(scopes)
        ORDER BY array_position(scopes,scope) LOOP
        portion:=least(extra,greatest(0,acct.granted_credits-acct.spent_credits-acct.reserved_credits));
        IF portion>0 THEN
          INSERT INTO public.ai_credit_wallet_allocations(operation_id,account_id,priority,reserved_credits)
            VALUES(o.id,acct.id,array_position(scopes,acct.scope)::smallint,portion)
            ON CONFLICT(operation_id,account_id) DO UPDATE SET reserved_credits=ai_credit_wallet_allocations.reserved_credits+excluded.reserved_credits;
          UPDATE public.user_ai_credit_accounts SET reserved_credits=reserved_credits+portion WHERE id=acct.id;
          extra:=extra-portion;
        END IF;
        EXIT WHEN extra=0;
      END LOOP;
      UPDATE public.ai_credit_wallet_operations SET reserved_credits=credits WHERE id=o.id;
    END IF;
  END IF;
  PERFORM 1 FROM public.user_ai_credit_accounts WHERE id IN
    (SELECT account_id FROM public.ai_credit_wallet_allocations WHERE operation_id=o.id) ORDER BY id FOR UPDATE;
  remaining:=credits;
  FOR a IN SELECT * FROM public.ai_credit_wallet_allocations WHERE operation_id=o.id ORDER BY priority LOOP
    charge:=least(remaining,a.reserved_credits);
    UPDATE public.user_ai_credit_accounts SET reserved_credits=reserved_credits-a.reserved_credits,
      spent_credits=spent_credits+charge,revision=revision+1,updated_at=now() WHERE id=a.account_id;
    UPDATE public.ai_credit_wallet_allocations SET spent_credits=charge WHERE operation_id=o.id AND account_id=a.account_id;
    IF charge>0 THEN
      INSERT INTO public.ai_credit_ledger(account_id,kind,credit_delta,idempotency_key,wallet_operation_id)
        VALUES(a.account_id,'debit',-charge,'wallet-debit:'||o.id::text||':'||a.account_id::text,o.id);
    END IF;
    INSERT INTO public.ai_credit_sync_outbox(account_id,revision)
      SELECT id,revision FROM public.user_ai_credit_accounts WHERE id=a.account_id;
    remaining:=remaining-charge;
  END LOOP;
  UPDATE public.ai_credit_wallet_operations SET state=CASE WHEN p_no_dispatch THEN 'released' ELSE 'settled' END,
    settled_credits=credits,finished_at=now() WHERE id=o.id RETURNING * INTO o;
  RETURN jsonb_build_object('ok',true,'duplicate',false,'state',o.state,'credits_used',o.settled_credits::text);
END $$;


COMMIT;
