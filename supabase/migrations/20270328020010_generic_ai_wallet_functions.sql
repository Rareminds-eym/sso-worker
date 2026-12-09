BEGIN;

-- All wallet mutations serialize by subject/product, then lock operation and
-- accounts. No timeout or client cancellation automatically releases a hold.
CREATE FUNCTION public.grant_ai_wallet_credits(
  p_user_id uuid,p_product_id uuid,p_scope text,p_amount numeric,p_source_key text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE a public.user_ai_credit_accounts%ROWTYPE; l public.ai_credit_ledger%ROWTYPE;
  settings public.ai_credit_wallet_settings%ROWTYPE;
BEGIN
  IF p_user_id IS NULL OR p_product_id IS NULL OR p_scope IS NULL
    OR NOT (p_scope='ai_shared' OR p_scope ~ '^feature:[a-z0-9][a-z0-9._-]{0,95}$')
    OR p_amount IS NULL OR p_amount<=0 OR p_amount>'999999999999.999999999999'::numeric
    OR p_amount<>round(p_amount,12) OR p_source_key IS NULL OR length(p_source_key) NOT BETWEEN 1 AND 160 THEN
    RETURN jsonb_build_object('ok',false,'error','INVALID_INPUT');
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(p_user_id::text||':'||p_product_id::text,0));
  SELECT * INTO settings FROM public.ai_credit_wallet_settings WHERE product_id=p_product_id;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'error','NO_WALLET_SETTINGS'); END IF;
  IF EXISTS(SELECT 1 FROM public.user_ai_credit_accounts
    WHERE user_id=p_user_id AND product_id=p_product_id AND scope=ANY(settings.legacy_scopes)
      AND migrated_to_account_id IS NULL) THEN
    RETURN jsonb_build_object('ok',false,'error','LEGACY_MIGRATION_REQUIRED');
  END IF;
  SELECT * INTO l FROM public.ai_credit_ledger WHERE idempotency_key='wallet-grant:'||p_source_key;
  IF FOUND THEN
    SELECT * INTO a FROM public.user_ai_credit_accounts WHERE id=l.account_id;
    IF a.user_id<>p_user_id OR a.product_id<>p_product_id OR a.scope<>p_scope OR l.credit_delta<>p_amount THEN
      RETURN jsonb_build_object('ok',false,'error','IDENTITY_CONFLICT');
    END IF;
    RETURN jsonb_build_object('ok',true,'duplicate',true,'account_id',a.id);
  END IF;
  INSERT INTO public.user_ai_credit_accounts(user_id,product_id,scope,granted_credits,spent_credits)
    VALUES(p_user_id,p_product_id,p_scope,0,0) ON CONFLICT(user_id,product_id,scope) DO NOTHING;
  SELECT * INTO a FROM public.user_ai_credit_accounts
    WHERE user_id=p_user_id AND product_id=p_product_id AND scope=p_scope FOR UPDATE;
  INSERT INTO public.ai_credit_ledger(account_id,kind,credit_delta,idempotency_key)
    VALUES(a.id,'grant',p_amount,'wallet-grant:'||p_source_key);
  UPDATE public.user_ai_credit_accounts SET granted_credits=granted_credits+p_amount,
    revision=revision+1,updated_at=now() WHERE id=a.id;
  INSERT INTO public.ai_credit_sync_outbox(account_id,revision)
    SELECT id,revision FROM public.user_ai_credit_accounts WHERE id=a.id;
  RETURN jsonb_build_object('ok',true,'duplicate',false,'account_id',a.id);
EXCEPTION WHEN unique_violation THEN
  RETURN jsonb_build_object('ok',false,'error','IDENTITY_CONFLICT');
END $$;

CREATE FUNCTION public.get_ai_wallet(p_user_id uuid,p_product_id uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE settings public.ai_credit_wallet_settings%ROWTYPE; result jsonb;
BEGIN
  IF p_user_id IS NULL OR p_product_id IS NULL THEN RETURN jsonb_build_object('ok',false,'error','INVALID_INPUT'); END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(p_user_id::text||':'||p_product_id::text,0));
  SELECT * INTO settings FROM public.ai_credit_wallet_settings WHERE product_id=p_product_id;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'error','NO_WALLET_SETTINGS'); END IF;
  IF settings.starter_credits>0 THEN
    result:=public.grant_ai_wallet_credits(p_user_id,p_product_id,'ai_shared',settings.starter_credits,
      'starter:v1:'||p_product_id::text||':'||p_user_id::text);
    -- Starter amount changes apply to new users only. Existing grants retain
    -- their historical amount instead of conflicting or granting a second time.
    IF result->>'error'='IDENTITY_CONFLICT' AND EXISTS(
      SELECT 1 FROM public.ai_credit_ledger l JOIN public.user_ai_credit_accounts a ON a.id=l.account_id
      WHERE a.user_id=p_user_id AND a.product_id=p_product_id AND a.scope='ai_shared'
        AND l.idempotency_key='wallet-grant:starter:v1:'||p_product_id::text||':'||p_user_id::text
    ) THEN result:=jsonb_build_object('ok',true); END IF;
    IF result->>'ok'<>'true' THEN RETURN result; END IF;
  ELSE
    IF EXISTS(SELECT 1 FROM public.user_ai_credit_accounts WHERE user_id=p_user_id AND product_id=p_product_id
      AND scope=ANY(settings.legacy_scopes) AND migrated_to_account_id IS NULL) THEN
      RETURN jsonb_build_object('ok',false,'error','LEGACY_MIGRATION_REQUIRED'); END IF;
    INSERT INTO public.user_ai_credit_accounts(user_id,product_id,scope,granted_credits,spent_credits)
      VALUES(p_user_id,p_product_id,'ai_shared',0,0) ON CONFLICT(user_id,product_id,scope) DO NOTHING;
  END IF;
  RETURN jsonb_build_object('ok',true,'product_id',p_product_id,'accounts',(
    SELECT coalesce(jsonb_agg(jsonb_build_object('account_id',id,'scope',scope,
      'granted_credits',granted_credits::text,'spent_credits',spent_credits::text,
      'reserved_credits',reserved_credits::text,
      'available_credits',greatest(0,granted_credits-spent_credits-reserved_credits)::numeric(24,12)::text,
      'revision',revision) ORDER BY scope),'[]'::jsonb)
    FROM public.user_ai_credit_accounts WHERE user_id=p_user_id AND product_id=p_product_id
      AND (scope='ai_shared' OR scope LIKE 'feature:%')));
END $$;

CREATE FUNCTION public.reserve_ai_wallet_operation(
  p_user_id uuid,p_product_id uuid,p_feature_key text,p_operation_id text,p_execution_id text,
  p_payload_hash text,p_max_credits numeric
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE f public.ai_credit_funding_policies%ROWTYPE; o public.ai_credit_wallet_operations%ROWTYPE;
  a public.user_ai_credit_accounts%ROWTYPE; r jsonb; needed numeric; portion numeric;
  scopes text[]; total numeric;
BEGIN
  IF p_user_id IS NULL OR p_product_id IS NULL OR p_feature_key IS NULL
    OR p_feature_key !~ '^[a-z0-9][a-z0-9._-]{0,95}$'
    OR p_operation_id IS NULL OR length(p_operation_id) NOT BETWEEN 1 AND 128
    OR p_execution_id IS NULL OR length(p_execution_id) NOT BETWEEN 1 AND 128
    OR p_payload_hash IS NULL OR length(p_payload_hash) NOT BETWEEN 1 AND 256
    OR p_max_credits IS NULL OR p_max_credits<=0 OR p_max_credits>'999999999999.999999999999'::numeric
    OR p_max_credits<>round(p_max_credits,12) THEN RETURN jsonb_build_object('ok',false,'error','INVALID_INPUT'); END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(p_user_id::text||':'||p_product_id::text,0));
  SELECT * INTO o FROM public.ai_credit_wallet_operations
    WHERE user_id=p_user_id AND product_id=p_product_id AND operation_id=p_operation_id;
  IF FOUND THEN
    IF o.feature_key<>p_feature_key OR o.execution_id<>p_execution_id OR o.payload_hash<>p_payload_hash
      OR o.reserved_credits<>p_max_credits THEN RETURN jsonb_build_object('ok',false,'error','IDENTITY_CONFLICT'); END IF;
    RETURN jsonb_build_object('ok',true,'duplicate',true,'operation_record_id',o.id,'state',o.state);
  END IF;
  IF EXISTS(SELECT 1 FROM public.ai_credit_wallet_operations
    WHERE user_id=p_user_id AND product_id=p_product_id AND execution_id=p_execution_id) THEN
    RETURN jsonb_build_object('ok',false,'error','IDENTITY_CONFLICT');
  END IF;
  SELECT f0.* INTO f FROM public.ai_credit_funding_policies f0
    JOIN public.ai_credit_policies c ON c.id=f0.conversion_policy_id AND c.product_id=f0.product_id
    WHERE f0.product_id=p_product_id AND f0.feature_key=p_feature_key AND f0.active
      AND c.markup_percent BETWEEN 0 AND 999999999999 AND c.usd_per_credit>0 AND c.usd_per_credit<=999999999999;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'error','NO_FUNDING_POLICY'); END IF;
  r:=public.get_ai_wallet(p_user_id,p_product_id);
  IF r->>'ok'<>'true' THEN RETURN r; END IF;
  scopes:=CASE f.mode WHEN 'shared' THEN ARRAY['ai_shared'] WHEN 'feature_specific' THEN ARRAY['feature:'||p_feature_key]
    ELSE ARRAY['feature:'||p_feature_key,'ai_shared'] END;
  -- Lock every eligible existing account in deterministic UUID order.
  PERFORM 1 FROM public.user_ai_credit_accounts WHERE user_id=p_user_id AND product_id=p_product_id
    AND scope=ANY(scopes) ORDER BY id FOR UPDATE;
  SELECT coalesce(sum(greatest(0,granted_credits-spent_credits-reserved_credits)),0) INTO total
    FROM public.user_ai_credit_accounts WHERE user_id=p_user_id AND product_id=p_product_id AND scope=ANY(scopes);
  IF total<p_max_credits THEN RETURN jsonb_build_object('ok',false,'error','EXHAUSTED','available_credits',total::text); END IF;
  INSERT INTO public.ai_credit_wallet_operations(user_id,product_id,feature_key,operation_id,execution_id,
    payload_hash,funding_policy_id,reserved_credits)
    VALUES(p_user_id,p_product_id,p_feature_key,p_operation_id,p_execution_id,p_payload_hash,f.id,p_max_credits)
    RETURNING * INTO o;
  needed:=p_max_credits;
  FOR a IN SELECT * FROM public.user_ai_credit_accounts WHERE user_id=p_user_id AND product_id=p_product_id
    AND scope=ANY(scopes) ORDER BY array_position(scopes,scope) LOOP
    portion:=least(needed,greatest(0,a.granted_credits-a.spent_credits-a.reserved_credits));
    IF portion>0 THEN
      INSERT INTO public.ai_credit_wallet_allocations(operation_id,account_id,priority,reserved_credits)
        VALUES(o.id,a.id,array_position(scopes,a.scope)::smallint,portion);
      UPDATE public.user_ai_credit_accounts SET reserved_credits=reserved_credits+portion,
        revision=revision+1,updated_at=now() WHERE id=a.id;
      INSERT INTO public.ai_credit_sync_outbox(account_id,revision)
        SELECT id,revision FROM public.user_ai_credit_accounts WHERE id=a.id;
      needed:=needed-portion;
    END IF;
    EXIT WHEN needed=0;
  END LOOP;
  RETURN jsonb_build_object('ok',true,'duplicate',false,'operation_record_id',o.id,'state',o.state,
    'funding_policy_id',f.id,'reserved_credits',p_max_credits::text);
END $$;

-- Prepare persists BEFORE provider dispatch. Replaying preparation is not
-- authorization to dispatch twice: the caller must reconcile dispatched IDs.
CREATE FUNCTION public.record_ai_wallet_invocation(
  p_operation_id uuid,p_invocation_id uuid,p_model text,p_transition text,p_log_id text DEFAULT NULL,p_cost_usd numeric DEFAULT NULL
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE o public.ai_credit_wallet_operations%ROWTYPE; i public.ai_credit_wallet_invocations%ROWTYPE;
BEGIN
  IF p_operation_id IS NULL OR p_invocation_id IS NULL OR p_model IS NULL OR length(p_model) NOT BETWEEN 1 AND 256
    OR p_transition IS NULL OR p_transition NOT IN ('prepared','dispatched','resolved','not_dispatched') THEN
    RETURN jsonb_build_object('ok',false,'error','INVALID_INPUT'); END IF;
  IF p_transition='resolved' THEN
    IF p_log_id IS NULL OR length(p_log_id) NOT BETWEEN 1 AND 256 OR p_cost_usd IS NULL
      OR p_cost_usd<0 OR p_cost_usd>'999999999999.999999999999'::numeric
      OR p_cost_usd<>round(p_cost_usd,12) THEN RETURN jsonb_build_object('ok',false,'error','INVALID_INPUT'); END IF;
  ELSIF p_log_id IS NOT NULL OR p_cost_usd IS NOT NULL THEN RETURN jsonb_build_object('ok',false,'error','INVALID_INPUT'); END IF;
  SELECT * INTO o FROM public.ai_credit_wallet_operations WHERE id=p_operation_id;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'error','NO_OPERATION'); END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(o.user_id::text||':'||o.product_id::text,0));
  SELECT * INTO o FROM public.ai_credit_wallet_operations WHERE id=p_operation_id FOR UPDATE;
  SELECT * INTO i FROM public.ai_credit_wallet_invocations WHERE id=p_invocation_id;
  IF FOUND THEN
    IF i.operation_id<>p_operation_id OR i.model<>p_model THEN RETURN jsonb_build_object('ok',false,'error','IDENTITY_CONFLICT'); END IF;
    IF i.state=p_transition THEN
      IF i.log_id IS DISTINCT FROM p_log_id OR i.cost_usd IS DISTINCT FROM p_cost_usd THEN
        RETURN jsonb_build_object('ok',false,'error','IDENTITY_CONFLICT'); END IF;
      RETURN jsonb_build_object('ok',true,'duplicate',true,'state',i.state);
    END IF;
    IF o.state IN ('settled','released') OR NOT (
      (i.state='prepared' AND p_transition IN ('dispatched','not_dispatched')) OR
      (i.state='dispatched' AND p_transition='resolved')) THEN
      RETURN jsonb_build_object('ok',false,'error','INVALID_TRANSITION'); END IF;
    IF p_transition='resolved' AND EXISTS(SELECT 1 FROM public.ai_credit_wallet_invocations WHERE log_id=p_log_id AND id<>p_invocation_id) THEN
      RETURN jsonb_build_object('ok',false,'error','EVIDENCE_CONFLICT'); END IF;
    UPDATE public.ai_credit_wallet_invocations SET state=p_transition,log_id=p_log_id,cost_usd=p_cost_usd WHERE id=i.id;
    IF p_transition='dispatched' THEN
      UPDATE public.ai_credit_wallet_operations SET state='dispatched' WHERE id=o.id AND state='reserved';
    END IF;
  ELSE
    IF p_transition<>'prepared' OR o.state NOT IN ('reserved','dispatched') THEN
      RETURN jsonb_build_object('ok',false,'error','INVALID_TRANSITION'); END IF;
    INSERT INTO public.ai_credit_wallet_invocations(id,operation_id,model) VALUES(p_invocation_id,p_operation_id,p_model);
  END IF;
  RETURN jsonb_build_object('ok',true,'duplicate',false,'state',p_transition);
EXCEPTION WHEN unique_violation THEN
  RETURN jsonb_build_object('ok',false,'error','EVIDENCE_CONFLICT');
END $$;

-- Calling finalization seals the operation against additional invocations.
-- Cost evidence is verified by the trusted Gateway adapter before recording it.
CREATE FUNCTION public.finalize_ai_wallet_operation(p_operation_id uuid,p_no_dispatch boolean DEFAULT false)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE o public.ai_credit_wallet_operations%ROWTYPE; c public.ai_credit_policies%ROWTYPE;
  a public.ai_credit_wallet_allocations%ROWTYPE; credits numeric; cost numeric; remaining numeric; charge numeric;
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
    SELECT c0.* INTO c FROM public.ai_credit_policies c0 JOIN public.ai_credit_funding_policies f
      ON f.conversion_policy_id=c0.id WHERE f.id=o.funding_policy_id;
    SELECT coalesce(sum(cost_usd),0) INTO cost FROM public.ai_credit_wallet_invocations WHERE operation_id=o.id AND state='resolved';
    -- Scale before division so very small nonzero costs cannot round to zero
    -- before rounding the charge up to the smallest supported credit unit.
    credits:=ceil(cost*(100+c.markup_percent)*1000000000000/(100*c.usd_per_credit))/1000000000000;
    IF credits>o.reserved_credits THEN RETURN jsonb_build_object('ok',false,'error','RESERVATION_EXCEEDED',
      'required_credits',credits::text); END IF;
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

-- Recovery reads are scoped by the same trusted subject/product identity.
CREATE FUNCTION public.get_ai_wallet_operation(p_user_id uuid,p_product_id uuid,p_operation_id text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE o public.ai_credit_wallet_operations%ROWTYPE;
BEGIN
  IF p_user_id IS NULL OR p_product_id IS NULL OR p_operation_id IS NULL
    OR length(p_operation_id) NOT BETWEEN 1 AND 128 THEN RETURN jsonb_build_object('ok',false,'error','INVALID_INPUT'); END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(p_user_id::text||':'||p_product_id::text,0));
  SELECT * INTO o FROM public.ai_credit_wallet_operations WHERE user_id=p_user_id AND product_id=p_product_id AND operation_id=p_operation_id;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'error','NO_OPERATION'); END IF;
  RETURN jsonb_build_object('ok',true,'operation_record_id',o.id,'execution_id',o.execution_id,
    'feature_key',o.feature_key,'payload_hash',o.payload_hash,'state',o.state,
    'funding_policy_id',o.funding_policy_id,'reserved_credits',o.reserved_credits::text,'credits_used',o.settled_credits::text,
    'allocations',(SELECT coalesce(jsonb_agg(jsonb_build_object('account_id',a.account_id,
      'priority',a.priority,'reserved_credits',a.reserved_credits::text,'spent_credits',a.spent_credits::text) ORDER BY priority),'[]'::jsonb)
      FROM public.ai_credit_wallet_allocations a WHERE a.operation_id=o.id),
    'invocations',(SELECT coalesce(jsonb_agg(jsonb_build_object('invocation_id',i.id,'model',i.model,
      'state',i.state,'log_id',i.log_id,'cost_usd',i.cost_usd::text) ORDER BY created_at,id),'[]'::jsonb)
      FROM public.ai_credit_wallet_invocations i WHERE i.operation_id=o.id));
END $$;

REVOKE ALL ON FUNCTION public.grant_ai_wallet_credits(uuid,uuid,text,numeric,text),
  public.get_ai_wallet_operation(uuid,uuid,text),
  public.get_ai_wallet(uuid,uuid),public.reserve_ai_wallet_operation(uuid,uuid,text,text,text,text,numeric),
  public.record_ai_wallet_invocation(uuid,uuid,text,text,text,numeric),
  public.finalize_ai_wallet_operation(uuid,boolean) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.grant_ai_wallet_credits(uuid,uuid,text,numeric,text),
  public.get_ai_wallet_operation(uuid,uuid,text),
  public.get_ai_wallet(uuid,uuid),public.reserve_ai_wallet_operation(uuid,uuid,text,text,text,text,numeric),
  public.record_ai_wallet_invocation(uuid,uuid,text,text,text,numeric),
  public.finalize_ai_wallet_operation(uuid,boolean) TO service_role;
COMMIT;
