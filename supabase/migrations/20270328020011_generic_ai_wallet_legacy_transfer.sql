-- Explicit cutover primitive. Does not transfer any application accounts until
-- called by the coordinated billing migration. Retain historical source rows.
BEGIN;
CREATE FUNCTION public.guard_legacy_ai_wallet()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
  IF TG_OP='UPDATE' AND OLD.migrated_to_account_id IS NOT NULL AND
    ROW(NEW.user_id,NEW.product_id,NEW.scope,NEW.granted_credits,NEW.spent_credits,NEW.reserved_credits,NEW.migrated_to_account_id)
    IS DISTINCT FROM ROW(OLD.user_id,OLD.product_id,OLD.scope,OLD.granted_credits,OLD.spent_credits,OLD.reserved_credits,OLD.migrated_to_account_id) THEN
    RAISE EXCEPTION 'Migrated wallet financial terms are retained';
  END IF;
  -- An old initializer must not issue a second starter allowance after a new
  -- shared wallet has already been created. Existing INSERT ON CONFLICT calls
  -- remain harmless; migrated source accounts have zero spendable balance.
  IF TG_OP='INSERT' AND EXISTS(SELECT 1 FROM public.ai_credit_wallet_settings s
      WHERE s.product_id=NEW.product_id AND NEW.scope=ANY(s.legacy_scopes)) THEN
    -- Share the same lock as generic initialization to close the first-use race.
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.user_id::text||':'||NEW.product_id::text,0));
    IF EXISTS(SELECT 1 FROM public.user_ai_credit_accounts WHERE user_id=NEW.user_id AND product_id=NEW.product_id AND scope='ai_shared')
      AND NOT EXISTS(SELECT 1 FROM public.user_ai_credit_accounts WHERE user_id=NEW.user_id AND product_id=NEW.product_id AND scope=NEW.scope) THEN
      RAISE EXCEPTION 'Shared wallet initialized; legacy starter grant is disabled';
    END IF;
  END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.guard_legacy_ai_wallet() FROM PUBLIC;
CREATE TRIGGER legacy_ai_wallet_guard BEFORE INSERT OR UPDATE ON public.user_ai_credit_accounts
  FOR EACH ROW EXECUTE FUNCTION public.guard_legacy_ai_wallet();

CREATE FUNCTION public.migrate_ai_wallet_legacy_user(p_user_id uuid,p_product_id uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE settings public.ai_credit_wallet_settings%ROWTYPE; a public.user_ai_credit_accounts%ROWTYPE;
  target public.user_ai_credit_accounts%ROWTYPE; amount numeric(24,12); moved numeric(24,12):=0; marker uuid;
BEGIN
  IF p_user_id IS NULL OR p_product_id IS NULL THEN RETURN jsonb_build_object('ok',false,'error','INVALID_INPUT'); END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(p_user_id::text||':'||p_product_id::text,0));
  SELECT * INTO settings FROM public.ai_credit_wallet_settings WHERE product_id=p_product_id;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'error','NO_WALLET_SETTINGS'); END IF;
  PERFORM 1 FROM public.user_ai_credit_accounts WHERE user_id=p_user_id AND product_id=p_product_id
    AND (scope=ANY(settings.legacy_scopes) OR scope='ai_shared') ORDER BY id FOR UPDATE;
  IF NOT EXISTS(SELECT 1 FROM public.user_ai_credit_accounts WHERE user_id=p_user_id AND product_id=p_product_id
    AND scope=ANY(settings.legacy_scopes)) THEN RETURN jsonb_build_object('ok',false,'error','NO_LEGACY_ACCOUNT'); END IF;
  IF EXISTS(SELECT 1 FROM public.user_ai_credit_accounts WHERE user_id=p_user_id AND product_id=p_product_id
    AND scope=ANY(settings.legacy_scopes) AND migrated_to_account_id IS NULL
    AND (active_operation_id IS NOT NULL OR reserved_credits>0 OR spent_credits>granted_credits))
    OR EXISTS(SELECT 1 FROM public.ai_credit_operations o JOIN public.user_ai_credit_accounts source_account ON source_account.id=o.account_id
      WHERE source_account.user_id=p_user_id AND source_account.product_id=p_product_id AND source_account.scope=ANY(settings.legacy_scopes)
      AND (o.state IN ('active','pending_cost') OR EXISTS(SELECT 1 FROM public.user_ai_usage u
        WHERE u.operation_record_id=o.id AND u.cost_state IN ('pending','unresolved')))) THEN
    RETURN jsonb_build_object('ok',false,'error','LEGACY_PENDING_COST');
  END IF;
  INSERT INTO public.user_ai_credit_accounts(user_id,product_id,scope,granted_credits,spent_credits)
    VALUES(p_user_id,p_product_id,'ai_shared',0,0) ON CONFLICT(user_id,product_id,scope) DO NOTHING;
  SELECT * INTO target FROM public.user_ai_credit_accounts WHERE user_id=p_user_id AND product_id=p_product_id AND scope='ai_shared' FOR UPDATE;
  FOR a IN SELECT * FROM public.user_ai_credit_accounts WHERE user_id=p_user_id AND product_id=p_product_id
    AND scope=ANY(settings.legacy_scopes) AND migrated_to_account_id IS NULL ORDER BY id LOOP
    amount:=a.granted_credits-a.spent_credits;
    UPDATE public.user_ai_credit_accounts SET granted_credits=spent_credits,migrated_to_account_id=target.id,
      revision=revision+1,updated_at=now() WHERE id=a.id;
    INSERT INTO public.ai_credit_ledger(account_id,kind,credit_delta,idempotency_key)
      VALUES(a.id,'correction',-amount,'wallet-migrate-out:'||a.id::text),
        (target.id,'correction',amount,'wallet-migrate-in:'||a.id::text);
    INSERT INTO public.ai_credit_sync_outbox(account_id,revision)
      SELECT id,revision FROM public.user_ai_credit_accounts WHERE id=a.id;
    moved:=moved+amount;
  END LOOP;
  IF moved>0 THEN
    UPDATE public.user_ai_credit_accounts SET granted_credits=granted_credits+moved,revision=revision+1,updated_at=now() WHERE id=target.id;
    INSERT INTO public.ai_credit_sync_outbox(account_id,revision)
      SELECT id,revision FROM public.user_ai_credit_accounts WHERE id=target.id;
  END IF;
  -- Zero marker consumes starter eligibility without inventing another grant.
  INSERT INTO public.ai_credit_ledger(account_id,kind,credit_delta,idempotency_key)
    VALUES(target.id,'grant',0,'wallet-grant:starter:v1:'||p_product_id::text||':'||p_user_id::text)
    ON CONFLICT(idempotency_key) DO NOTHING RETURNING id INTO marker;
  IF moved=0 AND marker IS NOT NULL THEN
    INSERT INTO public.ai_credit_sync_outbox(account_id,revision)
      SELECT id,revision FROM public.user_ai_credit_accounts WHERE id=target.id;
  END IF;
  RETURN jsonb_build_object('ok',true,'account_id',target.id,'transferred_credits',moved::text);
END $$;

REVOKE ALL ON FUNCTION public.migrate_ai_wallet_legacy_user(uuid,uuid) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.migrate_ai_wallet_legacy_user(uuid,uuid) TO service_role;
COMMIT;
