-- Remove obsolete display writes without changing financial calculations.
-- Keep display history outside the active API schema. No financial rows are dropped.
BEGIN;
DO $migration$
DECLARE
  item record;
  definition text;
  updated text;
  display_insert constant text := 'INSERT INTO public\.ai_credit_sync_outbox\s*\(account_id,\s*revision\)\s*(VALUES\s*\(v_acct\.id,\s*v_acct\.revision\)|SELECT\s+id,\s*revision\s+FROM public\.user_ai_credit_accounts WHERE id\s*=\s*(a\.id|a\.account_id|v_acct\.id|target\.id))\s*;';
BEGIN
  FOR item IN
    SELECT p.oid, p.proname FROM pg_proc p
    JOIN pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname='public' AND p.prokind='f'
      AND p.proname IN ('ensure_career_credit_account','settle_career_invocation',
        'finish_career_operation','grant_ai_wallet_credits','reserve_ai_wallet_operation',
        'finalize_ai_wallet_operation','migrate_ai_wallet_legacy_user')
  LOOP
    definition := pg_get_functiondef(item.oid);
    updated := regexp_replace(definition,display_insert,'NULL;','g');
    IF updated LIKE '%public.ai_credit_sync_outbox%' THEN
      RAISE EXCEPTION 'Unrecognized display-outbox dependency in %; migration rolled back',item.proname;
    END IF;
    IF updated IS DISTINCT FROM definition THEN EXECUTE updated; END IF;
  END LOOP;
  IF EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname='public' AND p.prokind='f'
      AND p.prosrc LIKE '%public.ai_credit_sync_outbox%') THEN
    RAISE EXCEPTION 'Additional display-outbox dependency found; migration rolled back';
  END IF;
END;
$migration$;

CREATE SCHEMA IF NOT EXISTS ai_credit_archive;
REVOKE ALL ON SCHEMA ai_credit_archive FROM PUBLIC,anon,authenticated,service_role;
DROP TRIGGER retire_ai_balance_cache_sync ON public.ai_credit_sync_outbox;
DROP FUNCTION public.retire_ai_balance_cache_sync();
ALTER TABLE public.ai_credit_sync_outbox SET SCHEMA ai_credit_archive;
REVOKE ALL ON TABLE ai_credit_archive.ai_credit_sync_outbox FROM PUBLIC,anon,authenticated,service_role;
COMMENT ON TABLE ai_credit_archive.ai_credit_sync_outbox IS
  'Retired display delivery history; not a financial ledger or active queue. Retained for audit.';
COMMIT;
