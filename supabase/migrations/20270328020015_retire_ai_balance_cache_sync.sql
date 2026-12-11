-- Retire the display-only push cache. Preserve records and all financial history.
BEGIN;
ALTER TABLE public.ai_credit_sync_outbox DROP CONSTRAINT ai_credit_sync_outbox_status_check;
ALTER TABLE public.ai_credit_sync_outbox ADD CONSTRAINT ai_credit_sync_outbox_status_check
  CHECK (status IN ('pending','sent','failed','retired'));
UPDATE public.ai_credit_sync_outbox SET status='retired' WHERE status IN ('pending','failed');

-- Existing accounting functions still INSERT delivery intents. Suppress only
-- that obsolete projection, without replacing grant/settlement money logic.
CREATE FUNCTION public.retire_ai_balance_cache_sync()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN RETURN NULL; END $$;
REVOKE ALL ON FUNCTION public.retire_ai_balance_cache_sync() FROM PUBLIC;
CREATE TRIGGER retire_ai_balance_cache_sync BEFORE INSERT ON public.ai_credit_sync_outbox
  FOR EACH ROW EXECUTE FUNCTION public.retire_ai_balance_cache_sync();
COMMIT;
