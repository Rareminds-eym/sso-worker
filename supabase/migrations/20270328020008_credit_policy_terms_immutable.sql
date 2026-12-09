-- Operations pin a policy id. Editing its terms would retroactively change
-- the conversion applied when delayed usage settles. Rotate policies instead.
BEGIN;
CREATE FUNCTION public.guard_ai_credit_policy_terms()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'Credit policies are retained; deactivate instead of deleting';
  END IF;
  IF ROW(NEW.id, NEW.product_id, NEW.scope, NEW.markup_percent, NEW.usd_per_credit, NEW.created_at)
     IS DISTINCT FROM
     ROW(OLD.id, OLD.product_id, OLD.scope, OLD.markup_percent, OLD.usd_per_credit, OLD.created_at) THEN
    RAISE EXCEPTION 'Credit policy terms are immutable; create a new policy';
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_ai_credit_policy_terms() FROM PUBLIC;
CREATE TRIGGER ai_credit_policy_terms_immutable
BEFORE UPDATE OR DELETE ON public.ai_credit_policies
FOR EACH ROW EXECUTE FUNCTION public.guard_ai_credit_policy_terms();
COMMIT;
