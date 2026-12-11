BEGIN;
-- Display reads must never initialize allowances or trigger legacy cutover.
CREATE FUNCTION public.get_ai_wallet_balance(p_user_id uuid,p_product_id uuid)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $$
  SELECT CASE WHEN p_user_id IS NULL OR p_product_id IS NULL
    THEN jsonb_build_object('ok',false,'error','INVALID_INPUT')
    ELSE jsonb_build_object('ok',true,'product_id',p_product_id,'accounts',(
      SELECT coalesce(jsonb_agg(jsonb_build_object('account_id',id,'scope',scope,
        'granted_credits',granted_credits::text,'spent_credits',spent_credits::text,
        'reserved_credits',reserved_credits::text,
        'available_credits',greatest(0,granted_credits-spent_credits-reserved_credits)::numeric(24,12)::text,
        'revision',revision) ORDER BY scope),'[]'::jsonb)
      FROM public.user_ai_credit_accounts
      WHERE user_id=p_user_id AND product_id=p_product_id
        AND (scope='ai_shared' OR scope LIKE 'feature:%')
    )) END;
$$;
REVOKE ALL ON FUNCTION public.get_ai_wallet_balance(uuid,uuid) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.get_ai_wallet_balance(uuid,uuid) TO service_role;
COMMIT;
