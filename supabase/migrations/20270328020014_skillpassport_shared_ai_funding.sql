-- Activate current SkillPassport action funding. All roles use their own SSO wallet.
BEGIN;
INSERT INTO public.ai_credit_funding_policies(product_id,feature_key,mode,conversion_policy_id,active,reservation_credits,expand_on_settlement)
SELECT p.id,feature.key,'shared',c.id,true,1,true
FROM public.products p JOIN public.ai_credit_policies c ON c.product_id=p.id AND c.scope='career_ai' AND c.active
CROSS JOIN (VALUES ('career.chat'),('facilitator.suggestions'),('facilitator.chat'),('facilitator.voice_chat'),
 ('facilitator.select_mode'),('facilitator.compress_evidence'),('facilitator.worksheet'),('facilitator.lesson_plan'),
 ('facilitator.material_outline'),('facilitator.title'),('facilitator.transcribe'),('facilitator.speak')) AS feature(key)
WHERE p.code='skillpassport' AND NOT EXISTS(SELECT 1 FROM public.ai_credit_funding_policies f WHERE f.product_id=p.id AND f.feature_key=feature.key AND f.active);

-- Compatibility projection for the existing Career UI. Old operation/usage
-- settlement RPCs remain available to drain historical Career requests.
CREATE OR REPLACE FUNCTION public.get_career_credits(p_user_id uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE product uuid; r jsonb; a public.user_ai_credit_accounts%ROWTYPE;
BEGIN
 SELECT id INTO product FROM public.products WHERE code='skillpassport';
 IF product IS NULL THEN RETURN jsonb_build_object('ok',false,'error','NO_PRODUCT'); END IF;
 r:=public.get_ai_wallet(p_user_id,product);
 IF r->>'error'='LEGACY_MIGRATION_REQUIRED' THEN
  r:=public.migrate_ai_wallet_legacy_user(p_user_id,product);
  IF r->>'ok'<>'true' THEN RETURN r; END IF;
  r:=public.get_ai_wallet(p_user_id,product);
 END IF;
 IF r->>'ok'<>'true' THEN RETURN r; END IF;
 SELECT * INTO a FROM public.user_ai_credit_accounts WHERE user_id=p_user_id AND product_id=product AND scope='ai_shared';
 RETURN jsonb_build_object('ok',true,'account_id',a.id,'product_id',product,'scope',a.scope,
  'granted_credits',a.granted_credits::text,'spent_credits',a.spent_credits::text,
  'reserved_credits',a.reserved_credits::text,'remaining_credits',greatest(0,a.granted_credits-a.spent_credits-a.reserved_credits)::text,
  'revision',a.revision,'active_operation_id',null,'has_pending_cost',a.reserved_credits>0);
END $$;
REVOKE ALL ON FUNCTION public.get_career_credits(uuid) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.get_career_credits(uuid) TO service_role;
COMMIT;
