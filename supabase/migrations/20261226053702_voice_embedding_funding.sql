-- Register only voice Facilitator query embeddings. No balance or grant changes.
BEGIN;
INSERT INTO public.ai_credit_funding_policies(product_id,feature_key,mode,conversion_policy_id,active,reservation_credits,expand_on_settlement)
SELECT f.product_id,'facilitator.voice_embedding',f.mode,f.conversion_policy_id,true,f.reservation_credits,f.expand_on_settlement
FROM public.ai_credit_funding_policies f JOIN public.products p ON p.id=f.product_id
WHERE p.code='skillpassport' AND f.feature_key='facilitator.voice_chat' AND f.active
 AND NOT EXISTS(SELECT 1 FROM public.ai_credit_funding_policies existing
   WHERE existing.product_id=f.product_id AND existing.feature_key='facilitator.voice_embedding' AND existing.active);
COMMIT;
