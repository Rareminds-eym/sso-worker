-- Approved revision changes carry over to later republications of the target plan.
--
-- Upgrade and downgrade approvals (configuration.subscription_revision_changes) name exact
-- revisions. Republishing a plan (for example 20261208084347_qa_feature_switchover and
-- 20261208173220_curriculum_builder_grant) gave its new revision no approvals from other plans,
-- so subscribers on those plans could no longer upgrade to anything on offer.
--
-- Rule (mirrored in sso-worker src/lib/subscriptions/lifecycle.ts approvedRevisionChange):
-- a change from F into T also approves F into any later revision of T's plan, following
-- subscription_plan_publication_events.previous_revision_id within the same plan.
-- Applied to the paid upgrade quote and to lifecycle commits. Publishing also now refuses a
-- revision that drops an approval of the revision it replaces.
-- Function bodies are unchanged apart from these checks.
--
-- Apply in timestamp order. Earlier migrations (20261208153341 ... 20270412000000) also define
-- commit_subscription_lifecycle and issue_subscription_commerce_quote; running one of them after
-- this file would restore the exact-match checks. Re-apply this file if that ever happens.

CREATE OR REPLACE FUNCTION public.subscription_revision_lineage(p_plan_id uuid, p_revision_id uuid)
 RETURNS uuid[]
 LANGUAGE sql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
  WITH RECURSIVE lineage(revision_id, plan_id, previous_revision_id, path) AS (
    SELECT e.revision_id, e.plan_id, e.previous_revision_id, ARRAY[e.revision_id]
      FROM public.subscription_plan_publication_events e WHERE e.revision_id = p_revision_id AND e.plan_id = p_plan_id
    UNION ALL
    SELECT e.revision_id, e.plan_id, e.previous_revision_id, l.path || e.revision_id
      FROM lineage l JOIN public.subscription_plan_publication_events e
        ON e.revision_id = l.previous_revision_id AND e.plan_id = l.plan_id
      WHERE NOT e.revision_id = ANY(l.path)
  )
  SELECT ARRAY[p_revision_id] || coalesce((SELECT array_agg(revision_id ORDER BY array_length(path, 1))
    FROM lineage WHERE revision_id <> p_revision_id), ARRAY[]::uuid[]);
$function$;

CREATE OR REPLACE FUNCTION public.subscription_revision_change_approved(p_changes jsonb, p_from jsonb, p_plan_id uuid, p_to uuid, p_operation text)
 RETURNS boolean
 LANGUAGE sql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
  SELECT p_to IS NOT NULL AND p_plan_id IS NOT NULL AND jsonb_typeof(p_changes) = 'array' AND EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_changes) change
      WHERE change->'fromRevisionId' = p_from AND change->>'operation' = p_operation
        AND change->>'toRevisionId' = ANY(public.subscription_revision_lineage(p_plan_id, p_to)::text[]));
$function$;

REVOKE ALL ON FUNCTION public.subscription_revision_lineage(uuid, uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.subscription_revision_change_approved(jsonb, jsonb, uuid, uuid, text) FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.commit_subscription_lifecycle(p_identity jsonb, p_decision jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  v_op uuid; v_actor uuid; v_state jsonb; v_next jsonb; v_request jsonb; v_policy jsonb;
  v_row public.subscriptions%ROWTYPE; v_old jsonb;
  v_tx public.transactions%ROWTYPE; v_quote jsonb; v_settlement jsonb; v_transaction uuid;
  v_target jsonb; v_scheduled jsonb; v_currency jsonb; v_minor integer; v_amount numeric;
  v_receipt jsonb; v_at timestamptz; v_operation text; v_current_publication jsonb;
  v_expected_downgraded_at jsonb; v_effective_downgrade numeric; v_starts_paid_period boolean:=false; v_target_draft jsonb;
BEGIN
  -- Manual payment follow-up (owner decision 2026-12-09): no retry schedule exists.
  -- Strip the retired retryAt field so pre-retirement callers/receipts remain compatible.
  p_decision := p_decision - 'retryAt';
  IF jsonb_typeof(p_identity) IS DISTINCT FROM 'object' OR jsonb_typeof(p_decision) IS DISTINCT FROM 'object'
    OR NOT p_identity ?& ARRAY['operationId','state','request','policy','actorId','subject','quote','settlement','approval','revisionChanges']
    OR ((SELECT count(*) FROM jsonb_object_keys(p_identity)) <> 10
      AND NOT ((SELECT count(*) FROM jsonb_object_keys(p_identity))=11 AND p_identity ? 'capture'))
    OR NOT p_decision ?& ARRAY['expectedVersion','expectedRevisionId','next','access','audit']
    OR (SELECT count(*) FROM jsonb_object_keys(p_decision)) <> 5
    OR jsonb_typeof(p_decision->'audit') IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Invalid lifecycle identity'; END IF;
  v_op := (p_identity->>'operationId')::uuid; v_actor := (p_identity->>'actorId')::uuid;
  v_state := p_identity->'state'; v_request := p_identity->'request'; v_policy := p_identity->'policy'; v_next := p_decision->'next';
  v_operation := v_request->>'operation';
  IF v_op IS NULL OR v_actor IS NULL THEN RAISE EXCEPTION 'Lifecycle identity required'; END IF;
  -- Operation lock precedes the subscription lock; exact replay is read before current-state CAS.
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_lifecycle_operation:' || v_op::text,0));
  SELECT command INTO v_old FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND operation_id = v_op;
  IF FOUND THEN
    IF v_old->>'kind' <> 'transition' OR v_old->'identity' IS DISTINCT FROM p_identity THEN RAISE EXCEPTION 'Lifecycle replay conflicts'; END IF;
    RETURN v_old->'receipt';
  END IF;
  SELECT * INTO v_row FROM public.subscriptions WHERE id = (v_state->>'id')::uuid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Existing lifecycle subscription required'; END IF;
  PERFORM public.assert_subscription_lifecycle_binding(v_row);
  SELECT canonical_plan INTO v_current_publication FROM public.subscription_plan_publication_events WHERE revision_id=v_row.plan_revision_id AND plan_id=v_row.plan_id;
  SELECT e.canonical_plan,d.snapshot INTO v_target,v_target_draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.plan_id=(v_next->>'planId')::uuid AND e.revision_id=(v_next->>'revisionId')::uuid;
  IF jsonb_typeof(p_identity->'revisionChanges') IS DISTINCT FROM 'array'
    OR EXISTS(SELECT value FROM jsonb_array_elements(p_identity->'revisionChanges')
      EXCEPT SELECT value FROM jsonb_array_elements(coalesce(v_current_publication#>'{configuration,subscription_revision_changes}','[]'::jsonb)
        ||coalesce(v_target#>'{configuration,subscription_revision_changes}','[]'::jsonb)))
    OR EXISTS(SELECT value FROM jsonb_array_elements(coalesce(v_current_publication#>'{configuration,subscription_revision_changes}','[]'::jsonb))
      EXCEPT SELECT value FROM jsonb_array_elements(p_identity->'revisionChanges')) THEN RAISE EXCEPTION 'Exact owner-published revision directions required'; END IF;
  v_starts_paid_period:=coalesce(v_operation='upgrade' AND v_policy->>'billing'='not_applicable'
    AND EXISTS(SELECT 1 FROM public.subscription_plan_drafts WHERE id=v_row.plan_revision_id AND snapshot->>'purchaseMode'='free')
    AND v_target_draft->>'purchaseMode'='self_service'
    AND jsonb_typeof(v_target#>'{configuration,subscription_lifecycle}')='object'
    AND v_target#>>'{configuration,subscription_lifecycle,productId}'=v_state->>'productId'
    AND v_target#>>'{configuration,subscription_lifecycle,billing}' IS DISTINCT FROM 'not_applicable',false);
  -- An approved change into an earlier revision of the target's plan also approves the target.
  IF v_operation IN ('upgrade','downgrade') AND NOT public.subscription_revision_change_approved(
    p_identity->'revisionChanges', v_state->'revisionId', (v_next->>'planId')::uuid,
    (CASE WHEN v_operation='upgrade' THEN p_identity#>>'{quote,revisionId}' ELSE v_request->>'targetRevisionId' END)::uuid, v_operation
  ) THEN RAISE EXCEPTION 'Owner-published transition direction required'; END IF;
  IF public.subscription_lifecycle_state_from_columns(to_jsonb(v_row), v_row.lifecycle_policy) IS DISTINCT FROM v_state OR v_row.lifecycle_policy IS DISTINCT FROM v_policy
    OR v_request->'subject' IS DISTINCT FROM v_state->'subject' OR p_identity->'subject' IS DISTINCT FROM v_state->'subject'
    OR v_request->'subscriptionId' IS DISTINCT FROM v_state->'id'
    OR v_request->'expectedVersion' IS DISTINCT FROM v_state->'version' OR v_request->'expectedRevisionId' IS DISTINCT FROM v_state->'revisionId'
    OR p_decision->'expectedVersion' IS DISTINCT FROM v_state->'version' OR p_decision->'expectedRevisionId' IS DISTINCT FROM v_state->'revisionId'
    OR v_next->'id' IS DISTINCT FROM v_state->'id' OR v_next->'subject' IS DISTINCT FROM v_state->'subject'
    OR v_next->'productId' IS DISTINCT FROM v_state->'productId'
    OR (v_next->>'version')::numeric IS DISTINCT FROM (v_state->>'version')::numeric + 1
    OR p_decision#>>'{audit,actorId}' IS DISTINCT FROM v_actor::text
    OR p_decision#>'{audit,policyId}' IS DISTINCT FROM v_policy->'id'
    OR p_decision#>'{audit,policyVersion}' IS DISTINCT FROM v_policy->'version'
    OR p_decision#>>'{audit,operation}' IS DISTINCT FROM v_operation
    OR p_decision#>'{audit,reason}' IS DISTINCT FROM v_request->'reason'
    OR length(btrim(v_request->>'reason')) = 0
    OR (p_decision#>>'{audit,at}')::numeric > extract(epoch FROM clock_timestamp()) * 1000
    OR v_operation NOT IN ('upgrade','renew','downgrade','cancel','expire','payment_failed','suspend','reactivate') THEN
    RAISE EXCEPTION 'Lifecycle CAS, subject, policy or audit differs';
  END IF;
  -- Owner decision (WS6): suspend/reactivate approval branches are removed.
  IF p_identity->'approval' IS DISTINCT FROM 'null'::jsonb OR v_request ? 'approvalId'
    THEN RAISE EXCEPTION 'Lifecycle approval evidence is not applicable'; END IF;
  SELECT canonical_plan INTO v_target FROM public.subscription_plan_publication_events
    WHERE plan_id=(v_next->>'planId')::uuid AND revision_id=(v_next->>'revisionId')::uuid;
  IF v_target IS NULL OR v_target->>'productId' IS DISTINCT FROM v_state->>'productId'
    OR v_target->>'id' IS DISTINCT FROM v_next->>'planId'
    OR (NOT v_starts_paid_period AND v_target#>'{configuration,subscription_lifecycle}' IS DISTINCT FROM v_policy) THEN RAISE EXCEPTION 'Published target and exact policy required'; END IF;
  IF v_next->'scheduledChange' IS DISTINCT FROM 'null'::jsonb THEN
    SELECT canonical_plan INTO v_scheduled FROM public.subscription_plan_publication_events
      WHERE plan_id=(v_next#>>'{scheduledChange,planId}')::uuid AND revision_id=(v_next#>>'{scheduledChange,revisionId}')::uuid;
    IF v_scheduled IS NULL OR v_scheduled->>'productId' IS DISTINCT FROM v_state->>'productId' THEN RAISE EXCEPTION 'Published scheduled target required'; END IF;
  END IF;
  IF v_starts_paid_period THEN
    IF v_next ? 'validity' OR v_next->'renewalEnabled' IS DISTINCT FROM 'true'::jsonb
      OR ((v_target#>'{configuration,subscription_lifecycle}' ? 'readOnlyDurationMs')
        AND v_next->'downgradedAt' IS DISTINCT FROM 'null'::jsonb)
      OR ((NOT (v_target#>'{configuration,subscription_lifecycle}' ? 'readOnlyDurationMs')) AND v_next ? 'downgradedAt')
      THEN RAISE EXCEPTION 'First paid period state differs'; END IF;
  ELSIF v_policy ? 'readOnlyDurationMs' THEN
    IF jsonb_typeof(p_decision#>'{audit,at}') IS DISTINCT FROM 'number' THEN RAISE EXCEPTION 'Invalid lifecycle retention event time'; END IF;
    IF (p_decision#>>'{audit,at}')::numeric NOT BETWEEN 0 AND 9007199254740991
      OR (p_decision#>>'{audit,at}')::numeric <> trunc((p_decision#>>'{audit,at}')::numeric) THEN RAISE EXCEPTION 'Invalid lifecycle retention event time'; END IF;
    v_expected_downgraded_at := v_state->'downgradedAt';
    IF v_operation='downgrade' AND v_request->>'timing'='immediate' THEN
      v_effective_downgrade := (p_decision#>>'{audit,at}')::numeric;
    ELSIF v_operation='renew' AND v_state->'scheduledChange' <> 'null'::jsonb THEN
      v_effective_downgrade := (v_state#>>'{scheduledChange,effectiveAt}')::numeric;
    END IF;
    IF v_effective_downgrade IS NOT NULL THEN
      IF v_expected_downgraded_at='null'::jsonb THEN v_expected_downgraded_at := to_jsonb(v_effective_downgrade);
      ELSE v_expected_downgraded_at := to_jsonb(least((v_expected_downgraded_at#>>'{}')::numeric,v_effective_downgrade)); END IF;
    END IF;
    IF v_next->'downgradedAt' IS DISTINCT FROM v_expected_downgraded_at THEN RAISE EXCEPTION 'Lifecycle retention clock differs'; END IF;
  END IF;
  IF p_identity ? 'capture' AND v_operation NOT IN ('upgrade','renew') THEN RAISE EXCEPTION 'Capture evidence applies only to paid lifecycle settlement'; END IF;
  IF v_operation IN ('upgrade','renew') THEN
    v_quote := p_identity->'quote'; v_settlement := p_identity->'settlement';
    -- JSON null/missing numerics produce SQL NULL in comparisons. Validate the exact
    -- payment envelopes before any binding/expiry comparison so malformed evidence
    -- cannot make a rejection predicate unknown and pass through PL/pgSQL IF.
    IF jsonb_typeof(v_quote) IS DISTINCT FROM 'object' OR jsonb_typeof(v_settlement) IS DISTINCT FROM 'object' THEN
      RAISE EXCEPTION 'Invalid lifecycle payment evidence';
    END IF;
    IF (SELECT count(*) FROM jsonb_object_keys(v_quote)) <> 13
      OR NOT v_quote ?& ARRAY['id','subscriptionId','subject','stateVersion','operation','planId','revisionId','productId','currency','amountMinor','periodStartsAt','periodEndsAt','validUntil']
      OR (SELECT count(*) FROM jsonb_object_keys(v_settlement)) <> 12
      OR NOT v_settlement ?& ARRAY['id','quoteId','subscriptionId','subject','stateVersion','revisionId','amountMinor','currency','operation','kind','recordedAt','validUntil']
      OR EXISTS (SELECT 1 FROM jsonb_each(v_quote) item WHERE item.key IN ('id','subscriptionId','operation','planId','revisionId','productId','currency') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
      OR EXISTS (SELECT 1 FROM jsonb_each(v_settlement) item WHERE item.key IN ('id','quoteId','subscriptionId','revisionId','currency','operation','kind') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
      OR EXISTS (SELECT 1 FROM jsonb_each(v_quote) item WHERE item.key IN ('stateVersion','amountMinor','periodStartsAt','periodEndsAt','validUntil')
        AND CASE WHEN jsonb_typeof(item.value)='number' THEN
          (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric <> trunc((item.value#>>'{}')::numeric) ELSE true END)
      OR EXISTS (SELECT 1 FROM jsonb_each(v_settlement) item WHERE item.key IN ('stateVersion','amountMinor','recordedAt','validUntil')
        AND NOT (item.key='validUntil' AND item.value='null'::jsonb)
        AND CASE WHEN jsonb_typeof(item.value)='number' THEN
          (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric <> trunc((item.value#>>'{}')::numeric) ELSE true END) THEN
      RAISE EXCEPTION 'Invalid lifecycle payment evidence';
    END IF;
    IF v_settlement->>'kind' IS DISTINCT FROM 'verified_payment' THEN RAISE EXCEPTION 'Approved invoice owner is unavailable'; END IF;
    IF p_identity ? 'capture' AND NOT EXISTS(
      SELECT 1 FROM public.subscription_operations c
      JOIN public.subscription_operations q ON q.kind='subscription_commerce_quotes' AND (q.command->>'id')::uuid=(c.command->>'quote_id')::uuid AND q.command->>'provider_order_id'=c.command->>'provider_order_id'
      JOIN public.subscription_operations s ON s.kind='subscription_commerce_settlements' AND (s.command->>'quote_id')::uuid=(q.command->>'id')::uuid AND s.command->>'provider_payment_id'=c.command->>'provider_payment_id'
      WHERE c.kind='subscription_commerce_captures' AND (s.command->>'id')::uuid=(v_settlement->>'id')::uuid AND (q.command->>'id')::uuid=(v_quote->>'id')::uuid
        AND q.command->'quote'->'actorId'=p_identity->'actorId'
        AND public.subscription_commerce_has_timely_capture(v_quote,c.command->>'provider_payment_id',(s.command->>'id')::uuid)
        AND p_identity->'capture'=jsonb_build_object('eventId',c.command->>'event_id','actorId',q.command->'quote'->'actorId','quoteId',(q.command->>'id')::uuid,'settlementId',(s.command->>'id')::uuid,
          'productId',q.command->'quote'->'productId','subscriptionId',q.command->'quote'->'subscriptionId','subject',q.command->'quote'->'subject','stateVersion',q.command->'quote'->'stateVersion',
          'revisionId',q.command->'quote'->'revisionId','amountMinor',(c.command->>'amount_minor')::bigint,'currency',c.command->>'currency','providerPaymentId',c.command->>'provider_payment_id',
          'providerOrderId',c.command->>'provider_order_id','capturedAt',(c.command->>'captured_at_ms')::bigint,'paymentCreatedAt',(c.command->>'payment_created_at_ms')::bigint,'quoteCreatedAt',q.command->'quote'->'createdAt')
    ) THEN RAISE EXCEPTION 'Lifecycle capture witness differs from immutable payment owner'; END IF;
    IF v_settlement->'quoteId' IS DISTINCT FROM v_quote->'id' OR v_request->'quoteId' IS DISTINCT FROM v_quote->'id'
      OR v_request->'settlementId' IS DISTINCT FROM v_settlement->'id'
      OR v_quote->'subscriptionId' IS DISTINCT FROM v_state->'id' OR v_settlement->'subscriptionId' IS DISTINCT FROM v_state->'id'
      OR v_quote->'subject' IS DISTINCT FROM v_state->'subject' OR v_settlement->'subject' IS DISTINCT FROM v_state->'subject'
      OR v_quote->'stateVersion' IS DISTINCT FROM v_state->'version' OR v_settlement->'stateVersion' IS DISTINCT FROM v_state->'version'
      OR v_quote->'productId' IS DISTINCT FROM v_state->'productId' OR v_quote->'revisionId' IS DISTINCT FROM v_next->'revisionId'
      OR v_quote->'planId' IS DISTINCT FROM v_next->'planId' OR v_settlement->'revisionId' IS DISTINCT FROM v_next->'revisionId'
      OR v_quote->>'operation' IS DISTINCT FROM v_operation OR v_settlement->>'operation' IS DISTINCT FROM v_operation
      OR v_quote->'currency' IS DISTINCT FROM v_settlement->'currency' OR v_quote->'amountMinor' IS DISTINCT FROM v_settlement->'amountMinor'
      OR v_quote->'periodStartsAt' IS DISTINCT FROM v_next->'periodStartsAt' OR v_quote->'periodEndsAt' IS DISTINCT FROM v_next->'periodEndsAt'
      OR ((v_quote->>'validUntil')::numeric <= extract(epoch FROM clock_timestamp()) * 1000
        AND (NOT (p_identity ? 'capture') OR NOT public.subscription_commerce_has_timely_capture(v_quote,NULL,(v_settlement->>'id')::uuid)))
      OR (v_settlement->>'recordedAt')::numeric > (p_decision#>>'{audit,at}')::numeric
      OR (v_settlement->'validUntil' <> 'null'::jsonb AND (v_settlement->>'validUntil')::numeric <= extract(epoch FROM clock_timestamp()) * 1000) THEN RAISE EXCEPTION 'Settlement lifecycle binding differs'; END IF;
    SELECT value INTO v_currency FROM jsonb_array_elements(v_target#>'{configuration,subscription_authoring,currencies}') WHERE value->>'code'=v_quote->>'currency';
    IF v_currency IS NULL THEN RAISE EXCEPTION 'Explicit published currency required'; END IF;
    v_minor := (v_currency->>'minorUnit')::integer;
    -- The decision engine exposes safe-integer minor amounts; higher precision cannot represent
    -- any nonzero numeric(10,2) owner amount in that public contract.
    IF v_minor IS NULL OR v_minor < 0 OR v_minor > length('9007199254740991') THEN RAISE EXCEPTION 'Currency precision exceeds exact execution bounds'; END IF;
    v_transaction := (v_settlement->>'id')::uuid;
    SELECT * INTO v_tx FROM public.transactions WHERE id=v_transaction FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Completed transaction owner required'; END IF;
    v_amount := v_tx.amount * power(10::numeric,v_minor);
    IF v_tx.status <> 'completed' OR v_tx.subscription_id IS DISTINCT FROM v_row.id OR v_tx.product_id IS DISTINCT FROM v_row.product_id
      OR v_tx.user_id IS DISTINCT FROM v_row.user_id OR v_tx.organization_id IS DISTINCT FROM v_row.organization_id
      OR v_tx.transaction_type IS DISTINCT FROM (CASE WHEN v_operation='upgrade' THEN 'upgrade' ELSE 'subscription' END)
      OR v_tx.currency IS DISTINCT FROM v_quote->>'currency' OR v_amount <> trunc(v_amount)
      OR v_amount IS DISTINCT FROM (v_quote->>'amountMinor')::numeric
      OR (v_state#>>'{subject,kind}'='organization' AND v_tx.organization_id IS DISTINCT FROM (v_state#>>'{subject,id}')::uuid)
      OR (v_state#>>'{subject,kind}'='user' AND v_tx.user_id IS DISTINCT FROM (v_state#>>'{subject,id}')::uuid)
      OR floor(extract(epoch FROM v_tx.updated_at)*1000) IS DISTINCT FROM (v_settlement->>'recordedAt')::numeric
      OR v_tx.metadata->'subscription_lifecycle' IS DISTINCT FROM jsonb_build_object('productId',v_state->'productId','quote',v_quote,'settlement',v_settlement,'currencyMinorUnit',v_minor) THEN
      RAISE EXCEPTION 'Completed transaction evidence differs';
    END IF;
    -- Unique transaction_id additionally serializes competing subscription/operation claims.
    IF EXISTS (SELECT 1 FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND (command->>'transaction_id')::uuid=v_transaction) THEN RAISE EXCEPTION 'Settlement already consumed'; END IF;
  ELSIF p_identity->'quote' IS DISTINCT FROM 'null'::jsonb OR p_identity->'settlement' IS DISTINCT FROM 'null'::jsonb THEN
    RAISE EXCEPTION 'Settlement is not applicable to lifecycle operation';
  END IF;
  -- The trusted worker's existing decision engine owns business transitions. SQL verifies owner
  -- evidence and an exact CAS; it does not add alternate business rules or silently recover errors.
  v_at := clock_timestamp();
  v_receipt := jsonb_build_object('operationId',v_op,'decision',p_decision,'committedAt',v_at);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(v_op,'subscription_lifecycle_operations',v_row.product_id,v_actor,
      jsonb_build_object('operation_id',v_op,'subscription_id',v_row.id,'actor_id',v_actor,'transaction_id',v_transaction,'kind','transition','identity',p_identity,'receipt',v_receipt,'committed_at',v_at),
      v_receipt,'subscription_lifecycle_operations',v_op::text,v_at);
  UPDATE public.subscriptions SET lifecycle_version=(v_next->>'version')::integer,trial_ends_at=CASE WHEN v_next->>'trialEndsAt' IS NULL THEN NULL ELSE to_timestamp((v_next->>'trialEndsAt')::numeric/1000) END,payment_failed_at=CASE WHEN v_next->>'paymentFailedAt' IS NULL THEN NULL ELSE to_timestamp((v_next->>'paymentFailedAt')::numeric/1000) END,scheduled_change=v_next->'scheduledChange',downgraded_at=CASE WHEN v_next->>'downgradedAt' IS NULL THEN NULL ELSE to_timestamp((v_next->>'downgradedAt')::numeric/1000) END,validity=v_next->>'validity',
    lifecycle_policy=CASE WHEN v_starts_paid_period THEN v_target#>'{configuration,subscription_lifecycle}' ELSE v_row.lifecycle_policy END,
    plan_code=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target->>'code' ELSE v_row.plan_code END,
    plan_type=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target_draft->>'name' ELSE v_row.plan_type END,
    features=CASE WHEN v_operation IN ('upgrade','renew') THEN v_target_draft->'features' ELSE v_row.features END,
    plan_amount=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.amount ELSE v_row.plan_amount END,
    billing_cycle=CASE WHEN v_operation IN ('upgrade','renew') THEN
      (SELECT CASE value->>'intervalUnit' WHEN 'month' THEN 'monthly' WHEN 'year' THEN 'yearly' END
        FROM public.subscription_operations cq, LATERAL jsonb_array_elements(v_target_draft->'prices') value
        WHERE cq.kind='subscription_commerce_quotes' AND (cq.command->>'id')::uuid=(v_quote->>'id')::uuid AND value->'id'=cq.command->'quote'->'priceId') ELSE v_row.billing_cycle END,
    razorpay_order_id=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.razorpay_order_id ELSE v_row.razorpay_order_id END,
    razorpay_payment_id=CASE WHEN v_operation IN ('upgrade','renew') THEN v_tx.razorpay_payment_id ELSE v_row.razorpay_payment_id END,
    plan_id=(v_next->>'planId')::uuid,
    metadata=CASE WHEN v_operation IN ('renew','upgrade')
      AND (v_starts_paid_period OR (v_quote->>'periodEndsAt')::numeric>(v_row.metadata#>>'{subscription_execution,subscriptionEndsAt}')::numeric)
      THEN jsonb_set(v_row.metadata,'{subscription_execution,subscriptionEndsAt}',v_quote->'periodEndsAt') ELSE v_row.metadata END,
    plan_revision_id=(v_next->>'revisionId')::uuid, status=v_next->>'status',auto_renew=(v_next->>'renewalEnabled')::boolean,
    paused_at=CASE WHEN v_operation='suspend' THEN to_timestamp((p_decision#>>'{audit,at}')::numeric/1000) WHEN v_operation='reactivate' THEN NULL ELSE v_row.paused_at END,
    cancellation_reason=CASE WHEN v_operation='cancel' THEN v_request->>'reason' ELSE v_row.cancellation_reason END,
    cancelled_by=CASE WHEN v_operation='cancel' THEN v_actor::text ELSE v_row.cancelled_by END,
    subscription_start_date=to_timestamp((v_next->>'periodStartsAt')::numeric/1000),
    subscription_end_date=to_timestamp((v_next->>'periodEndsAt')::numeric/1000),
    cancelled_at=CASE WHEN v_next->'cancelledAt'='null'::jsonb THEN NULL ELSE to_timestamp((v_next->>'cancelledAt')::numeric/1000) END
    WHERE id=v_row.id AND lifecycle_version=(v_state->>'version')::integer AND plan_revision_id=(v_state->>'revisionId')::uuid;
  IF NOT FOUND THEN RAISE EXCEPTION 'Lifecycle compare-and-set failed'; END IF;
  RETURN v_receipt;
END;
$function$;

CREATE OR REPLACE FUNCTION public.issue_subscription_commerce_quote(p_identity jsonb, p_quote jsonb, p_quote_adjustment numeric DEFAULT 0)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE op uuid:=(p_identity->>'operationId')::uuid; old jsonb;
  publication jsonb; draft jsonb; policy jsonb; selected jsonb; receipt jsonb; current_state jsonb; period_end numeric; source_publication jsonb; starts_paid_period boolean:=false; promo_adjustment numeric:=0; expected_amount numeric;
BEGIN
  IF jsonb_typeof(p_quote) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Complete commerce quote required'; END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(p_quote))<>20 OR NOT p_quote ?& ARRAY[
    'id','actorId','subscriptionId','productId','subject','audience','stateVersion','expectedRevisionId','planId','revisionId',
    'purpose','referenceId','priceId','amountMinor','currency','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil']
    OR EXISTS(SELECT 1 FROM jsonb_each(p_quote) item WHERE item.key IN ('id','actorId','subscriptionId','productId','audience','expectedRevisionId','planId','revisionId','purpose','currency') AND jsonb_typeof(item.value) IS DISTINCT FROM 'string')
    OR EXISTS(SELECT 1 FROM jsonb_each(p_quote) item WHERE item.key IN ('stateVersion','amountMinor','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil')
      AND CASE WHEN jsonb_typeof(item.value)='number' THEN (item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric<>trunc((item.value#>>'{}')::numeric) ELSE true END)
    OR p_quote->>'purpose' NOT IN ('purchase','renew','upgrade','retake') OR p_quote->>'currency'!~'^[A-Z]{3}$'
    OR (p_quote->>'amountMinor')::numeric<1 OR (p_quote->>'minorUnit')::numeric>length('9007199254740991')
    OR (p_quote->>'periodStartsAt')::numeric>=(p_quote->>'periodEndsAt')::numeric THEN RAISE EXCEPTION 'Malformed commerce quote'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  SELECT command INTO old FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op;
  IF FOUND THEN
    IF old->'identity' IS DISTINCT FROM p_identity OR old->'evidence' IS DISTINCT FROM p_quote THEN RAISE EXCEPTION 'Commerce quote replay conflicts'; END IF;
    RETURN CASE WHEN old->'receipt' IS NULL OR old->'receipt'='null'::jsonb THEN NULL ELSE old->'receipt' END;
  END IF;
  PERFORM public.assert_subscription_commerce_scope(p_identity,p_quote);
  IF p_quote->>'purpose'='purchase' THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_purchase:'||(p_quote->'subject')::text||':'||(p_quote->>'productId'),0));
    IF EXISTS(SELECT 1 FROM public.subscriptions r WHERE r.product_id=(p_quote->>'productId')::uuid
      AND r.status IN ('active','pending','grace_period','paused')
      AND CASE WHEN p_quote#>>'{subject,kind}'='organization'
        THEN r.organization_id=(p_quote#>>'{subject,id}')::uuid AND r.is_organization_subscription IS TRUE
        ELSE r.user_id=(p_quote#>>'{subject,id}')::uuid AND r.is_organization_subscription IS NOT TRUE END)
      THEN RAISE EXCEPTION 'Existing subscription requires explicit lifecycle transition'; END IF;
  END IF;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.revision_id=(p_quote->>'revisionId')::uuid AND e.plan_id=(p_quote->>'planId')::uuid;
  policy:=publication#>'{configuration,subscription_commerce}';
  IF publication IS NULL OR publication->'productId' IS DISTINCT FROM p_quote->'productId' OR draft->>'purchaseMode'<>'self_service'
    OR jsonb_typeof(publication#>'{configuration,subscription_lifecycle}') IS DISTINCT FROM 'object'
    OR publication#>'{configuration,subscription_lifecycle,productId}' IS DISTINCT FROM p_quote->'productId'
    OR publication#>>'{configuration,subscription_lifecycle,billing}'='not_applicable'
    OR (publication->'audiences' ? (p_quote->>'audience')) IS DISTINCT FROM true OR policy->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR p_quote->>'id' IS DISTINCT FROM op::text OR p_identity#>>'{request,kind}'<>'quote'
    OR p_identity#>'{request,revisionId}' IS DISTINCT FROM p_quote->'revisionId'
    OR p_identity#>'{request,purpose}' IS DISTINCT FROM p_quote->'purpose'
    OR (p_quote->>'amountMinor')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (p_quote->>'amountMinor')::numeric<>trunc((p_quote->>'amountMinor')::numeric)
    OR (p_quote->>'createdAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR (p_quote->>'validUntil')::numeric<>(p_quote->>'createdAt')::numeric+(policy->>'quoteValidityMs')::numeric THEN
    RAISE EXCEPTION 'Commerce quote publication or policy differs';
  END IF;
  IF p_quote->>'purpose'<>'purchase' THEN
    SELECT public.subscription_lifecycle_state_from_columns(to_jsonb(s), s.lifecycle_policy) INTO current_state FROM public.subscriptions s WHERE s.id=(p_quote->>'subscriptionId')::uuid;
    SELECT e.canonical_plan INTO source_publication FROM public.subscription_plan_publication_events e
      WHERE e.revision_id=(current_state->>'revisionId')::uuid AND e.plan_id=(current_state->>'planId')::uuid;
    starts_paid_period:=coalesce(p_quote->>'purpose'='upgrade'
      AND source_publication#>>'{configuration,subscription_lifecycle,billing}'='not_applicable'
      AND EXISTS(SELECT 1 FROM public.subscription_plan_drafts d WHERE d.id=(current_state->>'revisionId')::uuid AND d.snapshot->>'purchaseMode'='free')
      AND jsonb_typeof(publication#>'{configuration,subscription_lifecycle}')='object'
      AND publication#>>'{configuration,subscription_lifecycle,productId}'=p_quote->>'productId'
      AND publication#>>'{configuration,subscription_lifecycle,billing}' IS DISTINCT FROM 'not_applicable',false);
    IF NOT starts_paid_period AND NOT EXISTS(SELECT 1 FROM public.subscriptions WHERE id=(p_quote->>'subscriptionId')::uuid
      AND lifecycle_policy=publication#>'{configuration,subscription_lifecycle}') THEN RAISE EXCEPTION 'Target lifecycle policy differs'; END IF;
  END IF;
  IF p_quote->>'purpose'='retake' THEN
    IF p_quote->'amountMinor' IS DISTINCT FROM policy#>'{retake,amountMinor}' OR p_quote->'currency' IS DISTINCT FROM policy#>'{retake,currency}'
      OR p_quote->'minorUnit' IS DISTINCT FROM policy#>'{retake,minorUnit}' OR policy#>'{retake,everyRetake}' IS DISTINCT FROM 'true'::jsonb
      OR p_quote->'priceId' IS DISTINCT FROM 'null'::jsonb OR p_quote->'referenceId' IS DISTINCT FROM p_identity#>'{request,referenceId}'
      OR current_state->>'status' IS DISTINCT FROM 'active' OR current_state->'planId' IS DISTINCT FROM p_quote->'planId'
      OR current_state->'revisionId' IS DISTINCT FROM p_quote->'revisionId'
      OR current_state->'periodStartsAt' IS DISTINCT FROM p_quote->'periodStartsAt' OR current_state->'periodEndsAt' IS DISTINCT FROM p_quote->'periodEndsAt'
      OR (p_quote->>'createdAt')::numeric>=(current_state->>'periodEndsAt')::numeric
      OR NOT EXISTS(SELECT 1 FROM jsonb_array_elements(draft->'prices') x WHERE (x->>'amountMinor')::numeric>0 AND x->'audiences' ? (p_quote->>'audience')) THEN RAISE EXCEPTION 'Retake policy differs'; END IF;
  ELSE
    SELECT value INTO selected FROM jsonb_array_elements(draft->'prices') WHERE value->'id'=p_quote->'priceId';
    -- The service-only identity records the BFF-authorized accepted-price delta.
    -- Derive the final amount from the immutable published price; never trust a quote amount alone.
    IF (p_identity->'request') ? 'priceAdjustmentMinor' THEN
      IF p_quote->>'purpose' NOT IN ('purchase','upgrade')
        OR jsonb_typeof(p_identity#>'{request,priceAdjustmentMinor}') IS DISTINCT FROM 'number' THEN
        RAISE EXCEPTION 'Invalid commerce promo adjustment';
      END IF;
      promo_adjustment:=(p_identity#>>'{request,priceAdjustmentMinor}')::numeric;
      IF promo_adjustment<>trunc(promo_adjustment) OR promo_adjustment NOT BETWEEN -9007199254740991 AND 1000000 THEN
        RAISE EXCEPTION 'Invalid commerce promo adjustment';
      END IF;
    END IF;
    IF p_quote_adjustment IS NULL OR p_quote_adjustment<>trunc(p_quote_adjustment)
      OR p_quote_adjustment NOT BETWEEN -9007199254740991 AND 9007199254740991 THEN RAISE EXCEPTION 'Invalid commerce quote adjustment'; END IF;
    expected_amount:=(selected->>'amountMinor')::numeric+promo_adjustment+p_quote_adjustment;
    IF expected_amount NOT BETWEEN 1 AND 9007199254740991 THEN RAISE EXCEPTION 'Invalid adjusted commerce price'; END IF;
    IF selected IS NULL OR selected->>'quantityBasis'<>'subscription' OR NOT (selected->'audiences' ? (p_quote->>'audience'))
      OR selected->'currency' IS DISTINCT FROM p_quote->'currency' OR selected->'minorUnit' IS DISTINCT FROM p_quote->'minorUnit'
      OR expected_amount IS DISTINCT FROM (p_quote->>'amountMinor')::numeric OR p_quote->'referenceId' IS DISTINCT FROM 'null'::jsonb
      OR p_quote->'priceId' IS DISTINCT FROM p_identity#>'{request,priceId}' THEN RAISE EXCEPTION 'Published price differs'; END IF;
    IF p_quote->>'purpose'='upgrade' THEN
      IF current_state->>'status' IS DISTINCT FROM 'active' OR current_state->'scheduledChange' IS DISTINCT FROM 'null'::jsonb
        OR current_state->'revisionId'=p_quote->'revisionId'
        OR (current_state->'periodEndsAt'<>'null'::jsonb AND (p_quote->>'createdAt')::numeric>=(current_state->>'periodEndsAt')::numeric)
        -- Changes published on either endpoint; one into an earlier revision of the target's plan counts.
        OR NOT public.subscription_revision_change_approved(coalesce((SELECT jsonb_agg(c) FROM public.subscription_plan_publication_events e,
          LATERAL jsonb_array_elements(coalesce(e.canonical_plan#>'{configuration,subscription_revision_changes}','[]'::jsonb)) c
          WHERE e.revision_id IN ((current_state->>'revisionId')::uuid,(p_quote->>'revisionId')::uuid)
            AND e.canonical_plan->'productId'=p_quote->'productId'),'[]'::jsonb),
          current_state->'revisionId', (p_quote->>'planId')::uuid, (p_quote->>'revisionId')::uuid, 'upgrade') THEN RAISE EXCEPTION 'Approved upgrade required'; END IF;
    END IF;
    IF p_quote->>'purpose'='upgrade' AND NOT starts_paid_period THEN
      IF current_state->'periodStartsAt' IS DISTINCT FROM p_quote->'periodStartsAt'
        OR current_state->'periodEndsAt' IS DISTINCT FROM p_quote->'periodEndsAt' THEN RAISE EXCEPTION 'Paid upgrade period differs'; END IF;
    ELSE
      period_end:=extract(epoch FROM ((to_timestamp((p_quote->>'periodStartsAt')::numeric/1000) AT TIME ZONE 'UTC'
        + CASE selected->>'intervalUnit' WHEN 'month' THEN make_interval(months=>(selected->>'intervalCount')::integer)
          WHEN 'year' THEN make_interval(years=>(selected->>'intervalCount')::integer) END) AT TIME ZONE 'UTC'))*1000;
      IF period_end IS DISTINCT FROM (p_quote->>'periodEndsAt')::numeric THEN RAISE EXCEPTION 'Configured billing period differs'; END IF;
      IF p_quote->>'purpose'='purchase' THEN
        IF p_quote->'periodStartsAt' IS DISTINCT FROM p_quote->'createdAt' OR p_quote->'expectedRevisionId' IS DISTINCT FROM p_quote->'revisionId' THEN RAISE EXCEPTION 'Initial purchase anchor differs'; END IF;
      ELSIF starts_paid_period THEN
        IF p_quote->'periodStartsAt' IS DISTINCT FROM p_quote->'createdAt' THEN RAISE EXCEPTION 'First paid period anchor differs'; END IF;
      ELSE
        IF p_quote->'periodStartsAt' IS DISTINCT FROM (CASE WHEN current_state->'trialEndsAt'='null'::jsonb THEN current_state->'periodEndsAt' ELSE current_state->'trialEndsAt' END)
          OR (p_quote->>'createdAt')::numeric<(p_quote->>'periodStartsAt')::numeric
          OR p_quote->'revisionId' IS DISTINCT FROM (CASE WHEN current_state->'scheduledChange'='null'::jsonb THEN current_state->'revisionId' ELSE current_state#>'{scheduledChange,revisionId}' END) THEN RAISE EXCEPTION 'Renewal anchor or scheduled revision differs'; END IF;
      END IF;
    END IF;
  END IF;
  receipt:=jsonb_build_object('kind','quote','operationId',op,'quote',p_quote);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(p_identity->>'productId')::uuid,(p_identity->>'actorId')::uuid,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',p_quote,'receipt',receipt,'created_at',clock_timestamp()),
    receipt,'subscription_commerce_operations',op::text,clock_timestamp());
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(NULL,'subscription_commerce_quotes',(p_quote->>'productId')::uuid,(p_quote->>'actorId')::uuid,
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    'subscription_commerce_quotes',op::text,clock_timestamp());
  RETURN receipt;
END;
$function$;

CREATE OR REPLACE FUNCTION public.publish_subscription_plan_revision(p_plan_id uuid, p_revision_id uuid, p_expected_previous_revision_id uuid, p_actor_id uuid, p_expected_plan jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE
  v_plan public.plans%ROWTYPE;
  v_draft public.subscription_plan_drafts%ROWTYPE;
  v_current public.subscription_plan_publications%ROWTYPE;
  v_previous_number bigint;
  v_time timestamptz;
  v_canonical jsonb;
  v_previous_plan jsonb;
BEGIN
  -- The signed/live worker derives actor, checks complete commercial terms, and independently
  -- reads the immutable application projection. SQL serializes only the SSO-owned transition.
  IF p_plan_id IS NULL OR p_revision_id IS NULL OR p_actor_id IS NULL
    OR p_expected_plan IS NULL OR jsonb_typeof(p_expected_plan) IS DISTINCT FROM 'object' THEN
    RAISE EXCEPTION 'Invalid subscription publication request';
  END IF;
  -- Same plan lock used by draft staging; concurrent plan/draft/publication writers serialize.
  SELECT * INTO v_plan FROM public.plans WHERE id = p_plan_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Canonical plan does not exist'; END IF;
  v_canonical := jsonb_build_object('id', v_plan.id, 'code', v_plan.plan_code,
    'productId', v_plan.product_id, 'audiences', to_jsonb(v_plan.applicable_entities), 'configuration', v_plan.entity_config);
  IF v_canonical IS DISTINCT FROM p_expected_plan THEN
    RAISE EXCEPTION 'Canonical publication configuration changed';
  END IF;
  SELECT * INTO v_draft FROM public.subscription_plan_drafts WHERE id = p_revision_id AND plan_id = p_plan_id;
  IF NOT FOUND OR v_draft.snapshot->'schemaVersion' IS DISTINCT FROM '2'::jsonb
    OR v_draft.snapshot#>>'{plan,code}' IS DISTINCT FROM v_plan.plan_code
    OR v_draft.snapshot#>>'{plan,productId}' IS DISTINCT FROM v_plan.product_id::text
    OR v_draft.included_credits IS NULL THEN
    RAISE EXCEPTION 'Publication requires this canonical plan bundled revision';
  END IF;
  SELECT * INTO v_current FROM public.subscription_plan_publications WHERE plan_id = p_plan_id;
  IF FOUND AND v_current.revision_id = p_revision_id THEN
    IF v_current.previous_revision_id IS DISTINCT FROM p_expected_previous_revision_id
      OR v_current.published_by IS DISTINCT FROM p_actor_id THEN
      RAISE EXCEPTION 'Publication replay conflicts with recorded transition';
    END IF;
    RETURN jsonb_build_object('planId', v_current.plan_id, 'revisionId', v_current.revision_id,
      'previousRevisionId', v_current.previous_revision_id, 'publishedBy', v_current.published_by, 'publishedAt', v_current.published_at);
  END IF;
  IF v_current.revision_id IS DISTINCT FROM p_expected_previous_revision_id THEN
    RAISE EXCEPTION 'Published revision changed since request';
  END IF;
  IF v_current.revision_id IS NOT NULL THEN
    SELECT revision_number INTO v_previous_number FROM public.subscription_plan_drafts WHERE id = v_current.revision_id;
    IF v_previous_number IS NULL OR v_draft.revision_number <= v_previous_number THEN
      RAISE EXCEPTION 'Publication must advance the immutable revision sequence';
    END IF;
    -- A new revision keeps every approved upgrade and downgrade of the one it replaces, so a
    -- republish can never strand subscribers whose upgrade was approved before it.
    SELECT canonical_plan INTO v_previous_plan FROM public.subscription_plan_publication_events
      WHERE plan_id = p_plan_id AND revision_id = v_current.revision_id;
    IF EXISTS (SELECT value FROM jsonb_array_elements(coalesce(v_previous_plan#>'{configuration,subscription_revision_changes}','[]'::jsonb))
      EXCEPT SELECT value FROM jsonb_array_elements(coalesce(v_canonical#>'{configuration,subscription_revision_changes}','[]'::jsonb))) THEN
      RAISE EXCEPTION 'Publication would drop approved revision changes of the revision it replaces';
    END IF;
  END IF;
  v_time := clock_timestamp();
  INSERT INTO public.subscription_plan_publications(plan_id, revision_id, previous_revision_id, published_by, published_at)
    VALUES(p_plan_id, p_revision_id, p_expected_previous_revision_id, p_actor_id, v_time)
    ON CONFLICT(plan_id) DO UPDATE SET revision_id = EXCLUDED.revision_id,
      previous_revision_id = EXCLUDED.previous_revision_id, published_by = EXCLUDED.published_by, published_at = EXCLUDED.published_at;
  INSERT INTO public.subscription_plan_publication_events(plan_id, revision_id, previous_revision_id,
    published_by, published_at, canonical_plan)
    VALUES(p_plan_id, p_revision_id, p_expected_previous_revision_id, p_actor_id, v_time, v_canonical);
  RETURN jsonb_build_object('planId', p_plan_id, 'revisionId', p_revision_id,
    'previousRevisionId', p_expected_previous_revision_id, 'publishedBy', p_actor_id, 'publishedAt', v_time);
END;
$function$;
