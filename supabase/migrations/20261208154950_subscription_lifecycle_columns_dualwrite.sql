-- WS3: dual-write lifecycle state columns alongside lifecycle_state JSONB.
-- initialize/commit now maintain lifecycle_version/trial_ends_at/payment_failed_at/
-- scheduled_change/downgraded_at/validity on every write; TS readers already switched
-- to column reconstruction. A guarded backfill re-syncs any drifted rows from JSONB.
-- Dropping lifecycle_state follows once SQL guards switch to constructed state.
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '15s';

DO $backfill$
BEGIN
  IF to_regclass('public.subscriptions') IS NULL
     OR NOT EXISTS (SELECT 1 FROM information_schema.columns
                    WHERE table_schema = 'public' AND table_name = 'subscriptions' AND column_name = 'lifecycle_state') THEN
    RETURN;
  END IF;
  UPDATE public.subscriptions SET lifecycle_version=(lifecycle_state->>'version')::integer,trial_ends_at=CASE WHEN lifecycle_state->>'trialEndsAt' IS NULL THEN NULL ELSE to_timestamp((lifecycle_state->>'trialEndsAt')::numeric/1000) END,payment_failed_at=CASE WHEN lifecycle_state->>'paymentFailedAt' IS NULL THEN NULL ELSE to_timestamp((lifecycle_state->>'paymentFailedAt')::numeric/1000) END,scheduled_change=lifecycle_state->'scheduledChange',downgraded_at=CASE WHEN lifecycle_state->>'downgradedAt' IS NULL THEN NULL ELSE to_timestamp((lifecycle_state->>'downgradedAt')::numeric/1000) END,validity=lifecycle_state->>'validity' WHERE lifecycle_state IS NOT NULL;
END
$backfill$;

DO $rw_initialize$
BEGIN
  IF to_regprocedure('public.initialize_subscription_lifecycle(uuid,jsonb,jsonb,uuid,timestamptz)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig$
CREATE OR REPLACE FUNCTION public.initialize_subscription_lifecycle(p_operation_id uuid, p_state jsonb, p_policy jsonb, p_actor_id uuid, p_activated_at timestamp with time zone)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE v_row public.subscriptions%ROWTYPE; v_old jsonb;
  v_identity jsonb; v_receipt jsonb; v_at timestamptz := clock_timestamp();
BEGIN
  IF p_operation_id IS NULL OR p_actor_id IS NULL OR p_activated_at IS NULL OR jsonb_typeof(p_state) IS DISTINCT FROM 'object' OR jsonb_typeof(p_policy) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Explicit lifecycle initialization inputs required'; END IF;
  IF p_state->'version' IS DISTINCT FROM '1'::jsonb THEN RAISE EXCEPTION 'Initialization version must be one'; END IF;
  v_identity := jsonb_build_object('operationId',p_operation_id,'state',p_state,'policy',p_policy,'actorId',p_actor_id,'activatedAt',p_activated_at);
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_lifecycle_operation:' || p_operation_id::text,0));
  SELECT command INTO v_old FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND operation_id = p_operation_id;
  IF FOUND THEN
    IF v_old->>'kind' <> 'initialize' OR v_old->'identity' IS DISTINCT FROM v_identity THEN RAISE EXCEPTION 'Lifecycle initialization replay conflicts'; END IF;
    RETURN v_old->'receipt';
  END IF;
  SELECT * INTO v_row FROM public.subscriptions WHERE id = (p_state->>'id')::uuid FOR UPDATE;
  IF NOT FOUND OR v_row.lifecycle_state IS NOT NULL THEN RAISE EXCEPTION 'Exact existing unbound subscription required'; END IF;
  v_row.lifecycle_state := p_state; v_row.lifecycle_policy := p_policy;
  v_row.lifecycle_activated_at := p_activated_at; v_row.plan_revision_id := (p_state->>'revisionId')::uuid;
  PERFORM public.assert_subscription_lifecycle_binding(v_row);
  v_receipt := jsonb_build_object('operationId',p_operation_id,'state',p_state,'policy',p_policy,'activatedAt',p_activated_at);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(p_operation_id,'subscription_lifecycle_operations',NULL,p_actor_id,
      jsonb_build_object('operation_id',p_operation_id,'subscription_id',v_row.id,'actor_id',p_actor_id,'transaction_id',NULL,'kind','initialize','identity',v_identity,'receipt',v_receipt,'committed_at',v_at),
      v_receipt,'subscription_lifecycle_operations',p_operation_id::text,v_at);
  UPDATE public.subscriptions SET lifecycle_state=p_state,lifecycle_version=(p_state->>'version')::integer,trial_ends_at=CASE WHEN p_state->>'trialEndsAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'trialEndsAt')::numeric/1000) END,payment_failed_at=CASE WHEN p_state->>'paymentFailedAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'paymentFailedAt')::numeric/1000) END,scheduled_change=p_state->'scheduledChange',downgraded_at=CASE WHEN p_state->>'downgradedAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'downgradedAt')::numeric/1000) END,validity=p_state->>'validity',lifecycle_policy=p_policy,lifecycle_activated_at=p_activated_at,plan_revision_id=v_row.plan_revision_id WHERE id=v_row.id;
  RETURN v_receipt;
END;
$function$

$mig$;
END
$rw_initialize$;

DO $rw_commit$
BEGIN
  IF to_regprocedure('public.commit_subscription_lifecycle(jsonb,jsonb)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig$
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
  IF jsonb_typeof(p_identity) IS DISTINCT FROM 'object' OR jsonb_typeof(p_decision) IS DISTINCT FROM 'object'
    OR NOT p_identity ?& ARRAY['operationId','state','request','policy','actorId','subject','quote','settlement','approval','revisionChanges']
    OR ((SELECT count(*) FROM jsonb_object_keys(p_identity)) <> 10
      AND NOT ((SELECT count(*) FROM jsonb_object_keys(p_identity))=11 AND p_identity ? 'capture'))
    OR NOT p_decision ?& ARRAY['expectedVersion','expectedRevisionId','next','access','retryAt','audit']
    OR (SELECT count(*) FROM jsonb_object_keys(p_decision)) <> 6
    OR jsonb_typeof(p_decision->'audit') IS DISTINCT FROM 'object'
    OR jsonb_typeof(p_decision->'retryAt') IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'Invalid lifecycle identity'; END IF;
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
  IF v_operation IN ('upgrade','downgrade') AND NOT EXISTS (
    SELECT 1 FROM jsonb_array_elements(p_identity->'revisionChanges') change
      WHERE change->'fromRevisionId'=v_state->'revisionId' AND change->>'operation'=v_operation
        AND change->'toRevisionId'=CASE WHEN v_operation='upgrade' THEN p_identity#>'{quote,revisionId}' ELSE v_request->'targetRevisionId' END
  ) THEN RAISE EXCEPTION 'Owner-published transition direction required'; END IF;
  IF v_row.lifecycle_state IS DISTINCT FROM v_state OR v_row.lifecycle_policy IS DISTINCT FROM v_policy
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
  IF p_identity->'approval' IS DISTINCT FROM 'null'::jsonb OR v_request ? 'approvalId'
    OR (v_operation='suspend' AND (v_policy->>'suspensionApprovalRequired')::boolean)
    OR (v_operation='reactivate' AND (v_policy->>'reactivationApprovalRequired')::boolean) THEN RAISE EXCEPTION 'Lifecycle approval owner is unavailable'; END IF;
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
  UPDATE public.subscriptions SET lifecycle_state=v_next,lifecycle_version=(v_next->>'version')::integer,trial_ends_at=CASE WHEN v_next->>'trialEndsAt' IS NULL THEN NULL ELSE to_timestamp((v_next->>'trialEndsAt')::numeric/1000) END,payment_failed_at=CASE WHEN v_next->>'paymentFailedAt' IS NULL THEN NULL ELSE to_timestamp((v_next->>'paymentFailedAt')::numeric/1000) END,scheduled_change=v_next->'scheduledChange',downgraded_at=CASE WHEN v_next->>'downgradedAt' IS NULL THEN NULL ELSE to_timestamp((v_next->>'downgradedAt')::numeric/1000) END,validity=v_next->>'validity',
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
    WHERE id=v_row.id AND lifecycle_state=v_state AND plan_revision_id=(v_state->>'revisionId')::uuid;
  IF NOT FOUND THEN RAISE EXCEPTION 'Lifecycle compare-and-set failed'; END IF;
  RETURN v_receipt;
END;
$function$

$mig$;
END
$rw_commit$;

COMMIT;
