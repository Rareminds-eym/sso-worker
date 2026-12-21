-- WS3 batch-2 correction: bare `id` PL/pgSQL variables are ambiguous against the
-- subscription_operations.id column in the rewritten capture/entry-contract lookups.
-- Compare against the parameter payloads instead.
BEGIN;
SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '15s';
DO $fix_record_subscription_commerce_capture$
BEGIN
  IF to_regprocedure('public.record_subscription_commerce_capture(jsonb)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_record_subscription_commerce_capture$
CREATE OR REPLACE FUNCTION public.record_subscription_commerce_capture(p_event jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE c jsonb:=p_event->'capture'; payment jsonb:=p_event#>'{payload,payload,payment,entity}';
  q jsonb; old jsonb;
  id text:=p_event->>'event_id'; captured numeric; created numeric; received numeric; result jsonb;
BEGIN
  IF jsonb_typeof(p_event) IS DISTINCT FROM 'object' OR p_event->>'event_type' IS DISTINCT FROM 'payment.captured'
    OR p_event#>>'{payload,event}' IS DISTINCT FROM 'payment.captured'
    OR p_event#>>'{verification,kind}' IS DISTINCT FROM 'razorpay_hmac_sha256'
    OR id IS NULL OR id!~'^[a-f0-9]{64}$' OR p_event#>>'{verification,bodySha256}' IS DISTINCT FROM id
    OR jsonb_typeof(c) IS DISTINCT FROM 'object' OR jsonb_typeof(payment) IS DISTINCT FROM 'object'
    OR c->>'paymentId' IS DISTINCT FROM payment->>'id' OR c->>'orderId' IS DISTINCT FROM payment->>'order_id'
    OR c->'amountMinor' IS DISTINCT FROM payment->'amount' OR c->'currency' IS DISTINCT FROM payment->'currency'
    OR payment->>'entity' IS DISTINCT FROM 'payment' OR payment->>'status' IS DISTINCT FROM 'captured'
    OR payment->'captured' IS DISTINCT FROM 'true'::jsonb OR payment->'amount_refunded' IS DISTINCT FROM '0'::jsonb
    OR c->>'paymentId'!~'^pay_[A-Za-z0-9]+$' OR c->>'orderId'!~'^order_[A-Za-z0-9]+$'
    OR c->>'currency'!~'^[A-Z]{3}$'
    OR EXISTS(SELECT 1 FROM jsonb_each(c) v WHERE v.key IN ('capturedAt','paymentCreatedAt','amountMinor')
      AND CASE WHEN jsonb_typeof(v.value)='number' THEN (v.value#>>'{}')::numeric NOT BETWEEN 1 AND 9007199254740991 OR (v.value#>>'{}')::numeric<>trunc((v.value#>>'{}')::numeric) ELSE true END)
    THEN RAISE EXCEPTION 'Exact verified captured event required'; END IF;
  captured:=(c->>'capturedAt')::numeric;created:=(c->>'paymentCreatedAt')::numeric;received:=(p_event#>>'{verification,receivedAt}')::numeric;
  IF captured IS NULL OR created IS NULL OR received IS NULL OR created>captured OR captured>received
    OR received>extract(epoch FROM clock_timestamp())*1000
    OR captured IS DISTINCT FROM (p_event#>>'{payload,created_at}')::numeric*1000
    OR created IS DISTINCT FROM (payment->>'created_at')::numeric*1000 THEN RAISE EXCEPTION 'Capture event timestamp differs'; END IF;
  SELECT command INTO q FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND command->>'provider_order_id'=c->>'orderId' FOR UPDATE;
  IF NOT FOUND OR c->'amountMinor' IS DISTINCT FROM q->'quote'->'amountMinor' OR c->'currency' IS DISTINCT FROM q->'quote'->'currency'
    OR captured<(q->'quote'->>'createdAt')::numeric
    -- Provider timestamps have one-second precision. Require the whole event
    -- second inside the quote; never round a potentially late capture backwards.
    OR captured+999>=(q->'quote'->>'validUntil')::numeric THEN RAISE EXCEPTION 'Capture outside exact issued quote'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_capture:'||(c->>'paymentId'),0));
  SELECT command INTO old FROM public.subscription_operations WHERE kind='subscription_commerce_captures' AND (command->>'event_id'=(p_event->>'event_id') OR (command->>'quote_id')::uuid=(q->>'id')::uuid OR command->>'provider_payment_id'=c->>'paymentId');
  IF FOUND THEN
    IF old->>'event_id' IS DISTINCT FROM id OR old->>'quote_id' IS DISTINCT FROM q->>'id' OR old->>'provider_payment_id' IS DISTINCT FROM c->>'paymentId'
      OR old->>'provider_order_id' IS DISTINCT FROM c->>'orderId' OR (old->>'captured_at_ms')::numeric IS DISTINCT FROM captured
      OR (old->>'payment_created_at_ms')::numeric IS DISTINCT FROM created OR (old->>'amount_minor')::numeric IS DISTINCT FROM (c->>'amountMinor')::numeric
      OR old->>'currency' IS DISTINCT FROM c->>'currency' OR old->'envelope'->'payload' IS DISTINCT FROM p_event->'payload'
      THEN RAISE EXCEPTION 'Capture replay conflicts'; END IF;
  ELSE
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
      VALUES(NULL,'subscription_commerce_captures',(q->>'productId')::uuid,(q->'quote'->>'actorId')::uuid,
        jsonb_build_object('event_id',id,'quote_id',(q->>'id')::uuid,'provider_payment_id',c->>'paymentId','provider_order_id',c->>'orderId','captured_at_ms',captured,'payment_created_at_ms',created,'amount_minor',(c->>'amountMinor')::bigint,'currency',c->>'currency','envelope',p_event,'received_at',clock_timestamp()),
        jsonb_build_object('event_id',id,'quote_id',(q->>'id')::uuid,'provider_payment_id',c->>'paymentId','provider_order_id',c->>'orderId','captured_at_ms',captured,'payment_created_at_ms',created,'amount_minor',(c->>'amountMinor')::bigint,'currency',c->>'currency','envelope',p_event,'received_at',clock_timestamp()),
        'subscription_commerce_captures',id,clock_timestamp());
  END IF;
  result:=jsonb_build_object('eventId',id,'quoteId',(q->>'id')::uuid,'paymentId',c->>'paymentId','productId',q->'quote'->'productId','subscriptionId',q->'quote'->'subscriptionId','capturedAt',captured);
  RETURN result;
END;
$function$

$mig_record_subscription_commerce_capture$;
END
$fix_record_subscription_commerce_capture$;
DO $fix_record_subscription_commerce_entry_contract$
BEGIN
  IF to_regprocedure('public.record_subscription_commerce_entry_contract(jsonb,uuid)') IS NULL THEN RETURN; END IF;
  EXECUTE $mig_record_subscription_commerce_entry_contract$
CREATE OR REPLACE FUNCTION public.record_subscription_commerce_entry_contract(p_contract jsonb, p_actor_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE id uuid:=(p_contract->>'id')::uuid; old jsonb;
  source public.subscriptions%ROWTYPE; publication jsonb; draft jsonb; starts timestamptz; ends timestamptz;
BEGIN
  IF jsonb_typeof(p_contract) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(p_contract))<>11
    OR NOT p_contract ?& ARRAY['id','productId','revisionId','subject','audience','startsAt','endsAt','includedLearnerCapacity','sourceSubscriptionId','sourceEvidence','schemaVersion']
    OR p_contract->'schemaVersion' IS DISTINCT FROM '1'::jsonb OR p_actor_id IS NULL
    OR jsonb_typeof(p_contract->'sourceEvidence') IS DISTINCT FROM 'object' OR p_contract->'sourceEvidence'='{}'::jsonb
    OR jsonb_typeof(p_contract->'startsAt') IS DISTINCT FROM 'number' OR jsonb_typeof(p_contract->'endsAt') IS DISTINCT FROM 'number'
    OR (p_contract->>'startsAt')::numeric NOT BETWEEN 0 AND 9007199254740991
    OR (p_contract->>'endsAt')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (p_contract->>'startsAt')::numeric<>trunc((p_contract->>'startsAt')::numeric)
    OR (p_contract->>'endsAt')::numeric<>trunc((p_contract->>'endsAt')::numeric) THEN RAISE EXCEPTION 'Explicit entry contract required'; END IF;
  starts:=to_timestamp((p_contract->>'startsAt')::numeric/1000); ends:=to_timestamp((p_contract->>'endsAt')::numeric/1000);
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id WHERE e.revision_id=(p_contract->>'revisionId')::uuid;
  IF publication IS NULL OR publication->'productId' IS DISTINCT FROM p_contract->'productId'
    OR (publication->'audiences' ? (p_contract->>'audience')) IS DISTINCT FROM true THEN RAISE EXCEPTION 'Retained contract publication differs'; END IF;
  IF p_contract->'sourceSubscriptionId'='null'::jsonb THEN
    IF draft->>'purchaseMode' IS DISTINCT FROM 'free' OR draft->'prices' IS DISTINCT FROM '[]'::jsonb
      OR publication#>'{configuration,subscription_entry}' IS DISTINCT FROM jsonb_build_object('schemaVersion',1,'validity','owner_contract_required') THEN RAISE EXCEPTION 'Free entry requires explicit owner validity'; END IF;
  ELSE
    SELECT * INTO source FROM public.subscriptions WHERE subscriptions.id=(p_contract->>'sourceSubscriptionId')::uuid FOR UPDATE;
    IF NOT FOUND OR draft->>'purchaseMode' IS DISTINCT FROM 'contact_sales' OR source.plan_id::text IS DISTINCT FROM publication->>'id'
      OR source.product_id::text IS DISTINCT FROM p_contract->>'productId' OR source.status<>'active'
      OR source.subscription_start_date IS DISTINCT FROM starts OR source.subscription_end_date IS DISTINCT FROM ends
      OR source.is_organization_subscription IS NOT TRUE OR source.organization_id::text IS DISTINCT FROM p_contract#>>'{subject,id}'
      OR p_contract#>>'{subject,kind}' IS DISTINCT FROM 'organization'
      OR to_jsonb(source.seat_count) IS DISTINCT FROM p_contract->'includedLearnerCapacity' THEN RAISE EXCEPTION 'Existing negotiated owner terms differ'; END IF;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_entry_contract:'||id::text,0));
  SELECT command INTO old FROM public.subscription_operations c WHERE c.kind='subscription_commerce_entry_contracts' AND (c.command->>'id')::uuid=(p_contract->>'id')::uuid;
  IF FOUND THEN
    IF old->>'product_id' IS DISTINCT FROM p_contract->>'productId' OR old->>'revision_id' IS DISTINCT FROM p_contract->>'revisionId'
      OR old->'subject' IS DISTINCT FROM p_contract->'subject' OR old->>'audience' IS DISTINCT FROM p_contract->>'audience'
      OR (old->>'starts_at')::timestamptz IS DISTINCT FROM starts OR (old->>'ends_at')::timestamptz IS DISTINCT FROM ends OR (old->>'recorded_by')::uuid IS DISTINCT FROM p_actor_id
      OR nullif(old->'included_learner_capacity','null'::jsonb) IS DISTINCT FROM nullif(p_contract->'includedLearnerCapacity','null'::jsonb)
      OR (old->>'source_subscription_id')::uuid IS DISTINCT FROM (p_contract->>'sourceSubscriptionId')::uuid OR old->'source_evidence' IS DISTINCT FROM p_contract->'sourceEvidence' THEN RAISE EXCEPTION 'Entry contract replay differs'; END IF;
    RETURN id;
  END IF;
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(id,'subscription_commerce_entry_contracts',(p_contract->>'productId')::uuid,p_actor_id,
      jsonb_build_object('id',id,'product_id',(p_contract->>'productId')::uuid,'revision_id',(p_contract->>'revisionId')::uuid,'subject',p_contract->'subject','audience',p_contract->>'audience','starts_at',starts,'ends_at',ends,'included_learner_capacity',(p_contract->>'includedLearnerCapacity')::integer,'source_subscription_id',(p_contract->>'sourceSubscriptionId')::uuid,'recorded_by',p_actor_id,'source_evidence',p_contract->'sourceEvidence','recorded_at',clock_timestamp()),
      jsonb_build_object('id',id,'product_id',(p_contract->>'productId')::uuid,'revision_id',(p_contract->>'revisionId')::uuid,'subject',p_contract->'subject','audience',p_contract->>'audience','starts_at',starts,'ends_at',ends,'included_learner_capacity',(p_contract->>'includedLearnerCapacity')::integer,'source_subscription_id',(p_contract->>'sourceSubscriptionId')::uuid,'recorded_by',p_actor_id,'source_evidence',p_contract->'sourceEvidence','recorded_at',clock_timestamp()),
      'subscription_commerce_entry_contracts',id::text,clock_timestamp());
  RETURN id;
END;
$function$

$mig_record_subscription_commerce_entry_contract$;
END
$fix_record_subscription_commerce_entry_contract$;
COMMIT;
