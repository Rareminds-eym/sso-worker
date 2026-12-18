--
-- PostgreSQL database dump
--


-- Dumped from database version 17.6
-- Dumped by pg_dump version 17.12

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: public; Type: SCHEMA; Schema: -; Owner: -
--



--
-- Name: SCHEMA "public"; Type: COMMENT; Schema: -; Owner: -
--



--
-- Name: activate_published_free_subscription("uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."activate_published_free_subscription"("p_intent_id" "uuid") RETURNS "uuid"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE intent public.subscription_free_entry_intents%ROWTYPE; prior public.subscription_free_entry_activations%ROWTYPE;
  purchaser public.users%ROWTYPE; membership uuid; publications jsonb; selected jsonb; canonical jsonb; draft jsonb; entry jsonb;
  revision uuid; sub uuid:=gen_random_uuid(); operation uuid:=gen_random_uuid(); organization uuid; starts timestamptz;
  start_ms numeric; end_ms numeric; ends timestamptz; policy jsonb; state jsonb; capacity integer; features jsonb; grant_value jsonb;
BEGIN
  SELECT * INTO STRICT intent FROM public.subscription_free_entry_intents WHERE id=p_intent_id;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_purchase:'||intent.subject::text||':'||intent.product_id::text,0));
  SELECT * INTO STRICT purchaser FROM public.users WHERE id=intent.user_id AND is_email_verified=true AND is_blocked=false;
  IF purchaser.user_metadata->>'must_change_password'='true' THEN RAISE EXCEPTION 'Account activation required'; END IF;
  IF intent.subject->>'kind'='organization' THEN
    organization:=(intent.subject->>'id')::uuid;
    IF NOT EXISTS(SELECT 1 FROM public.organizations o WHERE o.id=organization AND o.deleted_at IS NULL
      AND o.created_by=intent.user_id AND o.metadata->>'organization_type'=intent.organization_type) THEN RAISE EXCEPTION 'Live signup organization required'; END IF;
    SELECT m.id INTO membership FROM public.memberships m WHERE m.user_id=intent.user_id AND m.org_id=organization AND m.status='active';
  ELSE
    IF intent.subject->>'id' IS DISTINCT FROM intent.user_id::text THEN RAISE EXCEPTION 'Personal signup subject differs'; END IF;
    IF NOT EXISTS(SELECT 1 FROM public.memberships m JOIN public.organizations o ON o.id=m.org_id
      WHERE m.user_id=intent.user_id AND m.status='active' AND o.deleted_at IS NULL) THEN RAISE EXCEPTION 'Active personal signup membership required'; END IF;
  END IF;
  IF organization IS NOT NULL AND membership IS NULL THEN RAISE EXCEPTION 'Active signup membership required'; END IF;
  SELECT * INTO prior FROM public.subscription_free_entry_activations WHERE intent_id=intent.id;
  IF FOUND THEN
    IF NOT EXISTS(SELECT 1 FROM public.subscriptions s WHERE s.id=prior.subscription_id AND s.product_id=intent.product_id
      AND public.subscription_lifecycle_state_from_columns(to_jsonb(s), s.lifecycle_policy)->'subject'=intent.subject)
      OR NOT EXISTS(SELECT 1 FROM public.subscription_operations o WHERE o.kind='subscription_lifecycle_operations' AND (o.command->>'subscription_id')::uuid=prior.subscription_id AND o.command->>'kind'='initialize'
        AND o.command->'receipt'#>>'{state,revisionId}'=prior.revision_id::text AND o.command->'receipt'#>'{state,subject}'=intent.subject) THEN RAISE EXCEPTION 'Free activation replay evidence differs'; END IF;
    RETURN prior.subscription_id;
  END IF;
  -- Select only the latest publication for each available plan. Multiple eligible
  -- free offers are an error, never a first-row choice or a legacy-cache substitute.
  SELECT jsonb_agg(jsonb_build_object('canonical',e.canonical_plan,'draft',d.snapshot,'revision',e.revision_id)) INTO publications
    FROM public.subscription_plan_publication_events e JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    JOIN public.plans p ON p.id=e.plan_id AND p.product_id=intent.product_id AND p.is_active=true
    WHERE e.canonical_plan->>'productId'=intent.product_id::text AND e.canonical_plan->'audiences' ? intent.audience
      AND d.snapshot->>'purchaseMode'='free' AND d.snapshot->'prices'='[]'::jsonb
      AND NOT EXISTS(SELECT 1 FROM public.subscription_plan_publication_events newer JOIN public.subscription_plan_drafts nd ON nd.id=newer.revision_id
        WHERE newer.plan_id=e.plan_id AND (nd.snapshot->>'revisionNumber')::integer>(d.snapshot->>'revisionNumber')::integer);
  IF publications IS NULL OR jsonb_array_length(publications)<>1 THEN RAISE EXCEPTION 'Exactly one published free offer required'; END IF;
  selected:=publications->0; canonical:=selected->'canonical'; draft:=selected->'draft'; revision:=(selected->>'revision')::uuid;
  IF canonical->>'id' IS DISTINCT FROM draft#>>'{plan,id}' OR canonical->>'productId' IS DISTINCT FROM draft#>>'{plan,productId}'
    OR draft->>'id' IS DISTINCT FROM revision::text THEN RAISE EXCEPTION 'Free publication identity differs'; END IF;
  IF NOT EXISTS(SELECT 1 FROM jsonb_array_elements(canonical#>'{configuration,subscription_commerce_eligibility,bindings}') b
    WHERE b->>'audience'=intent.audience AND b->>'subjectKind'=intent.subject->>'kind'
      AND EXISTS(SELECT 1 FROM public.membership_roles mr JOIN public.roles r ON r.id=mr.role_id JOIN public.memberships m ON m.id=mr.membership_id
        WHERE m.user_id=intent.user_id AND m.status='active' AND (organization IS NULL OR m.org_id=organization) AND b->'roles' ? r.name)) THEN RAISE EXCEPTION 'Free signup role is no longer eligible'; END IF;
  entry:=canonical#>'{configuration,subscription_entry}';
  starts:=date_trunc('milliseconds',clock_timestamp()); start_ms:=extract(epoch FROM starts)*1000;
  IF entry='{"schemaVersion":1,"validity":"perpetual"}'::jsonb THEN end_ms:=NULL; ends:=NULL;
  ELSIF entry->'schemaVersion'='1'::jsonb AND entry->>'validity'='fixed_duration'
    AND (SELECT count(*) FROM jsonb_object_keys(entry))=3 AND jsonb_typeof(entry->'durationDays')='number'
    AND (entry->>'durationDays')::numeric BETWEEN 1 AND 3650 AND (entry->>'durationDays')::numeric=trunc((entry->>'durationDays')::numeric) THEN
    end_ms:=start_ms+(entry->>'durationDays')::numeric*24*60*60*1000; ends:=to_timestamp(end_ms/1000);
  ELSE RAISE EXCEPTION 'Published free validity required'; END IF;
  IF EXISTS(SELECT 1 FROM public.subscriptions s WHERE s.product_id=intent.product_id AND s.status IN ('active','pending','paused','grace_period')
    AND CASE WHEN organization IS NULL THEN s.user_id=intent.user_id AND s.is_organization_subscription IS NOT TRUE
      ELSE s.organization_id=organization AND s.is_organization_subscription IS TRUE END) THEN RAISE EXCEPTION 'Existing subscription requires an explicit transition'; END IF;
  features:=draft->'features';
  IF organization IS NOT NULL AND EXISTS(SELECT 1 FROM jsonb_array_elements(features) g WHERE g->>'key'='included_learner_capacity') THEN
    IF (SELECT count(*) FROM jsonb_array_elements(features) g WHERE g->>'key'='included_learner_capacity')<>1 THEN RAISE EXCEPTION 'Ambiguous trial capacity'; END IF;
    SELECT g INTO grant_value FROM jsonb_array_elements(features) g WHERE g->>'key'='included_learner_capacity';
    IF grant_value->>'type' IS DISTINCT FROM 'numeric_limit' OR grant_value->'enabled' IS DISTINCT FROM 'true'::jsonb
      OR grant_value#>>'{limit,kind}' IS DISTINCT FROM 'finite' OR jsonb_typeof(grant_value#>'{limit,value}') IS DISTINCT FROM 'number'
      OR (grant_value#>>'{limit,value}')::numeric NOT BETWEEN 1 AND 2147483647
      OR (grant_value#>>'{limit,value}')::numeric<>trunc((grant_value#>>'{limit,value}')::numeric) THEN RAISE EXCEPTION 'Published trial capacity required'; END IF;
    capacity:=(grant_value#>>'{limit,value}')::integer;
  END IF;
  INSERT INTO public.subscriptions(id,user_id,organization_id,is_organization_subscription,purchased_by,plan_id,product_id,email,plan_code,plan_type,
    plan_amount,billing_cycle,features,status,auto_renew,subscription_start_date,subscription_end_date,seat_count,metadata)
    VALUES(sub,intent.user_id,organization,organization IS NOT NULL,intent.user_id,(canonical->>'id')::uuid,intent.product_id,purchaser.email,canonical->>'code',draft->>'name',
      0,'free',features,'active',false,starts,ends,capacity,jsonb_build_object('subscription_execution',jsonb_build_object('audience',intent.audience,'subscriptionEndsAt',end_ms)));
  INSERT INTO public.subscription_free_entry_activations(intent_id,subscription_id,product_id,revision_id,subject,activated_at)
    VALUES(intent.id,sub,intent.product_id,revision,intent.subject,starts);
  policy:=canonical#>'{configuration,subscription_lifecycle}';
  state:=jsonb_build_object('id',sub,'subject',intent.subject,'planId',canonical->'id','revisionId',revision,'productId',intent.product_id,'version',1,
    'status','active','periodStartsAt',start_ms,'periodEndsAt',end_ms,'trialEndsAt',CASE WHEN entry->>'validity'='fixed_duration' THEN end_ms ELSE NULL END,
    'renewalEnabled',false,'cancelledAt',NULL,'paymentFailedAt',NULL,'scheduledChange',NULL);
  IF end_ms IS NULL THEN state:=state||jsonb_build_object('validity','perpetual'); END IF;
  IF policy ? 'readOnlyDurationMs' THEN state:=state||jsonb_build_object('downgradedAt',NULL); END IF;
  PERFORM public.initialize_subscription_lifecycle(operation,state,policy,intent.user_id,starts);
  RETURN sub;
END;
$$;


--
-- Name: activate_subscription_commerce_contract("jsonb", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."activate_subscription_commerce_contract"("p_identity" "jsonb", "p_contract_id" "uuid") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE c jsonb; old jsonb;
  existing public.subscriptions%ROWTYPE; publication jsonb; draft jsonb; policy jsonb; state jsonb; result jsonb; buyer_email text;
  op uuid:=(p_identity->>'operationId')::uuid; sub uuid:=(p_identity#>>'{request,subscriptionId}')::uuid;
  actor uuid:=(p_identity->>'actorId')::uuid; organization uuid; start_ms numeric; end_ms numeric;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  SELECT command INTO old FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op;
  IF FOUND THEN
    IF old->'identity' IS DISTINCT FROM p_identity OR old->'receipt' IS NULL OR old->'receipt'='null'::jsonb THEN RAISE EXCEPTION 'Activation replay differs or remains pending'; END IF;
    RETURN old->'receipt';
  END IF;
  SELECT command INTO c FROM public.subscription_operations WHERE kind='subscription_commerce_entry_contracts' AND (command->>'id')::uuid=p_contract_id FOR UPDATE;
  IF NOT FOUND OR p_identity#>>'{request,kind}' IS DISTINCT FROM 'activate'
    OR p_identity#>>'{request,contractId}' IS DISTINCT FROM c->>'id' OR p_identity#>'{request,expectedVersion}' IS DISTINCT FROM '0'::jsonb
    OR p_identity#>>'{request,expectedRevisionId}' IS DISTINCT FROM c->>'revision_id'
    OR p_identity->>'productId' IS DISTINCT FROM c->>'product_id' OR p_identity->'subject' IS DISTINCT FROM c->'subject'
    OR p_identity#>'{request,subject}' IS DISTINCT FROM c->'subject' OR p_identity->>'audience' IS DISTINCT FROM c->>'audience'
    OR clock_timestamp()<(c->>'starts_at')::timestamptz OR clock_timestamp()>=(c->>'ends_at')::timestamptz THEN RAISE EXCEPTION 'Live owner entry contract required'; END IF;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id WHERE e.revision_id=(c->>'revision_id')::uuid;
  IF publication IS NULL OR publication->>'productId' IS DISTINCT FROM c->>'product_id'
    OR (publication->'audiences' ? (c->>'audience')) IS DISTINCT FROM true THEN RAISE EXCEPTION 'Contract publication unavailable'; END IF;
  IF c->'subject'->>'kind'='organization' THEN organization:=(c->'subject'->>'id')::uuid;
  ELSIF c->'subject'->>'kind'<>'user' OR c->'subject'->>'id' IS DISTINCT FROM actor::text THEN RAISE EXCEPTION 'Contract purchaser differs'; END IF;
  SELECT email INTO buyer_email FROM public.users WHERE id=actor AND is_blocked=false AND is_email_verified=true;
  IF buyer_email IS NULL THEN RAISE EXCEPTION 'Live verified purchaser required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_purchase:'||(c->'subject')::text||':'||(c->>'product_id'),0));
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND command#>>'{identity,request,kind}'='activate' AND command#>'{evidence,contractId}' IS NOT DISTINCT FROM to_jsonb((c->>'id')::uuid)) THEN RAISE EXCEPTION 'Entry contract already consumed'; END IF;
  start_ms:=extract(epoch FROM (c->>'starts_at')::timestamptz)*1000; end_ms:=extract(epoch FROM (c->>'ends_at')::timestamptz)*1000;
  IF c->>'source_subscription_id' IS NULL THEN
    IF NOT public.is_new_hybrid_owner_contract(publication,draft,c->'subject',c->'source_evidence',(c->>'recorded_by')::uuid) AND (draft->>'purchaseMode' IS DISTINCT FROM 'free' OR draft->'prices' IS DISTINCT FROM '[]'::jsonb
      OR publication#>'{configuration,subscription_entry}' IS DISTINCT FROM jsonb_build_object('schemaVersion',1,'validity','owner_contract_required') ) THEN RAISE EXCEPTION 'Free owner entry unavailable'; END IF;
    IF EXISTS(SELECT 1 FROM public.subscriptions WHERE id=sub OR (product_id=(c->>'product_id')::uuid AND status IN ('active','pending','grace_period','paused')
      AND CASE WHEN organization IS NULL THEN user_id=actor AND is_organization_subscription IS NOT TRUE ELSE organization_id=organization AND is_organization_subscription IS TRUE END)) THEN RAISE EXCEPTION 'Existing subscription requires explicit transition'; END IF;
    INSERT INTO public.subscriptions(id,user_id,organization_id,is_organization_subscription,purchased_by,plan_id,product_id,email,plan_code,plan_type,
      plan_amount,billing_cycle,features,status,auto_renew,subscription_start_date,subscription_end_date,seat_count,metadata)
      VALUES(sub,actor,organization,organization IS NOT NULL,(c->>'recorded_by')::uuid,(publication->>'id')::uuid,(c->>'product_id')::uuid,buyer_email,publication->>'code',draft->>'name',
        CASE WHEN draft->>'purchaseMode'='contact_sales' THEN (c#>>'{source_evidence,negotiatedAmount}')::numeric ELSE 0 END,
        CASE WHEN draft->>'purchaseMode'='contact_sales' THEN c#>>'{source_evidence,billingCycle}' ELSE 'contract' END,
        CASE WHEN draft->>'purchaseMode'='contact_sales' THEN c#>'{source_evidence,features}' ELSE draft->'features' END,'active',false,(c->>'starts_at')::timestamptz,(c->>'ends_at')::timestamptz,(c->>'included_learner_capacity')::integer,
        jsonb_build_object('notes',c#>'{source_evidence,notes}','subscription_execution',jsonb_build_object('audience',c->>'audience','subscriptionEndsAt',end_ms),'subscription_entry_contract',(c->>'id')::uuid));
  ELSE
    IF sub<>(c->>'source_subscription_id')::uuid THEN RAISE EXCEPTION 'Negotiated activation must retain existing subscription identity'; END IF;
    SELECT * INTO existing FROM public.subscriptions WHERE id=sub FOR UPDATE;
    IF NOT FOUND OR existing.lifecycle_version IS NOT NULL OR draft->>'purchaseMode' IS DISTINCT FROM 'contact_sales'
      OR existing.plan_id::text IS DISTINCT FROM publication->>'id' OR existing.product_id<>(c->>'product_id')::uuid OR existing.status<>'active'
      OR existing.organization_id IS DISTINCT FROM organization OR existing.is_organization_subscription IS NOT TRUE
      OR existing.subscription_start_date IS DISTINCT FROM (c->>'starts_at')::timestamptz OR existing.subscription_end_date IS DISTINCT FROM (c->>'ends_at')::timestamptz
      OR existing.seat_count IS DISTINCT FROM (c->>'included_learner_capacity')::integer THEN RAISE EXCEPTION 'Existing negotiated terms changed'; END IF;
    UPDATE public.subscriptions SET metadata=metadata||jsonb_build_object('subscription_execution',jsonb_build_object('audience',c->>'audience','subscriptionEndsAt',end_ms),'subscription_entry_contract',(c->>'id')::uuid) WHERE id=sub;
  END IF;
  policy:=publication#>'{configuration,subscription_lifecycle}';
  state:=jsonb_build_object('id',sub,'subject',c->'subject','planId',publication->'id','revisionId',(c->>'revision_id')::uuid,'productId',(c->>'product_id')::uuid,
    'version',1,'status','active','periodStartsAt',start_ms,'periodEndsAt',end_ms,'trialEndsAt',NULL,
    'renewalEnabled',CASE WHEN c->>'source_subscription_id' IS NULL THEN false ELSE existing.auto_renew END,'cancelledAt',NULL,'paymentFailedAt',NULL,'scheduledChange',NULL);
  IF policy ? 'readOnlyDurationMs' THEN state:=state||jsonb_build_object('downgradedAt',NULL); END IF;
  PERFORM public.initialize_subscription_lifecycle(op,state,policy,actor,(c->>'starts_at')::timestamptz);
  result:=jsonb_build_object('kind','activation','operationId',op,'contractId',(c->>'id')::uuid,'subscriptionId',sub,'productId',(c->>'product_id')::uuid,'subject',c->'subject','revisionId',(c->>'revision_id')::uuid);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(c->>'product_id')::uuid,actor,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',jsonb_build_object('contractId',(c->>'id')::uuid),'receipt',result,'created_at',clock_timestamp()),
    result,'subscription_commerce_operations',op::text,clock_timestamp());
  RETURN result;
END;
$$;


--
-- Name: addon_catalog_payload("text", "text", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."addon_catalog_payload"("p_category" "text" DEFAULT NULL::"text", "p_role" "text" DEFAULT NULL::"text", "p_product_id" "uuid" DEFAULT NULL::"uuid") RETURNS "jsonb"
    LANGUAGE "sql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
 SELECT coalesce(jsonb_agg(to_jsonb(a)||jsonb_build_object('billing_options',coalesce((SELECT jsonb_agg(to_jsonb(o) ORDER BY o.interval_months) FROM public.addon_checkout_options(a.id) o),'[]'::jsonb)) ORDER BY a.display_order),'[]'::jsonb)
 FROM public.addon_catalog a WHERE a.is_active AND (p_category IS NULL OR a.category=p_category) AND (p_role IS NULL OR p_role=ANY(a.target_roles)) AND (p_product_id IS NULL OR a.product_id=p_product_id);
$$;


--
-- Name: addon_checkout_options("uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."addon_checkout_options"("p_addon_id" "uuid") RETURNS TABLE("id" "text", "addon_id" "uuid", "billing_period" "text", "display_name" "text", "amount_minor" bigint, "currency" "text", "minor_unit" smallint, "interval_months" integer, "fulfilment_kind" "text", "target_feature_key" "text", "quantity" integer, "duration_days" integer, "requires_organization" boolean, "allow_repeat_purchase" boolean, "is_active" boolean)
    LANGUAGE "sql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
 SELECT a.id::text||':'||t.period,a.id,t.period,t.label,round(t.price*power(10::numeric,a.minor_unit))::bigint,a.currency::text,a.minor_unit,t.months,a.fulfilment_kind,a.target_feature_key,a.fulfilment_quantity,a.fulfilment_duration_days,a.requires_organization,a.allow_repeat_purchase,a.is_active
 FROM public.addon_catalog a CROSS JOIN LATERAL (VALUES
   ('monthly',a.price_monthly,a.monthly_label,a.monthly_duration_months,a.monthly_enabled),
   ('annual',a.price_annual,a.annual_label,a.annual_duration_months,a.annual_enabled)
 ) t(period,price,label,months,enabled)
 WHERE a.id=p_addon_id AND a.is_active AND t.enabled AND t.price>0 AND t.months>0 AND t.label IS NOT NULL AND a.currency IS NOT NULL AND a.minor_unit IS NOT NULL AND a.fulfilment_kind IS NOT NULL AND a.target_feature_key IS NOT NULL AND a.fulfilment_quantity>0
 ORDER BY t.months;
$$;


SET default_tablespace = '';

SET default_table_access_method = "heap";

--
-- Name: addon_purchases; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."addon_purchases" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "user_id" "uuid" NOT NULL,
    "product_id" "uuid",
    "feature_key" "text" NOT NULL,
    "billing_period" character varying(20) NOT NULL,
    "price_at_purchase" numeric(10,2) NOT NULL,
    "razorpay_order_id" "text",
    "razorpay_payment_id" "text",
    "razorpay_signature" "text",
    "status" character varying(20) DEFAULT 'active'::character varying NOT NULL,
    "start_date" timestamp with time zone DEFAULT "now"() NOT NULL,
    "end_date" timestamp with time zone,
    "auto_renew" boolean DEFAULT true,
    "cancelled_at" timestamp with time zone,
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"(),
    "addon_id" "uuid",
    "organization_id" "uuid",
    "opportunity_id" bigint,
    "billing_label" "text",
    "amount_minor" bigint,
    "currency" character varying(3),
    "minor_unit" smallint,
    "interval_months" integer,
    "fulfilment_kind" "text",
    "target_feature_key" "text",
    "quantity" integer,
    "duration_days" integer,
    "requires_organization" boolean,
    "allow_repeat_purchase" boolean,
    "target_roles" "text"[],
    CONSTRAINT "addon_purchases_amount_minor_check" CHECK (("amount_minor" > 0)),
    CONSTRAINT "addon_purchases_duration_days_check" CHECK (("duration_days" > 0)),
    CONSTRAINT "addon_purchases_interval_months_check" CHECK (("interval_months" > 0)),
    CONSTRAINT "addon_purchases_minor_unit_check" CHECK ((("minor_unit" >= 0) AND ("minor_unit" <= 4))),
    CONSTRAINT "addon_purchases_quantity_check" CHECK (("quantity" > 0))
);


--
-- Name: addon_purchase_contract("public"."addon_purchases"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."addon_purchase_contract"("p" "public"."addon_purchases") RETURNS "jsonb"
    LANGUAGE "sql" STABLE
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
 SELECT to_jsonb(p)||jsonb_build_object('offer',jsonb_build_object(
   'id',p.id,'addon_id',p.addon_id,'billing_period',p.billing_period,'display_name',p.billing_label,
   'amount_minor',p.amount_minor,'currency',p.currency,'minor_unit',p.minor_unit,'interval_months',p.interval_months,
   'fulfilment_kind',p.fulfilment_kind,'target_feature_key',p.target_feature_key,'quantity',p.quantity,
   'duration_days',p.duration_days,'requires_organization',p.requires_organization,'allow_repeat_purchase',p.allow_repeat_purchase,'is_active',true));
$$;


--
-- Name: adopt_subscription_hybrid_catalog_offer("jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."adopt_subscription_hybrid_catalog_offer"("p_command" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE op uuid; product uuid; hybrid uuid; actor uuid; prior public.subscription_hybrid_offer_adoptions%ROWTYPE;
  v_plan public.plans%ROWTYPE; identity_receipt jsonb; receipt jsonb; v_after public.plans%ROWTYPE;
BEGIN
  IF jsonb_typeof(p_command) IS DISTINCT FROM 'object'
    OR (SELECT count(*) FROM jsonb_object_keys(p_command))<>9
    OR NOT p_command ?& ARRAY['schemaVersion','operationId','productId','actorId','approvalReference','hybridPlanId',
      'identity','expectedConfiguration','configuration']
    OR p_command->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR jsonb_typeof(p_command->'approvalReference') IS DISTINCT FROM 'string' OR btrim(p_command->>'approvalReference')=''
    OR jsonb_typeof(p_command->'identity') IS DISTINCT FROM 'object'
    OR jsonb_typeof(p_command->'expectedConfiguration') IS DISTINCT FROM 'object'
    OR jsonb_typeof(p_command->'configuration') IS DISTINCT FROM 'object'
    -- Only owner subscription sections are written; the prior row must hold none of them.
    OR EXISTS(SELECT 1 FROM jsonb_object_keys(p_command->'configuration') k WHERE k NOT LIKE 'subscription\_%')
    OR NOT EXISTS(SELECT 1 FROM jsonb_object_keys(p_command->'configuration'))
    OR EXISTS(SELECT 1 FROM jsonb_object_keys(p_command->'expectedConfiguration') k WHERE k LIKE 'subscription\_%')
    THEN RAISE EXCEPTION 'Exact Hybrid catalog adoption command required'; END IF;
  op:=(p_command->>'operationId')::uuid; product:=(p_command->>'productId')::uuid;
  hybrid:=(p_command->>'hybridPlanId')::uuid; actor:=(p_command->>'actorId')::uuid;
  IF (p_command#>>'{identity,operationId}')::uuid IS NOT DISTINCT FROM op
    OR (p_command#>>'{identity,productId}')::uuid IS DISTINCT FROM product
    OR (p_command#>>'{identity,actorId}')::uuid IS DISTINCT FROM actor
    OR (p_command#>>'{identity,hybridPlanId}')::uuid IS DISTINCT FROM hybrid
    THEN RAISE EXCEPTION 'Identity transition scope differs from the adoption'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_hybrid_offer_adoption:'||op::text,0));
  SELECT * INTO prior FROM public.subscription_hybrid_offer_adoptions WHERE operation_id=op;
  IF FOUND THEN
    IF prior.command IS DISTINCT FROM p_command THEN RAISE EXCEPTION 'Hybrid adoption replay conflicts'; END IF;
    RETURN prior.receipt;
  END IF;
  SELECT * INTO v_plan FROM public.plans WHERE id=hybrid AND product_id=product FOR UPDATE;
  IF NOT FOUND OR v_plan.is_active IS DISTINCT FROM true
    OR v_plan.entity_config IS DISTINCT FROM p_command->'expectedConfiguration'
    THEN RAISE EXCEPTION 'Hybrid configuration baseline differs'; END IF;
  -- Validates, compares and records the purchase cohort, then sets the opaque canonical code.
  identity_receipt:=public.commit_subscription_hybrid_identity_transition(p_command->'identity');
  UPDATE public.plans SET entity_config=v_plan.entity_config || (p_command->'configuration')
    WHERE id=hybrid AND product_id=product AND plan_code=p_command#>>'{identity,targetCode}';
  IF NOT FOUND THEN RAISE EXCEPTION 'Hybrid configuration compare and set failed'; END IF;
  SELECT * INTO v_after FROM public.plans WHERE id=hybrid;
  IF v_after.applicable_entities IS DISTINCT FROM v_plan.applicable_entities OR v_after.is_active IS DISTINCT FROM true
    OR v_after.business_type IS DISTINCT FROM v_plan.business_type OR v_after.name IS DISTINCT FROM v_plan.name
    THEN RAISE EXCEPTION 'Hybrid identity fields must be preserved'; END IF;
  receipt:=jsonb_build_object('operationId',op,'identity',identity_receipt,
    'plan',jsonb_build_object('id',hybrid,'code',v_after.plan_code,'productId',product),
    'configurationKeys',(SELECT jsonb_agg(k ORDER BY k) FROM jsonb_object_keys(p_command->'configuration') k));
  INSERT INTO public.subscription_hybrid_offer_adoptions(operation_id,product_id,actor_id,command,receipt) VALUES(op,product,actor,p_command,receipt);
  RETURN receipt;
END;
$$;


--
-- Name: assert_free_subscription_lifecycle_policy("jsonb", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."assert_free_subscription_lifecycle_policy"("p_policy" "jsonb", "p_product" "uuid") RETURNS "void"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
  IF jsonb_typeof(p_policy) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Explicit free lifecycle policy required'; END IF;
  IF (SELECT array_agg(key ORDER BY key) FROM jsonb_object_keys(p_policy) key) IS DISTINCT FROM
    ARRAY['billing','cancellationAccess','expiredAccess','graceAccess','graceDurationMs','id','immediateDowngradeAllowed',
      'paymentFailureAfterAccess','paymentFailureRestrictedMs','paymentRetryOffsetsMs','productId','reactivationApprovalRequired',
      'readOnlyDurationMs','suspensionApprovalRequired','version']::text[]
    OR p_policy->>'billing' IS DISTINCT FROM 'not_applicable'
    OR p_policy->>'productId' IS DISTINCT FROM p_product::text
    OR (p_policy->>'cancellationAccess' IN ('read_only','suspended')) IS DISTINCT FROM true
    OR p_policy->>'graceAccess' IS DISTINCT FROM 'read_only' OR p_policy->>'expiredAccess' IS DISTINCT FROM 'read_only'
    OR p_policy->'paymentFailureRestrictedMs' IS DISTINCT FROM 'null'::jsonb
    OR p_policy->'paymentFailureAfterAccess' IS DISTINCT FROM 'null'::jsonb
    OR p_policy->'paymentRetryOffsetsMs' IS DISTINCT FROM '[]'::jsonb
    OR p_policy->'immediateDowngradeAllowed' IS DISTINCT FROM 'false'::jsonb
    OR jsonb_typeof(p_policy->'suspensionApprovalRequired') IS DISTINCT FROM 'boolean'
    OR jsonb_typeof(p_policy->'reactivationApprovalRequired') IS DISTINCT FROM 'boolean' THEN
    RAISE EXCEPTION 'Complete approved free lifecycle terms required';
  END IF;
  IF (p_policy->>'id')::uuid IS NULL THEN RAISE EXCEPTION 'Lifecycle policy identity required'; END IF;
  IF EXISTS(SELECT 1 FROM jsonb_each(p_policy) x WHERE key IN ('version','graceDurationMs','readOnlyDurationMs')
    AND CASE WHEN jsonb_typeof(value)='number' THEN (value#>>'{}')::numeric NOT BETWEEN 1 AND 9007199254740991
      OR (value#>>'{}')::numeric<>trunc((value#>>'{}')::numeric) ELSE true END)
    OR (p_policy->>'graceDurationMs')::numeric>(p_policy->>'readOnlyDurationMs')::numeric THEN
    RAISE EXCEPTION 'Invalid free lifecycle retention durations';
  END IF;
END;
$$;


--
-- Name: assert_subscription_commerce_scope("jsonb", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."assert_subscription_commerce_scope"("p_identity" "jsonb", "p_quote" "jsonb") RETURNS "void"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE r public.subscriptions%ROWTYPE; req jsonb:=p_identity->'request';
BEGIN
  IF jsonb_typeof(p_identity) IS DISTINCT FROM 'object' OR jsonb_typeof(req) IS DISTINCT FROM 'object'
    OR p_identity->'actorId' IS DISTINCT FROM p_quote->'actorId' OR p_identity->'subject' IS DISTINCT FROM p_quote->'subject'
    OR p_identity->'productId' IS DISTINCT FROM p_quote->'productId' OR p_identity->'audience' IS DISTINCT FROM p_quote->'audience'
    OR req->'subject' IS DISTINCT FROM p_quote->'subject' OR req->'subscriptionId' IS DISTINCT FROM p_quote->'subscriptionId'
    OR req->'expectedVersion' IS DISTINCT FROM p_quote->'stateVersion' OR req->'expectedRevisionId' IS DISTINCT FROM p_quote->'expectedRevisionId'
    OR ((p_quote->>'validUntil')::numeric<=extract(epoch FROM clock_timestamp())*1000
      AND (req->>'kind' IS DISTINCT FROM 'settle'
        OR NOT public.subscription_commerce_has_timely_capture(p_quote,req->>'paymentId',NULL))) THEN
    RAISE EXCEPTION 'Commerce scope CAS or expiry differs';
  END IF;
  SELECT * INTO r FROM public.subscriptions WHERE id=(p_quote->>'subscriptionId')::uuid FOR UPDATE;
  IF p_quote->>'purpose'='purchase' THEN
    IF FOUND OR p_quote->'stateVersion'<>'0'::jsonb THEN RAISE EXCEPTION 'Purchase requires unused subscription identity'; END IF;
  ELSE
    IF NOT FOUND OR r.product_id::text IS DISTINCT FROM p_quote->>'productId'
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(r), r.lifecycle_policy)->'version' IS DISTINCT FROM p_quote->'stateVersion'
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(r), r.lifecycle_policy)->'revisionId' IS DISTINCT FROM p_quote->'expectedRevisionId'
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(r), r.lifecycle_policy)->'subject' IS DISTINCT FROM p_quote->'subject' THEN RAISE EXCEPTION 'Commerce subscription state differs'; END IF;
    PERFORM public.assert_subscription_lifecycle_binding(r);
    IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refund_freezes' AND (command->>'subscription_id')::uuid=r.id)
      OR EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND (command->>'subscription_id')::uuid=r.id AND command->>'status'='processed') THEN
      RAISE EXCEPTION 'Refund-frozen or cancelled subscription has no mutation authority';
    END IF;
  END IF;
END;
$$;


--
-- Name: subscriptions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."subscriptions" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "user_id" "uuid" NOT NULL,
    "plan_id" "uuid" NOT NULL,
    "organization_id" "uuid",
    "full_name" "text" DEFAULT ''::"text" NOT NULL,
    "email" "text" DEFAULT ''::"text" NOT NULL,
    "plan_code" "text" NOT NULL,
    "plan_type" "text" NOT NULL,
    "plan_amount" numeric(10,2) DEFAULT 0 NOT NULL,
    "billing_cycle" "text" DEFAULT 'lifetime'::"text" NOT NULL,
    "features" "jsonb" DEFAULT '[]'::"jsonb" NOT NULL,
    "status" "text" DEFAULT 'pending'::"text" NOT NULL,
    "razorpay_subscription_id" "text",
    "razorpay_customer_id" "text",
    "razorpay_payment_id" "text",
    "razorpay_order_id" "text",
    "auto_renew" boolean DEFAULT true,
    "receipt_url" "text",
    "subscription_start_date" timestamp with time zone,
    "subscription_end_date" timestamp with time zone,
    "cancelled_at" timestamp with time zone,
    "paused_at" timestamp with time zone,
    "paused_until" timestamp with time zone,
    "last_webhook_at" timestamp with time zone,
    "cancellation_reason" "text",
    "cancellation_feedback" "text",
    "cancelled_by" "text",
    "is_organization_subscription" boolean DEFAULT false,
    "organization_type" "text",
    "purchased_by" "uuid",
    "seat_count" integer DEFAULT 1,
    "is_bulk_purchase" boolean DEFAULT false,
    "metadata" "jsonb" DEFAULT '{}'::"jsonb",
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"(),
    "product_id" "uuid",
    "lifecycle_policy" "jsonb",
    "lifecycle_activated_at" timestamp with time zone,
    "plan_revision_id" "uuid",
    "lifecycle_version" integer,
    "trial_ends_at" timestamp with time zone,
    "payment_failed_at" timestamp with time zone,
    "scheduled_change" "jsonb",
    "downgraded_at" timestamp with time zone,
    "validity" "text",
    CONSTRAINT "subscriptions_status_check" CHECK (("status" = ANY (ARRAY['pending'::"text", 'active'::"text", 'paused'::"text", 'cancelled'::"text", 'expired'::"text", 'grace_period'::"text"])))
);


--
-- Name: assert_subscription_lifecycle_binding("public"."subscriptions"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."assert_subscription_lifecycle_binding"("p_row" "public"."subscriptions") RETURNS "void"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE s jsonb := public.subscription_lifecycle_state_from_columns(to_jsonb(p_row), p_row.lifecycle_policy); v_publication jsonb; v_subject jsonb; v_execution jsonb; v_change jsonb;
  v_retention_start numeric; v_retention_duration numeric;
BEGIN
  IF s IS NULL THEN RAISE EXCEPTION 'Subscription lifecycle is not initialized'; END IF;
  IF jsonb_typeof(s) IS DISTINCT FROM 'object' OR jsonb_typeof(p_row.lifecycle_policy) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Lifecycle objects required'; END IF;
  IF (s ? 'downgradedAt') IS DISTINCT FROM (p_row.lifecycle_policy ? 'readOnlyDurationMs') THEN
    RAISE EXCEPTION 'Lifecycle retention state marker differs';
  END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(s)) <> (14 + CASE WHEN s ? 'downgradedAt' THEN 1 ELSE 0 END + CASE WHEN s ? 'validity' THEN 1 ELSE 0 END)
    OR NOT s ?& ARRAY['id','subject','planId','revisionId','productId','version','status','periodStartsAt','periodEndsAt','trialEndsAt','renewalEnabled','cancelledAt','paymentFailedAt','scheduledChange']
    OR jsonb_typeof(s->'subject') IS DISTINCT FROM 'object'
    OR jsonb_typeof(s->'renewalEnabled') IS DISTINCT FROM 'boolean'
    OR jsonb_typeof(s->'version') IS DISTINCT FROM 'number'
    OR jsonb_typeof(s->'periodStartsAt') IS DISTINCT FROM 'number'
    OR jsonb_typeof(s->'periodEndsAt') NOT IN ('number','null')
    OR EXISTS (SELECT 1 FROM jsonb_each(s) item WHERE item.key IN ('trialEndsAt','cancelledAt','paymentFailedAt','downgradedAt') AND jsonb_typeof(item.value) NOT IN ('number','null'))
    OR (s->'scheduledChange' <> 'null'::jsonb AND jsonb_typeof(s->'scheduledChange') IS DISTINCT FROM 'object')
    OR (s->'cancelledAt' <> 'null'::jsonb) IS DISTINCT FROM (s->>'status'='cancelled') THEN
    RAISE EXCEPTION 'Complete lifecycle state shape required';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_each(s) item WHERE item.key IN ('version','periodStartsAt','periodEndsAt','trialEndsAt','cancelledAt','paymentFailedAt','downgradedAt')
    AND item.value <> 'null'::jsonb AND ((item.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (item.value#>>'{}')::numeric <> trunc((item.value#>>'{}')::numeric)))
    OR (s->>'periodStartsAt')::numeric > extract(epoch FROM clock_timestamp())*1000
    OR (s->'trialEndsAt' <> 'null'::jsonb AND ((s->>'trialEndsAt')::numeric <= (s->>'periodStartsAt')::numeric OR (s->>'trialEndsAt')::numeric > (s->>'periodEndsAt')::numeric))
    OR EXISTS (SELECT 1 FROM jsonb_each(s) item WHERE item.key IN ('cancelledAt','paymentFailedAt') AND item.value <> 'null'::jsonb
      AND ((item.value#>>'{}')::numeric < (s->>'periodStartsAt')::numeric OR (item.value#>>'{}')::numeric > extract(epoch FROM clock_timestamp())*1000))
    OR (s->'cancelledAt' <> 'null'::jsonb AND s->'renewalEnabled' <> 'false'::jsonb) THEN RAISE EXCEPTION 'Lifecycle event or integer bounds differ'; END IF;
  IF s ? 'downgradedAt' AND s->'downgradedAt' <> 'null'::jsonb AND
    ((s->>'downgradedAt')::numeric < extract(epoch FROM p_row.lifecycle_activated_at)*1000
      OR (s->>'downgradedAt')::numeric > extract(epoch FROM clock_timestamp())*1000) THEN
    RAISE EXCEPTION 'Lifecycle downgrade event outside activation bounds';
  END IF;
  IF p_row.lifecycle_policy ? 'readOnlyDurationMs' THEN
    IF jsonb_typeof(p_row.lifecycle_policy->'readOnlyDurationMs') IS DISTINCT FROM 'number'
      OR jsonb_typeof(p_row.lifecycle_policy->'graceDurationMs') IS DISTINCT FROM 'number'
      OR p_row.lifecycle_policy->>'graceAccess' IS DISTINCT FROM 'read_only'
      OR p_row.lifecycle_policy->>'expiredAccess' IS DISTINCT FROM 'read_only' THEN
      RAISE EXCEPTION 'Invalid finite lifecycle retention policy';
    END IF;
    v_retention_duration := (p_row.lifecycle_policy->>'readOnlyDurationMs')::numeric;
    v_retention_start := CASE WHEN s->'trialEndsAt'='null'::jsonb THEN (s->>'periodEndsAt')::numeric ELSE (s->>'trialEndsAt')::numeric END;
    IF s->'downgradedAt' <> 'null'::jsonb THEN v_retention_start := least(v_retention_start,(s->>'downgradedAt')::numeric); END IF;
    IF v_retention_duration NOT BETWEEN 1 AND 9007199254740991 OR v_retention_duration <> trunc(v_retention_duration)
      OR (p_row.lifecycle_policy->>'graceDurationMs')::numeric NOT BETWEEN 0 AND v_retention_duration
      OR (p_row.lifecycle_policy->>'graceDurationMs')::numeric <> trunc((p_row.lifecycle_policy->>'graceDurationMs')::numeric)
      OR v_retention_start + v_retention_duration > 9007199254740991 THEN
      RAISE EXCEPTION 'Invalid finite lifecycle retention policy';
    END IF;
  END IF;
  v_change := s->'scheduledChange';
  IF v_change <> 'null'::jsonb THEN
    IF (SELECT count(*) FROM jsonb_object_keys(v_change)) <> 4 OR NOT v_change ?& ARRAY['planId','revisionId','productId','effectiveAt']
      OR v_change->'productId' IS DISTINCT FROM s->'productId' OR v_change->'revisionId' = s->'revisionId'
      OR v_change->'effectiveAt' IS DISTINCT FROM (CASE WHEN s->'trialEndsAt'='null'::jsonb THEN s->'periodEndsAt' ELSE s->'trialEndsAt' END)
      OR NOT EXISTS (SELECT 1 FROM public.subscription_plan_publication_events WHERE plan_id=(v_change->>'planId')::uuid AND revision_id=(v_change->>'revisionId')::uuid AND canonical_plan->>'productId'=s->>'productId') THEN RAISE EXCEPTION 'Lifecycle scheduled publication or boundary differs'; END IF;
  END IF;
  SELECT e.canonical_plan INTO v_publication
    FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id = e.revision_id AND d.plan_id = e.plan_id
    JOIN public.plans p ON p.id = e.plan_id
    WHERE e.revision_id = p_row.plan_revision_id AND e.plan_id = p_row.plan_id
      AND p.product_id::text = s->>'productId'
      AND d.snapshot#>>'{plan,productId}' = s->>'productId';
  v_subject := CASE WHEN p_row.is_organization_subscription IS TRUE
    THEN jsonb_build_object('kind','organization','id',p_row.organization_id)
    ELSE jsonb_build_object('kind','user','id',p_row.user_id) END;
  IF v_publication IS NULL OR v_publication->>'id' IS DISTINCT FROM p_row.plan_id::text
    OR v_publication->>'productId' IS DISTINCT FROM s->>'productId'
    OR v_publication#>'{configuration,subscription_lifecycle}' IS DISTINCT FROM p_row.lifecycle_policy
    OR jsonb_typeof(s) IS DISTINCT FROM 'object'
    OR s->>'id' IS DISTINCT FROM p_row.id::text
    OR s->>'productId' IS DISTINCT FROM p_row.product_id::text
    OR s->'subject' IS DISTINCT FROM v_subject
    OR s->>'planId' IS DISTINCT FROM p_row.plan_id::text
    OR s->>'revisionId' IS DISTINCT FROM p_row.plan_revision_id::text
    OR s->>'status' IS DISTINCT FROM p_row.status
    OR s->'renewalEnabled' IS DISTINCT FROM to_jsonb(p_row.auto_renew)
    OR (s->>'periodStartsAt')::numeric IS DISTINCT FROM extract(epoch FROM p_row.subscription_start_date) * 1000
    OR (s->>'periodEndsAt')::numeric IS DISTINCT FROM extract(epoch FROM p_row.subscription_end_date) * 1000
    OR (s->>'cancelledAt')::numeric IS DISTINCT FROM extract(epoch FROM p_row.cancelled_at) * 1000
    OR (s->>'periodStartsAt')::numeric >= (s->>'periodEndsAt')::numeric
    OR (s->>'version')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (s->>'version')::numeric <> trunc((s->>'version')::numeric)
    OR (s->>'productId')::uuid IS NULL
    OR p_row.lifecycle_policy->>'productId' IS DISTINCT FROM s->>'productId' THEN
    RAISE EXCEPTION 'Subscription lifecycle binding or retained policy differs';
  END IF;
  IF s->'periodEndsAt'='null'::jsonb THEN
    IF s->>'validity' IS DISTINCT FROM 'perpetual'
      OR v_publication#>'{configuration,subscription_entry}' IS DISTINCT FROM '{"schemaVersion":1,"validity":"perpetual"}'::jsonb
      OR s->'renewalEnabled' IS DISTINCT FROM 'false'::jsonb OR s->'trialEndsAt' IS DISTINCT FROM 'null'::jsonb
      OR s->'scheduledChange' IS DISTINCT FROM 'null'::jsonb OR s->'paymentFailedAt' IS DISTINCT FROM 'null'::jsonb
      OR s->>'status' IN ('expired','grace_period') OR p_row.subscription_end_date IS NOT NULL
      OR NOT EXISTS (SELECT 1 FROM public.subscription_plan_drafts d WHERE d.id=p_row.plan_revision_id AND d.snapshot->>'purchaseMode'='free' AND d.snapshot->'prices'='[]'::jsonb)
      OR NOT EXISTS (SELECT 1 FROM public.subscription_free_entry_activations a WHERE a.subscription_id=p_row.id
        AND a.product_id=p_row.product_id AND a.revision_id=p_row.plan_revision_id AND a.subject=s->'subject') THEN
      RAISE EXCEPTION 'Perpetual lifecycle requires exact free activation evidence';
    END IF;
  ELSIF s ? 'validity' THEN RAISE EXCEPTION 'Finite lifecycle cannot claim perpetual validity'; END IF;
  v_execution := p_row.metadata->'subscription_execution';
  IF jsonb_typeof(v_execution) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Explicit subscription commercial binding required'; END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(v_execution)) <> 2 OR NOT v_execution ?& ARRAY['audience','subscriptionEndsAt']
    OR jsonb_typeof(v_execution->'audience') IS DISTINCT FROM 'string' OR length(btrim(v_execution->>'audience'))=0
    OR ((v_publication->'audiences') ? (v_execution->>'audience')) IS DISTINCT FROM true
    OR (s->'periodEndsAt'='null'::jsonb AND v_execution->'subscriptionEndsAt' IS DISTINCT FROM 'null'::jsonb)
    OR (s->'periodEndsAt'<>'null'::jsonb AND jsonb_typeof(v_execution->'subscriptionEndsAt') IS DISTINCT FROM 'number')
    OR (v_execution->>'subscriptionEndsAt')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (v_execution->>'subscriptionEndsAt')::numeric <> trunc((v_execution->>'subscriptionEndsAt')::numeric)
    OR (v_execution->>'subscriptionEndsAt')::numeric < (s->>'periodEndsAt')::numeric
    OR NOT isfinite(p_row.lifecycle_activated_at)
    OR extract(epoch FROM p_row.lifecycle_activated_at)*1000 NOT BETWEEN 0 AND (s->>'periodStartsAt')::numeric
    OR extract(epoch FROM p_row.lifecycle_activated_at)*1000 <> trunc(extract(epoch FROM p_row.lifecycle_activated_at)*1000)
    OR p_row.lifecycle_activated_at > clock_timestamp() THEN RAISE EXCEPTION 'Subscription commercial binding or activation anchor differs'; END IF;
END;
$$;


--
-- Name: auto_set_cancelled_at(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."auto_set_cancelled_at"() RETURNS "trigger"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'public'
    AS $$
BEGIN
  IF NEW.status = 'cancelled' AND OLD.status != 'cancelled' AND NEW.cancelled_at IS NULL THEN
    NEW.cancelled_at := NOW();
  END IF;
  IF NEW.status != 'cancelled' AND OLD.status = 'cancelled' THEN
    NEW.cancelled_at := NULL;
  END IF;
  RETURN NEW;
END;
$$;


--
-- Name: bind_subscription_included_learner_capacity(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."bind_subscription_included_learner_capacity"() RETURNS "trigger"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE quote jsonb; publication jsonb; draft jsonb; grant_value jsonb;
  revision uuid; matches integer; capacity numeric; contract jsonb;
BEGIN
  IF NEW.is_organization_subscription IS NOT TRUE THEN RETURN NEW; END IF;
  IF TG_OP='INSERT' AND NEW.metadata ? 'subscription_purchase_quote' THEN
    SELECT q.command->'quote' INTO quote FROM public.subscription_operations q
      WHERE q.kind='subscription_commerce_quotes' AND (q.command->>'id')::uuid=(NEW.metadata#>>'{subscription_purchase_quote,id}')::uuid;
    IF quote IS NULL OR quote IS DISTINCT FROM NEW.metadata->'subscription_purchase_quote'
      OR quote->>'purpose' IS DISTINCT FROM 'purchase' OR quote->>'subscriptionId' IS DISTINCT FROM NEW.id::text
      OR quote->>'productId' IS DISTINCT FROM NEW.product_id::text OR quote->>'planId' IS DISTINCT FROM NEW.plan_id::text
      OR quote#>>'{subject,kind}' IS DISTINCT FROM 'organization'
      OR quote#>>'{subject,id}' IS DISTINCT FROM NEW.organization_id::text THEN RAISE EXCEPTION 'Included capacity requires exact purchased organization terms'; END IF;
    revision:=(quote->>'revisionId')::uuid;
  ELSIF TG_OP='INSERT' AND NEW.metadata ? 'subscription_entry_contract' THEN
    SELECT (c.command->>'revision_id')::uuid INTO revision FROM public.subscription_operations c
      WHERE c.kind='subscription_commerce_entry_contracts'
        AND (c.command->>'id')::uuid=(NEW.metadata->>'subscription_entry_contract')::uuid
        AND c.command->'subject'=jsonb_build_object('kind','organization','id',NEW.organization_id)
        AND c.command->>'source_subscription_id' IS NULL;
    IF revision IS NULL THEN RAISE EXCEPTION 'Exact negotiated entry contract required'; END IF;
  ELSIF NEW.plan_revision_id IS NOT NULL THEN
    revision:=NEW.plan_revision_id;
    IF public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)->>'revisionId' IS DISTINCT FROM revision::text
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)->>'planId' IS DISTINCT FROM NEW.plan_id::text
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)->>'productId' IS DISTINCT FROM NEW.product_id::text
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)#>>'{subject,kind}' IS DISTINCT FROM 'organization'
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)#>>'{subject,id}' IS DISTINCT FROM NEW.organization_id::text THEN RAISE EXCEPTION 'Included capacity lifecycle owner differs'; END IF;
  ELSE RETURN NEW;
  END IF;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.revision_id=revision AND e.plan_id=NEW.plan_id;
  IF publication IS NULL OR publication->>'productId' IS DISTINCT FROM NEW.product_id::text
    OR jsonb_typeof(draft->'features') IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'Included capacity publication unavailable'; END IF;
  SELECT count(*) INTO matches FROM jsonb_array_elements(draft->'features') g WHERE g->>'key'='included_learner_capacity';
  -- Other organization offerings have their own seat owner, not learner capacity.
  IF matches=0 THEN RETURN NEW; END IF;
  IF matches<>1 THEN RAISE EXCEPTION 'Ambiguous included learner capacity'; END IF;
  SELECT g INTO grant_value FROM jsonb_array_elements(draft->'features') g WHERE g->>'key'='included_learner_capacity';
  IF grant_value->>'type' IS DISTINCT FROM 'numeric_limit' OR grant_value->'enabled' IS DISTINCT FROM 'true'::jsonb THEN RAISE EXCEPTION 'Enabled included learner capacity required'; END IF;
  IF grant_value#>>'{limit,kind}'='contract_required' THEN
    SELECT command INTO contract FROM public.subscription_operations c
      WHERE c.kind='subscription_commerce_entry_contracts' AND (c.command->>'id')::uuid=(NEW.metadata->>'subscription_entry_contract')::uuid AND ((c.command->>'source_subscription_id')::uuid=NEW.id OR (c.command->>'source_subscription_id' IS NULL
          AND public.is_new_hybrid_owner_contract(publication,draft,c.command->'subject',c.command->'source_evidence',(c.command->>'recorded_by')::uuid)))
        AND (c.command->>'revision_id')::uuid=revision AND (c.command->>'product_id')::uuid=NEW.product_id
        AND c.command->'subject'=jsonb_build_object('kind','organization','id',NEW.organization_id);
    IF NOT FOUND OR draft->>'purchaseMode' IS DISTINCT FROM 'contact_sales'
      OR (contract->>'included_learner_capacity')::integer IS DISTINCT FROM NEW.seat_count
      OR (contract->>'starts_at')::timestamptz IS DISTINCT FROM NEW.subscription_start_date OR (contract->>'ends_at')::timestamptz IS DISTINCT FROM NEW.subscription_end_date THEN
      RAISE EXCEPTION 'Exact negotiated learner capacity owner required';
    END IF;
    capacity:=(contract->>'included_learner_capacity')::numeric;
  ELSE
    IF grant_value#>>'{limit,kind}' IS DISTINCT FROM 'finite' OR jsonb_typeof(grant_value#>'{limit,value}') IS DISTINCT FROM 'number' THEN RAISE EXCEPTION 'Finite included learner capacity required'; END IF;
    capacity:=(grant_value#>>'{limit,value}')::numeric;
  END IF;
  IF capacity IS NULL OR capacity<>trunc(capacity) OR capacity NOT BETWEEN 1 AND 2147483647 THEN RAISE EXCEPTION 'Included learner capacity outside persisted range'; END IF;
  IF TG_OP='UPDATE' AND OLD.seat_count IS NOT NULL AND capacity<OLD.seat_count THEN
    -- App usage is in another DB. A reduction requires its coordinated resource
    -- owner; silently retaining old seats or reducing occupied seats is invalid.
    RAISE EXCEPTION 'Learner capacity reduction requires coordinated resource ownership';
  END IF;
  NEW.seat_count:=capacity::integer;
  IF jsonb_typeof(NEW.metadata) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Subscription capacity metadata owner required'; END IF;
  NEW.metadata:=jsonb_set(NEW.metadata,'{subscription_included_learner_capacity}',jsonb_build_object('revisionId',revision,'quantity',capacity,'source','published_revision'));
  RETURN NEW;
END;
$$;


--
-- Name: check_duplicate_active_subscription(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."check_duplicate_active_subscription"() RETURNS "trigger"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'public'
    AS $$
BEGIN
  IF TG_OP = 'INSERT' AND NEW.status = 'active' THEN
    -- Only enforce single-active-subscription rule for personal subscriptions
    IF NEW.is_organization_subscription IS NOT TRUE AND NEW.is_bulk_purchase IS NOT TRUE THEN
        IF EXISTS (
          SELECT 1 FROM public.subscriptions
          WHERE user_id = NEW.user_id
            AND status = 'active'
            AND is_organization_subscription IS NOT TRUE
            AND is_bulk_purchase IS NOT TRUE
            AND id != COALESCE(NEW.id, '00000000-0000-0000-0000-000000000000'::uuid)
        ) THEN
          RAISE EXCEPTION 'User already has an active personal subscription. Cancel the existing one first.'
            USING HINT = 'Cancel existing subscription first', ERRCODE = '23505';
        END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;


--
-- Name: cleanup_expired_sessions(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."cleanup_expired_sessions"() RETURNS integer
    LANGUAGE "plpgsql"
    SET "search_path" TO 'public'
    AS $$
DECLARE
  deleted_count integer;
BEGIN
  DELETE FROM sessions
  WHERE revoked = true OR expires_at < now();
  GET DIAGNOSTICS deleted_count = ROW_COUNT;
  RETURN deleted_count;
END;
$$;


--
-- Name: cleanup_expired_tokens(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."cleanup_expired_tokens"() RETURNS integer
    LANGUAGE "plpgsql" SECURITY DEFINER
    AS $$
DECLARE
  v_deleted integer := 0;
  v_count integer;
BEGIN
  DELETE FROM email_verifications WHERE expires_at < now() - interval '48 hours';
  GET DIAGNOSTICS v_count = row_count;
  v_deleted := v_deleted + v_count;

  DELETE FROM password_resets WHERE expires_at < now() - interval '2 hours';
  GET DIAGNOSTICS v_count = row_count;
  v_deleted := v_deleted + v_count;

  DELETE FROM invites WHERE expires_at < now() - interval '14 days';
  GET DIAGNOSTICS v_count = row_count;
  v_deleted := v_deleted + v_count;

  RETURN v_deleted;
END;
$$;


--
-- Name: commit_subscription_catalog_availability("jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."commit_subscription_catalog_availability"("p_command" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
DECLARE v_op uuid; v_product uuid; v_entry jsonb; v_plan public.plans%ROWTYPE;
  v_prior public.subscription_operations%ROWTYPE; v_canonical jsonb;
  v_purchases jsonb; v_after jsonb; v_receipt jsonb;
BEGIN
  IF jsonb_typeof(p_command) IS DISTINCT FROM 'object'
    OR (SELECT count(*) FROM jsonb_object_keys(p_command))<>7
    OR NOT p_command ?& ARRAY['schemaVersion','operationId','productId','actorId','approvalReference','effectiveAt','entries']
    OR p_command->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR jsonb_typeof(p_command->'approvalReference') IS DISTINCT FROM 'string' OR btrim(p_command->>'approvalReference')=''
    OR jsonb_typeof(p_command->'effectiveAt') IS DISTINCT FROM 'number'
    OR (p_command->>'effectiveAt')::numeric<>trunc((p_command->>'effectiveAt')::numeric)
    OR (p_command->>'effectiveAt')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (p_command->>'effectiveAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR jsonb_typeof(p_command->'entries') IS DISTINCT FROM 'array' OR jsonb_array_length(p_command->'entries')=0
    THEN RAISE EXCEPTION 'Exact effective availability operation required'; END IF;
  v_op:=(p_command->>'operationId')::uuid; v_product:=(p_command->>'productId')::uuid;
  IF v_op IS NULL OR v_product IS NULL OR (p_command->>'actorId')::uuid IS NULL THEN RAISE EXCEPTION 'Exact owner identities required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_transition:'||v_op::text,0));
  SELECT * INTO v_prior FROM public.subscription_operations WHERE operation_id=v_op AND kind='catalog_availability';
  IF FOUND THEN
    IF v_prior.command IS DISTINCT FROM p_command THEN RAISE EXCEPTION 'Availability replay conflicts'; END IF;
    RETURN v_prior.receipt;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_product:'||v_product::text,0));
  PERFORM id FROM public.products WHERE id=v_product FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Canonical product unavailable'; END IF;
  PERFORM id FROM public.plans WHERE product_id=v_product ORDER BY id FOR UPDATE;
  IF (SELECT count(*) FROM jsonb_array_elements(p_command->'entries'))<>(SELECT count(DISTINCT x->>'planId') FROM jsonb_array_elements(p_command->'entries') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'entries'))<>(SELECT count(DISTINCT x->>'revisionId') FROM jsonb_array_elements(p_command->'entries') x)
    THEN RAISE EXCEPTION 'Duplicate availability identity'; END IF;
  PERFORM id FROM public.subscriptions WHERE product_id=v_product ORDER BY id FOR UPDATE;
  SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]'::jsonb) INTO v_purchases FROM public.subscriptions s WHERE product_id=v_product;
  FOR v_entry IN SELECT value FROM jsonb_array_elements(p_command->'entries') LOOP
    IF jsonb_typeof(v_entry) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(v_entry))<>4
      OR NOT v_entry ?& ARRAY['planId','revisionId','expectedActive','expectedCanonical']
      OR v_entry->'expectedActive' IS DISTINCT FROM 'false'::jsonb
      OR jsonb_typeof(v_entry->'expectedCanonical') IS DISTINCT FROM 'object'
      OR (SELECT count(*) FROM jsonb_object_keys(v_entry->'expectedCanonical'))<>5
      OR NOT (v_entry->'expectedCanonical') ?& ARRAY['id','code','productId','audiences','configuration']
      THEN RAISE EXCEPTION 'Exact inactive availability entry required'; END IF;
    SELECT * INTO v_plan FROM public.plans WHERE id=(v_entry->>'planId')::uuid AND product_id=v_product FOR UPDATE;
    IF NOT FOUND OR v_plan.is_active IS DISTINCT FROM false OR v_plan.plan_code !~ '^pln_[0-9a-f]{32}$' THEN RAISE EXCEPTION 'Canonical offer state changed'; END IF;
    v_canonical:=jsonb_build_object('id',v_plan.id,'code',v_plan.plan_code,'productId',v_plan.product_id,
      'audiences',to_jsonb(v_plan.applicable_entities),'configuration',v_plan.entity_config);
    IF v_canonical IS DISTINCT FROM v_entry->'expectedCanonical'
      OR NOT EXISTS(SELECT 1 FROM public.subscription_plan_publications p
        JOIN public.subscription_plan_publication_events e ON e.plan_id=p.plan_id AND e.revision_id=p.revision_id
        WHERE p.plan_id=v_plan.id AND p.revision_id=(v_entry->>'revisionId')::uuid AND e.canonical_plan=v_canonical)
      THEN RAISE EXCEPTION 'Exact owner-verified publication or canonical configuration changed'; END IF;
    UPDATE public.plans SET is_active=true WHERE id=v_plan.id AND product_id=v_product AND is_active=false;
    IF NOT FOUND THEN RAISE EXCEPTION 'Availability compare and set failed'; END IF;
  END LOOP;
  SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]'::jsonb) INTO v_after FROM public.subscriptions s WHERE product_id=v_product;
  IF v_after IS DISTINCT FROM v_purchases THEN RAISE EXCEPTION 'Availability must preserve every purchased column'; END IF;
  v_receipt:=jsonb_build_object('operationId',v_op,'command',p_command,
    'activatedPlanIds',(SELECT jsonb_agg(x->'planId' ORDER BY ordinal) FROM jsonb_array_elements(p_command->'entries') WITH ORDINALITY r(x,ordinal)));
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt)
    VALUES(v_op,'catalog_availability',v_op,v_product,(p_command->>'actorId')::uuid,p_command,v_receipt);
  RETURN v_receipt;
END;
$_$;


--
-- Name: commit_subscription_catalog_transition("jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."commit_subscription_catalog_transition"("p_command" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE op uuid; product uuid; prior public.subscription_operations%ROWTYPE;
  expected jsonb; actual jsonb; replacement jsonb; receipt jsonb; ids uuid[];
BEGIN
  IF jsonb_typeof(p_command) IS DISTINCT FROM 'object'
    OR (SELECT count(*) FROM jsonb_object_keys(p_command))<>10
    OR NOT p_command ?& ARRAY['schemaVersion','operationId','productId','actorId','approvalReference','effectiveAt',
      'expectedPlans','replacements','retainedSubscriptions','preservation']
    OR p_command->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR p_command->>'preservation' IS DISTINCT FROM 'retain_original_purchases_and_history'
    OR jsonb_typeof(p_command->'approvalReference') IS DISTINCT FROM 'string'
    OR btrim(p_command->>'approvalReference')='' THEN RAISE EXCEPTION 'Explicit transition identity and preservation required'; END IF;
  op:=(p_command->>'operationId')::uuid; product:=(p_command->>'productId')::uuid;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_transition:'||op::text,0));
  SELECT * INTO prior FROM public.subscription_operations WHERE operation_id=op AND kind='catalog_transition';
  IF FOUND THEN
    IF prior.command IS DISTINCT FROM p_command THEN RAISE EXCEPTION 'Catalog transition replay conflicts'; END IF;
    RETURN prior.receipt;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_product:'||product::text,0));
  IF jsonb_typeof(p_command->'effectiveAt') IS DISTINCT FROM 'number'
    OR (p_command->>'effectiveAt')::numeric<>trunc((p_command->>'effectiveAt')::numeric)
    OR (p_command->>'effectiveAt')::numeric NOT BETWEEN 1 AND 9007199254740991
    OR (p_command->>'effectiveAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR jsonb_typeof(p_command->'expectedPlans') IS DISTINCT FROM 'array'
    OR jsonb_typeof(p_command->'replacements') IS DISTINCT FROM 'array'
    OR jsonb_array_length(p_command->'replacements')=0
    OR jsonb_typeof(p_command->'retainedSubscriptions') IS DISTINCT FROM 'array' THEN RAISE EXCEPTION 'Explicit effective cohort required'; END IF;
  IF EXISTS(SELECT 1 FROM jsonb_array_elements(p_command->'expectedPlans') x
      WHERE jsonb_typeof(x) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(x))<>3
        OR NOT x ?& ARRAY['id','code','active'] OR jsonb_typeof(x->'active') IS DISTINCT FROM 'boolean')
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'expectedPlans'))<>(SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(p_command->'expectedPlans') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'retainedSubscriptions'))<>(SELECT count(DISTINCT x->>'id') FROM jsonb_array_elements(p_command->'retainedSubscriptions') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'replacements'))<>(SELECT count(DISTINCT x->>'legacyPlanId') FROM jsonb_array_elements(p_command->'replacements') x)
    THEN RAISE EXCEPTION 'Duplicate or malformed transition cohort'; END IF;
  SELECT array_agg((x->>'id')::uuid) INTO ids FROM jsonb_array_elements(p_command->'expectedPlans') x;
  -- Lock source/target/Hybrid and all purchase rows in deterministic order. No
  -- purchase table UPDATE occurs anywhere in this operation.
  PERFORM id FROM public.plans WHERE id=ANY(ids) ORDER BY id FOR UPDATE;
  SELECT jsonb_agg(jsonb_build_object('id',id,'code',plan_code,'active',is_active) ORDER BY id)
    INTO actual FROM public.plans WHERE product_id=product AND id=ANY(ids);
  SELECT jsonb_agg(x ORDER BY x->>'id') INTO expected FROM jsonb_array_elements(p_command->'expectedPlans') x;
  IF actual IS DISTINCT FROM expected THEN RAISE EXCEPTION 'Fresh exact plan baseline required'; END IF;
  PERFORM id FROM public.subscriptions WHERE product_id=product AND plan_id=ANY(ids) ORDER BY id FOR UPDATE;
  SELECT coalesce(jsonb_agg(jsonb_build_object('id',id,'planId',plan_id,'purchasedTerms',jsonb_build_object(
      'planCode',plan_code,'planType',plan_type,'amount',plan_amount,'billingCycle',billing_cycle,'features',features,
      'startsAt',subscription_start_date,'endsAt',subscription_end_date,'revisionId',plan_revision_id,
      'lifecycleState',public.subscription_lifecycle_state_from_columns(to_jsonb(subscriptions), lifecycle_policy),'lifecyclePolicy',lifecycle_policy,'metadata',metadata)) ORDER BY id),'[]'::jsonb)
    INTO actual FROM public.subscriptions WHERE product_id=product AND plan_id=ANY(ids);
  SELECT coalesce(jsonb_agg(x ORDER BY x->>'id'),'[]'::jsonb) INTO expected FROM jsonb_array_elements(p_command->'retainedSubscriptions') x;
  IF actual IS DISTINCT FROM expected THEN RAISE EXCEPTION 'Purchase cohort changed; immutable terms must be preserved'; END IF;
  FOR replacement IN SELECT value FROM jsonb_array_elements(p_command->'replacements') LOOP
    IF jsonb_typeof(replacement) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(replacement))<>3
      OR NOT replacement ?& ARRAY['legacyPlanId','planId','revisionId']
      OR replacement->'legacyPlanId'=replacement->'planId'
      OR NOT (replacement->>'legacyPlanId')::uuid=ANY(ids) OR NOT (replacement->>'planId')::uuid=ANY(ids)
      OR EXISTS(SELECT 1 FROM jsonb_array_elements(p_command->'replacements') x WHERE x->'legacyPlanId'=replacement->'planId')
      OR NOT EXISTS(SELECT 1 FROM public.plans WHERE id=(replacement->>'legacyPlanId')::uuid AND product_id=product AND is_active)
      OR NOT EXISTS(SELECT 1 FROM public.plans WHERE id=(replacement->>'planId')::uuid AND product_id=product AND is_active)
      OR NOT EXISTS(SELECT 1 FROM public.subscription_plan_publications p JOIN public.plans t ON t.id=p.plan_id
        WHERE p.plan_id=(replacement->>'planId')::uuid AND p.revision_id=(replacement->>'revisionId')::uuid AND t.product_id=product)
      THEN RAISE EXCEPTION 'Exact published replacement required'; END IF;
  END LOOP;
  UPDATE public.plans SET is_active=false WHERE id IN (SELECT (x->>'legacyPlanId')::uuid FROM jsonb_array_elements(p_command->'replacements') x);
  receipt:=jsonb_build_object('operationId',op,'command',p_command,
    'retiredPlanIds',(SELECT jsonb_agg(x->'legacyPlanId' ORDER BY ordinal) FROM jsonb_array_elements(p_command->'replacements') WITH ORDINALITY r(x,ordinal)),
    'preservedSubscriptionIds',(SELECT coalesce(jsonb_agg(x->'id' ORDER BY ordinal),'[]'::jsonb) FROM jsonb_array_elements(p_command->'retainedSubscriptions') WITH ORDINALITY r(x,ordinal)));
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt)
    VALUES(op,'catalog_transition',op,product,(p_command->>'actorId')::uuid,p_command,receipt);
  RETURN receipt;
END;
$$;


--
-- Name: commit_subscription_lifecycle("jsonb", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."commit_subscription_lifecycle"("p_identity" "jsonb", "p_decision" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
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
  -- An approved change between earlier revisions of the two plans also approves the move.
  IF v_operation IN ('upgrade','downgrade') AND NOT public.subscription_revision_change_approved(
    p_identity->'revisionChanges', (v_state->>'planId')::uuid, (v_state->>'revisionId')::uuid, (v_next->>'planId')::uuid,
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
$$;


--
-- Name: complete_password_reset("text", "text"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."complete_password_reset"("p_token_hash" "text", "p_password_hash" "text") RETURNS "jsonb"
    LANGUAGE "plpgsql"
    SET "search_path" TO ''
    AS $$
DECLARE
    candidate public.password_resets%ROWTYPE;
BEGIN
    SELECT * INTO candidate FROM public.password_resets
    WHERE token_hash = p_token_hash FOR UPDATE;
    IF NOT FOUND THEN RETURN jsonb_build_object('status', 'not_found'); END IF;
    IF candidate.used THEN RETURN jsonb_build_object('status', 'used'); END IF;
    IF candidate.expires_at <= clock_timestamp() THEN
        RETURN jsonb_build_object('status', 'expired');
    END IF;

    UPDATE public.users SET password_hash = p_password_hash,
        user_metadata = CASE WHEN user_metadata->>'must_change_password' = 'true'
            THEN jsonb_set(user_metadata, '{must_change_password}', 'false'::jsonb)
            ELSE user_metadata END
    WHERE id = candidate.user_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'Password reset user missing'; END IF;
    UPDATE public.sessions SET revoked = true WHERE user_id = candidate.user_id;
    UPDATE public.password_resets SET used = true WHERE id = candidate.id;
    RETURN jsonb_build_object('status', 'reset');
END;
$$;


--
-- Name: complete_subscription_commerce_order("jsonb", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."complete_subscription_commerce_order"("p_identity" "jsonb", "p_order" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
DECLARE o jsonb; q jsonb; result jsonb;
BEGIN
  SELECT command INTO o FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=(p_identity->>'operationId')::uuid FOR UPDATE;
  IF NOT FOUND OR o->'identity' IS DISTINCT FROM p_identity OR p_identity#>>'{request,kind}'<>'order' THEN RAISE EXCEPTION 'Exact reserved order required'; END IF;
  IF o->'receipt'->>'kind'='not_issued' THEN RAISE EXCEPTION 'Order reservation was voided as not issued'; END IF;
  IF o->'receipt' IS NOT NULL AND o->'receipt' <> 'null'::jsonb THEN RETURN o->'receipt'; END IF;
  SELECT command INTO q FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(o->'evidence'->>'quoteId')::uuid FOR UPDATE;
  PERFORM public.assert_subscription_commerce_scope(p_identity,q->'quote');
  IF (q->>'order_operation_id')::uuid<>(o->>'operation_id')::uuid OR q->>'provider_order_id' IS NOT NULL OR p_order->>'id'!~'^order_[A-Za-z0-9]+$'
    OR p_order->'amount' IS DISTINCT FROM q->'quote'->'amountMinor' OR p_order->'currency' IS DISTINCT FROM q->'quote'->'currency'
    OR p_order->>'receipt' IS DISTINCT FROM q->>'id' OR p_order#>>'{notes,subscription_quote_id}' IS DISTINCT FROM q->>'id'
    OR p_order#>'{notes,subscription_id}' IS DISTINCT FROM q->'quote'->'subscriptionId' THEN RAISE EXCEPTION 'Provider order differs'; END IF;
  result:=jsonb_build_object('kind','order','operationId',(o->>'operation_id')::uuid,'quoteId',q->>'id','order',p_order);
  UPDATE public.subscription_operations SET command=jsonb_set(command,'{provider_order_id}',to_jsonb(p_order->>'id')), committed_at=clock_timestamp() WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(q->>'id')::uuid;
  UPDATE public.subscription_operations SET receipt=result, command=jsonb_set(command,'{receipt}',result), committed_at=clock_timestamp() WHERE kind='subscription_commerce_operations' AND operation_id=(o->>'operation_id')::uuid;
  RETURN result;
END;
$_$;


--
-- Name: confirm_subscription_commerce_refund("jsonb", "uuid", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."confirm_subscription_commerce_refund"("p_identity" "jsonb", "p_settlement_id" "uuid", "p_refund" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
DECLARE o jsonb; s jsonb;
  existing jsonb; confirmation jsonb;
  result jsonb; op uuid; command_id uuid:=(p_identity->>'operationId')::uuid; status text; cancelled timestamptz;
BEGIN
  IF p_identity#>>'{request,kind}' NOT IN ('refund','refund_confirm') OR p_identity#>>'{request,kind}' IS NULL
    OR p_identity#>>'{request,settlementId}' IS DISTINCT FROM p_settlement_id::text THEN RAISE EXCEPTION 'Explicit refund operation identity required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||command_id::text,0));
  IF p_identity#>>'{request,kind}'='refund_confirm' THEN
    SELECT command INTO confirmation FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=command_id FOR UPDATE;
    IF FOUND THEN
      IF confirmation->'identity' IS DISTINCT FROM p_identity THEN RAISE EXCEPTION 'Refund confirmation replay conflicts'; END IF;
      RETURN CASE WHEN confirmation->'receipt'='null'::jsonb OR confirmation->'receipt' IS NULL THEN NULL ELSE confirmation->'receipt' END;
    END IF;
  END IF;
  op:=(p_refund#>>'{notes,subscription_refund_operation_id}')::uuid;
  SELECT command INTO o FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op FOR UPDATE;
  SELECT command INTO s FROM public.subscription_operations WHERE kind='subscription_commerce_settlements' AND (command->>'id')::uuid=p_settlement_id FOR UPDATE;
  IF o IS NULL OR s IS NULL OR o->'identity'#>>'{request,kind}'<>'refund'
    OR o->'evidence'->>'settlementId' IS DISTINCT FROM s->>'id'
    OR o->'identity'->'actorId' IS DISTINCT FROM p_identity->'actorId' OR o->'identity'->'subject' IS DISTINCT FROM p_identity->'subject'
    OR o->'identity'->'productId' IS DISTINCT FROM p_identity->'productId' OR o->'identity'->'audience' IS DISTINCT FROM p_identity->'audience'
    OR o->'identity'#>'{request,subscriptionId}' IS DISTINCT FROM p_identity#>'{request,subscriptionId}'
    OR (p_identity#>>'{request,kind}'='refund' AND o->'identity' IS DISTINCT FROM p_identity)
    OR (p_identity#>>'{request,kind}'='refund_confirm' AND p_identity#>'{request,refundId}' IS DISTINCT FROM p_refund->'id')
    OR p_refund->>'payment_id' IS DISTINCT FROM s->>'provider_payment_id' OR p_refund->>'id'!~'^rfnd_[A-Za-z0-9]+$'
    OR p_refund->'amount' IS DISTINCT FROM o->'evidence'->'amountMinor' OR p_refund->>'currency' IS DISTINCT FROM s->>'currency'
    OR p_refund#>>'{notes,subscription_settlement_id}' IS DISTINCT FROM s->>'id' THEN RAISE EXCEPTION 'Refund owner evidence differs'; END IF;
  status:=p_refund->>'status';
  IF status NOT IN ('pending','processed','failed') OR status IS NULL THEN RAISE EXCEPTION 'Unknown provider refund state'; END IF;
  SELECT command INTO existing FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND command->>'provider_refund_id'=p_refund->>'id' FOR UPDATE;
  IF FOUND AND ((existing->>'operation_id')::uuid IS DISTINCT FROM op OR (existing->>'settlement_id')::uuid IS DISTINCT FROM (s->>'id')::uuid OR (existing->>'amount_minor')::bigint IS DISTINCT FROM (p_refund->>'amount')::bigint
    OR (existing->>'status'='processed' AND status<>'processed')) THEN RAISE EXCEPTION 'Refund identity or terminal state conflicts'; END IF;
  IF status='processed' THEN cancelled:=coalesce((existing->>'cancelled_at')::timestamptz,clock_timestamp()); END IF;
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(op,'subscription_commerce_refunds',(s->>'product_id')::uuid,(p_identity->>'actorId')::uuid,
      jsonb_build_object('provider_refund_id',p_refund->>'id','operation_id',op,'settlement_id',(s->>'id')::uuid,'subscription_id',(s->>'subscription_id')::uuid,'product_id',(s->>'product_id')::uuid,'subject',s->'subject','amount_minor',(p_refund->>'amount')::bigint,'status',status,'provider_evidence',p_refund,'cancelled_at',cancelled),
      jsonb_build_object('provider_refund_id',p_refund->>'id','operation_id',op,'settlement_id',(s->>'id')::uuid,'subscription_id',(s->>'subscription_id')::uuid,'product_id',(s->>'product_id')::uuid,'subject',s->'subject','amount_minor',(p_refund->>'amount')::bigint,'status',status,'provider_evidence',p_refund,'cancelled_at',cancelled),
      'subscription_commerce_refunds',p_refund->>'id',clock_timestamp())
    ON CONFLICT(kind,source_id) WHERE source_id IS NOT NULL DO UPDATE SET command=EXCLUDED.command,receipt=EXCLUDED.receipt,committed_at=clock_timestamp();
  result:=jsonb_build_object('kind','refund','operationId',op,'settlementId',(s->>'id')::uuid,'refundId',p_refund->'id','amountMinor',p_refund->'amount','status',status,'accessRevoked',status='processed');
  UPDATE public.subscription_operations SET receipt=result, command=jsonb_set(command,'{receipt}',result), committed_at=clock_timestamp() WHERE kind='subscription_commerce_operations' AND operation_id=op;
  IF p_identity#>>'{request,kind}'='refund_confirm' THEN
    INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
      VALUES(command_id,'subscription_commerce_operations',(s->>'product_id')::uuid,(p_identity->>'actorId')::uuid,
        jsonb_build_object('operation_id',command_id,'identity',p_identity,'evidence',jsonb_build_object('originalOperationId',op,'settlementId',(s->>'id')::uuid,'refundId',p_refund->'id'),'receipt',result,'created_at',clock_timestamp()),
        result,'subscription_commerce_operations',command_id::text,clock_timestamp());
  END IF;
  RETURN result;
END;
$_$;


--
-- Name: effective_permissions("uuid", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."effective_permissions"("p_user_id" "uuid", "p_org_id" "uuid") RETURNS "text"[]
    LANGUAGE "sql" STABLE
    SET "search_path" TO 'public'
    AS $$
  select coalesce(array_agg(distinct key order by key), '{}'::text[])
  from (
    select rp.permission_key as key
    from public.memberships m
    join public.membership_roles mr on mr.membership_id = m.id
    join public.role_permissions rp on rp.role_id = mr.role_id
    where m.user_id = p_user_id and m.org_id = p_org_id

    union

    select g.permission_key as key
    from public.memberships m
    join public.membership_permission_grants g on g.membership_id = m.id
    where m.user_id = p_user_id and m.org_id = p_org_id
  ) effective;
$$;


--
-- Name: expire_old_subscriptions(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."expire_old_subscriptions"() RETURNS TABLE("count" integer)
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'public'
    AS $$
DECLARE
  expired_count INTEGER;
BEGIN
  WITH expired_subs AS (
    UPDATE public.subscriptions
    SET
      status = 'expired',
      auto_renew = false,
      updated_at = NOW()
    WHERE
      status IN ('active', 'cancelled', 'paused', 'grace_period')
      AND subscription_end_date < NOW()
      AND subscription_end_date IS NOT NULL
    RETURNING id
  )
  SELECT COUNT(*)::INTEGER INTO expired_count FROM expired_subs;

  RETURN QUERY SELECT expired_count;
END;
$$;


--
-- Name: freeze_subscription_commerce_refund("jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."freeze_subscription_commerce_refund"("p_identity" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE s jsonb; r public.subscriptions%ROWTYPE; q jsonb; policy jsonb;
  op uuid:=(p_identity->>'operationId')::uuid; at_ms numeric; start_ms numeric; end_ms numeric; usage_minor numeric; refunded numeric; amount numeric;
  at_time timestamptz; valuation jsonb; usage jsonb;
BEGIN
  IF p_identity#>>'{request,kind}' IS DISTINCT FROM 'refund' THEN RAISE EXCEPTION 'Explicit refund identity required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op) THEN RAISE EXCEPTION 'Refund already reserved; reconcile existing provider operation'; END IF;
  SELECT * INTO r FROM public.subscriptions WHERE id=(p_identity#>>'{request,subscriptionId}')::uuid FOR UPDATE;
  SELECT command INTO s FROM public.subscription_operations WHERE kind='subscription_commerce_settlements' AND (command->>'id')::uuid=(p_identity#>>'{request,settlementId}')::uuid FOR UPDATE;
  IF r.id IS NULL OR s IS NULL OR (s->>'subscription_id')::uuid<>r.id OR s->>'purpose'='retake'
    OR s->>'product_id' IS DISTINCT FROM p_identity->>'productId' OR s->'subject' IS DISTINCT FROM p_identity->'subject'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(r), r.lifecycle_policy)->'subject' IS DISTINCT FROM s->'subject' THEN RAISE EXCEPTION 'Refund purchase owner differs'; END IF;
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refund_freezes' AND (command->>'subscription_id')::uuid=r.id) THEN RAISE EXCEPTION 'Purchase usage already frozen; reconcile refund'; END IF;
  SELECT cq.command->'quote',e.canonical_plan#>'{configuration,subscription_commerce_usage}' INTO q,policy
    FROM public.subscription_operations cq JOIN public.subscription_plan_publication_events e ON e.revision_id=(cq.command->'quote'->>'revisionId')::uuid WHERE cq.kind='subscription_commerce_quotes' AND (cq.command->>'id')::uuid=(s->>'quote_id')::uuid;
  at_ms:=floor(extract(epoch FROM clock_timestamp())*1000); at_time:=to_timestamp(at_ms/1000);
  IF policy=jsonb_build_object('schemaVersion',1,'basis','time_proportional_service') THEN
    start_ms:=(q->>'periodStartsAt')::numeric; end_ms:=(q->>'periodEndsAt')::numeric;
    IF s->>'purpose'='upgrade' THEN start_ms:=greatest(start_ms,extract(epoch FROM (s->>'settled_at')::timestamptz)*1000); END IF;
    IF start_ms IS NULL OR end_ms IS NULL OR start_ms>=end_ms OR at_time<(s->>'settled_at')::timestamptz THEN RAISE EXCEPTION 'Actual paid coverage required'; END IF;
    usage_minor:=floor((s->>'amount_minor')::numeric*greatest(0,least(end_ms-start_ms,at_ms-start_ms))/(end_ms-start_ms));
  ELSE RAISE EXCEPTION 'Explicit retained monetary usage basis required'; END IF;
  IF usage_minor NOT BETWEEN 0 AND 9007199254740991 THEN RAISE EXCEPTION 'Usage valuation outside exact currency range'; END IF;
  valuation:=jsonb_build_object('id',gen_random_uuid(),'settlement_id',(s->>'id')::uuid,'subscription_id',r.id,'product_id',(s->>'product_id')::uuid,'subject',s->'subject','currency',s->>'currency','amount_minor',usage_minor,'complete',true,'through_at',at_time,'source_evidence',jsonb_build_object('policy',policy,'quoteId',(s->>'quote_id')::uuid,'settlementId',(s->>'id')::uuid,'coverageStartsAt',start_ms,'coverageEndsAt',end_ms,'operationId',op));
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(NULL,'subscription_commerce_usage_valuations',(s->>'product_id')::uuid,(p_identity->>'actorId')::uuid,valuation,valuation,'subscription_commerce_usage_valuations',valuation->>'id',at_time);
  usage:=valuation-'id'-'source_evidence';
  SELECT coalesce(sum((command->>'amount_minor')::numeric),0) INTO refunded FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND (command->>'settlement_id')::uuid=(s->>'id')::uuid AND command->>'status'='processed';
  amount:=greatest(0,least((s->>'amount_minor')::numeric-refunded,(s->>'amount_minor')::numeric-usage_minor-refunded));
  -- The original owner validates live CAS, scope, refund window, uncertain prior
  -- refunds and exact frozen evidence. Failure rolls back this entire transaction.
  PERFORM public.reserve_subscription_commerce_operation(p_identity,jsonb_build_object('settlementId',(s->>'id')::uuid,'amountMinor',amount,'usage',usage,'requestedAt',at_ms));
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(op,'subscription_commerce_refund_freezes',(s->>'product_id')::uuid,(p_identity->>'actorId')::uuid,
      jsonb_build_object('operation_id',op,'settlement_id',(s->>'id')::uuid,'subscription_id',r.id,'product_id',(s->>'product_id')::uuid,'subject',s->'subject','through_at',at_time,'policy',policy,'valuation_id',(valuation->>'id')::uuid),
      jsonb_build_object('operation_id',op,'settlement_id',(s->>'id')::uuid,'subscription_id',r.id,'product_id',(s->>'product_id')::uuid,'subject',s->'subject','through_at',at_time,'policy',policy,'valuation_id',(valuation->>'id')::uuid),
      'subscription_commerce_refund_freezes',op::text,at_time);
  RETURN jsonb_build_object('amountMinor',amount,'usage',usage,'requestedAt',at_ms);
END;
$$;


--
-- Name: fulfill_subscription_payment("jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."fulfill_subscription_payment"("p_input" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE
  buyer uuid := (p_input->>'user_id')::uuid;
  selected_plan uuid := (p_input->>'plan_id')::uuid;
  org uuid := nullif(p_input->>'organization_id','')::uuid;
  payment_id text := p_input->>'razorpay_payment_id';
  order_id text := p_input->>'razorpay_order_id';
  paid numeric := (p_input->>'amount')::numeric;
  cycle text := p_input->>'billing_cycle';
  catalog public.plans;
  subscription_row public.subscriptions;
  transaction_row public.transactions;
  existing_count integer;
  upgraded boolean := false;
  org_purchase boolean;
  seat_capacity integer := coalesce((p_input->>'seat_count')::integer,1);
  configured_capacity integer;
BEGIN
  IF buyer IS NULL OR selected_plan IS NULL OR nullif(btrim(payment_id),'') IS NULL
    OR nullif(btrim(order_id),'') IS NULL OR paid IS NULL OR paid <= 0
    OR paid::text IN ('NaN','Infinity','-Infinity') OR paid <> round(paid,2)
    OR cycle IS NULL OR cycle NOT IN ('monthly','yearly')
    OR p_input->>'currency' IS DISTINCT FROM 'INR' THEN
    RAISE EXCEPTION 'Invalid verified subscription payment';
  END IF;

  -- Serialize every activation path by payment, then by buyer. Both browser
  -- verification and captured-payment webhooks call this function.
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription-payment:' || payment_id, 0));
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription-order:' || order_id, 0));
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription-buyer:' || buyer::text, 0));

  SELECT count(*) INTO existing_count FROM public.transactions WHERE razorpay_payment_id = payment_id;
  IF existing_count > 1 THEN RAISE EXCEPTION 'Payment requires transaction reconciliation'; END IF;
  SELECT * INTO transaction_row FROM public.transactions WHERE razorpay_payment_id = payment_id FOR UPDATE;
  IF FOUND THEN
    IF transaction_row.status <> 'completed' OR transaction_row.transaction_type NOT IN ('subscription','upgrade')
      OR transaction_row.user_id <> buyer OR transaction_row.razorpay_order_id IS DISTINCT FROM order_id
      OR transaction_row.organization_id IS DISTINCT FROM org OR transaction_row.amount <> paid
      OR transaction_row.currency <> 'INR'
      OR transaction_row.metadata#>>'{plan,id}' IS DISTINCT FROM selected_plan::text THEN
      RAISE EXCEPTION 'Payment fulfillment identity or terms mismatch';
    END IF;
    SELECT * INTO subscription_row FROM public.subscriptions WHERE id = transaction_row.subscription_id;
    IF NOT FOUND OR subscription_row.user_id <> buyer OR subscription_row.organization_id IS DISTINCT FROM org THEN
      RAISE EXCEPTION 'Payment fulfillment subscription mismatch';
    END IF;
    RETURN jsonb_build_object('subscription', to_jsonb(subscription_row), 'transaction_id', transaction_row.id,
      'already_fulfilled', true, 'is_upgrade', transaction_row.transaction_type = 'upgrade',
      'receipt_url', transaction_row.receipt_url);
  END IF;

  SELECT * INTO catalog FROM public.plans WHERE id = selected_plan AND is_active = true;
  IF NOT FOUND OR catalog.business_type NOT IN ('b2b','b2c') THEN RAISE EXCEPTION 'Selected plan is unavailable'; END IF;
  org_purchase := catalog.business_type = 'b2b';
  IF org_purchase <> (org IS NOT NULL) THEN RAISE EXCEPTION 'Subscription audience mismatch'; END IF;
  IF seat_capacity = 1 AND jsonb_typeof(catalog.entity_config) = 'object' THEN
    SELECT (entry.value->>'max_users')::integer INTO configured_capacity
      FROM jsonb_each(catalog.entity_config) AS entry
      WHERE entry.value->>'max_users' IS NOT NULL LIMIT 1;
    IF configured_capacity IS NOT NULL THEN seat_capacity := configured_capacity; END IF;
  END IF;
  IF seat_capacity < 1 THEN RAISE EXCEPTION 'Invalid catalogue seat capacity'; END IF;

  -- A reused order must never become another subscription transaction.
  IF EXISTS (SELECT 1 FROM public.transactions WHERE razorpay_order_id = order_id AND transaction_type IN ('subscription','upgrade')) THEN
    RAISE EXCEPTION 'Order already has a different subscription payment';
  END IF;
  SELECT * INTO subscription_row FROM public.subscriptions
    WHERE user_id = buyer AND is_organization_subscription IS NOT DISTINCT FROM org_purchase
      AND is_bulk_purchase IS NOT TRUE AND organization_id IS NOT DISTINCT FROM org
      AND product_id IS NOT DISTINCT FROM catalog.product_id
      AND status IN ('active','pending','grace_period')
    ORDER BY subscription_start_date DESC NULLS LAST LIMIT 1 FOR UPDATE;
  IF FOUND THEN
    -- Missing transaction evidence is an explicit reconciliation error; do
    -- not guess that a different historical payment is new or fulfilled.
    IF subscription_row.razorpay_payment_id = payment_id THEN RAISE EXCEPTION 'Payment requires transaction reconciliation'; END IF;
    IF subscription_row.status = 'pending' THEN RAISE EXCEPTION 'Existing subscription is still activating'; END IF;
    IF subscription_row.plan_id = selected_plan OR subscription_row.plan_amount IS NULL OR paid <= subscription_row.plan_amount THEN
      RAISE EXCEPTION 'Cannot downgrade or lateral move';
    END IF;
    upgraded := true;
    UPDATE public.subscriptions SET plan_id = catalog.id, plan_code = catalog.plan_code, plan_type = catalog.name,
      plan_amount = paid, billing_cycle = cycle, features = catalog.base_features, seat_count = seat_capacity,
      razorpay_order_id = order_id, razorpay_payment_id = payment_id,
      subscription_start_date = now(), subscription_end_date = now() + make_interval(months => CASE cycle WHEN 'yearly' THEN 12 ELSE 1 END),
      status = 'active', auto_renew = true, receipt_url = NULL, updated_at = now()
      WHERE id = subscription_row.id RETURNING * INTO subscription_row;
  ELSE
    INSERT INTO public.subscriptions(user_id,plan_id,plan_code,plan_type,plan_amount,billing_cycle,features,full_name,email,
      organization_id,organization_type,is_organization_subscription,is_bulk_purchase,seat_count,product_id,
      razorpay_order_id,razorpay_payment_id,subscription_start_date,subscription_end_date,status,auto_renew)
    VALUES(buyer,catalog.id,catalog.plan_code,catalog.name,paid,cycle,catalog.base_features,
      p_input->>'full_name',p_input->>'email',org,p_input->>'organization_type',org_purchase,false,
      seat_capacity,catalog.product_id,order_id,payment_id,now(),
      now() + make_interval(months => CASE cycle WHEN 'yearly' THEN 12 ELSE 1 END),'active',true)
    RETURNING * INTO subscription_row;
  END IF;

  INSERT INTO public.transactions(subscription_id,user_id,organization_id,organization_type,product_id,seat_count,is_bulk_purchase,
    razorpay_order_id,razorpay_payment_id,razorpay_signature,amount,currency,status,transaction_type,payment_method,metadata)
  VALUES(subscription_row.id,buyer,org,p_input->>'organization_type',catalog.product_id,subscription_row.seat_count,false,order_id,payment_id,
    p_input->>'razorpay_signature',paid,'INR','completed',CASE WHEN upgraded THEN 'upgrade' ELSE 'subscription' END,
    p_input->>'payment_method',jsonb_build_object('plan',jsonb_build_object('id',catalog.id,'code',catalog.plan_code,'name',catalog.name,'billing_cycle',cycle)))
  RETURNING * INTO transaction_row;
  RETURN jsonb_build_object('subscription',to_jsonb(subscription_row),'transaction_id',transaction_row.id,
    'already_fulfilled',false,'is_upgrade',upgraded);
END; $$;


--
-- Name: get_jwt_claims("uuid", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."get_jwt_claims"("p_user_id" "uuid", "p_org_id" "uuid") RETURNS "jsonb"
    LANGUAGE "sql" STABLE
    SET "search_path" TO 'public'
    AS $$
  select jsonb_build_object(
    'roles', coalesce(
      (select array_agg(distinct r.name order by r.name)
       from membership_roles mr
       join roles r on r.id = mr.role_id
       where mr.membership_id = m.id),
      '{}'::text[]),
    'products', coalesce(
      (select array_agg(distinct p.code order by p.code)
       from membership_products mp
       join products p on p.id = mp.product_id
       join organization_products op
         on op.product_id = mp.product_id
         and op.org_id = m.org_id
         and op.active = true
       where mp.membership_id = m.id),
      '{}'::text[]),
    'permissions', coalesce(
      (select effective_permissions(p_user_id, p_org_id)),
      '{}'::text[]),
    'membership_status', m.status
  )
  from memberships m
  where m.user_id = p_user_id
    and m.org_id = p_org_id
  limit 1;
$$;


--
-- Name: guard_consumed_subscription_transaction(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."guard_consumed_subscription_transaction"() RETURNS "trigger"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
  IF TG_OP = 'TRUNCATE' THEN
    IF EXISTS (SELECT 1 FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND command->>'transaction_id' IS NOT NULL) THEN RAISE EXCEPTION 'Consumed lifecycle transactions cannot be truncated'; END IF;
    RETURN NULL;
  END IF;
  IF EXISTS (SELECT 1 FROM public.subscription_operations WHERE kind='subscription_lifecycle_operations' AND (command->>'transaction_id')::uuid = OLD.id) THEN
    RAISE EXCEPTION 'Consumed lifecycle transaction is immutable';
  END IF;
  IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END;
$$;


--
-- Name: guard_free_entry_intent_mutation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."guard_free_entry_intent_mutation"() RETURNS "trigger"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
  IF TG_OP='DELETE' AND NOT EXISTS(SELECT 1 FROM public.users WHERE id=OLD.user_id)
    AND NOT EXISTS(SELECT 1 FROM public.subscription_free_entry_activations WHERE intent_id=OLD.id) THEN RETURN OLD; END IF;
  RAISE EXCEPTION 'Free signup intent is immutable';
END;
$$;


--
-- Name: guard_free_subscription_lifecycle_policy(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."guard_free_subscription_lifecycle_policy"() RETURNS "trigger"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
  IF TG_TABLE_NAME='subscription_plan_publication_events' THEN
    IF EXISTS(SELECT 1 FROM public.subscription_plan_drafts d WHERE d.id=NEW.revision_id AND d.plan_id=NEW.plan_id
      AND d.snapshot->>'purchaseMode'='free') THEN
      PERFORM public.assert_free_subscription_lifecycle_policy(NEW.canonical_plan#>'{configuration,subscription_lifecycle}',
        (NEW.canonical_plan->>'productId')::uuid);
    END IF;
  ELSIF NEW.lifecycle_policy->>'billing'='not_applicable' THEN
    PERFORM public.assert_free_subscription_lifecycle_policy(NEW.lifecycle_policy,NEW.product_id);
    IF NEW.auto_renew IS DISTINCT FROM false OR public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)->'paymentFailedAt' IS DISTINCT FROM 'null'::jsonb
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)->'scheduledChange' IS DISTINCT FROM 'null'::jsonb
      OR NOT EXISTS(SELECT 1 FROM public.subscription_plan_drafts d WHERE d.id=NEW.plan_revision_id AND d.plan_id=NEW.plan_id
        AND d.snapshot->>'purchaseMode'='free' AND d.snapshot->'prices'='[]'::jsonb) THEN
      RAISE EXCEPTION 'Billing operations are inapplicable to a free offer';
    END IF;
    IF TG_OP='UPDATE' AND OLD.lifecycle_policy->>'billing'='not_applicable'
      AND (NEW.subscription_start_date IS DISTINCT FROM OLD.subscription_start_date
        OR NEW.subscription_end_date IS DISTINCT FROM OLD.subscription_end_date
        OR NEW.plan_revision_id IS DISTINCT FROM OLD.plan_revision_id) THEN
      RAISE EXCEPTION 'Free offer requires an explicit commercial transition owner';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;


--
-- Name: guard_hybrid_capacity_reduction(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."guard_hybrid_capacity_reduction"() RETURNS "trigger"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'public', 'pg_temp'
    AS $$
BEGIN
 IF (OLD.plan_code='hybrid'
     OR OLD.plan_id IN (SELECT (receipt#>>'{plan,id}')::uuid FROM public.subscription_hybrid_offer_adoptions))
 AND NEW.seat_count IS DISTINCT FROM OLD.seat_count
 AND (NEW.seat_count IS NULL OR NEW.seat_count<OLD.seat_count) THEN
  RAISE EXCEPTION 'Seat reductions require a coordinated contract change' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;


--
-- Name: guard_refunded_subscription_mutation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."guard_refunded_subscription_mutation"() RETURNS "trigger"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND (command->>'subscription_id')::uuid=OLD.id AND command->>'status'='processed') THEN
    RAISE EXCEPTION 'Refunded cancellation has no subscription mutation authority';
  END IF;
  IF TG_OP='DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END;
$$;


--
-- Name: guard_subscription_commerce_refund_freeze(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."guard_subscription_commerce_refund_freeze"() RETURNS "trigger"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refund_freezes' AND (command->>'subscription_id')::uuid=OLD.id) THEN
    RAISE EXCEPTION 'Refund-frozen subscription cannot mutate';
  END IF;
  IF TG_OP='DELETE' THEN RETURN OLD; END IF;
  RETURN NEW;
END;
$$;


--
-- Name: guard_subscription_commerce_transaction(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."guard_subscription_commerce_transaction"() RETURNS "trigger"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_settlements' AND (command->>'id')::uuid=OLD.id) THEN RAISE EXCEPTION 'Commerce settlement transaction is immutable'; END IF;
  IF TG_OP='DELETE' THEN RETURN OLD; END IF; RETURN NEW;
END;
$$;


--
-- Name: guard_subscription_lifecycle_binding(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."guard_subscription_lifecycle_binding"() RETURNS "trigger"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
  IF TG_OP = 'TRUNCATE' THEN
    IF EXISTS (SELECT 1 FROM public.subscriptions WHERE lifecycle_version IS NOT NULL) THEN RAISE EXCEPTION 'Bound subscriptions cannot be truncated'; END IF;
    RETURN NULL;
  END IF;
  IF TG_OP = 'DELETE' THEN
    IF OLD.lifecycle_version IS NOT NULL THEN RAISE EXCEPTION 'Bound subscription cannot be deleted'; END IF;
    RETURN OLD;
  END IF;
  IF NEW.lifecycle_version IS NULL THEN
    IF TG_OP = 'UPDATE' AND OLD.lifecycle_version IS NOT NULL THEN RAISE EXCEPTION 'Lifecycle binding cannot be removed'; END IF;
    RETURN NEW;
  END IF;
  PERFORM public.assert_subscription_lifecycle_binding(NEW);
  IF TG_OP = 'INSERT' THEN RAISE EXCEPTION 'Lifecycle initialization requires an existing subscription'; END IF;
  IF OLD.lifecycle_version IS NULL THEN
    IF NOT EXISTS (SELECT 1 FROM public.subscription_operations o WHERE o.kind='subscription_lifecycle_operations' AND (o.command->>'subscription_id')::uuid = NEW.id AND o.command->>'kind' = 'initialize'
      AND o.command->'receipt'->'state' = public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy) AND o.command->'receipt'->'policy' = NEW.lifecycle_policy
      AND (o.command->'receipt'->>'activatedAt')::timestamptz = NEW.lifecycle_activated_at) THEN
      RAISE EXCEPTION 'Explicit initialization evidence required';
    END IF;
  ELSE
    IF NEW.lifecycle_activated_at IS DISTINCT FROM OLD.lifecycle_activated_at THEN RAISE EXCEPTION 'Lifecycle activation is immutable'; END IF;
    IF NEW.user_id IS DISTINCT FROM OLD.user_id OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
      OR NEW.is_organization_subscription IS DISTINCT FROM OLD.is_organization_subscription OR NEW.product_id IS DISTINCT FROM OLD.product_id THEN RAISE EXCEPTION 'Lifecycle subscriber identity is immutable'; END IF;
    IF NEW.metadata->'subscription_execution' IS DISTINCT FROM OLD.metadata->'subscription_execution' THEN
      -- A paid renewal/upgrade may extend, never shorten or reassign, purchased coverage.
      -- The immutable operation is inserted by the settlement-verifying commit in this transaction.
      IF NOT EXISTS (SELECT 1 FROM public.subscription_operations o
        WHERE o.kind='subscription_lifecycle_operations' AND (o.command->>'subscription_id')::uuid=NEW.id AND o.command->>'kind'='transition' AND o.command->>'transaction_id' IS NOT NULL
          AND o.command->'identity'->'state'=public.subscription_lifecycle_state_from_columns(to_jsonb(OLD), OLD.lifecycle_policy) AND o.command->'receipt'#>'{decision,next}'=public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)
          AND o.command->'receipt'#>>'{decision,audit,operation}' IN ('renew','upgrade')
          AND o.command->'identity'#>'{quote,periodEndsAt}'=NEW.metadata#>'{subscription_execution,subscriptionEndsAt}'
          AND ((NEW.metadata#>>'{subscription_execution,subscriptionEndsAt}')::numeric>(OLD.metadata#>>'{subscription_execution,subscriptionEndsAt}')::numeric
            OR (OLD.lifecycle_policy->>'billing'='not_applicable' AND o.command->'receipt'#>>'{decision,audit,operation}'='upgrade'
              AND OLD.metadata#>'{subscription_execution,subscriptionEndsAt}'='null'::jsonb))
          AND NEW.metadata->'subscription_execution'=jsonb_set(OLD.metadata->'subscription_execution','{subscriptionEndsAt}',o.command->'identity'#>'{quote,periodEndsAt}')) THEN
        RAISE EXCEPTION 'Paid contract amendment evidence required';
      END IF;
    END IF;
    IF public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy) IS DISTINCT FROM public.subscription_lifecycle_state_from_columns(to_jsonb(OLD), OLD.lifecycle_policy) OR NEW.lifecycle_policy IS DISTINCT FROM OLD.lifecycle_policy THEN
      IF NOT EXISTS (SELECT 1 FROM public.subscription_operations o WHERE o.kind='subscription_lifecycle_operations' AND (o.command->>'subscription_id')::uuid = NEW.id AND o.command->>'kind' = 'transition'
        AND o.command->'identity'->'state' = public.subscription_lifecycle_state_from_columns(to_jsonb(OLD), OLD.lifecycle_policy) AND o.command->'identity'->'policy' = OLD.lifecycle_policy
        AND o.command->'receipt'#>'{decision,next}' = public.subscription_lifecycle_state_from_columns(to_jsonb(NEW), NEW.lifecycle_policy)
        AND o.command->'receipt'#>'{decision,audit,policyId}' = OLD.lifecycle_policy->'id'
        AND (NEW.lifecycle_policy = OLD.lifecycle_policy OR (OLD.lifecycle_policy->>'billing'='not_applicable'
          AND o.command->'receipt'#>>'{decision,audit,operation}'='upgrade' AND o.command->>'transaction_id' IS NOT NULL
          AND NEW.lifecycle_policy->>'billing' IS DISTINCT FROM 'not_applicable'
          AND EXISTS(SELECT 1 FROM public.subscription_plan_publication_events e
            WHERE e.revision_id=NEW.plan_revision_id AND e.plan_id=NEW.plan_id
              AND e.canonical_plan#>'{configuration,subscription_lifecycle}'=NEW.lifecycle_policy)))) THEN
        RAISE EXCEPTION 'Atomic lifecycle transition evidence required';
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;


--
-- Name: initialize_subscription_lifecycle("uuid", "jsonb", "jsonb", "uuid", timestamp with time zone); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."initialize_subscription_lifecycle"("p_operation_id" "uuid", "p_state" "jsonb", "p_policy" "jsonb", "p_actor_id" "uuid", "p_activated_at" timestamp with time zone) RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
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
  IF NOT FOUND OR v_row.lifecycle_version IS NOT NULL THEN RAISE EXCEPTION 'Exact existing unbound subscription required'; END IF;
  v_row.lifecycle_policy := p_policy;
  v_row.lifecycle_version := (p_state->>'version')::integer;
  v_row.trial_ends_at := CASE WHEN p_state->>'trialEndsAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'trialEndsAt')::numeric/1000) END;
  v_row.payment_failed_at := CASE WHEN p_state->>'paymentFailedAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'paymentFailedAt')::numeric/1000) END;
  v_row.scheduled_change := p_state->'scheduledChange';
  v_row.downgraded_at := CASE WHEN p_state->>'downgradedAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'downgradedAt')::numeric/1000) END;
  v_row.validity := p_state->>'validity';
  v_row.lifecycle_activated_at := p_activated_at; v_row.plan_revision_id := (p_state->>'revisionId')::uuid;
  PERFORM public.assert_subscription_lifecycle_binding(v_row);
  v_receipt := jsonb_build_object('operationId',p_operation_id,'state',p_state,'policy',p_policy,'activatedAt',p_activated_at);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(p_operation_id,'subscription_lifecycle_operations',NULL,p_actor_id,
      jsonb_build_object('operation_id',p_operation_id,'subscription_id',v_row.id,'actor_id',p_actor_id,'transaction_id',NULL,'kind','initialize','identity',v_identity,'receipt',v_receipt,'committed_at',v_at),
      v_receipt,'subscription_lifecycle_operations',p_operation_id::text,v_at);
  UPDATE public.subscriptions SET lifecycle_version=(p_state->>'version')::integer,trial_ends_at=CASE WHEN p_state->>'trialEndsAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'trialEndsAt')::numeric/1000) END,payment_failed_at=CASE WHEN p_state->>'paymentFailedAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'paymentFailedAt')::numeric/1000) END,scheduled_change=p_state->'scheduledChange',downgraded_at=CASE WHEN p_state->>'downgradedAt' IS NULL THEN NULL ELSE to_timestamp((p_state->>'downgradedAt')::numeric/1000) END,validity=p_state->>'validity',lifecycle_policy=p_policy,lifecycle_activated_at=p_activated_at,plan_revision_id=v_row.plan_revision_id WHERE id=v_row.id;
  RETURN v_receipt;
END;
$$;


--
-- Name: install_subscription_catalog_candidates("jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."install_subscription_catalog_candidates"("p_command" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
DECLARE v_op uuid; v_product uuid; v_actor uuid; v_entry jsonb; v_plan jsonb;
  v_id uuid; v_old public.plans%ROWTYPE; v_prior public.subscription_operations%ROWTYPE;
  v_expected jsonb; v_actual jsonb; v_preserved jsonb; v_after jsonb; v_receipt jsonb;
BEGIN
  IF jsonb_typeof(p_command) IS DISTINCT FROM 'object'
    OR (SELECT count(*) FROM jsonb_object_keys(p_command))<>6
    OR NOT p_command ?& ARRAY['schemaVersion','operationId','actorId','productId','approvalReference','entries']
    OR p_command->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR jsonb_typeof(p_command->'approvalReference') IS DISTINCT FROM 'string'
    OR btrim(p_command->>'approvalReference')=''
    OR jsonb_typeof(p_command->'entries') IS DISTINCT FROM 'array'
    OR jsonb_array_length(p_command->'entries')=0
    THEN RAISE EXCEPTION 'Explicit canonical catalog installation required'; END IF;
  v_op:=(p_command->>'operationId')::uuid; v_product:=(p_command->>'productId')::uuid;
  v_actor:=(p_command->>'actorId')::uuid;
  IF v_op IS NULL OR v_product IS NULL OR v_actor IS NULL THEN RAISE EXCEPTION 'Exact identities required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_catalog_installation:'||v_op::text,0));
  SELECT * INTO v_prior FROM public.subscription_operations WHERE operation_id=v_op AND kind='catalog_installation';
  IF FOUND THEN
    IF v_prior.command IS DISTINCT FROM p_command THEN RAISE EXCEPTION 'Catalog installation replay conflicts'; END IF;
    RETURN v_prior.receipt;
  END IF;
  -- Canonical product lock also blocks concurrent foreign-key candidate inserts.
  PERFORM id FROM public.products WHERE id=v_product FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Canonical product unavailable'; END IF;
  PERFORM id FROM public.plans WHERE product_id=v_product ORDER BY id FOR UPDATE;
  IF (SELECT count(*) FROM jsonb_array_elements(p_command->'entries'))<>(SELECT count(DISTINCT x->>'reference') FROM jsonb_array_elements(p_command->'entries') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'entries'))<>(SELECT count(DISTINCT x#>>'{plan,id}') FROM jsonb_array_elements(p_command->'entries') x)
    OR (SELECT count(*) FROM jsonb_array_elements(p_command->'entries'))<>(SELECT count(DISTINCT x#>>'{plan,plan_code}') FROM jsonb_array_elements(p_command->'entries') x)
    THEN RAISE EXCEPTION 'Duplicate source or canonical identity'; END IF;
  PERFORM id FROM public.subscriptions WHERE product_id=v_product ORDER BY id FOR UPDATE;
  SELECT jsonb_build_object(
    'purchases',(SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]'::jsonb) FROM public.subscriptions s WHERE s.product_id=v_product),
    'drafts',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.id),'[]'::jsonb) FROM public.subscription_plan_drafts d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product),
    'publications',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.plan_id),'[]'::jsonb) FROM public.subscription_plan_publications d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product),
    'events',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.id),'[]'::jsonb) FROM public.subscription_plan_publication_events d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product)
  ) INTO v_preserved;
  FOR v_entry IN SELECT value FROM jsonb_array_elements(p_command->'entries') LOOP
    IF jsonb_typeof(v_entry) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(v_entry))<>3
      OR NOT v_entry ?& ARRAY['reference','expected','plan'] OR jsonb_typeof(v_entry->'reference') IS DISTINCT FROM 'string'
      OR btrim(v_entry->>'reference')='' THEN RAISE EXCEPTION 'Exact source entry required'; END IF;
    v_plan:=v_entry->'plan';
    IF jsonb_typeof(v_plan) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(v_plan))<>11
      OR NOT v_plan ?& ARRAY['id','plan_code','product_id','name','business_type','applicable_entities','pricing_matrix','base_features','entity_config','display_order','is_active']
      OR (v_plan->>'product_id')::uuid IS DISTINCT FROM v_product OR v_plan->'is_active' IS DISTINCT FROM 'false'::jsonb
      OR jsonb_typeof(v_plan->'plan_code') IS DISTINCT FROM 'string' OR (v_plan->>'plan_code' ~ '^pln_[0-9a-f]{32}$') IS DISTINCT FROM true
      OR jsonb_typeof(v_plan->'name') IS DISTINCT FROM 'string' OR btrim(v_plan->>'name')=''
      OR jsonb_typeof(v_plan->'business_type') IS DISTINCT FROM 'string' OR btrim(v_plan->>'business_type')=''
      OR jsonb_typeof(v_plan->'applicable_entities') IS DISTINCT FROM 'array' OR jsonb_array_length(v_plan->'applicable_entities')=0
      OR jsonb_typeof(v_plan->'pricing_matrix') IS DISTINCT FROM 'object' OR jsonb_typeof(v_plan->'entity_config') IS DISTINCT FROM 'object'
      OR (v_plan->'base_features'<>'null'::jsonb AND jsonb_typeof(v_plan->'base_features') IS DISTINCT FROM 'array')
      OR (v_plan->'display_order'<>'null'::jsonb AND (jsonb_typeof(v_plan->'display_order') IS DISTINCT FROM 'number'
        OR (v_plan->>'display_order')::numeric<>trunc((v_plan->>'display_order')::numeric)
        OR (v_plan->>'display_order')::numeric NOT BETWEEN -2147483648 AND 2147483647))
      THEN RAISE EXCEPTION 'Inactive generic canonical candidate fields required'; END IF;
    v_id:=(v_plan->>'id')::uuid;
    IF v_id IS NULL THEN RAISE EXCEPTION 'Candidate plan identity required'; END IF;
    IF EXISTS(SELECT 1 FROM jsonb_array_elements(v_plan->'applicable_entities') a WHERE jsonb_typeof(a) IS DISTINCT FROM 'string' OR btrim(a#>>'{}')='')
      OR jsonb_array_length(v_plan->'applicable_entities')<>(SELECT count(DISTINCT a) FROM jsonb_array_elements(v_plan->'applicable_entities') a)
      THEN RAISE EXCEPTION 'Explicit unique audiences required'; END IF;
    SELECT * INTO v_old FROM public.plans WHERE id=v_id FOR UPDATE;
    v_expected:=v_entry->'expected';
    IF FOUND THEN
      IF jsonb_typeof(v_expected) IS DISTINCT FROM 'object' OR to_jsonb(v_old) IS DISTINCT FROM v_expected
        OR v_old.product_id<>v_product OR v_old.is_active IS DISTINCT FROM false
        OR (to_jsonb(v_old)-'created_at'-'updated_at'-'entity_config') IS DISTINCT FROM (v_plan-'entity_config')
        OR EXISTS(SELECT 1 FROM public.subscriptions WHERE plan_id=v_id)
        OR EXISTS(SELECT 1 FROM public.subscription_plan_publications WHERE plan_id=v_id)
        OR EXISTS(SELECT 1 FROM public.subscription_plan_publication_events WHERE plan_id=v_id)
        THEN RAISE EXCEPTION 'Existing candidate baseline or protected history differs'; END IF;
      IF EXISTS(SELECT 1 FROM jsonb_each(v_old.entity_config) prior WHERE prior.key NOT LIKE 'subscription\_%' ESCAPE '\'
        AND (v_plan->'entity_config'->prior.key) IS DISTINCT FROM prior.value)
        THEN RAISE EXCEPTION 'Unrelated existing owner configuration must be preserved'; END IF;
      UPDATE public.plans SET entity_config=v_plan->'entity_config' WHERE id=v_id;
    ELSE
      IF v_expected IS DISTINCT FROM 'null'::jsonb OR EXISTS(SELECT 1 FROM public.plans WHERE plan_code=v_plan->>'plan_code') THEN RAISE EXCEPTION 'Explicit absence and unique generic code required'; END IF;
      INSERT INTO public.plans(id,plan_code,product_id,name,business_type,applicable_entities,pricing_matrix,base_features,entity_config,display_order,is_active)
        VALUES(v_id,v_plan->>'plan_code',v_product,v_plan->>'name',v_plan->>'business_type',
          ARRAY(SELECT jsonb_array_elements_text(v_plan->'applicable_entities')),v_plan->'pricing_matrix',
          CASE WHEN v_plan->'base_features'='null'::jsonb THEN NULL ELSE v_plan->'base_features' END,
          v_plan->'entity_config',(v_plan->>'display_order')::integer,false);
    END IF;
    SELECT to_jsonb(p)-'created_at'-'updated_at' INTO v_actual FROM public.plans p WHERE p.id=v_id;
    IF v_actual IS DISTINCT FROM v_plan THEN RAISE EXCEPTION 'Persisted canonical candidate differs from validated owner terms'; END IF;
  END LOOP;
  SELECT jsonb_build_object(
    'purchases',(SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]'::jsonb) FROM public.subscriptions s WHERE s.product_id=v_product),
    'drafts',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.id),'[]'::jsonb) FROM public.subscription_plan_drafts d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product),
    'publications',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.plan_id),'[]'::jsonb) FROM public.subscription_plan_publications d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product),
    'events',(SELECT coalesce(jsonb_agg(to_jsonb(d) ORDER BY d.id),'[]'::jsonb) FROM public.subscription_plan_publication_events d JOIN public.plans p ON p.id=d.plan_id WHERE p.product_id=v_product)
  ) INTO v_after;
  IF v_preserved IS DISTINCT FROM v_after THEN RAISE EXCEPTION 'Historical catalog and purchases must be preserved'; END IF;
  v_receipt:=jsonb_build_object('operationId',v_op,'actorId',v_actor,'command',p_command,
    'planIds',(SELECT jsonb_agg(x#>'{plan,id}' ORDER BY ordinal) FROM jsonb_array_elements(p_command->'entries') WITH ORDINALITY r(x,ordinal)));
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt) VALUES(v_op,'catalog_installation',v_product,v_actor,p_command,v_receipt);
  RETURN v_receipt;
END;
$_$;


--
-- Name: is_new_hybrid_owner_contract("jsonb", "jsonb", "jsonb", "jsonb", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."is_new_hybrid_owner_contract"("publication" "jsonb", "draft" "jsonb", "subject" "jsonb", "evidence" "jsonb", "actor" "uuid") RETURNS boolean
    LANGUAGE "sql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
  SELECT coalesce(
    draft->>'purchaseMode'='contact_sales' AND draft->'prices'='[]'::jsonb
    AND publication#>'{configuration,subscription_entry}'=jsonb_build_object('schemaVersion',1,'validity','owner_contract_required')
    AND subject->>'kind'='organization'
    AND evidence->>'activation_source'='admin_grant' AND evidence->>'activatedBy'=actor::text
    AND jsonb_typeof(evidence->'negotiatedAmount')='number'
    AND CASE WHEN jsonb_typeof(evidence->'negotiatedAmount')='number' THEN (evidence->>'negotiatedAmount')::numeric>=0 ELSE false END
    AND evidence->>'billingCycle' IN ('monthly','quarterly','half_yearly','annual','yearly','lifetime')
    AND jsonb_typeof(evidence->'features')='array'
    AND EXISTS(SELECT 1 FROM public.subscription_hybrid_offer_adoptions a WHERE a.receipt#>>'{plan,id}'=publication->>'id')
    AND EXISTS(SELECT 1 FROM public.plans p WHERE p.id=(publication->>'id')::uuid AND p.is_active=true)
    AND EXISTS(SELECT 1 FROM public.organizations o WHERE o.id=(subject->>'id')::uuid)
    AND EXISTS(SELECT 1 FROM public.users u WHERE u.id=actor AND u.is_blocked=false AND u.is_email_verified=true)
    AND public.get_jwt_claims(actor,'00000000-0000-0000-0000-000000000001'::uuid)->>'membership_status'='active'
    AND (public.get_jwt_claims(actor,'00000000-0000-0000-0000-000000000001'::uuid)->'roles') ?| ARRAY['super_admin','rm_admin']
  ,false);
$$;


--
-- Name: issue_subscription_commerce_quote("jsonb", "jsonb", numeric); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."issue_subscription_commerce_quote"("p_identity" "jsonb", "p_quote" "jsonb", "p_quote_adjustment" numeric DEFAULT 0) RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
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
        -- Changes published on either endpoint; one between earlier revisions of the two plans counts.
        OR NOT public.subscription_revision_change_approved(coalesce((SELECT jsonb_agg(c) FROM public.subscription_plan_publication_events e,
          LATERAL jsonb_array_elements(coalesce(e.canonical_plan#>'{configuration,subscription_revision_changes}','[]'::jsonb)) c
          WHERE e.revision_id IN ((current_state->>'revisionId')::uuid,(p_quote->>'revisionId')::uuid)
            AND e.canonical_plan->'productId'=p_quote->'productId'),'[]'::jsonb),
          (current_state->>'planId')::uuid, (current_state->>'revisionId')::uuid, (p_quote->>'planId')::uuid, (p_quote->>'revisionId')::uuid, 'upgrade') THEN RAISE EXCEPTION 'Approved upgrade required'; END IF;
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
$_$;


--
-- Name: issue_subscription_commerce_retake_quote("jsonb", "jsonb", numeric); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."issue_subscription_commerce_retake_quote"("p_identity" "jsonb", "p_quote" "jsonb", "p_quote_adjustment" numeric DEFAULT 0) RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
DECLARE op uuid:=(p_identity->>'operationId')::uuid; old jsonb;
  subscription public.subscriptions%ROWTYPE; publication jsonb; draft jsonb; policy jsonb; result jsonb;
BEGIN
  IF jsonb_typeof(p_quote) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(p_quote))<>20
    OR NOT p_quote ?& ARRAY['id','actorId','subscriptionId','productId','subject','audience','stateVersion','expectedRevisionId','planId','revisionId','purpose','referenceId','priceId','amountMinor','currency','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil']
    OR p_quote->>'purpose' IS DISTINCT FROM 'retake' OR p_identity#>>'{request,kind}' IS DISTINCT FROM 'quote'
    OR p_identity#>>'{request,purpose}' IS DISTINCT FROM 'retake' OR p_quote->>'id' IS DISTINCT FROM op::text
    OR p_identity#>'{request,revisionId}' IS DISTINCT FROM p_quote->'revisionId'
    OR p_identity#>'{request,referenceId}' IS DISTINCT FROM p_quote->'referenceId'
    OR jsonb_typeof(p_quote->'referenceId') IS DISTINCT FROM 'string' OR (p_quote->>'referenceId')::uuid IS NULL
    OR p_quote->'priceId' IS DISTINCT FROM 'null'::jsonb
    OR EXISTS(SELECT 1 FROM jsonb_each(p_quote) v WHERE v.key IN ('stateVersion','amountMinor','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil')
      AND CASE WHEN jsonb_typeof(v.value)='number' THEN (v.value#>>'{}')::numeric NOT BETWEEN 0 AND 9007199254740991 OR (v.value#>>'{}')::numeric<>trunc((v.value#>>'{}')::numeric) ELSE true END)
    THEN RAISE EXCEPTION 'Exact retake quote required'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  SELECT command INTO old FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op;
  IF FOUND THEN
    IF old->'identity' IS DISTINCT FROM p_identity OR old->'evidence' IS DISTINCT FROM p_quote THEN RAISE EXCEPTION 'Retake quote replay differs'; END IF;
    RETURN CASE WHEN old->'receipt' IS NULL OR old->'receipt'='null'::jsonb THEN NULL ELSE old->'receipt' END;
  END IF;
  PERFORM public.assert_subscription_commerce_scope(p_identity,p_quote);
  SELECT * INTO subscription FROM public.subscriptions WHERE id=(p_quote->>'subscriptionId')::uuid FOR UPDATE;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    WHERE e.revision_id=(p_quote->>'revisionId')::uuid AND e.plan_id=(p_quote->>'planId')::uuid;
  policy:=publication#>'{configuration,subscription_commerce}';
  IF p_quote_adjustment IS NULL OR p_quote_adjustment<>trunc(p_quote_adjustment)
    OR p_quote_adjustment NOT BETWEEN -9007199254740991 AND 9007199254740991 THEN RAISE EXCEPTION 'Invalid retake quote adjustment'; END IF;
  IF publication IS NULL OR publication->'productId' IS DISTINCT FROM p_quote->'productId'
    OR (publication->'audiences' ? (p_quote->>'audience')) IS DISTINCT FROM true
    OR draft->>'purchaseMode' NOT IN ('self_service','contact_sales') OR draft->>'purchaseMode' IS NULL
    OR subscription.lifecycle_policy IS DISTINCT FROM publication#>'{configuration,subscription_lifecycle}'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->>'status' IS DISTINCT FROM 'active'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->'planId' IS DISTINCT FROM p_quote->'planId'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->'revisionId' IS DISTINCT FROM p_quote->'revisionId'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->'periodStartsAt' IS DISTINCT FROM p_quote->'periodStartsAt'
    OR public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->'periodEndsAt' IS DISTINCT FROM p_quote->'periodEndsAt'
    OR (p_quote->>'createdAt')::numeric>=(public.subscription_lifecycle_state_from_columns(to_jsonb(subscription), subscription.lifecycle_policy)->>'periodEndsAt')::numeric
    OR (p_quote->>'createdAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR (p_quote->>'validUntil')::numeric IS DISTINCT FROM (p_quote->>'createdAt')::numeric+(policy->>'quoteValidityMs')::numeric
    OR policy->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR policy#>'{retake,everyRetake}' IS DISTINCT FROM 'true'::jsonb
    OR (p_quote->>'amountMinor')::numeric IS DISTINCT FROM (policy#>>'{retake,amountMinor}')::numeric+p_quote_adjustment
    OR (p_quote->>'amountMinor')::numeric<1 OR p_quote->'currency' IS DISTINCT FROM policy#>'{retake,currency}'
    OR p_quote->>'currency'!~'^[A-Z]{3}$' OR p_quote->'minorUnit' IS DISTINCT FROM policy#>'{retake,minorUnit}'
    OR (draft->>'purchaseMode'='contact_sales' AND (subscription.plan_amount IS NULL OR subscription.plan_amount<=0))
    OR (draft->>'purchaseMode'='self_service' AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements(draft->'prices') p
      WHERE (p->>'amountMinor')::numeric>0 AND p->'audiences' ? (p_quote->>'audience')))
    THEN RAISE EXCEPTION 'Retained paid retake terms differ'; END IF;
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refund_freezes' AND (command->>'subscription_id')::uuid=subscription.id) THEN RAISE EXCEPTION 'Refund-frozen subscription cannot buy a retake'; END IF;
  result:=jsonb_build_object('kind','quote','operationId',op,'quote',p_quote);
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(p_identity->>'productId')::uuid,(p_identity->>'actorId')::uuid,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',p_quote,'receipt',result,'created_at',clock_timestamp()),
    result,'subscription_commerce_operations',op::text,clock_timestamp());
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(NULL,'subscription_commerce_quotes',(p_quote->>'productId')::uuid,(p_quote->>'actorId')::uuid,
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    jsonb_build_object('id',op,'quote',p_quote,'provider_order_id',NULL,'order_operation_id',NULL),
    'subscription_commerce_quotes',op::text,clock_timestamp());
  RETURN result;
END;
$_$;


--
-- Name: prepare_addon_checkout("uuid", "uuid", "text", "uuid", bigint); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."prepare_addon_checkout"("p_user_id" "uuid", "p_addon_id" "uuid", "p_billing_period" "text", "p_organization_id" "uuid" DEFAULT NULL::"uuid", "p_opportunity_id" bigint DEFAULT NULL::bigint) RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE terms record; addon public.addon_catalog; purchase public.addon_purchases;
BEGIN
 SELECT * INTO STRICT addon FROM public.addon_catalog WHERE id=p_addon_id AND is_active;
 PERFORM pg_advisory_xact_lock(hashtextextended('addon-checkout:'||p_user_id::text||':'||addon.id::text,0));
 SELECT * INTO purchase FROM public.addon_purchases WHERE user_id=p_user_id AND product_id=addon.product_id AND feature_key=addon.feature_key AND status='pending' ORDER BY created_at LIMIT 1 FOR UPDATE;
 IF FOUND THEN RETURN public.addon_purchase_contract(purchase)||jsonb_build_object('checkout_created',false); END IF;
 SELECT * INTO STRICT terms FROM public.addon_checkout_options(p_addon_id) WHERE billing_period=p_billing_period;
 IF NOT terms.allow_repeat_purchase AND EXISTS(SELECT 1 FROM public.addon_purchases WHERE user_id=p_user_id AND feature_key=addon.feature_key AND product_id=addon.product_id AND status IN ('active','grace_period','cancelled') AND end_date>now()) THEN RAISE EXCEPTION 'Add-on is already active'; END IF;
 IF terms.requires_organization AND p_organization_id IS NULL THEN RAISE EXCEPTION 'Organization is required'; END IF;
 IF terms.fulfilment_kind='opportunity_visibility' AND p_opportunity_id IS NULL THEN RAISE EXCEPTION 'Opportunity is required'; END IF;
 INSERT INTO public.addon_purchases(user_id,product_id,feature_key,billing_period,price_at_purchase,status,end_date,auto_renew,addon_id,organization_id,opportunity_id,billing_label,amount_minor,currency,minor_unit,interval_months,fulfilment_kind,target_feature_key,quantity,duration_days,requires_organization,allow_repeat_purchase,target_roles)
 VALUES(p_user_id,addon.product_id,addon.feature_key,terms.billing_period,terms.amount_minor/power(10::numeric,terms.minor_unit),'pending',NULL,false,addon.id,p_organization_id,p_opportunity_id,terms.display_name,terms.amount_minor,terms.currency,terms.minor_unit,terms.interval_months,terms.fulfilment_kind,terms.target_feature_key,terms.quantity,terms.duration_days,terms.requires_organization,terms.allow_repeat_purchase,addon.target_roles) RETURNING * INTO purchase;
 RETURN public.addon_purchase_contract(purchase)||jsonb_build_object('checkout_created',true);
END; $$;


--
-- Name: protect_addon_purchase_terms(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."protect_addon_purchase_terms"() RETURNS "trigger"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
 IF OLD.amount_minor IS NOT NULL AND ROW(NEW.user_id,NEW.product_id,NEW.feature_key,NEW.addon_id,NEW.organization_id,NEW.opportunity_id,NEW.billing_period,NEW.billing_label,NEW.amount_minor,NEW.price_at_purchase,NEW.currency,NEW.minor_unit,NEW.interval_months,NEW.fulfilment_kind,NEW.target_feature_key,NEW.quantity,NEW.duration_days,NEW.requires_organization,NEW.allow_repeat_purchase,NEW.target_roles)
 IS DISTINCT FROM ROW(OLD.user_id,OLD.product_id,OLD.feature_key,OLD.addon_id,OLD.organization_id,OLD.opportunity_id,OLD.billing_period,OLD.billing_label,OLD.amount_minor,OLD.price_at_purchase,OLD.currency,OLD.minor_unit,OLD.interval_months,OLD.fulfilment_kind,OLD.target_feature_key,OLD.quantity,OLD.duration_days,OLD.requires_organization,OLD.allow_repeat_purchase,OLD.target_roles)
 THEN RAISE EXCEPTION 'Agreed purchase terms are immutable'; END IF;
 IF (OLD.razorpay_order_id IS NOT NULL AND NEW.razorpay_order_id IS DISTINCT FROM OLD.razorpay_order_id) OR
    (OLD.razorpay_payment_id IS NOT NULL AND ROW(NEW.razorpay_payment_id,NEW.start_date,NEW.end_date) IS DISTINCT FROM ROW(OLD.razorpay_payment_id,OLD.start_date,OLD.end_date))
 THEN RAISE EXCEPTION 'Recorded payment identity and access dates are immutable'; END IF;
 RETURN NEW;
END; $$;


--
-- Name: publish_subscription_plan_revision("uuid", "uuid", "uuid", "uuid", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."publish_subscription_plan_revision"("p_plan_id" "uuid", "p_revision_id" "uuid", "p_expected_previous_revision_id" "uuid", "p_actor_id" "uuid", "p_expected_plan" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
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
$$;


--
-- Name: record_addon_capture("uuid", "uuid", "text", "text", "text", bigint, "text", "text", "text", "uuid", bigint, "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."record_addon_capture"("p_user_id" "uuid", "p_addon_id" "uuid", "p_billing_period" "text", "p_order_id" "text", "p_payment_id" "text", "p_amount_minor" bigint, "p_currency" "text", "p_signature" "text" DEFAULT NULL::"text", "p_method" "text" DEFAULT NULL::"text", "p_organization_id" "uuid" DEFAULT NULL::"uuid", "p_opportunity_id" bigint DEFAULT NULL::bigint, "p_prepared_purchase_id" "uuid" DEFAULT NULL::"uuid") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE purchase public.addon_purchases; transaction_row public.transactions; reserved jsonb;
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended('addon-payment:'||p_payment_id,0));
 SELECT * INTO purchase FROM public.addon_purchases WHERE razorpay_payment_id=p_payment_id OR razorpay_order_id=p_order_id OR id=p_prepared_purchase_id FOR UPDATE;
 IF NOT FOUND OR purchase.amount_minor IS NULL THEN
   -- Older captured orders are adopted only when their amount/currency agree
   -- with current catalog terms. An already-snapshotted purchase never re-prices.
   IF purchase.id IS NOT NULL THEN
     IF purchase.user_id<>p_user_id OR purchase.feature_key<>(SELECT feature_key FROM public.addon_catalog WHERE id=p_addon_id) OR purchase.billing_period<>p_billing_period THEN RAISE EXCEPTION 'Legacy purchase ownership or terms mismatch'; END IF;
     -- The pending legacy row has no contract. Fill only this explicitly reconciled payment.
     DECLARE terms record; addon public.addon_catalog;
     BEGIN
       SELECT * INTO STRICT terms FROM public.addon_checkout_options(p_addon_id) WHERE billing_period=p_billing_period;
       SELECT * INTO STRICT addon FROM public.addon_catalog WHERE id=p_addon_id;
       IF terms.amount_minor<>p_amount_minor OR terms.currency<>p_currency OR purchase.price_at_purchase<>terms.amount_minor/power(10::numeric,terms.minor_unit) THEN RAISE EXCEPTION 'Legacy payment requires price reconciliation'; END IF;
       UPDATE public.addon_purchases SET addon_id=p_addon_id,organization_id=p_organization_id,opportunity_id=p_opportunity_id,billing_label=terms.display_name,amount_minor=terms.amount_minor,currency=terms.currency,minor_unit=terms.minor_unit,interval_months=terms.interval_months,fulfilment_kind=terms.fulfilment_kind,target_feature_key=terms.target_feature_key,quantity=terms.quantity,duration_days=terms.duration_days,requires_organization=terms.requires_organization,allow_repeat_purchase=terms.allow_repeat_purchase,target_roles=addon.target_roles WHERE id=purchase.id RETURNING * INTO purchase;
     END;
   ELSE
     reserved:=public.prepare_addon_checkout(p_user_id,p_addon_id,p_billing_period,p_organization_id,p_opportunity_id);
     SELECT * INTO STRICT purchase FROM public.addon_purchases WHERE id=(reserved->>'id')::uuid FOR UPDATE;
   END IF;
 END IF;
 IF purchase.user_id<>p_user_id OR purchase.addon_id<>p_addon_id OR purchase.billing_period<>p_billing_period OR purchase.amount_minor<>p_amount_minor OR purchase.currency<>p_currency OR purchase.organization_id IS DISTINCT FROM p_organization_id OR purchase.opportunity_id IS DISTINCT FROM p_opportunity_id OR (purchase.razorpay_order_id IS NOT NULL AND purchase.razorpay_order_id<>p_order_id) OR (purchase.razorpay_payment_id IS NOT NULL AND purchase.razorpay_payment_id<>p_payment_id) THEN RAISE EXCEPTION 'Captured payment does not match the agreed purchase'; END IF;
 IF purchase.requires_organization AND p_organization_id IS NULL THEN RAISE EXCEPTION 'Organization is required'; END IF;
 IF purchase.fulfilment_kind='opportunity_visibility' AND p_opportunity_id IS NULL THEN RAISE EXCEPTION 'Opportunity is required'; END IF;
 IF purchase.razorpay_payment_id IS NULL THEN
   UPDATE public.addon_purchases SET razorpay_order_id=p_order_id,razorpay_payment_id=p_payment_id,razorpay_signature=p_signature,status='pending',start_date=now(),end_date=now()+make_interval(months=>purchase.interval_months) WHERE id=purchase.id RETURNING * INTO purchase;
 END IF;
 SELECT * INTO transaction_row FROM public.transactions WHERE razorpay_payment_id=p_payment_id FOR UPDATE;
 IF FOUND THEN
   IF transaction_row.user_id<>p_user_id OR transaction_row.razorpay_order_id IS DISTINCT FROM p_order_id OR transaction_row.amount<>purchase.price_at_purchase OR transaction_row.currency<>p_currency OR transaction_row.transaction_type<>'addon' OR (transaction_row.addon_purchase_id IS NOT NULL AND transaction_row.addon_purchase_id<>purchase.id) THEN RAISE EXCEPTION 'Payment transaction ownership or amount mismatch'; END IF;
   UPDATE public.transactions SET addon_purchase_id=purchase.id WHERE id=transaction_row.id;
 ELSE
   INSERT INTO public.transactions(user_id,product_id,organization_id,addon_purchase_id,razorpay_order_id,razorpay_payment_id,razorpay_signature,amount,currency,status,transaction_type,payment_method)
   VALUES(p_user_id,purchase.product_id,p_organization_id,purchase.id,p_order_id,p_payment_id,p_signature,purchase.price_at_purchase,p_currency,'completed','addon',p_method);
 END IF;
 RETURN public.addon_purchase_contract(purchase);
END; $$;


--
-- Name: record_subscription_commerce_capture("jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."record_subscription_commerce_capture"("p_event" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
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
$_$;


--
-- Name: record_subscription_commerce_entry_contract("jsonb", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."record_subscription_commerce_entry_contract"("p_contract" "jsonb", "p_actor_id" "uuid") RETURNS "uuid"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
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
    IF NOT public.is_new_hybrid_owner_contract(publication,draft,p_contract->'subject',p_contract->'sourceEvidence',p_actor_id) AND (draft->>'purchaseMode' IS DISTINCT FROM 'free' OR draft->'prices' IS DISTINCT FROM '[]'::jsonb
      OR publication#>'{configuration,subscription_entry}' IS DISTINCT FROM jsonb_build_object('schemaVersion',1,'validity','owner_contract_required') ) THEN RAISE EXCEPTION 'Free entry requires explicit owner validity'; END IF;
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
$$;


--
-- Name: record_subscription_commerce_payment("jsonb", "jsonb", "jsonb", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."record_subscription_commerce_payment"("p_identity" "jsonb", "p_settlement" "jsonb", "p_order" "jsonb", "p_payment" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE o jsonb; cq jsonb;
  q jsonb; s jsonb; publication jsonb; draft jsonb; policy jsonb; price jsonb; state jsonb; result jsonb; envelope jsonb; capture_payload jsonb;
  tx uuid:=(p_settlement->>'id')::uuid; owner_id uuid:=(p_identity->>'actorId')::uuid; org uuid;
  sub uuid; at_ms numeric; starts timestamptz; ends timestamptz; amount numeric; buyer_email text;
BEGIN
  SELECT command INTO o FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=(p_identity->>'operationId')::uuid FOR UPDATE;
  IF NOT FOUND OR o->'identity' IS DISTINCT FROM p_identity OR p_identity#>>'{request,kind}'<>'settle' THEN RAISE EXCEPTION 'Exact settlement reservation required'; END IF;
  IF o->'receipt' IS NOT NULL AND o->'receipt'<>'null'::jsonb THEN RETURN o->'receipt'; END IF;
  SELECT command INTO cq FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(o->'evidence'->>'quoteId')::uuid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Issued quote required'; END IF;
  q:=cq->'quote'; sub:=(q->>'subscriptionId')::uuid;
  PERFORM public.assert_subscription_commerce_scope(p_identity,q);
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_payment:'||(p_payment->>'id'),0));
  IF p_settlement->>'id' IS DISTINCT FROM o->>'operation_id' OR p_settlement->>'quoteId' IS DISTINCT FROM cq->>'id'
    OR p_settlement->'subscriptionId' IS DISTINCT FROM q->'subscriptionId' OR p_settlement->'productId' IS DISTINCT FROM q->'productId'
    OR p_settlement->'subject' IS DISTINCT FROM q->'subject' OR p_settlement->'purpose' IS DISTINCT FROM q->'purpose'
    OR p_settlement->'referenceId' IS DISTINCT FROM q->'referenceId' OR p_settlement->'amountMinor' IS DISTINCT FROM q->'amountMinor'
    OR p_settlement->'currency' IS DISTINCT FROM q->'currency' OR p_settlement->'providerPaymentId' IS DISTINCT FROM p_payment->'id'
    OR (CASE WHEN p_identity#>'{request,reconcile}'='true'::jsonb THEN (p_identity->'request') ? 'paymentId'
      ELSE (p_identity->'request') ? 'reconcile' OR p_identity#>'{request,paymentId}' IS DISTINCT FROM p_payment->'id' END)
    OR p_order->>'id' IS DISTINCT FROM cq->>'provider_order_id' OR p_payment->'order_id' IS DISTINCT FROM p_order->'id'
    OR p_payment->>'status' IS DISTINCT FROM 'captured' OR p_payment->'captured' IS DISTINCT FROM 'true'::jsonb
    OR p_payment->'amount' IS DISTINCT FROM q->'amountMinor' OR p_payment->'currency' IS DISTINCT FROM q->'currency'
    OR (p_payment ? 'amount_refunded' AND p_payment->'amount_refunded' IS DISTINCT FROM '0'::jsonb)
    OR p_order->>'status' IS DISTINCT FROM 'paid' OR p_order->'amount' IS DISTINCT FROM q->'amountMinor'
    OR p_order->'currency' IS DISTINCT FROM q->'currency' OR p_order->>'receipt' IS DISTINCT FROM cq->>'id'
    OR p_order#>>'{notes,subscription_quote_id}' IS DISTINCT FROM cq->>'id'
    OR p_order#>'{notes,subscription_id}' IS DISTINCT FROM q->'subscriptionId'
    OR (p_settlement->>'settledAt')::numeric>extract(epoch FROM clock_timestamp())*1000
    OR (p_settlement->>'settledAt')::numeric<(q->>'createdAt')::numeric
    OR EXISTS(SELECT 1 FROM public.transactions WHERE razorpay_payment_id=p_payment->>'id') THEN RAISE EXCEPTION 'Verified captured payment identity differs or is consumed'; END IF;
  SELECT e.canonical_plan,d.snapshot INTO publication,draft FROM public.subscription_plan_publication_events e
    JOIN public.subscription_plan_drafts d ON d.id=e.revision_id WHERE e.revision_id=(q->>'revisionId')::uuid AND e.plan_id=(q->>'planId')::uuid;
  IF publication IS NULL OR publication->'productId' IS DISTINCT FROM q->'productId' THEN RAISE EXCEPTION 'Retained publication required'; END IF;
  policy:=publication#>'{configuration,subscription_lifecycle}';
  at_ms:=(p_settlement->>'settledAt')::numeric;
  starts:=to_timestamp((q->>'periodStartsAt')::numeric/1000); ends:=to_timestamp((q->>'periodEndsAt')::numeric/1000);
  amount:=(q->>'amountMinor')::numeric/power(10::numeric,(q->>'minorUnit')::integer);
  IF amount<>round(amount,2) THEN RAISE EXCEPTION 'Transaction owner cannot represent currency precision'; END IF;
  IF q#>>'{subject,kind}'='organization' THEN org:=(q#>>'{subject,id}')::uuid;
  ELSIF q#>>'{subject,kind}'<>'user' OR q#>>'{subject,id}'<>owner_id::text THEN RAISE EXCEPTION 'Purchase subject differs'; END IF;
  IF q->>'purpose'='purchase' THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_purchase:'||(q->'subject')::text||':'||(q->>'productId'),0));
    IF EXISTS(SELECT 1 FROM public.subscriptions WHERE product_id=(q->>'productId')::uuid AND status IN ('active','pending','grace_period','paused')
      AND CASE WHEN org IS NULL THEN user_id=owner_id AND is_organization_subscription IS NOT TRUE ELSE organization_id=org AND is_organization_subscription IS TRUE END) THEN RAISE EXCEPTION 'Existing subscription requires explicit lifecycle transition'; END IF;
    SELECT email INTO buyer_email FROM public.users WHERE id=owner_id AND is_blocked=false AND is_email_verified=true;
    IF buyer_email IS NULL THEN RAISE EXCEPTION 'Live verified purchaser required'; END IF;
    SELECT value INTO price FROM jsonb_array_elements(draft->'prices') WHERE value->'id'=q->'priceId';
    INSERT INTO public.subscriptions(id,user_id,organization_id,is_organization_subscription,purchased_by,plan_id,product_id,email,
      plan_code,plan_type,plan_amount,billing_cycle,features,status,auto_renew,subscription_start_date,subscription_end_date,
      razorpay_order_id,razorpay_payment_id,metadata)
      VALUES(sub,owner_id,org,org IS NOT NULL,owner_id,(q->>'planId')::uuid,(q->>'productId')::uuid,buyer_email,
        publication->>'code',draft->>'name',amount,CASE price->>'intervalUnit' WHEN 'month' THEN 'monthly' WHEN 'year' THEN 'yearly' END,
        draft->'features','active',true,starts,ends,cq->>'provider_order_id',p_payment->>'id',
        jsonb_build_object('subscription_execution',jsonb_build_object('audience',q->'audience','subscriptionEndsAt',q->'periodEndsAt'),'subscription_purchase_quote',q));
    state:=jsonb_build_object('id',sub,'subject',q->'subject','planId',q->'planId','revisionId',q->'revisionId','productId',q->'productId',
      'version',1,'status','active','periodStartsAt',q->'periodStartsAt','periodEndsAt',q->'periodEndsAt',
      'trialEndsAt',NULL,'renewalEnabled',true,'cancelledAt',NULL,'paymentFailedAt',NULL,'scheduledChange',NULL);
    IF policy ? 'readOnlyDurationMs' THEN state:=state||jsonb_build_object('downgradedAt',NULL); END IF;
    PERFORM public.initialize_subscription_lifecycle((o->>'operation_id')::uuid,state,policy,owner_id,starts);
  END IF;
  envelope:=jsonb_build_object('subscription_commerce',jsonb_build_object('quote',q,'settlement',p_settlement));
  IF q->>'purpose' IN ('renew','upgrade') THEN
    s:=jsonb_build_object('id',tx,'quoteId',q->'id','subscriptionId',q->'subscriptionId','subject',q->'subject','stateVersion',q->'stateVersion',
      'revisionId',q->'revisionId','amountMinor',q->'amountMinor','currency',q->'currency','operation',q->'purpose',
      'kind','verified_payment','recordedAt',p_settlement->'settledAt','validUntil',NULL);
    envelope:=envelope||jsonb_build_object('subscription_lifecycle',jsonb_build_object('productId',q->'productId','quote',jsonb_build_object(
      'id',q->'id','planId',q->'planId','revisionId',q->'revisionId','productId',q->'productId','subscriptionId',q->'subscriptionId',
      'subject',q->'subject','stateVersion',q->'stateVersion','operation',q->'purpose','amountMinor',q->'amountMinor','currency',q->'currency',
      'periodStartsAt',q->'periodStartsAt','periodEndsAt',q->'periodEndsAt','validUntil',q->'validUntil'),'settlement',s,'currencyMinorUnit',q->'minorUnit'));
  END IF;
  INSERT INTO public.transactions(id,subscription_id,user_id,organization_id,product_id,razorpay_order_id,razorpay_payment_id,
    amount,currency,status,transaction_type,payment_method,metadata,updated_at)
    SELECT tx,sub,r.user_id,r.organization_id,r.product_id,cq->>'provider_order_id',p_payment->>'id',amount,q->>'currency','completed',
      CASE q->>'purpose' WHEN 'upgrade' THEN 'upgrade' WHEN 'retake' THEN 'addon' ELSE 'subscription' END,p_payment->>'method',envelope,to_timestamp(at_ms/1000)
      FROM public.subscriptions r WHERE r.id=sub;
  IF NOT FOUND THEN RAISE EXCEPTION 'Settlement subscription owner required'; END IF;
  SELECT command INTO capture_payload FROM public.subscription_operations WHERE kind='subscription_commerce_captures' AND (command->>'quote_id')::uuid=(cq->>'id')::uuid;
  IF FOUND THEN
    IF NOT public.subscription_commerce_has_timely_capture(q,p_payment->>'id',NULL)
      OR at_ms IS DISTINCT FROM (capture_payload->>'captured_at_ms')::numeric
      OR p_settlement->'settledAt' IS DISTINCT FROM to_jsonb((capture_payload->>'captured_at_ms')::bigint) THEN
      RAISE EXCEPTION 'Settlement must retain exact signed capture time and identity';
    END IF;
  ELSIF (q->>'validUntil')::numeric<=extract(epoch FROM clock_timestamp())*1000 THEN
    RAISE EXCEPTION 'Expired settlement requires exact retained signed capture';
  END IF;
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
    VALUES(tx,'subscription_commerce_settlements',(q->>'productId')::uuid,owner_id,
      jsonb_build_object('id',tx,'quote_id',(cq->>'id')::uuid,'subscription_id',sub,'product_id',(q->>'productId')::uuid,'subject',q->'subject','purpose',q->>'purpose','reference_id',(q->>'referenceId')::uuid,'amount_minor',(q->>'amountMinor')::bigint,'currency',q->>'currency','provider_payment_id',p_payment->>'id','settled_at',to_timestamp(at_ms/1000),'evidence',p_settlement),
      jsonb_build_object('id',tx,'quote_id',(cq->>'id')::uuid,'subscription_id',sub,'product_id',(q->>'productId')::uuid,'subject',q->'subject','purpose',q->>'purpose','reference_id',(q->>'referenceId')::uuid,'amount_minor',(q->>'amountMinor')::bigint,'currency',q->>'currency','provider_payment_id',p_payment->>'id','settled_at',to_timestamp(at_ms/1000),'evidence',p_settlement),
      'subscription_commerce_settlements',tx::text,clock_timestamp());
  result:=jsonb_build_object('kind','settlement','operationId',(o->>'operation_id')::uuid,'quoteId',(cq->>'id')::uuid,'settlement',p_settlement);
  UPDATE public.subscription_operations SET receipt=result, command=jsonb_set(command,'{receipt}',result), committed_at=clock_timestamp() WHERE kind='subscription_commerce_operations' AND operation_id=(o->>'operation_id')::uuid;
  RETURN result;
END;
$$;


--
-- Name: record_subscription_commerce_refund_without_settlement("jsonb", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."record_subscription_commerce_refund_without_settlement"("p_identity" "jsonb", "p_refund" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE
  v_operation uuid := (p_identity->>'operationId')::uuid;
  v_payment text := p_refund->>'provider_payment_id';
  v_existing jsonb;
  v_receipt jsonb;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_recovery_refund:' || v_payment, 0));
  SELECT receipt INTO v_existing FROM public.subscription_operations
   WHERE kind = 'subscription_commerce_capture_refunds'
     AND (command->>'provider_payment_id') = v_payment
   LIMIT 1;
  IF FOUND THEN RETURN v_existing; END IF;
  IF EXISTS (SELECT 1 FROM public.subscription_operations
              WHERE kind = 'subscription_commerce_settlements'
                AND (command->>'provider_payment_id') = v_payment)
     OR EXISTS (SELECT 1 FROM public.subscription_operations
                 WHERE kind = 'subscription_commerce_refunds'
                AND (command->>'provider_payment_id') = v_payment) THEN
    RAISE EXCEPTION 'Payment already settled or refunded through the normal path';
  END IF;
  v_receipt := jsonb_build_object(
    'kind', 'refund_without_settlement',
    'operationId', v_operation,
    'refundId', p_refund->>'refund_id',
    'providerPaymentId', v_payment,
    'amountMinor', (p_refund->>'amount_minor')::numeric,
    'currency', p_refund->>'currency');
  INSERT INTO public.subscription_operations(operation_id, kind, product_id, actor_id, command, receipt, source_table, source_id, committed_at)
  VALUES (v_operation, 'subscription_commerce_capture_refunds',
          (p_refund->>'product_id')::uuid, (p_identity->>'actorId')::uuid,
          p_refund || jsonb_build_object('operation_id', v_operation, 'operator_id', p_identity->>'actorId'),
          v_receipt, 'subscription_commerce_capture_refunds', v_payment, clock_timestamp());
  RETURN v_receipt;
END;
$$;


--
-- Name: recorded_addon_contract("text", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."recorded_addon_contract"("p_payment_id" "text" DEFAULT NULL::"text", "p_purchase_id" "uuid" DEFAULT NULL::"uuid") RETURNS "jsonb"
    LANGUAGE "sql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
 SELECT public.addon_purchase_contract(p) FROM public.addon_purchases p
 WHERE ((p_payment_id IS NOT NULL AND p.razorpay_payment_id=p_payment_id) OR (p_purchase_id IS NOT NULL AND p.id=p_purchase_id)) AND p.amount_minor IS NOT NULL LIMIT 1;
$$;


--
-- Name: reject_subscription_hybrid_offer_adoption_mutation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."reject_subscription_hybrid_offer_adoption_mutation"() RETURNS "trigger"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN RAISE EXCEPTION 'Hybrid offer adoption audit is immutable'; END;
$$;


--
-- Name: reject_subscription_lifecycle_evidence_mutation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."reject_subscription_lifecycle_evidence_mutation"() RETURNS "trigger"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN RAISE EXCEPTION 'Subscription lifecycle evidence is immutable'; END;
$$;


--
-- Name: reject_subscription_plan_draft_mutation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."reject_subscription_plan_draft_mutation"() RETURNS "trigger"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
  RAISE EXCEPTION 'Subscription plan drafts are immutable';
END;
$$;


--
-- Name: reject_subscription_publication_event_mutation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."reject_subscription_publication_event_mutation"() RETURNS "trigger"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
  RAISE EXCEPTION 'Subscription publication audit events are immutable';
END;
$$;


--
-- Name: reserve_subscription_commerce_operation("jsonb", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."reserve_subscription_commerce_operation"("p_identity" "jsonb", "p_evidence" "jsonb") RETURNS "void"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE op uuid:=(p_identity->>'operationId')::uuid; q jsonb;
  s jsonb; u jsonb; r public.subscriptions%ROWTYPE; refunded numeric; paid numeric; amount numeric; window_ms numeric;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('subscription_commerce_operation:'||op::text,0));
  IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=op) THEN RAISE EXCEPTION 'Operation already reserved; reconcile without repeating external mutation'; END IF;
  IF p_identity#>>'{request,kind}' IN ('order','settle') THEN
    SELECT command INTO q FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(p_evidence->>'quoteId')::uuid FOR UPDATE;
    IF NOT FOUND OR p_identity#>'{request,quoteId}' IS DISTINCT FROM to_jsonb((q->>'id')::uuid) THEN RAISE EXCEPTION 'Issued quote required'; END IF;
    PERFORM public.assert_subscription_commerce_scope(p_identity,q->'quote');
    IF p_identity#>>'{request,kind}'='order' THEN
      IF q->>'order_operation_id' IS NOT NULL THEN RAISE EXCEPTION 'Order already reserved'; END IF;
      UPDATE public.subscription_operations SET command=jsonb_set(command,'{order_operation_id}',to_jsonb(op)), committed_at=clock_timestamp() WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(q->>'id')::uuid;
    ELSIF q->>'provider_order_id' IS NULL OR EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_settlements' AND (command->>'quote_id')::uuid=(q->>'id')::uuid) THEN RAISE EXCEPTION 'Unsettled issued order required';
    END IF;
  ELSIF p_identity#>>'{request,kind}'='refund' THEN
    SELECT command INTO s FROM public.subscription_operations WHERE kind='subscription_commerce_settlements' AND (command->>'id')::uuid=(p_evidence->>'settlementId')::uuid FOR UPDATE;
    IF NOT FOUND OR s->>'purpose'='retake' OR s->>'subscription_id' IS DISTINCT FROM p_identity#>>'{request,subscriptionId}'
      OR s->'subject' IS DISTINCT FROM p_identity->'subject' OR s->>'product_id' IS DISTINCT FROM p_identity->>'productId' THEN RAISE EXCEPTION 'Refund settlement owner differs'; END IF;
    SELECT * INTO r FROM public.subscriptions WHERE id=(s->>'subscription_id')::uuid FOR UPDATE;
    IF NOT FOUND OR public.subscription_lifecycle_state_from_columns(to_jsonb(r), r.lifecycle_policy)->'version' IS DISTINCT FROM p_identity#>'{request,expectedVersion}'
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(r), r.lifecycle_policy)->'revisionId' IS DISTINCT FROM p_identity#>'{request,expectedRevisionId}'
      OR public.subscription_lifecycle_state_from_columns(to_jsonb(r), r.lifecycle_policy)->'subject' IS DISTINCT FROM s->'subject' THEN RAISE EXCEPTION 'Refund subscription CAS differs'; END IF;
    IF EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND command#>>'{identity,request,kind}'='refund' AND command#>'{evidence,settlementId}'=p_evidence->'settlementId' AND command->'receipt'='null'::jsonb)
      OR EXISTS(SELECT 1 FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND (command->>'settlement_id')::uuid=(s->>'id')::uuid AND command->>'status'<>'processed') THEN RAISE EXCEPTION 'Prior refund is uncertain'; END IF;
    SELECT command INTO u FROM public.subscription_operations WHERE kind='subscription_commerce_usage_valuations' AND (command->>'settlement_id')::uuid=(s->>'id')::uuid ORDER BY (command->>'through_at')::timestamptz DESC LIMIT 1;
    IF NOT FOUND OR u->'complete' IS DISTINCT FROM 'true'::jsonb OR u->>'currency'<>s->>'currency' OR u->'subject'<>s->'subject' OR u->>'product_id'<>s->>'product_id' OR u->>'subscription_id'<>s->>'subscription_id'
      OR u-'id'-'source_evidence' IS DISTINCT FROM p_evidence->'usage'
      OR extract(epoch FROM (u->>'through_at')::timestamptz)*1000 IS DISTINCT FROM (p_evidence->>'requestedAt')::numeric
      OR (p_evidence->>'requestedAt')::numeric>extract(epoch FROM clock_timestamp())*1000 THEN RAISE EXCEPTION 'Current complete attributable usage required'; END IF;
    SELECT (e.canonical_plan#>>'{configuration,subscription_commerce,refundWindowMs}')::numeric INTO window_ms
      FROM public.subscription_operations cq JOIN public.subscription_plan_publication_events e ON e.revision_id=(cq.command->'quote'->>'revisionId')::uuid WHERE cq.kind='subscription_commerce_quotes' AND (cq.command->>'id')::uuid=(s->>'quote_id')::uuid;
    IF (p_evidence->>'requestedAt')::numeric<extract(epoch FROM (s->>'settled_at')::timestamptz)*1000
      OR (p_evidence->>'requestedAt')::numeric-extract(epoch FROM (s->>'settled_at')::timestamptz)*1000>window_ms THEN RAISE EXCEPTION 'Outside refund window'; END IF;
    SELECT coalesce(sum((command->>'amount_minor')::numeric),0) INTO refunded FROM public.subscription_operations WHERE kind='subscription_commerce_refunds' AND (command->>'settlement_id')::uuid=(s->>'id')::uuid AND command->>'status'='processed';
    paid:=(s->>'amount_minor')::numeric; amount:=greatest(0,least(paid-refunded,paid-(u->>'amount_minor')::numeric-refunded));
    IF amount<=0 OR amount IS DISTINCT FROM (p_evidence->>'amountMinor')::numeric THEN RAISE EXCEPTION 'Refund amount differs'; END IF;
  ELSE RAISE EXCEPTION 'Unsupported commerce reservation'; END IF;
  INSERT INTO public.subscription_operations(operation_id,kind,product_id,actor_id,command,receipt,source_table,source_id,committed_at)
  VALUES(op,'subscription_commerce_operations',(p_identity->>'productId')::uuid,(p_identity->>'actorId')::uuid,
    jsonb_build_object('operation_id',op,'identity',p_identity,'evidence',p_evidence,'receipt',NULL,'created_at',clock_timestamp()),
    'null'::jsonb,'subscription_commerce_operations',op::text,clock_timestamp());
END;
$$;


--
-- Name: revoke_token_family("uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."revoke_token_family"("p_family_id" "uuid") RETURNS integer
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'public'
    AS $$
DECLARE
  n integer;
BEGIN
  UPDATE sessions
     SET revoked = true
   WHERE family_id = p_family_id
     AND revoked = false;
  GET DIAGNOSTICS n = ROW_COUNT;
  RETURN n;
END;
$$;


--
-- Name: rls_auto_enable(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."rls_auto_enable"() RETURNS "event_trigger"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog'
    AS $$
DECLARE
  cmd record;
BEGIN
  FOR cmd IN
    SELECT *
    FROM pg_event_trigger_ddl_commands()
    WHERE command_tag IN ('CREATE TABLE', 'CREATE TABLE AS', 'SELECT INTO')
      AND object_type IN ('table','partitioned table')
  LOOP
     IF cmd.schema_name IS NOT NULL AND cmd.schema_name IN ('public') AND cmd.schema_name NOT IN ('pg_catalog','information_schema') AND cmd.schema_name NOT LIKE 'pg_toast%' AND cmd.schema_name NOT LIKE 'pg_temp%' THEN
      BEGIN
        EXECUTE format('alter table if exists %s enable row level security', cmd.object_identity);
        RAISE LOG 'rls_auto_enable: enabled RLS on %', cmd.object_identity;
      EXCEPTION
        WHEN OTHERS THEN
          RAISE LOG 'rls_auto_enable: failed to enable RLS on %', cmd.object_identity;
      END;
     ELSE
        RAISE LOG 'rls_auto_enable: skip % (either system schema or not in enforced list: %.)', cmd.object_identity, cmd.schema_name;
     END IF;
  END LOOP;
END;
$$;


--
-- Name: rotate_session("text", "text", "text", "text", bigint, bigint); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."rotate_session"("p_old_hash" "text", "p_new_hash" "text", "p_new_user_agent" "text", "p_new_ip" "text", "p_token_ttl_ms" bigint, "p_absolute_lifetime_ms" bigint) RETURNS TABLE("claimed" boolean, "reason" "text", "new_session_id" "uuid", "user_id" "uuid", "org_id" "uuid", "family_id" "uuid", "expires_at" timestamp with time zone)
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'public'
    AS $$
DECLARE
    v_old      sessions%ROWTYPE;
    v_new_id   uuid := gen_random_uuid();
    v_origin   timestamptz;
    v_cap      timestamptz;
    v_expires  timestamptz;
BEGIN
    -- Lock the candidate row to serialize concurrent claims.
    SELECT * INTO v_old FROM sessions
        WHERE refresh_token_hash = p_old_hash
        FOR UPDATE;

    IF NOT FOUND THEN
        RETURN QUERY SELECT false, 'not_found', NULL::uuid, NULL::uuid, NULL::uuid, NULL::uuid, NULL::timestamptz;
        RETURN;
    END IF;

    -- Family origin: prefer the propagated family_created_at, but tolerate NULL on
    -- not-yet-backfilled legacy rows by falling back to the session's own created_at.
    v_origin := COALESCE(v_old.family_created_at, v_old.created_at);

    -- Absolute-lifetime gate (Req 5.2): refuse if the family is too old.
    IF now() >= (v_origin + make_interval(secs => p_absolute_lifetime_ms / 1000.0)) THEN
        UPDATE sessions SET revoked = true WHERE id = v_old.id AND revoked = false;
        RETURN QUERY SELECT false, 'lifetime_exceeded', NULL::uuid, v_old.user_id, NULL::uuid, COALESCE(v_old.family_id, v_old.id), NULL::timestamptz;
        RETURN;
    END IF;

    -- Expiry gate.
    IF v_old.expires_at < now() THEN
        UPDATE sessions SET revoked = true WHERE id = v_old.id AND revoked = false;
        RETURN QUERY SELECT false, 'expired', NULL::uuid, v_old.user_id, NULL::uuid, COALESCE(v_old.family_id, v_old.id), NULL::timestamptz;
        RETURN;
    END IF;

    -- Single-winner conditional claim (Req 2.1, 2.2): only the caller that flips
    -- revoked false->true wins; the loser matches zero rows and gets 'revoked'.
    -- NOTE: We do NOT set replaced_by here yet to avoid foreign key constraint violation.
    UPDATE sessions
        SET revoked = true
        WHERE id = v_old.id AND revoked = false;

    IF NOT FOUND THEN
        -- Lost the race; caller resolves via grace window (Req 1.2) or theft (Req 3).
        RETURN QUERY SELECT false, 'revoked', NULL::uuid, v_old.user_id, NULL::uuid, COALESCE(v_old.family_id, v_old.id), NULL::timestamptz;
        RETURN;
    END IF;

    -- Rotated expiry = earlier of per-token TTL and the absolute-lifetime boundary (Req 5.3).
    v_cap := v_origin + make_interval(secs => p_absolute_lifetime_ms / 1000.0);
    v_expires := LEAST(now() + make_interval(secs => p_token_ttl_ms / 1000.0), v_cap);

    -- Insert the new session (Self-healing legacy sessions by adopting family_id if NULL)
    INSERT INTO sessions (
        id, user_id, org_id, refresh_token_hash, user_agent, ip_address,
        revoked, expires_at, rotated_from, last_used_at, family_id, family_created_at
    ) VALUES (
        v_new_id, v_old.user_id, v_old.org_id, p_new_hash, p_new_user_agent, p_new_ip,
        false, v_expires, v_old.id, now(), COALESCE(v_old.family_id, v_old.id), COALESCE(v_old.family_created_at, v_old.created_at)
    );

    -- Finally, update replaced_by on the old session now that v_new_id exists in the table.
    UPDATE sessions SET replaced_by = v_new_id WHERE id = v_old.id;

    RETURN QUERY SELECT true, 'ok', v_new_id, v_old.user_id, v_old.org_id, COALESCE(v_old.family_id, v_old.id), v_expires;
END;
$$;


--
-- Name: set_updated_at(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."set_updated_at"() RETURNS "trigger"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'public'
    AS $$
BEGIN
  new.updated_at = now();
  RETURN new;
END;
$$;


--
-- Name: settle_subscription_commerce_payment("jsonb", "jsonb", "jsonb", "jsonb", "jsonb", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."settle_subscription_commerce_payment"("p_identity" "jsonb", "p_settlement" "jsonb", "p_order" "jsonb", "p_payment" "jsonb", "p_lifecycle_identity" "jsonb" DEFAULT NULL::"jsonb", "p_lifecycle_decision" "jsonb" DEFAULT NULL::"jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE result jsonb; q jsonb; activation jsonb;
BEGIN
  SELECT command->'quote' INTO q FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(p_identity#>>'{request,quoteId}')::uuid;
  IF q->>'purpose' IN ('upgrade','renew') THEN
    IF jsonb_typeof(p_lifecycle_identity) IS DISTINCT FROM 'object' OR jsonb_typeof(p_lifecycle_decision) IS DISTINCT FROM 'object'
      OR p_lifecycle_identity->'operationId' IS DISTINCT FROM p_identity->'operationId'
      OR p_lifecycle_identity->'actorId' IS DISTINCT FROM p_identity->'actorId'
      OR p_lifecycle_identity->'subject' IS DISTINCT FROM p_identity->'subject'
      OR p_lifecycle_identity#>'{request,operation}' IS DISTINCT FROM q->'purpose'
      OR p_lifecycle_identity#>'{request,quoteId}' IS DISTINCT FROM q->'id'
      OR p_lifecycle_identity#>'{request,settlementId}' IS DISTINCT FROM p_settlement->'id' THEN
      RAISE EXCEPTION 'Atomic paid lifecycle decision required'; END IF;
  ELSIF p_lifecycle_identity IS NOT NULL OR p_lifecycle_decision IS NOT NULL THEN
    RAISE EXCEPTION 'Lifecycle decision is not applicable to this checkout';
  END IF;
  result:=public.record_subscription_commerce_payment(p_identity,p_settlement,p_order,p_payment);
  IF q->>'purpose' IN ('upgrade','renew') THEN
    activation:=public.commit_subscription_lifecycle(p_lifecycle_identity,p_lifecycle_decision);
    IF activation#>'{decision,next,revisionId}' IS DISTINCT FROM q->'revisionId' THEN RAISE EXCEPTION 'Paid activation revision differs'; END IF;
  END IF;
  RETURN result;
END;
$$;


--
-- Name: signup_member("text", "text", "text", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."signup_member"("p_email" "text", "p_password_hash" "text", "p_role" "text", "p_org_id" "uuid" DEFAULT NULL::"uuid") RETURNS "jsonb"
    LANGUAGE "plpgsql"
    AS $$
BEGIN
  RETURN public.signup_member(p_email, p_password_hash, p_role, p_org_id, '{}'::jsonb);
END;
$$;


--
-- Name: signup_member("text", "text", "text", "uuid", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."signup_member"("p_email" "text", "p_password_hash" "text", "p_role" "text", "p_org_id" "uuid", "p_user_metadata" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'public'
    AS $$
DECLARE
  v_user_id       uuid;
  v_membership_id uuid;
  v_role_id       uuid;
  v_org_id        uuid;
  v_platform_org  uuid := '00000000-0000-0000-0000-000000000001';
BEGIN
  -- Validate role exists
  SELECT id INTO v_role_id FROM roles WHERE name = p_role;
  IF v_role_id IS NULL THEN
    RAISE EXCEPTION 'Invalid role: %', p_role;
  END IF;

  -- Determine target org: use provided org_id, or fall back to platform org
  IF p_org_id IS NOT NULL THEN
    IF NOT EXISTS (SELECT 1 FROM organizations WHERE id = p_org_id) THEN
      RAISE EXCEPTION 'Organization not found';
    END IF;
    v_org_id := p_org_id;
  ELSE
    v_org_id := v_platform_org;
  END IF;

  -- Create user with user_metadata
  INSERT INTO users (email, password_hash, is_email_verified, user_metadata)
  VALUES (p_email, p_password_hash, false, p_user_metadata)
  RETURNING id INTO v_user_id;

  -- Always create membership and assign role
  INSERT INTO memberships (user_id, org_id, status)
  VALUES (v_user_id, v_org_id, 'active')
  RETURNING id INTO v_membership_id;

  INSERT INTO membership_roles (membership_id, role_id)
  VALUES (v_membership_id, v_role_id);

  RETURN jsonb_build_object(
    'user_id', v_user_id,
    'org_id', v_org_id,
    'membership_id', v_membership_id
  );
END;
$$;


--
-- Name: signup_user("text", "text", "text", "text", "text"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."signup_user"("p_email" "text", "p_password_hash" "text", "p_org_name" "text", "p_org_slug" "text", "p_role" "text") RETURNS "jsonb"
    LANGUAGE "plpgsql"
    AS $$
BEGIN
  RETURN public.signup_user(p_email, p_password_hash, p_org_name, p_org_slug, p_role, '{}'::jsonb);
END;
$$;


--
-- Name: signup_user("text", "text", "text", "text", "text", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."signup_user"("p_email" "text", "p_password_hash" "text", "p_org_name" "text", "p_org_slug" "text", "p_role" "text", "p_user_metadata" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'public'
    AS $$
declare
  v_user_id       uuid;
  v_org_id        uuid;
  v_membership_id uuid;
  v_owner_role_id uuid;
  v_role_id       uuid;
  v_slug          text := p_org_slug;
  v_actual_org_name text;
begin
  -- Create user with user_metadata
  insert into users (email, password_hash, is_email_verified, user_metadata)
  values (p_email, p_password_hash, false, p_user_metadata)
  returning id into v_user_id;

  -- If org_name is NULL, use a temporary name based on email
  -- This will be updated later during onboarding
  v_actual_org_name := COALESCE(p_org_name, 'Organization for ' || p_email);

  -- Create org (handle slug collision)
  begin
    insert into organizations (name, slug, created_by)
    values (v_actual_org_name, v_slug, v_user_id)
    returning id into v_org_id;
  exception when unique_violation then
    v_slug := v_slug || '-' || substr(gen_random_uuid()::text, 1, 6);
    insert into organizations (name, slug, created_by)
    values (v_actual_org_name, v_slug, v_user_id)
    returning id into v_org_id;
  end;

  -- Create membership
  insert into memberships (user_id, org_id, status)
  values (v_user_id, v_org_id, 'active')
  returning id into v_membership_id;

  -- Assign 'owner' role via join table
  select id into v_owner_role_id from roles where name = 'owner';
  insert into membership_roles (membership_id, role_id)
  values (v_membership_id, v_owner_role_id);

  -- If the specified role is not 'owner', assign it too.
  if p_role != 'owner' then
    select id into v_role_id from roles where name = p_role;
    if v_role_id is not null then
      insert into membership_roles (membership_id, role_id)
      values (v_membership_id, v_role_id);
    end if;
  end if;

  return jsonb_build_object(
    'user_id', v_user_id,
    'org_id', v_org_id,
    'slug', v_slug
  );
end;
$$;


--
-- Name: FUNCTION "signup_user"("p_email" "text", "p_password_hash" "text", "p_org_name" "text", "p_org_slug" "text", "p_role" "text", "p_user_metadata" "jsonb"); Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON FUNCTION "public"."signup_user"("p_email" "text", "p_password_hash" "text", "p_org_name" "text", "p_org_slug" "text", "p_role" "text", "p_user_metadata" "jsonb") IS 'Creates user + org + membership. p_org_name can be NULL for deferred org setup (e.g., post-verification onboarding).';


--
-- Name: signup_with_subscription_entry("text", "jsonb", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."signup_with_subscription_entry"("p_kind" "text", "p_signup" "jsonb", "p_policy" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE result jsonb; binding jsonb; product uuid; recipient jsonb; role_name text:=p_signup->>'p_role';
BEGIN
  IF p_kind NOT IN ('organization','member') OR p_policy->'schemaVersion' IS DISTINCT FROM '1'::jsonb
    OR jsonb_typeof(p_signup) IS DISTINCT FROM 'object' THEN RAISE EXCEPTION 'Validated signup policy required'; END IF;
  binding:=CASE WHEN p_kind='organization' THEN p_policy->'signupRoles'->role_name ELSE p_policy->'memberRoles'->role_name END;
  IF jsonb_typeof(binding) IS DISTINCT FROM 'object' OR jsonb_typeof(binding->'audience') IS DISTINCT FROM 'string'
    OR length(btrim(binding->>'audience'))=0 OR NOT binding ? 'organizationType' THEN RAISE EXCEPTION 'Configured signup role required'; END IF;
  SELECT id INTO STRICT product FROM public.products WHERE code=p_policy->>'productCode';
  IF p_kind='organization' THEN
    IF jsonb_typeof(binding->'organizationType') IS DISTINCT FROM 'string' THEN RAISE EXCEPTION 'Explicit organization type required'; END IF;
    result:=public.signup_user(p_signup->>'p_email',p_signup->>'p_password_hash',p_signup->>'p_org_name',p_signup->>'p_org_slug',role_name,p_signup->'p_user_metadata');
    recipient:=jsonb_build_object('kind','organization','id',result->'org_id');
    UPDATE public.organizations SET metadata=coalesce(metadata,'{}'::jsonb)||jsonb_build_object('organization_type',binding->'organizationType')
      WHERE id=(result->>'org_id')::uuid AND created_by=(result->>'user_id')::uuid;
    IF NOT FOUND THEN RAISE EXCEPTION 'Signup organization owner differs'; END IF;
  ELSE
    IF binding->'organizationType' IS DISTINCT FROM 'null'::jsonb THEN RAISE EXCEPTION 'Personal signup cannot set organization type'; END IF;
    result:=public.signup_member(p_signup->>'p_email',p_signup->>'p_password_hash',role_name,(p_signup->>'p_org_id')::uuid,p_signup->'p_user_metadata');
    recipient:=jsonb_build_object('kind','user','id',result->'user_id');
  END IF;
  INSERT INTO public.subscription_free_entry_intents(user_id,product_id,subject,audience,organization_type)
    VALUES((result->>'user_id')::uuid,product,recipient,binding->>'audience',binding->>'organizationType');
  RETURN result;
END;
$$;


--
-- Name: stage_subscription_plan_draft("jsonb", "uuid", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."stage_subscription_plan_draft"("p_draft" "jsonb", "p_staged_by" "uuid", "p_included_credits" "jsonb" DEFAULT NULL::"jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
DECLARE
  v_id uuid;
  v_plan_id uuid;
  v_product_id uuid;
  v_revision bigint;
  v_plan public.plans%ROWTYPE;
  v_stored public.subscription_plan_drafts%ROWTYPE;
  v_next bigint;
BEGIN
  -- Commercial/feature registry validation belongs to the trusted worker module.
  -- This service-only RPC additionally enforces storage shape and canonical identity.
  IF p_draft IS NULL OR jsonb_typeof(p_draft) IS DISTINCT FROM 'object'
    OR p_staged_by IS NULL THEN
    RAISE EXCEPTION 'Invalid subscription plan draft';
  END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(p_draft)) <> 9
    OR NOT p_draft ?& ARRAY['schemaVersion','id','plan','revisionNumber','name','audiences','purchaseMode','prices','features']
    OR (p_draft->'schemaVersion' IN ('1'::jsonb, '2'::jsonb)) IS DISTINCT FROM true
    OR jsonb_typeof(p_draft->'plan') IS DISTINCT FROM 'object' THEN
    RAISE EXCEPTION 'Invalid subscription plan draft';
  END IF;
  IF (SELECT count(*) FROM jsonb_object_keys(p_draft->'plan')) <> 3
    OR NOT (p_draft->'plan') ?& ARRAY['id','code','productId']
    OR (p_draft#>>'{plan,code}' ~ '^pln_[0-9a-f]{32}$') IS DISTINCT FROM true
    OR jsonb_typeof(p_draft->'revisionNumber') IS DISTINCT FROM 'number'
    OR (p_draft->>'revisionNumber' ~ '^[1-9][0-9]{0,15}$') IS DISTINCT FROM true
    OR jsonb_typeof(p_draft->'name') IS DISTINCT FROM 'string'
    OR length(btrim(p_draft->>'name')) = 0
    OR (p_draft->>'purchaseMode' IN ('self_service','contact_sales','free')) IS DISTINCT FROM true
    OR jsonb_typeof(p_draft->'audiences') IS DISTINCT FROM 'array'
    OR jsonb_typeof(p_draft->'prices') IS DISTINCT FROM 'array'
    OR jsonb_typeof(p_draft->'features') IS DISTINCT FROM 'array'
    OR (p_draft->>'purchaseMode'='free' AND p_draft->'prices'<>'[]'::jsonb) THEN
    RAISE EXCEPTION 'Invalid subscription plan draft';
  END IF;
  BEGIN
    v_id := (p_draft->>'id')::uuid;
    v_plan_id := (p_draft#>>'{plan,id}')::uuid;
    v_product_id := (p_draft#>>'{plan,productId}')::uuid;
    v_revision := (p_draft->>'revisionNumber')::bigint;
  EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
    RAISE EXCEPTION 'Invalid subscription plan draft identity';
  END;
  IF v_id IS NULL OR v_plan_id IS NULL OR v_product_id IS NULL
    OR v_revision NOT BETWEEN 1 AND 9007199254740991 THEN
    RAISE EXCEPTION 'Invalid subscription plan draft identity';
  END IF;

  -- Schema 1 is explicitly unbundled; schema 2 must bind both snapshots in this row.
  IF p_draft->'schemaVersion' = '1'::jsonb THEN
    IF p_included_credits IS NOT NULL THEN RAISE EXCEPTION 'Schema 1 cannot carry bundled credits'; END IF;
  ELSE
    IF p_included_credits IS NULL OR jsonb_typeof(p_included_credits) IS DISTINCT FROM 'object' THEN
      RAISE EXCEPTION 'Schema 2 requires included credit terms';
    END IF;
    IF (SELECT count(*) FROM jsonb_object_keys(p_included_credits)) <> 5
      OR NOT p_included_credits ?& ARRAY['schemaVersion','id','revisionId','funding','rules']
      OR p_included_credits->'schemaVersion' IS DISTINCT FROM '1'::jsonb
      OR p_included_credits->>'funding' IS DISTINCT FROM 'included'
      OR p_included_credits->>'revisionId' IS DISTINCT FROM v_id::text
      OR jsonb_typeof(p_included_credits->'rules') IS DISTINCT FROM 'array' THEN
      RAISE EXCEPTION 'Invalid included credit binding';
    END IF;
    BEGIN
      IF (p_included_credits->>'id')::uuid IS NULL THEN RAISE EXCEPTION 'Invalid included credit identity'; END IF;
    EXCEPTION WHEN invalid_text_representation THEN
      RAISE EXCEPTION 'Invalid included credit identity';
    END;
  END IF;

  -- Serialize writers for one canonical plan; concurrent different plans remain independent.
  SELECT * INTO v_plan FROM public.plans WHERE id = v_plan_id FOR UPDATE;
  IF NOT FOUND OR v_plan.plan_code IS DISTINCT FROM p_draft#>>'{plan,code}'
    OR v_plan.product_id IS DISTINCT FROM v_product_id THEN
    RAISE EXCEPTION 'Subscription plan identity does not match the canonical catalog';
  END IF;

  SELECT * INTO v_stored FROM public.subscription_plan_drafts WHERE id = v_id;
  IF FOUND THEN
    IF v_stored.snapshot IS DISTINCT FROM p_draft OR v_stored.staged_by IS DISTINCT FROM p_staged_by
      OR v_stored.included_credits IS DISTINCT FROM p_included_credits THEN
      RAISE EXCEPTION 'Subscription plan draft replay conflicts with stored evidence';
    END IF;
  ELSE
    SELECT coalesce(max(revision_number), 0) + 1 INTO v_next
      FROM public.subscription_plan_drafts WHERE plan_id = v_plan_id;
    IF v_revision <> v_next THEN
      RAISE EXCEPTION 'Subscription plan draft must use the next revision number';
    END IF;
    INSERT INTO public.subscription_plan_drafts (id, plan_id, revision_number, snapshot, included_credits, staged_by)
      VALUES (v_id, v_plan_id, v_revision, p_draft, p_included_credits, p_staged_by)
      RETURNING * INTO v_stored;
  END IF;
  IF v_stored.included_credits IS NOT NULL THEN
    RETURN jsonb_build_object('draft', v_stored.snapshot, 'includedCredits', v_stored.included_credits,
      'stagedBy', v_stored.staged_by, 'stagedAt', v_stored.staged_at);
  END IF;
  RETURN jsonb_build_object('draft', v_stored.snapshot, 'stagedBy', v_stored.staged_by, 'stagedAt', v_stored.staged_at);
END;
$_$;


--
-- Name: subscription_commerce_has_timely_capture("jsonb", "text", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."subscription_commerce_has_timely_capture"("p_quote" "jsonb", "p_payment_id" "text", "p_settlement_id" "uuid") RETURNS boolean
    LANGUAGE "sql" STABLE
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
  SELECT EXISTS(
    SELECT 1 FROM public.subscription_operations c
    JOIN public.subscription_operations q ON q.kind='subscription_commerce_quotes' AND (q.command->>'id')::uuid=(c.command->>'quote_id')::uuid AND q.command->>'provider_order_id'=c.command->>'provider_order_id'
    WHERE c.kind='subscription_commerce_captures' AND (q.command->>'id')::uuid=(p_quote->>'id')::uuid AND (p_payment_id IS NULL OR c.command->>'provider_payment_id'=p_payment_id)
      AND NOT EXISTS(SELECT 1 FROM unnest(ARRAY['id','subscriptionId','productId','subject','planId','revisionId','stateVersion','amountMinor','currency','periodStartsAt','periodEndsAt','validUntil']) k
        WHERE q.command->'quote'->k IS DISTINCT FROM p_quote->k)
      AND q.command->'quote'->>'purpose'=CASE WHEN p_quote ? 'operation' THEN p_quote->>'operation' ELSE p_quote->>'purpose' END
      AND (c.command->>'amount_minor')::bigint=(q.command->'quote'->>'amountMinor')::bigint AND c.command->>'currency'=q.command->'quote'->>'currency'
      AND (c.command->>'captured_at_ms')::bigint>=(q.command->'quote'->>'createdAt')::bigint AND (c.command->>'captured_at_ms')::bigint+999<(q.command->'quote'->>'validUntil')::bigint
      AND (c.command->>'payment_created_at_ms')::bigint<=(c.command->>'captured_at_ms')::bigint
      AND (p_settlement_id IS NULL OR EXISTS(
        SELECT 1 FROM public.subscription_operations s WHERE s.kind='subscription_commerce_settlements' AND (s.command->>'id')::uuid=p_settlement_id
          AND (s.command->>'quote_id')::uuid=(q.command->>'id')::uuid AND s.command->>'provider_payment_id'=c.command->>'provider_payment_id' AND (s.command->>'amount_minor')::bigint=(c.command->>'amount_minor')::bigint AND s.command->>'currency'=c.command->>'currency'
          AND (s.command->>'subscription_id')::uuid=(q.command->'quote'->>'subscriptionId')::uuid AND (s.command->>'product_id')::uuid=(q.command->'quote'->>'productId')::uuid
          AND s.command->'subject'=q.command->'quote'->'subject' AND s.command->>'purpose'=q.command->'quote'->>'purpose'
          AND extract(epoch FROM (s.command->>'settled_at')::timestamptz)*1000=(c.command->>'captured_at_ms')::bigint
      ))
  );
$$;


--
-- Name: subscription_lifecycle_state_from_columns("jsonb", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."subscription_lifecycle_state_from_columns"("p_row" "jsonb", "p_policy" "jsonb") RETURNS "jsonb"
    LANGUAGE "sql" STABLE
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
  SELECT CASE WHEN p_row->>'lifecycle_version' IS NULL THEN NULL::jsonb ELSE
    jsonb_build_object(
      'id', p_row->>'id',
      'subject', CASE WHEN (p_row->>'is_organization_subscription')::boolean IS TRUE
        THEN jsonb_build_object('kind','organization','id',p_row->>'organization_id')
        ELSE jsonb_build_object('kind','user','id',p_row->>'user_id') END,
      'planId', p_row->>'plan_id', 'revisionId', p_row->>'plan_revision_id', 'productId', p_row->>'product_id',
      'version', (p_row->>'lifecycle_version')::integer,
      'status', p_row->>'status',
      'periodStartsAt', floor(extract(epoch FROM (p_row->>'subscription_start_date')::timestamptz)*1000)::bigint,
      'periodEndsAt', CASE WHEN p_row->>'subscription_end_date' IS NULL THEN NULL ELSE floor(extract(epoch FROM (p_row->>'subscription_end_date')::timestamptz)*1000)::bigint END,
      'trialEndsAt', CASE WHEN p_row->>'trial_ends_at' IS NULL THEN NULL ELSE floor(extract(epoch FROM (p_row->>'trial_ends_at')::timestamptz)*1000)::bigint END,
      'renewalEnabled', (p_row->>'auto_renew')::boolean,
      'cancelledAt', CASE WHEN p_row->>'cancelled_at' IS NULL THEN NULL ELSE floor(extract(epoch FROM (p_row->>'cancelled_at')::timestamptz)*1000)::bigint END,
      'paymentFailedAt', CASE WHEN p_row->>'payment_failed_at' IS NULL THEN NULL ELSE floor(extract(epoch FROM (p_row->>'payment_failed_at')::timestamptz)*1000)::bigint END,
      'scheduledChange', coalesce(p_row->'scheduled_change','null'::jsonb))
    || CASE WHEN p_policy IS NOT NULL AND p_policy ? 'readOnlyDurationMs'
        THEN jsonb_build_object('downgradedAt', CASE WHEN p_row->>'downgraded_at' IS NULL THEN NULL ELSE floor(extract(epoch FROM (p_row->>'downgraded_at')::timestamptz)*1000)::bigint END)
        ELSE '{}'::jsonb END
    || CASE WHEN p_row->>'validity' IS NOT NULL THEN jsonb_build_object('validity', p_row->>'validity') ELSE '{}'::jsonb END
  END;
$$;


--
-- Name: subscription_revision_change_approved("jsonb", "uuid", "uuid", "uuid", "uuid", "text"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."subscription_revision_change_approved"("p_changes" "jsonb", "p_from_plan_id" "uuid", "p_from" "uuid", "p_to_plan_id" "uuid", "p_to" "uuid", "p_operation" "text") RETURNS boolean
    LANGUAGE "sql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
  SELECT p_from IS NOT NULL AND p_to IS NOT NULL AND p_from_plan_id IS NOT NULL AND p_to_plan_id IS NOT NULL
    AND jsonb_typeof(p_changes) = 'array'
    AND NOT p_to = ANY(public.subscription_revision_lineage(p_from_plan_id, p_from))
    AND EXISTS (
      SELECT 1 FROM jsonb_array_elements(p_changes) change
        WHERE change->>'operation' = p_operation
          AND change->>'fromRevisionId' = ANY(public.subscription_revision_lineage(p_from_plan_id, p_from)::text[])
          AND change->>'toRevisionId' = ANY(public.subscription_revision_lineage(p_to_plan_id, p_to)::text[]));
$$;


--
-- Name: subscription_revision_lineage("uuid", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."subscription_revision_lineage"("p_plan_id" "uuid", "p_revision_id" "uuid") RETURNS "uuid"[]
    LANGUAGE "sql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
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
$$;


--
-- Name: sweep_stuck_commerce_reservations(timestamp with time zone); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."sweep_stuck_commerce_reservations"("p_before" timestamp with time zone) RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE
  v_quote_count integer := 0;
  v_order_count integer := 0;
  v_settle_count integer := 0;
  v_rows integer;
BEGIN
  PERFORM set_config('lock_timeout', '2s', true);

  -- Quote reservations with no issued quote row: the mutation never completed.
  DELETE FROM public.subscription_operations o
   WHERE o.kind = 'subscription_commerce_operations'
     AND (o.receipt IS NULL OR o.receipt = 'null'::jsonb)
     AND (o.command#>>'{identity,request,kind}') = 'quote'
     AND o.committed_at < p_before
     AND NOT EXISTS (SELECT 1 FROM public.subscription_operations q
                      WHERE q.kind = 'subscription_commerce_quotes'
                        AND (q.command->>'id')::uuid = o.operation_id);
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_quote_count := v_rows;

  -- Order reservations past quote expiry with no issued provider order and no
  -- capture: release the quote's order slot so a fresh checkout can proceed.
  UPDATE public.subscription_operations q
     SET command = jsonb_set(q.command, '{order_operation_id}', 'null'::jsonb),
         committed_at = clock_timestamp()
   WHERE q.kind = 'subscription_commerce_quotes'
     AND (q.command->>'provider_order_id') IS NULL
     AND (q.command->>'order_operation_id') IS NOT NULL
     AND (q.command#>'{quote,validUntil}')::numeric < extract(epoch FROM clock_timestamp()) * 1000
     AND EXISTS (SELECT 1 FROM public.subscription_operations o
                  WHERE o.kind = 'subscription_commerce_operations'
                    AND o.operation_id = (q.command->>'order_operation_id')::uuid
                    AND (o.receipt IS NULL OR o.receipt = 'null'::jsonb)
                    AND (o.command#>>'{identity,request,kind}') = 'order'
                    AND o.committed_at < p_before)
     AND NOT EXISTS (SELECT 1 FROM public.subscription_operations c
                      WHERE c.kind = 'subscription_commerce_captures'
                        AND (c.command->>'quote_id')::uuid = (q.command->>'id')::uuid);
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_order_count := v_rows;

  DELETE FROM public.subscription_operations o
   WHERE o.kind = 'subscription_commerce_operations'
     AND (o.receipt IS NULL OR o.receipt = 'null'::jsonb)
     AND (o.command#>>'{identity,request,kind}') = 'order'
     AND o.committed_at < p_before
     AND NOT EXISTS (SELECT 1 FROM public.subscription_operations q
                      WHERE q.kind = 'subscription_commerce_quotes'
                        AND (q.command->>'order_operation_id')::uuid = o.operation_id)
     AND NOT EXISTS (SELECT 1 FROM public.subscription_operations c
                      WHERE c.kind = 'subscription_commerce_captures'
                        AND (c.command->>'quote_id')::uuid = (o.command#>>'{evidence,quoteId}')::uuid);
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_order_count := v_order_count + v_rows;

  -- Settle reservations with no settlement and no capture evidence: payment
  -- never reached capture recording, so the reservation holds nothing.
  DELETE FROM public.subscription_operations o
   WHERE o.kind = 'subscription_commerce_operations'
     AND (o.receipt IS NULL OR o.receipt = 'null'::jsonb)
     AND (o.command#>>'{identity,request,kind}') = 'settle'
     AND o.committed_at < p_before
     AND NOT EXISTS (SELECT 1 FROM public.subscription_operations s
                      WHERE s.kind = 'subscription_commerce_settlements'
                        AND (s.command->>'id')::uuid = o.operation_id)
     AND NOT EXISTS (SELECT 1 FROM public.subscription_operations c
                      WHERE c.kind = 'subscription_commerce_captures'
                        AND (c.command->>'quote_id')::uuid = (o.command#>>'{evidence,quoteId}')::uuid);
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_settle_count := v_rows;

  RETURN jsonb_build_object('quote', v_quote_count, 'order', v_order_count, 'settle', v_settle_count);
END;
$$;


--
-- Name: validate_subscription_status_transition(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."validate_subscription_status_transition"() RETURNS "trigger"
    LANGUAGE "plpgsql"
    AS $$
DECLARE
  valid_transitions jsonb := '{
    "pending":      ["active", "cancelled"],
    "active":       ["paused", "cancelled", "expired", "grace_period"],
    "paused":       ["active", "cancelled", "expired"],
    "grace_period": ["active", "expired", "cancelled"],
    "cancelled":    ["active"],
    "expired":      ["active"]
  }'::jsonb;
  allowed jsonb;
BEGIN
  -- Skip validation on INSERT
  IF TG_OP = 'INSERT' THEN
    RETURN NEW;
  END IF;

  -- Skip if status hasn't changed
  IF OLD.status = NEW.status THEN
    RETURN NEW;
  END IF;

  allowed := valid_transitions -> OLD.status;
  IF allowed IS NULL OR NOT allowed ? NEW.status THEN
    RAISE EXCEPTION 'Invalid status transition from % to %', OLD.status, NEW.status;
  END IF;

  RETURN NEW;
END;
$$;


--
-- Name: verify_email_with_subscription_entry("text"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."verify_email_with_subscription_entry"("p_token_hash" "text") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
DECLARE verification public.email_verifications%ROWTYPE; intent record; ids jsonb:='[]'::jsonb; sub uuid;
BEGIN
  IF p_token_hash IS NULL OR p_token_hash !~ '^[a-f0-9]{64}$' THEN RAISE EXCEPTION 'Hashed verification token required'; END IF;
  SELECT * INTO verification FROM public.email_verifications WHERE token_hash=p_token_hash FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('error','Invalid verification token','status',404); END IF;
  IF verification.used THEN RETURN jsonb_build_object('error','Token already used','status',410); END IF;
  IF verification.expires_at<=clock_timestamp() THEN RETURN jsonb_build_object('error','Token expired','status',410); END IF;
  -- Serialize two distinct verification links for the same account too.
  PERFORM 1 FROM public.users WHERE id=verification.user_id AND is_blocked=false FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Live verification account required'; END IF;
  UPDATE public.users SET is_email_verified=true WHERE id=verification.user_id;
  FOR intent IN SELECT id FROM public.subscription_free_entry_intents WHERE user_id=verification.user_id ORDER BY id LOOP
    sub:=public.activate_published_free_subscription(intent.id); ids:=ids||jsonb_build_array(sub);
  END LOOP;
  UPDATE public.email_verifications SET used=true WHERE id=verification.id;
  RETURN jsonb_build_object('verified',true,'userId',verification.user_id,'subscriptionIds',ids);
END;
$_$;


--
-- Name: verify_oauth_with_subscription_entry("uuid", "text", "text"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."verify_oauth_with_subscription_entry"("p_user_id" "uuid", "p_provider_subject" "text", "p_email" "text") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE intent record; ids jsonb:='[]'::jsonb; sub uuid;
BEGIN
  IF p_user_id IS NULL OR p_provider_subject IS NULL OR length(btrim(p_provider_subject)) NOT BETWEEN 1 AND 255
    OR p_provider_subject<>btrim(p_provider_subject) OR p_email IS NULL OR length(btrim(p_email))=0 THEN
    RAISE EXCEPTION 'Verified provider identity required';
  END IF;
  PERFORM 1 FROM public.users u WHERE u.id=p_user_id AND u.email=lower(btrim(p_email)) AND u.is_blocked=false
    AND coalesce(u.user_metadata->>'activation_pending','false')<>'true'
    AND coalesce(u.user_metadata->>'must_change_password','false')<>'true'
    AND EXISTS(SELECT 1 FROM public.oauth_accounts a WHERE a.user_id=u.id AND a.provider='google' AND a.provider_user_id=p_provider_subject)
    FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Live linked provider identity required'; END IF;
  UPDATE public.users SET is_email_verified=true WHERE id=p_user_id;
  FOR intent IN SELECT id FROM public.subscription_free_entry_intents WHERE user_id=p_user_id ORDER BY id LOOP
    sub:=public.activate_published_free_subscription(intent.id);
    ids:=ids||jsonb_build_array(sub);
  END LOOP;
  RETURN jsonb_build_object('verified',true,'userId',p_user_id,'subscriptionIds',ids);
END;
$$;


--
-- Name: void_issued_unpaid_subscription_commerce_order("jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."void_issued_unpaid_subscription_commerce_order"("p_identity" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE o jsonb; q jsonb; result jsonb;
BEGIN
  SELECT command INTO o FROM public.subscription_operations
   WHERE kind = 'subscription_commerce_operations' AND operation_id = (p_identity->>'operationId')::uuid
   FOR UPDATE;
  IF NOT FOUND OR o->'identity' IS DISTINCT FROM p_identity OR p_identity#>>'{request,kind}' <> 'order' THEN
    RAISE EXCEPTION 'Exact reserved order required';
  END IF;
  IF o->'receipt'->>'kind' <> 'order' THEN
    RAISE EXCEPTION 'Issued order reservation required';
  END IF;
  SELECT command INTO q FROM public.subscription_operations
   WHERE kind = 'subscription_commerce_quotes' AND (command->>'id')::uuid = (o->'evidence'->>'quoteId')::uuid
   FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Issued quote required'; END IF;
  PERFORM public.assert_subscription_commerce_scope(p_identity, q->'quote');
  IF (q->>'order_operation_id')::uuid <> (o->>'operation_id')::uuid
     OR q->>'provider_order_id' IS NULL
     OR (o->'receipt'->'order'->>'id') IS DISTINCT FROM q->>'provider_order_id'
     OR EXISTS (SELECT 1 FROM public.subscription_operations
                 WHERE kind = 'subscription_commerce_settlements'
                   AND (command->>'quote_id')::uuid = (q->>'id')::uuid)
     OR EXISTS (SELECT 1 FROM public.subscription_operations
                 WHERE kind = 'subscription_commerce_captures'
                   AND (command->>'quote_id')::uuid = (q->>'id')::uuid) THEN
    RAISE EXCEPTION 'Voidable issued order differs';
  END IF;
  result := jsonb_build_object('kind', 'voided_unpaid',
    'operationId', (o->>'operation_id')::uuid,
    'quoteId', q->>'id',
    'voidedAt', (extract(epoch FROM clock_timestamp()) * 1000)::bigint);
  UPDATE public.subscription_operations
     SET receipt = result,
         command = jsonb_set(command, '{receipt}', result),
         committed_at = clock_timestamp()
   WHERE kind = 'subscription_commerce_operations' AND operation_id = (o->>'operation_id')::uuid;
  UPDATE public.subscription_operations
     SET command = jsonb_set(jsonb_set(command, '{provider_order_id}', 'null'::jsonb), '{order_operation_id}', 'null'::jsonb),
         committed_at = clock_timestamp()
   WHERE kind = 'subscription_commerce_quotes' AND (command->>'id')::uuid = (q->>'id')::uuid;
  RETURN result;
END;
$$;


--
-- Name: void_unissued_subscription_commerce_order("jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."void_unissued_subscription_commerce_order"("p_identity" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE o jsonb; q jsonb; result jsonb;
BEGIN
  SELECT command INTO o FROM public.subscription_operations WHERE kind='subscription_commerce_operations' AND operation_id=(p_identity->>'operationId')::uuid FOR UPDATE;
  IF NOT FOUND OR o->'identity' IS DISTINCT FROM p_identity OR p_identity#>>'{request,kind}'<>'order' THEN RAISE EXCEPTION 'Exact reserved order required'; END IF;
  IF o->'receipt' IS NOT NULL AND o->'receipt' <> 'null'::jsonb THEN
    IF o->'receipt'->>'kind'='not_issued' THEN RETURN o->'receipt'; END IF;
    RAISE EXCEPTION 'Order already issued';
  END IF;
  SELECT command INTO q FROM public.subscription_operations WHERE kind='subscription_commerce_quotes' AND (command->>'id')::uuid=(o->'evidence'->>'quoteId')::uuid FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Issued quote required'; END IF;
  -- Scope is the exact identity validated when the order was reserved, bound to this quote.
  -- assert_subscription_commerce_scope is not used: it rejects the expired quotes this RPC requires.
  IF (q->>'order_operation_id')::uuid IS DISTINCT FROM (o->>'operation_id')::uuid OR q->>'provider_order_id' IS NOT NULL THEN RAISE EXCEPTION 'Order already issued'; END IF;
  IF (q->'quote'->>'validUntil')::numeric>extract(epoch FROM clock_timestamp())*1000 THEN RAISE EXCEPTION 'Quote is still valid; order may be in progress'; END IF;
  result:=jsonb_build_object('kind','not_issued','operationId',(o->>'operation_id')::uuid,'quoteId',q->>'id',
    'voidedAt',floor(extract(epoch FROM clock_timestamp())*1000)::bigint);
  UPDATE public.subscription_operations SET receipt=result, command=jsonb_set(command,'{receipt}',result), committed_at=clock_timestamp() WHERE kind='subscription_commerce_operations' AND operation_id=(o->>'operation_id')::uuid;
  RETURN result;
END;
$$;


--
-- Name: zoho_acknowledge_candidate_administration("uuid", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_acknowledge_candidate_administration"("p_actor" "uuid", "p_request" "uuid") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE operation public.zoho_candidate_administration_operations; fence public.zoho_candidate_administration_fences;
BEGIN
 IF NOT public.zoho_is_active_import_approver(p_actor) THEN RAISE EXCEPTION 'Administration authority unavailable' USING ERRCODE='22023'; END IF;
 PERFORM 1 FROM public.users a JOIN public.memberships m ON m.user_id=a.id JOIN public.membership_roles mr ON mr.membership_id=m.id JOIN public.roles r ON r.id=mr.role_id
 WHERE a.id=p_actor AND a.is_blocked IS FALSE AND m.status='active' AND m.org_id='00000000-0000-0000-0000-000000000001' AND r.name='super_admin' FOR SHARE OF a,m,mr,r;
 IF NOT FOUND THEN RAISE EXCEPTION 'Administration authority unavailable' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('zoho-administration:'||p_request::text,0));
 SELECT * INTO operation FROM public.zoho_candidate_administration_operations WHERE request_id=p_request;
 IF NOT FOUND THEN RETURN NULL; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('zoho-source:'||(operation.context->>'sourceOrgId')||':'||(operation.context->>'externalId'),0));
 SELECT * INTO STRICT fence FROM public.zoho_candidate_administration_fences WHERE source_org_id=operation.context->>'sourceOrgId' AND external_id=operation.context->>'externalId' FOR UPDATE;
 IF fence.latest_request_id IS DISTINCT FROM p_request OR fence.administration_version<>operation.administration_version THEN RAISE EXCEPTION 'Administration is no longer current' USING ERRCODE='40001'; END IF;
 UPDATE public.zoho_candidate_administration_operations SET application_acknowledged_at=coalesce(application_acknowledged_at,clock_timestamp()),application_acknowledged_by=coalesce(application_acknowledged_by,p_actor) WHERE request_id=p_request;
 UPDATE public.zoho_candidate_administration_fences SET pending_request_id=NULL,updated_at=clock_timestamp() WHERE source_org_id=fence.source_org_id AND external_id=fence.external_id AND pending_request_id=p_request;
 RETURN jsonb_build_object('version',1,'requestId',p_request,'administrationVersion',operation.administration_version,'acknowledged',true,'emailPolicy','forbidden');
END $$;


--
-- Name: zoho_activate_candidate_oauth("uuid", "text", "text"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_activate_candidate_oauth"("p_user" "uuid", "p_provider_subject" "text", "p_email" "text") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE u public.users;
BEGIN
  IF p_user IS NULL OR p_provider_subject IS NULL OR length(p_provider_subject) NOT BETWEEN 1 AND 255
    OR p_email IS NULL OR p_email<>lower(trim(p_email)) THEN
    RAISE EXCEPTION 'Candidate activation unavailable' USING ERRCODE='22023';
  END IF;
  SELECT * INTO u FROM public.users WHERE id=p_user FOR UPDATE;
  IF NOT FOUND OR u.is_blocked IS DISTINCT FROM false OR u.email IS DISTINCT FROM p_email
    OR NOT EXISTS(SELECT 1 FROM public.zoho_candidate_links WHERE user_id=p_user) THEN
    RAISE EXCEPTION 'Candidate activation unavailable' USING ERRCODE='22023';
  END IF;
  PERFORM 1 FROM public.oauth_accounts WHERE user_id=p_user AND provider='google' AND provider_user_id=p_provider_subject FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Candidate activation unavailable' USING ERRCODE='22023'; END IF;
  PERFORM public.zoho_assert_private_identity_boundary();
  UPDATE public.users SET is_email_verified=true,user_metadata=coalesce(user_metadata,'{}'::jsonb)-'activation_pending',
    updated_at=clock_timestamp() WHERE id=p_user RETURNING * INTO u;
  UPDATE public.zoho_candidate_receipts SET activation_state='existing_sign_in_preserved' WHERE user_id=p_user;
  UPDATE public.zoho_candidate_outbox SET payload=jsonb_set(payload,'{activationState}','"existing_sign_in_preserved"'::jsonb)
    WHERE user_id=p_user;
  RETURN jsonb_build_object('activated',true,'userMetadata',u.user_metadata);
END;
$$;


--
-- Name: zoho_assert_private_identity_boundary(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_assert_private_identity_boundary"() RETURNS "void"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
 PERFORM public.zoho_assert_private_identity_boundary_before_recovery();
 IF EXISTS(WITH RECURSIVE protected(oid) AS(
  SELECT 'public.zoho_candidate_administration_fences'::regclass::oid
  UNION SELECT r.ev_class FROM protected p JOIN pg_depend d ON d.refobjid=p.oid AND d.refclassid='pg_class'::regclass
   AND d.classid='pg_rewrite'::regclass JOIN pg_rewrite r ON r.oid=d.objid WHERE r.ev_class<>p.oid)
  SELECT 1 FROM protected p CROSS JOIN(VALUES('anon'),('authenticated')) browser(role)
  WHERE has_table_privilege(browser.role,p.oid,'SELECT,INSERT,UPDATE,DELETE') OR has_any_column_privilege(browser.role,p.oid,'SELECT,INSERT,UPDATE')) THEN
  RAISE EXCEPTION 'Administration recovery requires private source fences' USING ERRCODE='42501'; END IF;
END $$;


--
-- Name: zoho_assert_private_identity_boundary_before_administration(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_assert_private_identity_boundary_before_administration"() RETURNS "void"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
  IF EXISTS (
    WITH RECURSIVE protected(oid) AS (
      SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='public' AND c.relname IN ('users','memberships','membership_roles','membership_products','subscriptions','oauth_accounts',
          'zoho_candidate_links','zoho_candidate_receipts','zoho_candidate_outbox','zoho_candidate_reviews','zoho_import_approvals')
      UNION
      SELECT r.ev_class FROM protected p
        JOIN pg_depend d ON d.refobjid=p.oid AND d.refclassid='pg_class'::regclass
          AND d.classid='pg_rewrite'::regclass
        JOIN pg_rewrite r ON r.oid=d.objid WHERE r.ev_class<>p.oid
    )
    SELECT 1 FROM protected p CROSS JOIN (VALUES ('anon'),('authenticated')) AS browser(role)
    WHERE has_table_privilege(browser.role,p.oid,'SELECT,INSERT,UPDATE,DELETE')
       OR has_any_column_privilege(browser.role,p.oid,'SELECT,INSERT,UPDATE')
  ) OR EXISTS (
    SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
    WHERE p.prosecdef AND n.nspname NOT IN ('pg_catalog','information_schema')
      AND NOT public.zoho_private_boundary_safe_routine(p.oid)
      AND (has_schema_privilege('anon',n.oid,'USAGE') AND has_function_privilege('anon',p.oid,'EXECUTE')
        OR has_schema_privilege('authenticated',n.oid,'USAGE') AND has_function_privilege('authenticated',p.oid,'EXECUTE'))
  ) THEN
    RAISE EXCEPTION 'Private identity requires a verified server-only data boundary' USING ERRCODE='42501';
  END IF;
END;
$$;


--
-- Name: zoho_assert_private_identity_boundary_before_recovery(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_assert_private_identity_boundary_before_recovery"() RETURNS "void"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
 PERFORM public.zoho_assert_private_identity_boundary_before_administration();
 IF EXISTS(WITH RECURSIVE protected(oid) AS(
   SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname IN(
    'zoho_candidate_suppressions','zoho_candidate_erased_operations','zoho_candidate_administration_reviews','zoho_candidate_administration_operations')
   UNION SELECT r.ev_class FROM protected p JOIN pg_depend d ON d.refobjid=p.oid AND d.refclassid='pg_class'::regclass
    AND d.classid='pg_rewrite'::regclass JOIN pg_rewrite r ON r.oid=d.objid WHERE r.ev_class<>p.oid)
   SELECT 1 FROM protected p CROSS JOIN(VALUES('anon'),('authenticated')) browser(role)
   WHERE has_table_privilege(browser.role,p.oid,'SELECT,INSERT,UPDATE,DELETE') OR has_any_column_privilege(browser.role,p.oid,'SELECT,INSERT,UPDATE')) THEN
  RAISE EXCEPTION 'Private identity requires a verified server-only data boundary' USING ERRCODE='42501'; END IF;
END $$;


--
-- Name: zoho_candidate_administration_snapshot("uuid", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_candidate_administration_snapshot"("p_actor" "uuid", "p_context" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
#variable_conflict use_variable
DECLARE target uuid; action text; u public.users; product uuid; platform uuid:='00000000-0000-0000-0000-000000000001';
 linked uuid; blocked boolean:=false; learner boolean; entitled boolean; discover boolean; evidence boolean;
 membership uuid; plan public.plans; body jsonb; state jsonb; grant_free boolean:=false;
BEGIN
 IF NOT public.zoho_is_active_import_approver(p_actor) OR jsonb_typeof(p_context) IS DISTINCT FROM 'object'
  OR (SELECT count(*) FROM jsonb_object_keys(p_context))<>7
  OR NOT p_context ?& ARRAY['action','sourceOrgId','externalId','targetId','reason','emailPolicy','acknowledgeIndependentDiscover']
  OR jsonb_typeof(p_context->'action') IS DISTINCT FROM 'string'
  OR coalesce(p_context->>'action','') NOT IN ('establish_learner_context','erase_connector','release_suppression')
  OR jsonb_typeof(p_context->'sourceOrgId') IS DISTINCT FROM 'string' OR jsonb_typeof(p_context->'externalId') IS DISTINCT FROM 'string'
  OR jsonb_typeof(p_context->'targetId') IS DISTINCT FROM 'string'
  OR coalesce(p_context->>'sourceOrgId','') !~ '^\d{1,40}$' OR coalesce(p_context->>'externalId','') !~ '^\d{1,40}$'
  OR p_context->>'emailPolicy' IS DISTINCT FROM 'forbidden' OR jsonb_typeof(p_context->'reason') IS DISTINCT FROM 'string'
  OR length(trim(p_context->>'reason')) NOT BETWEEN 3 AND 500 OR trim(p_context->>'reason')<>p_context->>'reason'
  OR p_context->'acknowledgeIndependentDiscover' IS DISTINCT FROM to_jsonb(p_context->>'action'='establish_learner_context')
 THEN RETURN NULL; END IF;
 target:=(p_context->>'targetId')::uuid; action:=p_context->>'action';
 SELECT * INTO u FROM public.users WHERE id=target;
 IF NOT FOUND OR (action='establish_learner_context' AND u.is_blocked IS DISTINCT FROM false) THEN RETURN NULL; END IF;
 SELECT id INTO product FROM public.products WHERE code='skillpassport';
 SELECT user_id INTO linked FROM public.zoho_candidate_links WHERE source_org_id=p_context->>'sourceOrgId' AND external_id=p_context->>'externalId';
 IF linked IS NOT NULL AND linked<>target THEN RETURN NULL; END IF;
 IF action='establish_learner_context' THEN
  -- Source/identity provenance comes from a fresh source-bound canonical review, not an arbitrary target supplied by the browser.
  IF (SELECT count(*) FROM public.users WHERE lower(trim(email))=lower(trim(u.email)))<>1 THEN RETURN NULL; END IF;
  SELECT EXISTS(SELECT 1 FROM public.zoho_candidate_reviews r
    CROSS JOIN LATERAL (SELECT public.zoho_candidate_review_snapshot(r.context) AS value) current_review
    WHERE r.actor_id=p_actor AND r.expires_at>statement_timestamp()
    AND r.context->>'sourceOrgId'=p_context->>'sourceOrgId' AND r.context->>'externalId'=p_context->>'externalId'
    AND r.context->'data'->>'email'=lower(trim(u.email))
    AND (r.context->>'targetId' IS NULL OR r.context->>'targetId'=target::text)
    AND current_review.value->'identity'->>'targetId'=target::text AND current_review.value->>'reviewHash'=r.review_hash
    AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements_text(current_review.value->'blockers') blocker
      WHERE blocker NOT IN ('learner_product_context_requires_review','personal_entitlement_requires_review'))) INTO evidence;
  SELECT EXISTS(SELECT 1 FROM public.zoho_candidate_suppressions WHERE source_org_id=p_context->>'sourceOrgId'
    AND external_id=p_context->>'externalId' AND released_at IS NULL) INTO blocked;
  IF NOT evidence OR blocked OR product IS NULL THEN RETURN NULL; END IF;
  SELECT EXISTS(SELECT 1 FROM public.memberships m JOIN public.membership_roles mr ON mr.membership_id=m.id
    JOIN public.roles r ON r.id=mr.role_id AND r.name='learner'
    JOIN public.membership_products mp ON mp.membership_id=m.id AND mp.product_id=product
    JOIN public.organization_products op ON op.org_id=m.org_id AND op.product_id=product AND op.active IS TRUE
    WHERE m.user_id=target AND m.status='active') INTO learner;
  SELECT id INTO membership FROM public.memberships WHERE user_id=target AND org_id=platform AND status='active';
  IF NOT learner AND (EXISTS(SELECT 1 FROM public.memberships WHERE user_id=target AND org_id=platform AND status<>'active')
    OR NOT EXISTS(SELECT 1 FROM public.organization_products WHERE org_id=platform AND product_id=product AND active IS TRUE)
    OR NOT EXISTS(SELECT 1 FROM public.roles WHERE name='learner')) THEN RETURN NULL; END IF;
  SELECT EXISTS(SELECT 1 FROM public.subscriptions s JOIN public.plans p ON p.id=s.plan_id AND p.product_id=product
    WHERE s.user_id=target AND s.status IN ('active','grace_period') AND s.is_organization_subscription IS NOT TRUE
      AND s.is_bulk_purchase IS NOT TRUE AND (s.subscription_end_date IS NULL OR s.subscription_end_date>statement_timestamp())) INTO entitled;
  grant_free:=NOT entitled;
  IF grant_free THEN
   SELECT * INTO plan FROM public.plans WHERE plan_code='freemium' AND product_id=product;
   discover:=plan.id IS NOT NULL AND plan.is_active IS TRUE AND plan.business_type='b2c' AND plan.updated_at IS NOT NULL
     AND ('all'=ANY(plan.applicable_entities) OR 'learner'=ANY(plan.applicable_entities))
     AND plan.pricing_matrix->'all'->'monthly'='0'::jsonb AND plan.pricing_matrix->'all'->'yearly'='0'::jsonb
     AND plan.base_features @> '["learner_profile_creation","basic_opportunity_view"]'::jsonb;
   -- Respect the canonical global personal-subscription uniqueness rule; never cancel or replace a competing product/paid plan.
   IF discover IS DISTINCT FROM true OR EXISTS(SELECT 1 FROM public.subscriptions WHERE user_id=target AND status='active'
      AND is_organization_subscription IS NOT TRUE AND is_bulk_purchase IS NOT TRUE) THEN RETURN NULL; END IF;
  END IF;
 ELSE
  IF linked IS DISTINCT FROM target THEN RETURN NULL; END IF;
  IF action='release_suppression' AND NOT EXISTS(SELECT 1 FROM public.zoho_candidate_suppressions
    WHERE source_org_id=p_context->>'sourceOrgId' AND external_id=p_context->>'externalId' AND user_id=target AND released_at IS NULL) THEN RETURN NULL; END IF;
 END IF;
 state:=jsonb_build_object('user',to_jsonb(u),
  'memberships',(SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY m.id),'[]') FROM public.memberships m WHERE m.user_id=target),
  'roles',(SELECT coalesce(jsonb_agg(to_jsonb(mr) ORDER BY mr.membership_id,mr.role_id),'[]') FROM public.membership_roles mr JOIN public.memberships m ON m.id=mr.membership_id WHERE m.user_id=target),
  'products',(SELECT coalesce(jsonb_agg(to_jsonb(mp) ORDER BY mp.membership_id,mp.product_id),'[]') FROM public.membership_products mp JOIN public.memberships m ON m.id=mp.membership_id WHERE m.user_id=target),
  'subscriptions',(SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]') FROM public.subscriptions s WHERE s.user_id=target),
  'catalog',(SELECT coalesce(jsonb_agg(to_jsonb(p) ORDER BY p.id),'[]') FROM public.plans p WHERE p.product_id=product),
  'organizationProducts',(SELECT coalesce(jsonb_agg(to_jsonb(op) ORDER BY op.id),'[]') FROM public.organization_products op WHERE op.product_id=product),
  'sourceLink',linked,'suppression',(SELECT to_jsonb(s) FROM public.zoho_candidate_suppressions s WHERE source_org_id=p_context->>'sourceOrgId' AND external_id=p_context->>'externalId'),
  'operations',(SELECT coalesce(jsonb_agg(r.operation_id ORDER BY r.operation_id),'[]') FROM public.zoho_candidate_receipts r WHERE r.approved_context->>'sourceOrgId'=p_context->>'sourceOrgId' AND r.approved_context->>'externalId'=p_context->>'externalId'));
 body:=jsonb_build_object('version',1,'scope','connector_only','action',action,'targetId',target,'sourceOrgId',p_context->>'sourceOrgId',
  'externalId',p_context->>'externalId','allowed',true,'emailPolicy','forbidden','canonicalAccountPreserved',true,
  'changes',jsonb_build_object('addIndependentLearnerContext',action='establish_learner_context' AND NOT learner,
    'grantDiscover',grant_free,'preservePrimaryRole',true,'preserveExistingAccess',true,
    'eraseConnectorPayloads',action='erase_connector','suppressSource',action='erase_connector',
    'releaseSourceSuppression',action='release_suppression','restoreOldData',false));
 RETURN body||jsonb_build_object('reviewHash',encode(sha256(convert_to(jsonb_build_object('actor',p_actor,'context',p_context,'state',state,'body',body)::text,'UTF8')),'hex'));
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN RETURN NULL;
END $_$;


--
-- Name: zoho_candidate_review_snapshot("jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_candidate_review_snapshot"("p_context" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE result jsonb;
BEGIN
 result:=public.zoho_candidate_review_snapshot_before_administration(p_context);
 IF result IS NOT NULL AND result->'identity'->>'targetId' IS NOT NULL AND NOT EXISTS(
   SELECT 1 FROM public.users u JOIN public.memberships m ON m.user_id=u.id AND m.status='active'
    JOIN public.membership_roles mr ON mr.membership_id=m.id JOIN public.roles r ON r.id=mr.role_id
   WHERE u.id=(result->'identity'->>'targetId')::uuid AND r.name=u.user_metadata->>'role') THEN
  result:=result||jsonb_build_object('decision','blocked','blockers',(result->'blockers')||'"primary_role_assignment_unavailable"'::jsonb,
   'reviewHash',encode(sha256(convert_to(result::text||':primary_role_assignment_unavailable','UTF8')),'hex'));
 END IF;
 IF result IS NOT NULL AND EXISTS(SELECT 1 FROM public.zoho_candidate_suppressions
   WHERE source_org_id=p_context->>'sourceOrgId' AND external_id=p_context->>'externalId' AND released_at IS NULL) THEN
  result:=result||jsonb_build_object('decision','blocked','blockers',(result->'blockers')||'"connector_erasure_suppressed"'::jsonb,
    'reviewHash',encode(sha256(convert_to(result::text||':connector_erasure_suppressed','UTF8')),'hex'));
 END IF;
 RETURN result;
END $$;


--
-- Name: zoho_candidate_review_snapshot_before_administration("jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_candidate_review_snapshot_before_administration"("p_context" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
#variable_conflict use_variable
DECLARE email text; u public.users; product uuid; matched integer; linked uuid; private_state jsonb;
  decision text:='blocked'; blockers jsonb:='[]'; learner_access boolean:=false;
  plans jsonb:='[]'; personal integer:=0; paid boolean:=false; organization_access boolean:=false;
  identity jsonb; entitlements jsonb; body jsonb; catalog boolean:=false;
BEGIN
  IF jsonb_typeof(p_context) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(p_context))<>10
    OR NOT p_context ?& ARRAY['connectionId','sourceOrgId','recordId','revision','configRevision','sourceHash','externalId','data','targetId','emailPolicy']
    OR p_context->>'emailPolicy' IS DISTINCT FROM 'forbidden' OR jsonb_typeof(p_context->'data') IS DISTINCT FROM 'object'
    OR jsonb_typeof(p_context->'data'->'email') IS DISTINCT FROM 'string' OR jsonb_typeof(p_context->'data'->'name') IS DISTINCT FROM 'string'
    OR (SELECT count(*) FROM jsonb_object_keys(p_context->'data'))<>2 OR NOT (p_context->'data') ?& ARRAY['email','name']
    OR (p_context->>'connectionId')::uuid IS NULL OR (p_context->>'recordId')::uuid IS NULL
    OR coalesce(p_context->>'revision','') !~ '^[1-9][0-9]{0,9}$' OR coalesce(p_context->>'configRevision','') !~ '^[1-9][0-9]{0,9}$'
    OR (p_context->>'revision')::bigint>2147483647 OR (p_context->>'configRevision')::bigint>2147483647
    OR coalesce(p_context->>'sourceOrgId','') !~ '^\d{1,40}$' OR coalesce(p_context->>'externalId','') !~ '^\d{1,40}$'
    OR p_context->>'sourceHash' IS DISTINCT FROM encode(sha256(convert_to((p_context->'data')::text,'UTF8')),'hex')
    OR (p_context->'targetId'<>'null'::jsonb AND (p_context->>'targetId')::uuid IS NULL) THEN RETURN NULL; END IF;
  email:=p_context->'data'->>'email';
  IF email IS NULL OR email<>lower(trim(email)) OR length(email)>320 OR email !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$'
    OR p_context->'data'->>'name' IS NULL OR length(trim(p_context->'data'->>'name')) NOT BETWEEN 2 AND 150
    OR p_context->'data'->>'name'<>trim(p_context->'data'->>'name') THEN RETURN NULL; END IF;
  SELECT count(*) INTO matched FROM public.users WHERE lower(trim(users.email))=email;
  IF matched=1 THEN SELECT * INTO u FROM public.users WHERE lower(trim(users.email))=email; END IF;
  SELECT user_id INTO linked FROM public.zoho_candidate_links WHERE source_org_id=p_context->>'sourceOrgId' AND external_id=p_context->>'externalId';
  SELECT id INTO product FROM public.products WHERE code='skillpassport';
  IF product IS NULL THEN blockers:=blockers||'"product_unavailable"'::jsonb; END IF;
  IF matched>1 THEN blockers:=blockers||'"ambiguous_identity"'::jsonb; END IF;
  IF p_context->>'targetId' IS NOT NULL AND (p_context->>'targetId')::uuid IS DISTINCT FROM u.id THEN blockers:=blockers||'"target_changed"'::jsonb; END IF;
  IF linked IS NOT NULL AND linked IS DISTINCT FROM u.id THEN blockers:=blockers||'"source_link_changed"'::jsonb; END IF;
  IF u.id IS NOT NULL THEN
    IF u.is_blocked IS DISTINCT FROM false THEN blockers:=blockers||'"account_blocked"'::jsonb; END IF;
    SELECT EXISTS(SELECT 1 FROM public.memberships m JOIN public.membership_roles mr ON mr.membership_id=m.id
      JOIN public.roles r ON r.id=mr.role_id JOIN public.membership_products mp ON mp.membership_id=m.id AND mp.product_id=product
      JOIN public.organization_products op ON op.org_id=m.org_id AND op.product_id=product AND op.active IS TRUE
      WHERE m.user_id=u.id AND m.status='active' AND r.name='learner') INTO learner_access;
    SELECT count(*),coalesce(jsonb_agg(DISTINCT s.plan_code ORDER BY s.plan_code) FILTER(WHERE s.status IN ('active','grace_period')
        AND (s.subscription_end_date IS NULL OR s.subscription_end_date>statement_timestamp())),'[]'),
      coalesce(bool_or(s.plan_amount>0) FILTER(WHERE s.status IN ('active','grace_period')
        AND (s.subscription_end_date IS NULL OR s.subscription_end_date>statement_timestamp())),false)
      INTO personal,plans,paid FROM public.subscriptions s JOIN public.plans p ON p.id=s.plan_id
      WHERE s.user_id=u.id AND p.product_id=product AND s.is_organization_subscription IS NOT TRUE AND s.is_bulk_purchase IS NOT TRUE;
    SELECT EXISTS(SELECT 1 FROM public.memberships m WHERE m.user_id=u.id AND m.org_id<>'00000000-0000-0000-0000-000000000001' AND m.status='active') INTO organization_access;
    IF NOT learner_access THEN blockers:=blockers||'"learner_product_context_requires_review"'::jsonb; END IF;
    IF NOT EXISTS(SELECT 1 FROM public.subscriptions s JOIN public.plans p ON p.id=s.plan_id WHERE s.user_id=u.id AND p.product_id=product
      AND s.status IN ('active','grace_period') AND s.is_organization_subscription IS NOT TRUE AND s.is_bulk_purchase IS NOT TRUE
      AND (s.subscription_end_date IS NULL OR s.subscription_end_date>statement_timestamp())) THEN blockers:=blockers||'"personal_entitlement_requires_review"'::jsonb; END IF;
    -- Projection copies every personal row, including cancelled history. None
    -- may require a version invented by the import or an implicit catalog repair.
    IF EXISTS(SELECT 1 FROM public.subscriptions s JOIN public.plans p ON p.id=s.plan_id
      WHERE s.user_id=u.id AND p.product_id=product AND s.is_organization_subscription IS NOT TRUE
        AND s.is_bulk_purchase IS NOT TRUE AND (s.updated_at IS NULL OR p.updated_at IS NULL)) THEN
      blockers:=blockers||'"projection_versions_unavailable"'::jsonb;
    END IF;
    IF personal>25 THEN blockers:=blockers||'"subscription_projection_limit"'::jsonb; END IF;
    IF blockers='[]'::jsonb THEN decision:='preserve_existing'; END IF;
  ELSIF matched=0 THEN
    SELECT EXISTS(SELECT 1 FROM public.plans p WHERE p.plan_code='freemium' AND p.product_id=product AND p.is_active IS TRUE AND p.business_type='b2c'
      AND ('all'=ANY(p.applicable_entities) OR 'learner'=ANY(p.applicable_entities))
      AND p.pricing_matrix->'all'->'monthly'='0'::jsonb AND p.pricing_matrix->'all'->'yearly'='0'::jsonb
      AND p.base_features @> '["learner_profile_creation","basic_opportunity_view"]'::jsonb)
      AND EXISTS(SELECT 1 FROM public.organization_products WHERE org_id='00000000-0000-0000-0000-000000000001' AND product_id=product AND active IS TRUE)
      AND EXISTS(SELECT 1 FROM public.roles WHERE name='learner') INTO catalog;
    IF NOT catalog THEN blockers:=blockers||'"discover_catalog_unavailable"'::jsonb; END IF;
    IF EXISTS(SELECT 1 FROM public.plans p WHERE p.plan_code='freemium' AND p.product_id=product AND p.updated_at IS NULL) THEN
      blockers:=blockers||'"discover_plan_version_unavailable"'::jsonb;
    END IF;
    IF blockers='[]'::jsonb THEN decision:='create'; END IF;
  END IF;
  identity:=jsonb_build_object('outcome',CASE WHEN matched>1 THEN 'ambiguous_identity' WHEN u.id IS NULL THEN 'new_identity' ELSE 'existing_identity' END,
    'targetId',u.id,'email',email,'name',p_context->'data'->>'name',
    'activationState',CASE WHEN decision='create' THEN 'activation_pending' WHEN decision='preserve_existing' THEN
      CASE WHEN coalesce(u.user_metadata->>'activation_pending','false')='true' THEN 'activation_pending' ELSE 'existing_sign_in_preserved' END ELSE 'blocked' END,
    'profileAction',CASE WHEN decision='create' THEN 'create' ELSE 'preserve' END);
  entitlements:=jsonb_build_object('action',CASE WHEN decision='create' THEN 'grant_discover' WHEN decision='preserve_existing' THEN 'preserve' ELSE 'blocked' END,
    'planCodes',CASE WHEN decision='create' THEN '["freemium"]'::jsonb ELSE plans END,'learnerAccess',(decision='create' OR learner_access),
    'paidAccessPreserved',paid,'organizationAccessPreserved',organization_access);
  -- Ordered complete relevant rows catch preference/security/entitlement/catalog drift.
  private_state:=jsonb_build_object('users',(SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.id),'[]') FROM public.users x WHERE lower(trim(x.email))=email),
    'memberships',(SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY m.id),'[]') FROM public.memberships m WHERE m.user_id=u.id),
    'roles',(SELECT coalesce(jsonb_agg(to_jsonb(mr) ORDER BY mr.membership_id,mr.role_id),'[]') FROM public.membership_roles mr JOIN public.memberships m ON m.id=mr.membership_id WHERE m.user_id=u.id),
    'products',(SELECT coalesce(jsonb_agg(to_jsonb(mp) ORDER BY mp.membership_id,mp.product_id),'[]') FROM public.membership_products mp JOIN public.memberships m ON m.id=mp.membership_id WHERE m.user_id=u.id),
    'organizationProducts',(SELECT coalesce(jsonb_agg(to_jsonb(op) ORDER BY op.org_id,op.product_id),'[]') FROM public.organization_products op WHERE op.product_id=product
      AND (op.org_id='00000000-0000-0000-0000-000000000001' OR op.org_id IN(SELECT m.org_id FROM public.memberships m WHERE m.user_id=u.id))),
    'subscriptions',(SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.id),'[]') FROM public.subscriptions s WHERE s.user_id=u.id),
    'plans',(SELECT coalesce(jsonb_agg(to_jsonb(p) ORDER BY p.id),'[]') FROM public.plans p WHERE p.product_id=product
      AND ((u.id IS NULL AND p.plan_code='freemium') OR p.id IN(SELECT sub.plan_id FROM public.subscriptions sub WHERE sub.user_id=u.id))),
    'roleDefinitions',(SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY r.id),'[]') FROM public.roles r WHERE (u.id IS NULL AND r.name='learner')
      OR r.id IN(SELECT mr.role_id FROM public.membership_roles mr JOIN public.memberships m ON m.id=mr.membership_id WHERE m.user_id=u.id)),
    'product',(SELECT to_jsonb(p) FROM public.products p WHERE p.id=product),
    'linkedUser',linked);
  body:=jsonb_build_object('version',1,'recordId',p_context->'recordId','revision',p_context->'revision','sourceHash',p_context->'sourceHash',
    'configRevision',p_context->'configRevision','targetId',p_context->'targetId','decision',decision,'identity',identity,'entitlements',entitlements,'blockers',blockers);
  RETURN body||jsonb_build_object('reviewHash',encode(sha256(convert_to(jsonb_build_object('context',p_context,'state',private_state,'review',body)::text,'UTF8')),'hex'));
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN RETURN NULL;
END;
$_$;


--
-- Name: zoho_candidate_runtime_ready(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_candidate_runtime_ready"() RETURNS boolean
    LANGUAGE "plpgsql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE signature text; function_oid oid;
BEGIN
 IF public.zoho_candidate_runtime_ready_before_recovery() IS DISTINCT FROM true THEN RETURN false; END IF;
 IF EXISTS(SELECT 1 FROM public.zoho_candidate_administration_operations WHERE administration_version=0) THEN RETURN false; END IF;
 PERFORM public.zoho_assert_private_identity_boundary();
 FOREACH signature IN ARRAY ARRAY['public.zoho_list_pending_candidate_administrations(uuid,text,timestamp with time zone,uuid)',
  'public.zoho_acknowledge_candidate_administration(uuid,uuid)'] LOOP
  function_oid:=to_regprocedure(signature);
  IF function_oid IS NULL OR NOT has_function_privilege('service_role',function_oid,'EXECUTE')
   OR has_function_privilege('anon',function_oid,'EXECUTE') OR has_function_privilege('authenticated',function_oid,'EXECUTE') THEN RETURN false; END IF;
 END LOOP;
 function_oid:=to_regprocedure('public.zoho_current_administration_receipt(uuid)');
 RETURN function_oid IS NOT NULL AND NOT has_function_privilege('service_role',function_oid,'EXECUTE')
  AND NOT has_function_privilege('anon',function_oid,'EXECUTE') AND NOT has_function_privilege('authenticated',function_oid,'EXECUTE');
EXCEPTION WHEN OTHERS THEN RETURN false;
END $$;


--
-- Name: zoho_candidate_runtime_ready_before_administration(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_candidate_runtime_ready_before_administration"() RETURNS boolean
    LANGUAGE "plpgsql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE signature text; function_oid oid; product uuid;
BEGIN
  PERFORM public.zoho_assert_private_identity_boundary();
  FOREACH signature IN ARRAY ARRAY[
    'public.zoho_candidate_sync_policy(uuid)',
    'public.zoho_activate_candidate_oauth(uuid,text,text)',
    'public.zoho_provision_candidate(jsonb)',
    'public.zoho_validate_import_approval(jsonb)',
    'public.zoho_preview_candidate_review(uuid,jsonb)',
    'public.zoho_verify_candidate_review(uuid,jsonb,text)',
    'public.zoho_find_candidate_receipt(uuid,text)',
    'public.zoho_reserve_candidate_deliveries(uuid)',
    'public.zoho_record_candidate_publication(uuid,uuid,boolean)',
    'public.zoho_get_candidate_projection(uuid,text)',
    'public.zoho_confirm_candidate_projection(uuid,text,text,uuid)'
  ] LOOP
    function_oid:=to_regprocedure(signature);
    IF function_oid IS NULL OR NOT has_function_privilege('service_role',function_oid,'EXECUTE')
      OR has_function_privilege('anon',function_oid,'EXECUTE')
      OR has_function_privilege('authenticated',function_oid,'EXECUTE') THEN RETURN false; END IF;
  END LOOP;
  IF EXISTS (
    SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
      CROSS JOIN (VALUES ('anon'),('authenticated')) AS browser(role)
    WHERE n.nspname='public' AND c.relname IN
      ('zoho_candidate_links','zoho_candidate_receipts','zoho_candidate_outbox','zoho_candidate_reviews','zoho_import_approvals')
      AND (has_table_privilege(browser.role,c.oid,'SELECT,INSERT,UPDATE,DELETE')
        OR has_any_column_privilege(browser.role,c.oid,'SELECT,INSERT,UPDATE'))
  ) THEN RETURN false; END IF;
  SELECT id INTO STRICT product FROM public.products WHERE code='skillpassport';
  IF NOT EXISTS(SELECT 1 FROM public.roles WHERE name='learner')
    OR NOT EXISTS(SELECT 1 FROM public.organizations WHERE id='00000000-0000-0000-0000-000000000001')
    OR NOT EXISTS(SELECT 1 FROM public.organization_products WHERE org_id='00000000-0000-0000-0000-000000000001'
      AND product_id=product AND active IS TRUE)
    OR NOT EXISTS(SELECT 1 FROM public.plans p WHERE p.plan_code='freemium' AND p.product_id=product
      AND p.is_active IS TRUE AND p.business_type='b2c' AND p.updated_at IS NOT NULL
      AND ('all'=ANY(p.applicable_entities) OR 'learner'=ANY(p.applicable_entities))
      AND p.pricing_matrix->'all'->'monthly'='0'::jsonb AND p.pricing_matrix->'all'->'yearly'='0'::jsonb
      AND jsonb_typeof(p.base_features)='array'
      AND p.base_features @> '["learner_profile_creation","basic_opportunity_view"]'::jsonb)
  THEN RETURN false; END IF;
  RETURN true;
EXCEPTION WHEN OTHERS THEN
  -- Missing/partially upgraded dependencies and private-boundary violations fail
  -- closed without exposing canonical catalog or deployment details over RPC.
  RETURN false;
END;
$$;


--
-- Name: zoho_candidate_runtime_ready_before_recovery(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_candidate_runtime_ready_before_recovery"() RETURNS boolean
    LANGUAGE "plpgsql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE signature text; function_oid oid;
BEGIN
 IF public.zoho_candidate_runtime_ready_before_administration() IS DISTINCT FROM true THEN RETURN false; END IF;
 FOREACH signature IN ARRAY ARRAY['public.zoho_preview_candidate_administration(uuid,jsonb)',
  'public.zoho_execute_candidate_administration(uuid,jsonb,text,uuid)','public.zoho_find_candidate_administration(uuid,uuid)',
  'public.zoho_list_candidate_erased_operations(uuid,uuid,uuid)'] LOOP
  function_oid:=to_regprocedure(signature);
  IF function_oid IS NULL OR NOT has_function_privilege('service_role',function_oid,'EXECUTE')
    OR has_function_privilege('anon',function_oid,'EXECUTE') OR has_function_privilege('authenticated',function_oid,'EXECUTE') THEN RETURN false; END IF;
 END LOOP;
 RETURN true;
EXCEPTION WHEN OTHERS THEN RETURN false;
END $$;


--
-- Name: zoho_candidate_sync_policy("uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_candidate_sync_policy"("p_user" "uuid") RETURNS "jsonb"
    LANGUAGE "sql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
 SELECT jsonb_build_object('version',1,'genericSyncAllowed',p_user IS NOT NULL AND NOT (
   EXISTS(SELECT 1 FROM public.zoho_candidate_links WHERE user_id=p_user)
   OR EXISTS(SELECT 1 FROM public.zoho_candidate_receipts WHERE user_id=p_user)));
$$;


--
-- Name: zoho_cleanup_candidate_reviews(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_cleanup_candidate_reviews"() RETURNS integer
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE removed integer; existing_removed integer;
BEGIN
 existing_removed:=public.zoho_cleanup_candidate_reviews_before_administration();
 WITH expired AS(SELECT actor_id,review_hash FROM public.zoho_candidate_administration_reviews WHERE expires_at<=clock_timestamp()
   ORDER BY expires_at,actor_id,review_hash LIMIT 500 FOR UPDATE SKIP LOCKED)
 DELETE FROM public.zoho_candidate_administration_reviews r USING expired e WHERE r.actor_id=e.actor_id AND r.review_hash=e.review_hash;
 GET DIAGNOSTICS removed=ROW_COUNT;
 RETURN existing_removed+removed;
END $$;


--
-- Name: zoho_cleanup_candidate_reviews_before_administration(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_cleanup_candidate_reviews_before_administration"() RETURNS integer
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE removed integer;
BEGIN
  WITH expired AS (SELECT actor_id,review_hash FROM public.zoho_candidate_reviews
    WHERE expires_at<=clock_timestamp() ORDER BY expires_at,actor_id,review_hash LIMIT 500 FOR UPDATE SKIP LOCKED)
  DELETE FROM public.zoho_candidate_reviews r USING expired e WHERE r.actor_id=e.actor_id AND r.review_hash=e.review_hash;
  GET DIAGNOSTICS removed=ROW_COUNT;
  RETURN removed;
END;
$$;


--
-- Name: zoho_confirm_candidate_projection("uuid", "text", "text", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_confirm_candidate_projection"("p_operation" "uuid", "p_source_hash" "text", "p_projection_hash" "text", "p_receipt" "uuid") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE r public.zoho_candidate_receipts; snapshot jsonb;
BEGIN
  SELECT * INTO r FROM public.zoho_candidate_receipts WHERE operation_id=p_operation AND source_hash=p_source_hash AND user_id IS NOT NULL FOR UPDATE;
  IF NOT FOUND OR p_receipt IS NULL THEN RAISE EXCEPTION 'Canonical receipt unavailable' USING ERRCODE='22023'; END IF;
  IF r.state='completed' THEN RETURN public.zoho_find_candidate_receipt(p_operation,p_source_hash); END IF;
  snapshot:=public.zoho_get_candidate_projection(p_operation,p_source_hash);
  IF snapshot IS NULL OR snapshot->>'projectionHash' IS DISTINCT FROM p_projection_hash THEN
    RAISE EXCEPTION 'Canonical projection changed' USING ERRCODE='40001'; END IF;
  UPDATE public.zoho_candidate_receipts SET state='completed',projection_receipt_id=p_receipt,confirmed_projection_hash=p_projection_hash,projection_confirmed_at=clock_timestamp() WHERE operation_id=p_operation;
  UPDATE public.zoho_candidate_outbox SET delivered_at=clock_timestamp(),last_error=NULL,publication_lease=NULL,publication_expires_at=NULL
    WHERE operation_id=p_operation;
  RETURN public.zoho_find_candidate_receipt(p_operation,p_source_hash);
END;
$$;


--
-- Name: zoho_current_administration_receipt("uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_current_administration_receipt"("p_request" "uuid") RETURNS "jsonb"
    LANGUAGE "sql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
 SELECT o.receipt||jsonb_build_object('administrationVersion',o.administration_version,'approvalActorId',o.actor_id,
  'currentAdministration',f.latest_request_id=o.request_id AND f.administration_version=o.administration_version,
  'applicationAcknowledged',o.application_acknowledged_at IS NOT NULL)
 FROM public.zoho_candidate_administration_operations o JOIN public.zoho_candidate_administration_fences f
 ON f.source_org_id=o.context->>'sourceOrgId' AND f.external_id=o.context->>'externalId'
 WHERE o.request_id=p_request AND o.administration_version>0;
$$;


--
-- Name: zoho_execute_candidate_administration("uuid", "jsonb", "text", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_execute_candidate_administration"("p_actor" "uuid", "p_context" "jsonb", "p_review_hash" "text", "p_request" "uuid") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
DECLARE prior public.zoho_candidate_administration_operations; fence public.zoho_candidate_administration_fences; result jsonb;
BEGIN
 IF p_request IS NULL OR NOT public.zoho_is_active_import_approver(p_actor) THEN RAISE EXCEPTION 'Administration authority unavailable' USING ERRCODE='22023'; END IF;
 PERFORM 1 FROM public.users a JOIN public.memberships m ON m.user_id=a.id JOIN public.membership_roles mr ON mr.membership_id=m.id JOIN public.roles r ON r.id=mr.role_id
 WHERE a.id=p_actor AND a.is_blocked IS FALSE AND m.status='active' AND m.org_id='00000000-0000-0000-0000-000000000001' AND r.name='super_admin' FOR SHARE OF a,m,mr,r;
 IF NOT FOUND THEN RAISE EXCEPTION 'Administration authority unavailable' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('zoho-administration:'||p_request::text,0));
 SELECT * INTO prior FROM public.zoho_candidate_administration_operations WHERE request_id=p_request;
 IF FOUND THEN
  IF prior.actor_id<>p_actor OR prior.context IS DISTINCT FROM p_context OR prior.review_hash IS DISTINCT FROM p_review_hash THEN RAISE EXCEPTION 'Administration request conflict' USING ERRCODE='40001'; END IF;
  RETURN public.zoho_current_administration_receipt(p_request);
 END IF;
 IF coalesce(p_context->>'sourceOrgId','') !~ '^[0-9]{1,40}$' OR coalesce(p_context->>'externalId','') !~ '^[0-9]{1,40}$' THEN RAISE EXCEPTION 'Invalid administration source' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('zoho-source:'||(p_context->>'sourceOrgId')||':'||(p_context->>'externalId'),0));
 IF EXISTS(SELECT 1 FROM public.zoho_candidate_administration_operations WHERE administration_version=0
  AND context->>'sourceOrgId'=p_context->>'sourceOrgId' AND context->>'externalId'=p_context->>'externalId') THEN
  RAISE EXCEPTION 'Administration upgrade required' USING ERRCODE='40001'; END IF;
 INSERT INTO public.zoho_candidate_administration_fences(source_org_id,external_id) VALUES(p_context->>'sourceOrgId',p_context->>'externalId') ON CONFLICT DO NOTHING;
 SELECT * INTO STRICT fence FROM public.zoho_candidate_administration_fences WHERE source_org_id=p_context->>'sourceOrgId' AND external_id=p_context->>'externalId' FOR UPDATE;
 IF fence.pending_request_id IS NOT NULL THEN RAISE EXCEPTION 'Previous administration requires application confirmation' USING ERRCODE='40001'; END IF;
 IF fence.administration_version>=9007199254740991 THEN RAISE EXCEPTION 'Administration version budget exhausted' USING ERRCODE='22003'; END IF;
 result:=public.zoho_execute_candidate_administration_before_recovery(p_actor,p_context,p_review_hash,p_request);
 UPDATE public.zoho_candidate_administration_operations SET administration_version=fence.administration_version+1 WHERE request_id=p_request;
 UPDATE public.zoho_candidate_administration_fences SET administration_version=fence.administration_version+1,latest_request_id=p_request,pending_request_id=p_request,updated_at=clock_timestamp()
  WHERE source_org_id=fence.source_org_id AND external_id=fence.external_id;
 RETURN public.zoho_current_administration_receipt(p_request);
END $_$;


--
-- Name: zoho_execute_candidate_administration_before_recovery("uuid", "jsonb", "text", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_execute_candidate_administration_before_recovery"("p_actor" "uuid", "p_context" "jsonb", "p_review_hash" "text", "p_request" "uuid") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
#variable_conflict use_variable
DECLARE prior public.zoho_candidate_administration_operations; snapshot jsonb; target uuid; product uuid; role_id uuid; membership uuid;
 plan public.plans; u public.users; receipt jsonb; action text; linked uuid; erased_ids jsonb:='[]'; erased_count integer:=0;
BEGIN
 IF p_request IS NULL OR NOT public.zoho_is_active_import_approver(p_actor) THEN RAISE EXCEPTION 'Administration authority unavailable' USING ERRCODE='22023'; END IF;
 -- Serialize human authority revocation with the transaction, including the actor's role membership.
 PERFORM 1 FROM public.users a JOIN public.memberships m ON m.user_id=a.id
  JOIN public.membership_roles mr ON mr.membership_id=m.id JOIN public.roles r ON r.id=mr.role_id
  WHERE a.id=p_actor AND a.is_blocked IS FALSE AND m.status='active' AND m.org_id='00000000-0000-0000-0000-000000000001'
    AND r.name='super_admin' FOR SHARE OF a,m,mr,r;
 IF NOT FOUND THEN RAISE EXCEPTION 'Administration authority unavailable' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('zoho-administration:'||p_request::text,0));
 SELECT * INTO prior FROM public.zoho_candidate_administration_operations WHERE request_id=p_request;
 IF FOUND THEN
  IF prior.actor_id<>p_actor OR prior.context IS DISTINCT FROM p_context OR prior.review_hash IS DISTINCT FROM p_review_hash THEN
   RAISE EXCEPTION 'Administration request conflict' USING ERRCODE='40001'; END IF;
  RETURN prior.receipt;
 END IF;
 -- Same source fence as provisioning: queued work cannot race connector erasure.
 PERFORM pg_advisory_xact_lock(hashtextextended('zoho-source:'||(p_context->>'sourceOrgId')||':'||(p_context->>'externalId'),0));
 target:=(p_context->>'targetId')::uuid;
 SELECT * INTO u FROM public.users WHERE id=target FOR UPDATE;
 PERFORM 1 FROM public.memberships WHERE user_id=target ORDER BY id FOR UPDATE;
 PERFORM 1 FROM public.membership_roles mr JOIN public.memberships m ON m.id=mr.membership_id WHERE m.user_id=target FOR SHARE OF mr;
 PERFORM 1 FROM public.membership_products mp JOIN public.memberships m ON m.id=mp.membership_id WHERE m.user_id=target FOR SHARE OF mp;
 PERFORM 1 FROM public.subscriptions WHERE user_id=target ORDER BY id FOR UPDATE;
 PERFORM 1 FROM public.products WHERE code='skillpassport' FOR SHARE;
 PERFORM 1 FROM public.roles WHERE name='learner' FOR SHARE;
 PERFORM 1 FROM public.plans WHERE product_id IN(SELECT id FROM public.products WHERE code='skillpassport') ORDER BY id FOR SHARE;
 PERFORM 1 FROM public.organization_products WHERE product_id IN(SELECT id FROM public.products WHERE code='skillpassport') ORDER BY id FOR SHARE;
 snapshot:=public.zoho_candidate_administration_snapshot(p_actor,p_context);
 IF snapshot IS NULL OR snapshot->>'reviewHash' IS DISTINCT FROM p_review_hash OR NOT EXISTS(
  SELECT 1 FROM public.zoho_candidate_administration_reviews WHERE actor_id=p_actor AND review_hash=p_review_hash AND context=p_context AND expires_at>clock_timestamp()) THEN
  RAISE EXCEPTION 'Administration review changed' USING ERRCODE='40001'; END IF;
 action:=p_context->>'action';
 IF action='establish_learner_context' THEN
  PERFORM public.zoho_assert_private_identity_boundary();
  SELECT id INTO STRICT product FROM public.products WHERE code='skillpassport';
  IF (snapshot->'changes'->>'addIndependentLearnerContext')::boolean THEN
   SELECT id INTO STRICT role_id FROM public.roles WHERE name='learner';
   INSERT INTO public.memberships(user_id,org_id,status) VALUES(target,'00000000-0000-0000-0000-000000000001','active')
    ON CONFLICT(user_id,org_id) DO NOTHING;
   SELECT id INTO STRICT membership FROM public.memberships WHERE user_id=target AND org_id='00000000-0000-0000-0000-000000000001' AND status='active';
   INSERT INTO public.membership_roles(membership_id,role_id) VALUES(membership,role_id) ON CONFLICT DO NOTHING;
   INSERT INTO public.membership_products(membership_id,product_id) VALUES(membership,product) ON CONFLICT DO NOTHING;
  END IF;
  IF (snapshot->'changes'->>'grantDiscover')::boolean THEN
   SELECT * INTO STRICT plan FROM public.plans WHERE plan_code='freemium' AND product_id=product;
   INSERT INTO public.subscriptions(user_id,plan_id,full_name,email,plan_code,plan_type,plan_amount,billing_cycle,features,status,
    auto_renew,subscription_start_date,is_organization_subscription,is_bulk_purchase,product_id,metadata)
   VALUES(target,plan.id,coalesce(nullif(trim(concat_ws(' ',u.user_metadata->>'first_name',u.user_metadata->>'last_name')),''),'Learner'),
    u.email,'freemium',plan.name,0,'lifetime',plan.base_features,'active',false,clock_timestamp(),false,false,product,
    jsonb_build_object('origin','zoho_recruit_reviewed_learner_context','emailPolicy','forbidden','administrationRequestId',p_request));
  END IF;
 ELSE
  IF action='erase_connector' THEN
   INSERT INTO public.zoho_candidate_suppressions(source_org_id,external_id,user_id) VALUES(p_context->>'sourceOrgId',p_context->>'externalId',target)
    ON CONFLICT(source_org_id,external_id) DO UPDATE SET erased_at=clock_timestamp(),released_at=NULL;
   INSERT INTO public.zoho_candidate_erased_operations(operation_id) SELECT operation_id FROM public.zoho_candidate_receipts
    WHERE approved_context->>'sourceOrgId'=p_context->>'sourceOrgId' AND approved_context->>'externalId'=p_context->>'externalId' ON CONFLICT DO NOTHING;
   DELETE FROM public.zoho_candidate_outbox o USING public.zoho_candidate_receipts r WHERE o.operation_id=r.operation_id
    AND r.approved_context->>'sourceOrgId'=p_context->>'sourceOrgId' AND r.approved_context->>'externalId'=p_context->>'externalId';
   DELETE FROM public.zoho_candidate_reviews WHERE context->>'sourceOrgId'=p_context->>'sourceOrgId' AND context->>'externalId'=p_context->>'externalId';
   UPDATE public.zoho_import_approvals a SET revoked_at=clock_timestamp() WHERE a.revoked_at IS NULL AND a.manifest->>'sourceOrgId'=p_context->>'sourceOrgId'
    AND EXISTS(SELECT 1 FROM jsonb_array_elements(a.manifest->'items') i WHERE i->>'module'='Candidates' AND i->>'externalId'=p_context->>'externalId');
   SELECT count(*) INTO erased_count FROM public.zoho_candidate_receipts WHERE approved_context->>'sourceOrgId'=p_context->>'sourceOrgId'
     AND approved_context->>'externalId'=p_context->>'externalId';
   SELECT coalesce(jsonb_agg(operation_id ORDER BY operation_id),'[]') INTO erased_ids FROM (
     SELECT operation_id FROM public.zoho_candidate_receipts WHERE approved_context->>'sourceOrgId'=p_context->>'sourceOrgId'
       AND approved_context->>'externalId'=p_context->>'externalId' ORDER BY operation_id LIMIT 500) refs;
  ELSE
   UPDATE public.zoho_candidate_suppressions SET released_at=clock_timestamp() WHERE source_org_id=p_context->>'sourceOrgId'
    AND external_id=p_context->>'externalId' AND user_id=target AND released_at IS NULL;
   IF NOT FOUND THEN RAISE EXCEPTION 'Suppression changed' USING ERRCODE='40001'; END IF;
  END IF;
 END IF;
 receipt:=jsonb_build_object('version',1,'requestId',p_request,'action',action,'state','completed','targetId',target,
  'sourceOrgId',p_context->>'sourceOrgId','externalId',p_context->>'externalId','emailPolicy','forbidden',
  'canonicalAccountPreserved',true,'scope','connector_only','oldDataRestored',false,
  'erasedOperationIds',erased_ids,'moreErasedOperations',erased_count>500);
 INSERT INTO public.zoho_candidate_administration_operations(request_id,actor_id,context,review_hash,receipt) VALUES(p_request,p_actor,p_context,p_review_hash,receipt);
 DELETE FROM public.zoho_candidate_administration_reviews WHERE actor_id=p_actor AND review_hash=p_review_hash;
 RETURN receipt;
END $$;


--
-- Name: zoho_find_candidate_administration("uuid", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_find_candidate_administration"("p_actor" "uuid", "p_request" "uuid") RETURNS "jsonb"
    LANGUAGE "sql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
 SELECT public.zoho_current_administration_receipt(p_request) WHERE public.zoho_is_active_import_approver(p_actor);
$$;


--
-- Name: zoho_find_candidate_receipt("uuid", "text"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_find_candidate_receipt"("p_operation" "uuid", "p_source_hash" "text") RETURNS "jsonb"
    LANGUAGE "sql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
 SELECT public.zoho_find_candidate_receipt_before_administration(p_operation,p_source_hash)
 WHERE NOT EXISTS(SELECT 1 FROM public.zoho_candidate_erased_operations WHERE operation_id=p_operation);
$$;


--
-- Name: zoho_find_candidate_receipt_before_administration("uuid", "text"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_find_candidate_receipt_before_administration"("p_operation" "uuid", "p_source_hash" "text") RETURNS "jsonb"
    LANGUAGE "sql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
  SELECT jsonb_build_object('state',r.state,'operationId',r.operation_id,'sourceHash',r.source_hash,
    'targetId',r.user_id,'receiptId',r.receipt_id,'emailPolicy','forbidden') ||
    CASE WHEN r.state='completed' THEN '{}'::jsonb ELSE jsonb_build_object(
      'identityOutcome',r.identity_outcome,'activationState',r.activation_state) END
  FROM public.zoho_candidate_receipts r WHERE r.operation_id=p_operation AND r.source_hash=p_source_hash AND r.user_id IS NOT NULL;
$$;


--
-- Name: zoho_get_candidate_projection("uuid", "text"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_get_candidate_projection"("p_operation" "uuid", "p_source_hash" "text") RETURNS "jsonb"
    LANGUAGE "plpgsql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE result jsonb; body jsonb; learner jsonb; primary_context jsonb;
BEGIN
 IF EXISTS(SELECT 1 FROM public.zoho_candidate_erased_operations WHERE operation_id=p_operation) THEN RETURN NULL; END IF;
 result:=public.zoho_get_candidate_projection_before_administration(p_operation,p_source_hash);
 IF result IS NULL THEN RETURN NULL; END IF;
 body:=(result->>'snapshot')::jsonb;
 -- Metadata labels cannot grant application roles. Prove the primary label
 -- against an actual currently active canonical membership/role assignment.
 SELECT jsonb_build_object('membershipId',m.id,'organizationId',m.org_id,'role',r.name) INTO primary_context
 FROM public.memberships m JOIN public.membership_roles mr ON mr.membership_id=m.id JOIN public.roles r ON r.id=mr.role_id
 WHERE m.user_id=(body->>'targetId')::uuid AND m.status='active' AND r.name=body->'user'->>'primaryRole'
 ORDER BY m.org_id,m.id LIMIT 1;
 IF primary_context IS NULL THEN RETURN NULL; END IF;
 SELECT jsonb_build_object('version',1,'role','learner','productCode','skillpassport','membershipId',m.id,'organizationId',m.org_id,'active',true,
   'source',(SELECT jsonb_build_object('sourceOrgId',approved_context->>'sourceOrgId','externalId',approved_context->>'externalId')
     FROM public.zoho_candidate_receipts WHERE operation_id=p_operation)) INTO learner
 FROM public.memberships m JOIN public.membership_roles mr ON mr.membership_id=m.id JOIN public.roles r ON r.id=mr.role_id AND r.name='learner'
 JOIN public.membership_products mp ON mp.membership_id=m.id JOIN public.products p ON p.id=mp.product_id AND p.code='skillpassport'
 JOIN public.organization_products op ON op.org_id=m.org_id AND op.product_id=p.id AND op.active IS TRUE
 WHERE m.user_id=(body->>'targetId')::uuid AND m.status='active' ORDER BY m.org_id,m.id LIMIT 1;
 IF learner IS NULL THEN RETURN NULL; END IF;
 learner:=learner||jsonb_build_object('primaryContext',primary_context);
 body:=body||jsonb_build_object('learnerContext',learner);
 RETURN result||jsonb_build_object('snapshot',body::text,'projectionHash',encode(sha256(convert_to(body::text,'UTF8')),'hex'));
END $$;


--
-- Name: zoho_get_candidate_projection_before_administration("uuid", "text"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_get_candidate_projection_before_administration"("p_operation" "uuid", "p_source_hash" "text") RETURNS "jsonb"
    LANGUAGE "plpgsql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE r public.zoho_candidate_receipts; u public.users; source_payload jsonb; body jsonb; subs jsonb; plans jsonb;
  product uuid; count_subs integer;
BEGIN
  SELECT * INTO r FROM public.zoho_candidate_receipts WHERE operation_id=p_operation AND source_hash=p_source_hash AND user_id IS NOT NULL;
  IF NOT FOUND THEN RETURN NULL; END IF;
  SELECT * INTO u FROM public.users WHERE id=r.user_id;
  IF NOT FOUND OR u.is_blocked IS DISTINCT FROM false THEN RETURN NULL; END IF;
  SELECT id INTO STRICT product FROM public.products WHERE code='skillpassport';
  IF NOT EXISTS(SELECT 1 FROM public.memberships m JOIN public.membership_roles mr ON mr.membership_id=m.id
      JOIN public.roles role ON role.id=mr.role_id JOIN public.membership_products mp ON mp.membership_id=m.id AND mp.product_id=product
      JOIN public.organization_products op ON op.org_id=m.org_id AND op.product_id=product AND op.active IS TRUE
      WHERE m.user_id=u.id AND m.status='active' AND role.name='learner') THEN RETURN NULL; END IF;
  SELECT payload INTO source_payload FROM public.zoho_candidate_outbox WHERE operation_id=p_operation;
  SELECT count(*) INTO count_subs FROM public.subscriptions s JOIN public.plans p ON p.id=s.plan_id
    WHERE s.user_id=u.id AND p.product_id=product AND s.is_organization_subscription IS NOT TRUE AND s.is_bulk_purchase IS NOT TRUE;
  IF count_subs=0 OR count_subs>25 THEN RETURN NULL; END IF;
  SELECT jsonb_agg(jsonb_build_object('id',s.id,'user_id',s.user_id,'plan_id',s.plan_id,'plan_code',s.plan_code,
      'plan_type',s.plan_type,'plan_amount',s.plan_amount,'billing_cycle',s.billing_cycle,'features',s.features,'status',s.status,
      'subscription_start_date',s.subscription_start_date,'subscription_end_date',s.subscription_end_date,
      'product_id',product,'updated_at',s.updated_at) ORDER BY s.id)
    INTO subs FROM public.subscriptions s JOIN public.plans p ON p.id=s.plan_id
    WHERE s.user_id=u.id AND p.product_id=product AND s.is_organization_subscription IS NOT TRUE AND s.is_bulk_purchase IS NOT TRUE;
  SELECT jsonb_agg(jsonb_build_object('id',p.id,'plan_code',p.plan_code,'name',p.name,'business_type',p.business_type,
    'applicable_entities',to_jsonb(p.applicable_entities),'pricing_matrix',p.pricing_matrix,'base_features',p.base_features,
    'entity_config',p.entity_config,'display_order',p.display_order,'is_active',p.is_active,'product_id',p.product_id,'updated_at',p.updated_at) ORDER BY p.id)
    INTO plans FROM public.plans p WHERE p.id IN (SELECT (s->>'plan_id')::uuid FROM jsonb_array_elements(subs) s);
  body:=jsonb_build_object('version',1,'operationId',r.operation_id,'sourceHash',r.source_hash,'targetId',u.id,
    'identityOutcome',r.identity_outcome,'emailPolicy','forbidden','user',jsonb_build_object('id',u.id,'email',u.email,
      'isEmailVerified',u.is_email_verified,'updatedAt',u.updated_at,'primaryRole',u.user_metadata->>'role',
      'name',coalesce(nullif(trim(concat_ws(' ',u.user_metadata->>'first_name',u.user_metadata->>'last_name')),''),source_payload->>'name')),
    'subscriptions',subs,'plans',plans);
  -- Preserve PostgreSQL's exact numeric/text encoding through JavaScript hops.
  RETURN jsonb_build_object('operationId',r.operation_id,'sourceHash',r.source_hash,'targetId',u.id,
    'snapshot',body::text,'projectionHash',encode(sha256(convert_to(body::text,'UTF8')),'hex'));
END;
$$;


--
-- Name: zoho_is_active_import_approver("uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_is_active_import_approver"("p_actor" "uuid") RETURNS boolean
    LANGUAGE "sql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
  SELECT EXISTS(
    SELECT 1 FROM public.users u
    JOIN public.memberships m ON m.user_id=u.id
    JOIN public.membership_roles mr ON mr.membership_id=m.id
    JOIN public.roles r ON r.id=mr.role_id
    WHERE u.id=p_actor AND u.is_blocked IS FALSE
      AND m.org_id='00000000-0000-0000-0000-000000000001'::uuid
      AND m.status='active' AND r.name='super_admin'
  );
$$;


--
-- Name: zoho_list_candidate_erased_operations("uuid", "uuid", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_list_candidate_erased_operations"("p_actor" "uuid", "p_request" "uuid", "p_after" "uuid" DEFAULT NULL::"uuid") RETURNS "jsonb"
    LANGUAGE "plpgsql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE operation public.zoho_candidate_administration_operations; result jsonb;
BEGIN
 IF NOT public.zoho_is_active_import_approver(p_actor) THEN RETURN NULL; END IF;
 SELECT * INTO operation FROM public.zoho_candidate_administration_operations WHERE request_id=p_request AND context->>'action'='erase_connector';
 IF NOT FOUND THEN RETURN NULL; END IF;
 -- The private legacy enumerator binds the original immutable approval actor;
 -- current recovery authority was verified above. No new canonical effect.
 result:=public.zoho_list_candidate_erased_operations_before_recovery(operation.actor_id,p_request,p_after);
 -- Its live-original-actor check cannot be used after that actor is revoked.
 IF result IS NULL THEN
  WITH refs AS(SELECT r.operation_id FROM public.zoho_candidate_receipts r JOIN public.zoho_candidate_erased_operations e ON e.operation_id=r.operation_id
   WHERE r.approved_context->>'sourceOrgId'=operation.context->>'sourceOrgId' AND r.approved_context->>'externalId'=operation.context->>'externalId'
   AND (p_after IS NULL OR r.operation_id>p_after) ORDER BY r.operation_id LIMIT 501)
  SELECT operation.receipt||jsonb_build_object('erasedOperationIds',coalesce((SELECT jsonb_agg(operation_id ORDER BY operation_id) FROM(SELECT operation_id FROM refs ORDER BY operation_id LIMIT 500) shown),'[]'),
   'moreErasedOperations',(SELECT count(*)>500 FROM refs)) INTO result;
 END IF;
 RETURN result||jsonb_build_object('administrationVersion',operation.administration_version,'approvalActorId',operation.actor_id,
  'currentAdministration',(public.zoho_current_administration_receipt(p_request)->>'currentAdministration')::boolean,
  'applicationAcknowledged',operation.application_acknowledged_at IS NOT NULL);
END $$;


--
-- Name: zoho_list_candidate_erased_operations_before_recovery("uuid", "uuid", "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_list_candidate_erased_operations_before_recovery"("p_actor" "uuid", "p_request" "uuid", "p_after" "uuid" DEFAULT NULL::"uuid") RETURNS "jsonb"
    LANGUAGE "plpgsql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE operation public.zoho_candidate_administration_operations; ids jsonb; more boolean;
BEGIN
 IF NOT public.zoho_is_active_import_approver(p_actor) THEN RETURN NULL; END IF;
 SELECT * INTO operation FROM public.zoho_candidate_administration_operations WHERE request_id=p_request AND actor_id=p_actor AND context->>'action'='erase_connector';
 IF NOT FOUND THEN RETURN NULL; END IF;
 SELECT coalesce(jsonb_agg(operation_id ORDER BY operation_id),'[]') INTO ids FROM (
   SELECT r.operation_id FROM public.zoho_candidate_receipts r JOIN public.zoho_candidate_erased_operations e ON e.operation_id=r.operation_id
   WHERE r.approved_context->>'sourceOrgId'=operation.context->>'sourceOrgId' AND r.approved_context->>'externalId'=operation.context->>'externalId'
     AND (p_after IS NULL OR r.operation_id>p_after) ORDER BY r.operation_id LIMIT 500) refs;
 SELECT count(*)>500 INTO more FROM public.zoho_candidate_receipts r JOIN public.zoho_candidate_erased_operations e ON e.operation_id=r.operation_id
   WHERE r.approved_context->>'sourceOrgId'=operation.context->>'sourceOrgId' AND r.approved_context->>'externalId'=operation.context->>'externalId'
     AND (p_after IS NULL OR r.operation_id>p_after);
 RETURN jsonb_build_object('version',1,'requestId',p_request,'sourceOrgId',operation.context->>'sourceOrgId','externalId',operation.context->>'externalId',
   'targetId',operation.context->>'targetId','action','erase_connector','state','completed','scope','connector_only',
   'canonicalAccountPreserved',true,'oldDataRestored',false,'erasedOperationIds',ids,'moreErasedOperations',more,'emailPolicy','forbidden');
END $$;


--
-- Name: zoho_list_pending_candidate_administrations("uuid", "text", timestamp with time zone, "uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_list_pending_candidate_administrations"("p_actor" "uuid", "p_source_org" "text", "p_before_at" timestamp with time zone DEFAULT NULL::timestamp with time zone, "p_before_request" "uuid" DEFAULT NULL::"uuid") RETURNS "jsonb"
    LANGUAGE "plpgsql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
DECLARE items jsonb; next_cursor jsonb;
BEGIN
 IF NOT public.zoho_is_active_import_approver(p_actor) OR p_source_org IS NULL OR p_source_org !~ '^[0-9]{1,40}$'
  OR (p_before_at IS NULL)<>(p_before_request IS NULL) THEN RETURN NULL; END IF;
 WITH page AS(SELECT o.* FROM public.zoho_candidate_administration_operations o JOIN public.zoho_candidate_administration_fences f
   ON f.pending_request_id=o.request_id WHERE f.source_org_id=p_source_org AND o.application_acknowledged_at IS NULL
   AND (p_before_at IS NULL OR (o.created_at,o.request_id)<(p_before_at,p_before_request)) ORDER BY o.created_at DESC,o.request_id DESC LIMIT 51),
 shown AS(SELECT * FROM page ORDER BY created_at DESC,request_id DESC LIMIT 50)
 SELECT coalesce((SELECT jsonb_agg(jsonb_build_object('requestId',request_id,'actorId',actor_id,'action',context->>'action','sourceOrgId',context->>'sourceOrgId',
  'externalId',context->>'externalId','targetId',context->>'targetId','administrationVersion',administration_version,'createdAt',created_at) ORDER BY created_at DESC,request_id DESC) FROM shown),'[]'),
 CASE WHEN (SELECT count(*) FROM page)>50 THEN (SELECT jsonb_build_object('createdAt',created_at,'requestId',request_id) FROM shown ORDER BY created_at,request_id LIMIT 1) END INTO items,next_cursor;
 RETURN jsonb_build_object('version',1,'sourceOrgId',p_source_org,'items',items,'nextCursor',next_cursor,'emailPolicy','forbidden');
END $_$;


--
-- Name: zoho_preview_candidate_administration("uuid", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_preview_candidate_administration"("p_actor" "uuid", "p_context" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
 IF NOT public.zoho_is_active_import_approver(p_actor) THEN RETURN NULL; END IF;
 IF EXISTS(SELECT 1 FROM public.zoho_candidate_administration_operations WHERE administration_version=0
  AND context->>'sourceOrgId'=p_context->>'sourceOrgId' AND context->>'externalId'=p_context->>'externalId') THEN RETURN NULL; END IF;
 IF EXISTS(SELECT 1 FROM public.zoho_candidate_administration_fences WHERE source_org_id=p_context->>'sourceOrgId'
  AND external_id=p_context->>'externalId' AND pending_request_id IS NOT NULL) THEN RETURN NULL; END IF;
 RETURN public.zoho_preview_candidate_administration_before_recovery(p_actor,p_context);
END $$;


--
-- Name: zoho_preview_candidate_administration_before_recovery("uuid", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_preview_candidate_administration_before_recovery"("p_actor" "uuid", "p_context" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE snapshot jsonb; expiry timestamptz;
BEGIN
 snapshot:=public.zoho_candidate_administration_snapshot(p_actor,p_context);
 IF snapshot IS NULL THEN RETURN NULL; END IF;
 INSERT INTO public.zoho_candidate_administration_reviews(actor_id,review_hash,context) VALUES(p_actor,snapshot->>'reviewHash',p_context)
 ON CONFLICT(actor_id,review_hash) DO UPDATE SET expires_at=clock_timestamp()+interval '10 minutes';
 SELECT expires_at INTO expiry FROM public.zoho_candidate_administration_reviews WHERE actor_id=p_actor AND review_hash=snapshot->>'reviewHash';
 RETURN snapshot||jsonb_build_object('expiresAt',expiry);
END $$;


--
-- Name: zoho_preview_candidate_review("uuid", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_preview_candidate_review"("p_actor" "uuid", "p_context" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE snapshot jsonb; expiry timestamptz;
BEGIN
  IF NOT public.zoho_is_active_import_approver(p_actor) THEN RETURN NULL; END IF;
  snapshot:=public.zoho_candidate_review_snapshot(p_context);
  IF snapshot IS NULL THEN RETURN NULL; END IF;
  INSERT INTO public.zoho_candidate_reviews(actor_id,review_hash,context) VALUES(p_actor,snapshot->>'reviewHash',p_context)
    ON CONFLICT(actor_id,review_hash) DO UPDATE SET expires_at=clock_timestamp()+interval '10 minutes';
  SELECT expires_at INTO expiry FROM public.zoho_candidate_reviews WHERE actor_id=p_actor AND review_hash=snapshot->>'reviewHash';
  RETURN snapshot||jsonb_build_object('expiresAt',expiry);
END;
$$;


--
-- Name: zoho_private_boundary_safe_routine("oid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_private_boundary_safe_routine"("p_oid" "oid") RETURNS boolean
    LANGUAGE "sql" STABLE
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
 SELECT EXISTS(
  SELECT 1 FROM pg_proc p JOIN pg_depend d ON d.classid='pg_proc'::regclass
   AND d.objid=p.oid AND d.refclassid='pg_extension'::regclass AND d.deptype='e'
   JOIN pg_extension e ON e.oid=d.refobjid
  WHERE p.oid=p_oid AND ((e.extname='pg_graphql'
   AND encode(sha256(convert_to(pg_get_functiondef(p.oid),'UTF8')),'hex') IN (
    'f61f2f82caf3e62d73892d1767b3419fa1ce354371acca1636afd73f9f3b4840',
    '0e461d6c599638cc70f1e14d4175b3f002709e08b55e27b16b7b17245e9f00b8')
   AND EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='graphql' AND c.relname='seq_schema_version' AND c.relkind='S'))
   OR (e.extname='pg_net' AND e.extversion IN ('0.19.5','0.20.0')
    AND encode(sha256(convert_to(pg_get_functiondef(p.oid),'UTF8')),'hex') IN (
     'a314aa28b0562dc66cc6816ef80ac8572f0f8dad52a2384436aead7f5773e391',
     '0f55d7f307a02151f2ced9329d5b5ac8274a7099254fed625aaaa2722764a39b')))
 );
$$;


--
-- Name: zoho_provision_candidate("jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_provision_candidate"("p_grant" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended('zoho-source:'||(p_grant->>'sourceOrgId')||':'||(p_grant->>'externalId'),0));
 IF EXISTS(SELECT 1 FROM public.zoho_candidate_suppressions WHERE source_org_id=p_grant->>'sourceOrgId' AND external_id=p_grant->>'externalId' AND released_at IS NULL)
  OR EXISTS(SELECT 1 FROM public.zoho_candidate_erased_operations WHERE operation_id=(p_grant->>'operationId')::uuid) THEN
  RAISE EXCEPTION 'Connector source suppressed' USING ERRCODE='22023'; END IF;
 RETURN public.zoho_provision_candidate_before_administration(p_grant);
END $$;


--
-- Name: zoho_provision_candidate_before_administration("jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_provision_candidate_before_administration"("p_grant" "jsonb") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
#variable_conflict use_variable
DECLARE op uuid; actor uuid; target uuid; email text; display_name text; u public.users;
  plan public.plans; product uuid; learner_role uuid; membership uuid; subscription uuid;
  linked public.zoho_candidate_links; prior public.zoho_candidate_receipts; candidate_count integer;
  outcome text; activation text; projection jsonb; approved_context jsonb; review_context jsonb; reviewed jsonb;
BEGIN
  IF jsonb_typeof(p_grant) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(p_grant))<>20
    OR NOT p_grant ?& ARRAY['claimed','operationId','lease','leaseExpiresAt','approvalExpiresAt','actorId','connectionId','sourceOrgId','publisherOrganizationId','recordId','revision','configRevision','sourceHash','action','module','externalId','data','targetId','emailPolicy','candidateReviewHash']
    OR NOT public.zoho_validate_import_approval(p_grant) OR p_grant->>'module' IS DISTINCT FROM 'Candidates'
    OR p_grant->>'action' IS DISTINCT FROM 'provision_candidate' THEN
    RAISE EXCEPTION 'Canonical approval unavailable' USING ERRCODE='22023';
  END IF;
  approved_context:=p_grant-ARRAY['claimed','operationId','lease','leaseExpiresAt','approvalExpiresAt','data'];
  op:=(p_grant->>'operationId')::uuid; actor:=(p_grant->>'actorId')::uuid; target:=(p_grant->>'targetId')::uuid;
  email:=p_grant->'data'->>'email'; display_name:=p_grant->'data'->>'name';
  IF (SELECT count(*) FROM jsonb_object_keys(p_grant->'data'))<>2 OR email IS NULL OR display_name IS NULL
    OR email<>lower(trim(email)) OR length(email)>320 OR email !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$'
    OR length(trim(display_name)) NOT BETWEEN 2 AND 150 OR display_name<>trim(display_name) THEN
    RAISE EXCEPTION 'Candidate fields require review' USING ERRCODE='22023';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('zoho-operation:'||op::text,0));
  SELECT * INTO prior FROM public.zoho_candidate_receipts WHERE operation_id=op;
  IF FOUND THEN
    IF prior.approved_context<>approved_context OR prior.source_hash<>p_grant->>'sourceHash' OR prior.connection_id<>(p_grant->>'connectionId')::uuid
      OR prior.record_id<>(p_grant->>'recordId')::uuid OR prior.record_revision<>(p_grant->>'revision')::integer
      OR (target IS NOT NULL AND target<>prior.user_id) THEN
      RAISE EXCEPTION 'Operation conflict' USING ERRCODE='40001';
    END IF;
    RETURN public.zoho_find_candidate_receipt(op,prior.source_hash);
  END IF;
  -- Hold matching human evidence while mutating, so revocation serializes with commit.
  PERFORM 1 FROM public.zoho_import_approvals a WHERE a.actor_id=actor AND a.connection_id=(p_grant->>'connectionId')::uuid
    AND a.revoked_at IS NULL AND a.expires_at>clock_timestamp() AND EXISTS(
      SELECT 1 FROM jsonb_array_elements(a.manifest->'items') i WHERE i->>'recordId'=p_grant->>'recordId'
        AND i->>'revision'=p_grant->>'revision' AND i->>'sourceHash'=p_grant->>'sourceHash') FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Approval changed' USING ERRCODE='40001'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('zoho-email:'||email,0));
  PERFORM pg_advisory_xact_lock(hashtextextended('zoho-source:'||(p_grant->>'sourceOrgId')||':'||(p_grant->>'externalId'),0));
  SELECT * INTO linked FROM public.zoho_candidate_links
    WHERE source_org_id=p_grant->>'sourceOrgId' AND external_id=p_grant->>'externalId' FOR UPDATE;
  IF FOUND AND target IS NOT NULL AND linked.user_id<>target THEN
    RAISE EXCEPTION 'Source identity linkage requires review' USING ERRCODE='22023';
  END IF;
  SELECT count(*) INTO candidate_count FROM public.users WHERE lower(trim(users.email))=email;
  IF candidate_count>1 THEN RAISE EXCEPTION 'Ambiguous canonical identity' USING ERRCODE='22023'; END IF;
  SELECT * INTO u FROM public.users WHERE lower(trim(users.email))=email FOR UPDATE;
  IF FOUND THEN
    IF (target IS NOT NULL AND target IS DISTINCT FROM u.id) OR u.is_blocked IS DISTINCT FROM false THEN
      RAISE EXCEPTION 'Canonical target requires review' USING ERRCODE='22023';
    END IF;
  ELSIF target IS NOT NULL THEN RAISE EXCEPTION 'Canonical target changed' USING ERRCODE='40001';
  END IF;
  -- Lock all rows contributing to the reviewed canonical decision. Locking the
  -- user also fences FK-backed membership/subscription inserts until commit.
  PERFORM 1 FROM public.products p WHERE p.code='skillpassport' FOR SHARE;
  PERFORM 1 FROM public.roles r WHERE (u.id IS NULL AND r.name='learner') OR r.id IN(
    SELECT mr.role_id FROM public.membership_roles mr JOIN public.memberships m ON m.id=mr.membership_id WHERE m.user_id=u.id) ORDER BY r.id FOR SHARE;
  PERFORM 1 FROM public.memberships m WHERE m.user_id=u.id ORDER BY m.id FOR UPDATE;
  PERFORM 1 FROM public.membership_roles mr JOIN public.memberships m ON m.id=mr.membership_id WHERE m.user_id=u.id ORDER BY mr.membership_id,mr.role_id FOR SHARE OF mr;
  PERFORM 1 FROM public.membership_products mp JOIN public.memberships m ON m.id=mp.membership_id WHERE m.user_id=u.id ORDER BY mp.membership_id,mp.product_id FOR SHARE OF mp;
  PERFORM 1 FROM public.subscriptions s WHERE s.user_id=u.id ORDER BY s.id FOR SHARE;
  PERFORM 1 FROM public.plans p WHERE p.product_id IN(SELECT id FROM public.products WHERE code='skillpassport') ORDER BY p.id FOR SHARE;
  PERFORM 1 FROM public.organization_products op WHERE op.product_id IN(SELECT id FROM public.products WHERE code='skillpassport') ORDER BY op.org_id FOR SHARE;
  review_context:=jsonb_build_object('connectionId',p_grant->'connectionId','sourceOrgId',p_grant->'sourceOrgId','recordId',p_grant->'recordId',
    'revision',p_grant->'revision','configRevision',p_grant->'configRevision','sourceHash',p_grant->'sourceHash','externalId',p_grant->'externalId',
    'data',p_grant->'data','targetId',p_grant->'targetId','emailPolicy','forbidden');
  -- This repeats all version-readiness checks under the contributing row locks
  -- before any identity, entitlement, source-link, receipt or outbox mutation.
  reviewed:=public.zoho_candidate_review_snapshot(review_context);
  IF reviewed IS NULL OR reviewed->>'reviewHash' IS DISTINCT FROM p_grant->>'candidateReviewHash'
    OR reviewed->>'decision' NOT IN ('create','preserve_existing') THEN
    RAISE EXCEPTION 'Canonical candidate review changed' USING ERRCODE='40001';
  END IF;
  SELECT id INTO STRICT product FROM public.products WHERE code='skillpassport' FOR SHARE;
  IF u.id IS NULL THEN
    SELECT * INTO STRICT plan FROM public.plans WHERE plan_code='freemium' FOR SHARE;
    IF plan.is_active IS DISTINCT FROM true OR plan.product_id<>product OR plan.business_type<>'b2c'
      OR NOT ('all'=ANY(plan.applicable_entities) OR 'learner'=ANY(plan.applicable_entities))
      OR jsonb_typeof(plan.pricing_matrix->'all'->'monthly') IS DISTINCT FROM 'number'
      OR jsonb_typeof(plan.pricing_matrix->'all'->'yearly') IS DISTINCT FROM 'number'
      OR (plan.pricing_matrix->'all'->>'monthly')::numeric<>0
      OR (plan.pricing_matrix->'all'->>'yearly')::numeric<>0
      OR jsonb_typeof(plan.base_features) IS DISTINCT FROM 'array'
      OR NOT plan.base_features @> '["learner_profile_creation","basic_opportunity_view"]'::jsonb THEN
      RAISE EXCEPTION 'Discover catalog requires validation' USING ERRCODE='22023';
    END IF;
    SELECT id INTO STRICT learner_role FROM public.roles WHERE name='learner';
    PERFORM 1 FROM public.organizations WHERE id='00000000-0000-0000-0000-000000000001'::uuid;
    IF NOT FOUND THEN RAISE EXCEPTION 'Independent learner context unavailable' USING ERRCODE='22023'; END IF;
    -- Membership product grants only take effect inside an enabled organization product.
    PERFORM 1 FROM public.organization_products WHERE org_id='00000000-0000-0000-0000-000000000001'::uuid
      AND product_id=product AND active IS TRUE FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Independent learner product is unavailable' USING ERRCODE='22023'; END IF;
    BEGIN
      -- An invalid password-hash sentinel grants no password login; ownership remains unverified.
      PERFORM public.zoho_assert_private_identity_boundary();
      INSERT INTO public.users(email,password_hash,is_email_verified,is_blocked,user_metadata)
      VALUES(email,'!zoho-import-no-password!',false,false,jsonb_build_object('first_name',split_part(display_name,' ',1),
        'last_name',trim(substr(display_name,length(split_part(display_name,' ',1))+1)),'role','learner','activation_pending',true)) RETURNING * INTO u;
    EXCEPTION WHEN unique_violation THEN
      -- A concurrent normal signup winning this identity invalidates the reviewed create intent.
      RAISE EXCEPTION 'Canonical identity changed; review the winning account' USING ERRCODE='40001';
    END;
    INSERT INTO public.memberships(user_id,org_id,status) VALUES(u.id,'00000000-0000-0000-0000-000000000001','active') RETURNING id INTO membership;
    INSERT INTO public.membership_roles(membership_id,role_id) VALUES(membership,learner_role);
    INSERT INTO public.membership_products(membership_id,product_id) VALUES(membership,product);
    INSERT INTO public.subscriptions(user_id,plan_id,full_name,email,plan_code,plan_type,plan_amount,billing_cycle,features,status,
      auto_renew,subscription_start_date,is_organization_subscription,is_bulk_purchase,product_id,metadata)
    VALUES(u.id,plan.id,display_name,email,'freemium',plan.name,0,'lifetime',plan.base_features,'active',false,now(),false,false,product,
      '{"origin":"zoho_recruit","emailPolicy":"forbidden"}') RETURNING id INTO subscription;
    outcome:='created'; activation:='activation_pending';
  ELSE
    -- Existing roles, credentials, verification, profiles and subscriptions stay intact.
    -- Additional contexts and sponsorship-only access need their reviewed resolver before support.
    -- One and the same active learner membership must carry usable product access.
    -- Hold all contributing rows through commit so concurrent revocation serializes.
    PERFORM 1 FROM public.memberships m JOIN public.membership_roles mr ON mr.membership_id=m.id
      JOIN public.roles r ON r.id=mr.role_id
      JOIN public.membership_products mp ON mp.membership_id=m.id AND mp.product_id=product
      JOIN public.organization_products org_product ON org_product.org_id=m.org_id AND org_product.product_id=product
      WHERE m.user_id=u.id AND m.status='active' AND r.name='learner' AND org_product.active IS TRUE
      ORDER BY m.id LIMIT 1 FOR SHARE OF m,mr,r,mp,org_product;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'Existing learner product context requires review' USING ERRCODE='22023';
    END IF;
    IF NOT EXISTS(SELECT 1 FROM public.subscriptions s JOIN public.plans p ON p.id=s.plan_id
        WHERE s.user_id=u.id AND p.product_id=product AND s.status IN ('active','grace_period')
          AND s.is_organization_subscription IS NOT TRUE AND s.is_bulk_purchase IS NOT TRUE
          AND (s.subscription_end_date IS NULL OR s.subscription_end_date>clock_timestamp())) THEN
      RAISE EXCEPTION 'Existing learner context or entitlement requires review' USING ERRCODE='22023';
    END IF;
    outcome:='existing_access_preserved'; activation:=CASE WHEN coalesce(u.user_metadata->>'activation_pending','false')='true' THEN 'activation_pending' ELSE 'existing_sign_in_preserved' END;
  END IF;
  INSERT INTO public.zoho_candidate_links(source_org_id,external_id,user_id)
    VALUES(p_grant->>'sourceOrgId',p_grant->>'externalId',u.id) ON CONFLICT(source_org_id,external_id) DO NOTHING;
  INSERT INTO public.zoho_candidate_receipts(operation_id,connection_id,record_id,record_revision,approved_context,source_hash,user_id,identity_outcome,activation_state)
    VALUES(op,(p_grant->>'connectionId')::uuid,(p_grant->>'recordId')::uuid,(p_grant->>'revision')::integer,approved_context,p_grant->>'sourceHash',u.id,outcome,activation);
  projection:=jsonb_build_object('operationId',op,'sourceHash',p_grant->>'sourceHash','userId',u.id,'email',u.email,
    'name',display_name,'identityOutcome',outcome,'activationState',activation,'emailPolicy','forbidden','subscriptionId',subscription,
    'membershipId',membership,'organizationId',CASE WHEN outcome='created' THEN '00000000-0000-0000-0000-000000000001' ELSE NULL END,
    'userUpdatedAt',u.updated_at,'userMetadata',CASE WHEN outcome='created' THEN u.user_metadata ELSE NULL END,'isEmailVerified',u.is_email_verified,'version',1);
  INSERT INTO public.zoho_candidate_outbox(operation_id,user_id,payload) VALUES(op,u.id,projection);
  IF (p_grant->>'leaseExpiresAt')::timestamptz<=clock_timestamp() OR NOT public.zoho_validate_import_approval(p_grant) THEN
    RAISE EXCEPTION 'Execution authority expired' USING ERRCODE='40001';
  END IF;
  RETURN public.zoho_find_candidate_receipt(op,p_grant->>'sourceHash');
END;
$_$;


--
-- Name: zoho_record_candidate_publication("uuid", "uuid", boolean); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_record_candidate_publication"("p_operation" "uuid", "p_lease" "uuid", "p_published" boolean) RETURNS boolean
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
BEGIN
  IF p_published IS NULL THEN RETURN false; END IF;
  UPDATE public.zoho_candidate_outbox SET publication_lease=NULL,publication_expires_at=NULL,
    published_at=CASE WHEN p_published THEN clock_timestamp() ELSE published_at END,
    last_error=CASE WHEN p_published THEN 'CONFIRMATION_PENDING' ELSE 'PUBLICATION_FAILED' END
    WHERE operation_id=p_operation AND publication_lease=p_lease AND publication_expires_at>clock_timestamp() AND delivered_at IS NULL;
  RETURN FOUND;
END;
$$;


--
-- Name: zoho_record_candidate_publications("uuid"[], "uuid", boolean); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_record_candidate_publications"("p_operations" "uuid"[], "p_lease" "uuid", "p_published" boolean) RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE op uuid; results jsonb:='[]'::jsonb;
BEGIN
 IF p_lease IS NULL OR p_published IS NULL OR p_operations IS NULL OR cardinality(p_operations) NOT BETWEEN 1 AND 10
  OR array_ndims(p_operations)<>1 OR array_position(p_operations,NULL) IS NOT NULL
  OR (SELECT count(DISTINCT value) FROM unnest(p_operations) value)<>cardinality(p_operations)
 THEN RAISE EXCEPTION 'Invalid publication batch' USING ERRCODE='22023'; END IF;
 FOREACH op IN ARRAY p_operations LOOP
  results:=results||jsonb_build_array(jsonb_build_object('operationId',op,
   'recorded',public.zoho_record_candidate_publication(op,p_lease,p_published)));
 END LOOP;
 RETURN results;
END;
$$;


--
-- Name: zoho_record_import_approval("uuid", "jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_record_import_approval"("p_actor" "uuid", "p_manifest" "jsonb") RETURNS boolean
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
DECLARE existing public.zoho_import_approvals; normalized jsonb; item jsonb;
BEGIN
  IF NOT public.zoho_is_active_import_approver(p_actor) OR p_manifest IS NULL THEN RETURN false; END IF;
  IF jsonb_typeof(p_manifest) IS DISTINCT FROM 'object' OR
    (SELECT count(*) FROM jsonb_object_keys(p_manifest))<>8 OR
    NOT p_manifest ?& ARRAY['requestId','connectionId','sourceOrgId','publisherOrganizationId','configRevision','items','reason','emailPolicy'] OR
    p_manifest->>'emailPolicy' IS DISTINCT FROM 'forbidden' OR jsonb_typeof(p_manifest->'items') IS DISTINCT FROM 'array' THEN RETURN false; END IF;
  IF EXISTS(SELECT 1 FROM unnest(ARRAY['requestId','connectionId','sourceOrgId','publisherOrganizationId','configRevision','reason','emailPolicy']) k WHERE p_manifest->>k IS NULL) THEN RETURN false; END IF;
  IF jsonb_array_length(p_manifest->'items') NOT BETWEEN 1 AND 50 OR
    length(trim(p_manifest->>'reason')) NOT BETWEEN 3 AND 500 OR p_manifest->>'reason'<>trim(p_manifest->>'reason') OR
    p_manifest->>'sourceOrgId' !~ '^\d{1,40}$' OR (p_manifest->>'configRevision')::integer<1 OR
    (p_manifest->>'publisherOrganizationId')::uuid IS NULL OR (p_manifest->>'connectionId')::uuid IS NULL OR
    (p_manifest->>'requestId')::uuid IS NULL THEN RETURN false; END IF;
  FOR item IN SELECT value FROM jsonb_array_elements(p_manifest->'items') LOOP
    IF EXISTS(SELECT 1 FROM unnest(ARRAY['recordId','revision','sourceHash','module','externalId']) k WHERE item->>k IS NULL) THEN RETURN false; END IF;
    IF jsonb_typeof(item) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(item))<>(CASE WHEN item->>'module'='Candidates' THEN 7 ELSE 6 END) OR
      NOT item ?& ARRAY['recordId','revision','sourceHash','module','externalId','targetId'] OR
      (item->>'recordId')::uuid IS NULL OR (item->>'revision')::integer<1 OR
      item->>'sourceHash' !~ '^[a-f0-9]{64}$' OR item->>'module' NOT IN ('Candidates','Job_Openings') OR
      item->>'externalId' !~ '^\d{1,40}$' OR
      (item->'targetId'<>'null'::jsonb AND (item->>'targetId')::uuid IS NULL) THEN RETURN false; END IF;
    IF item->>'module'='Candidates' AND NOT EXISTS(
      SELECT 1 FROM public.zoho_candidate_reviews r WHERE r.actor_id=p_actor AND r.review_hash=item->>'candidateReviewHash'
        AND r.expires_at>clock_timestamp() AND r.context->>'connectionId'=p_manifest->>'connectionId'
        AND r.context->>'sourceOrgId'=p_manifest->>'sourceOrgId' AND r.context->>'recordId'=item->>'recordId'
        AND r.context->>'revision'=item->>'revision' AND r.context->>'configRevision'=p_manifest->>'configRevision'
        AND r.context->>'sourceHash'=item->>'sourceHash' AND r.context->>'externalId'=item->>'externalId'
        AND r.context->'targetId'=item->'targetId' AND public.zoho_verify_candidate_review(p_actor,r.context,r.review_hash)
    ) THEN RETURN false; END IF;
  END LOOP;
  IF (SELECT count(DISTINCT value->>'recordId') FROM jsonb_array_elements(p_manifest->'items'))<>jsonb_array_length(p_manifest->'items') THEN RETURN false; END IF;
  SELECT jsonb_set(p_manifest,'{items}',jsonb_agg(value ORDER BY value->>'recordId')) INTO normalized FROM jsonb_array_elements(p_manifest->'items');
  -- Concurrent identical retries converge; the original expiry never extends.
  INSERT INTO public.zoho_import_approvals(actor_id,connection_id,request_id,manifest)
    VALUES(p_actor,(p_manifest->>'connectionId')::uuid,(p_manifest->>'requestId')::uuid,normalized)
    ON CONFLICT(connection_id,request_id) DO NOTHING;
  SELECT * INTO STRICT existing FROM public.zoho_import_approvals
    WHERE connection_id=(p_manifest->>'connectionId')::uuid AND request_id=(p_manifest->>'requestId')::uuid;
  RETURN existing.actor_id=p_actor AND existing.manifest=normalized AND existing.revoked_at IS NULL AND existing.expires_at>clock_timestamp();
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END;
$_$;


--
-- Name: zoho_reserve_candidate_deliveries("uuid"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_reserve_candidate_deliveries"("p_lease" "uuid") RETURNS "jsonb"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE item record; messages jsonb:='[]';
BEGIN
  IF p_lease IS NULL THEN RAISE EXCEPTION 'Lease required' USING ERRCODE='22023'; END IF;
  FOR item IN SELECT o.operation_id,r.source_hash FROM public.zoho_candidate_outbox o
    JOIN public.zoho_candidate_receipts r ON r.operation_id=o.operation_id
    WHERE o.delivered_at IS NULL AND r.state='projection_pending' AND r.user_id IS NOT NULL
      AND o.publication_attempts<8 AND o.next_attempt_at<=clock_timestamp()
      AND (o.publication_lease IS NULL OR o.publication_expires_at<=clock_timestamp())
    ORDER BY o.next_attempt_at,o.operation_id LIMIT 10 FOR UPDATE OF o SKIP LOCKED LOOP
    UPDATE public.zoho_candidate_outbox SET publication_attempts=publication_attempts+1,
      publication_lease=p_lease,publication_expires_at=clock_timestamp()+interval '1 minute',
      next_attempt_at=clock_timestamp()+make_interval(secs=>least(3600,120*power(2,publication_attempts)::integer)),
      last_error='CONFIRMATION_PENDING' WHERE operation_id=item.operation_id;
    messages:=messages||jsonb_build_array(jsonb_build_object('operationId',item.operation_id,'sourceHash',item.source_hash,'lease',p_lease));
  END LOOP;
  RETURN messages;
END;
$$;


--
-- Name: zoho_validate_import_approval("jsonb"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_validate_import_approval"("p_grant" "jsonb") RETURNS boolean
    LANGUAGE "plpgsql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $_$
BEGIN
  IF p_grant IS NULL OR EXISTS(SELECT 1 FROM unnest(ARRAY['operationId','lease','leaseExpiresAt','actorId','connectionId','sourceOrgId','publisherOrganizationId','recordId','revision','configRevision','sourceHash','action','module','externalId','emailPolicy']) k WHERE p_grant->>k IS NULL) OR NOT p_grant ? 'targetId' THEN RETURN false; END IF;
  IF (p_grant->>'operationId')::uuid IS NULL OR (p_grant->>'lease')::uuid IS NULL THEN RETURN false; END IF;
  IF jsonb_typeof(p_grant) IS DISTINCT FROM 'object' OR p_grant->>'emailPolicy' IS DISTINCT FROM 'forbidden' OR
    p_grant->'claimed' IS DISTINCT FROM 'true'::jsonb OR jsonb_typeof(p_grant->'data') IS DISTINCT FROM 'object' OR
    (p_grant->>'leaseExpiresAt')::timestamptz<=statement_timestamp() OR
    p_grant->>'sourceHash' IS DISTINCT FROM encode(sha256(convert_to((p_grant->'data')::text,'UTF8')),'hex') OR
    NOT public.zoho_is_active_import_approver((p_grant->>'actorId')::uuid) OR
    NOT ((p_grant->>'module'='Candidates' AND p_grant->>'action'='provision_candidate') OR
         (p_grant->>'module'='Job_Openings' AND p_grant->>'action'='apply_job')) THEN RETURN false; END IF;
  RETURN EXISTS(SELECT 1 FROM public.zoho_import_approvals a CROSS JOIN LATERAL jsonb_array_elements(a.manifest->'items') item
    WHERE a.actor_id=(p_grant->>'actorId')::uuid AND a.connection_id=(p_grant->>'connectionId')::uuid
      AND a.revoked_at IS NULL AND a.expires_at>=greatest((p_grant->>'leaseExpiresAt')::timestamptz,statement_timestamp())
      AND a.manifest->>'sourceOrgId'=p_grant->>'sourceOrgId'
      AND a.manifest->>'publisherOrganizationId'=p_grant->>'publisherOrganizationId'
      AND (a.manifest->>'configRevision')::integer=(p_grant->>'configRevision')::integer
      AND item->>'recordId'=p_grant->>'recordId' AND item->>'revision'=p_grant->>'revision'
      AND item->>'sourceHash'=p_grant->>'sourceHash' AND item->>'module'=p_grant->>'module'
      AND item->>'externalId'=p_grant->>'externalId' AND item->'targetId'=p_grant->'targetId'
      AND (item->>'module'<>'Candidates' OR (item->>'candidateReviewHash' ~ '^[a-f0-9]{64}$' AND item->>'candidateReviewHash'=p_grant->>'candidateReviewHash')));
EXCEPTION WHEN invalid_text_representation OR datetime_field_overflow OR numeric_value_out_of_range THEN RETURN false;
END;
$_$;


--
-- Name: zoho_verify_candidate_review("uuid", "jsonb", "text"); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION "public"."zoho_verify_candidate_review"("p_actor" "uuid", "p_context" "jsonb", "p_review_hash" "text") RETURNS boolean
    LANGUAGE "sql" STABLE SECURITY DEFINER
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
  SELECT public.zoho_is_active_import_approver(p_actor) AND EXISTS(
    SELECT 1 FROM public.zoho_candidate_reviews r WHERE r.actor_id=p_actor AND r.review_hash=p_review_hash AND r.context=p_context AND r.expires_at>statement_timestamp()
      AND public.zoho_candidate_review_snapshot(r.context)->>'reviewHash'=r.review_hash
      AND public.zoho_candidate_review_snapshot(r.context)->>'decision' IN ('create','preserve_existing'));
$$;


--
-- Name: addon_catalog; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."addon_catalog" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "product_id" "uuid" NOT NULL,
    "category" "text" NOT NULL,
    "feature_key" "text" NOT NULL,
    "feature_name" "text" NOT NULL,
    "feature_value" "text",
    "description" "text",
    "price_monthly" numeric(10,2),
    "price_annual" numeric(10,2),
    "target_roles" "text"[] DEFAULT '{}'::"text"[],
    "icon" "text",
    "display_order" integer DEFAULT 0,
    "is_active" boolean DEFAULT true,
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"(),
    "benefits" "text"[] DEFAULT '{}'::"text"[] NOT NULL,
    "currency" character varying(3),
    "minor_unit" smallint,
    "monthly_enabled" boolean DEFAULT false NOT NULL,
    "annual_enabled" boolean DEFAULT false NOT NULL,
    "monthly_label" "text",
    "annual_label" "text",
    "monthly_duration_months" integer,
    "annual_duration_months" integer,
    "fulfilment_kind" "text",
    "target_feature_key" "text",
    "fulfilment_quantity" integer,
    "fulfilment_duration_days" integer,
    "requires_organization" boolean DEFAULT false NOT NULL,
    "allow_repeat_purchase" boolean DEFAULT false NOT NULL,
    CONSTRAINT "addon_catalog_annual_duration_months_check" CHECK (("annual_duration_months" > 0)),
    CONSTRAINT "addon_catalog_category_check" CHECK (("category" = ANY (ARRAY['capacity'::"text", 'branding'::"text", 'content'::"text", 'learning'::"text", 'assessments'::"text", 'certificates'::"text", 'analytics'::"text", 'integrations'::"text", 'security'::"text", 'support'::"text"]))),
    CONSTRAINT "addon_catalog_currency_check" CHECK ((("currency")::"text" ~ '^[A-Z]{3}$'::"text")),
    CONSTRAINT "addon_catalog_fulfilment_duration_days_check" CHECK (("fulfilment_duration_days" > 0)),
    CONSTRAINT "addon_catalog_fulfilment_kind_check" CHECK (("fulfilment_kind" = ANY (ARRAY['access'::"text", 'credits'::"text", 'numeric_limit'::"text", 'opportunity_visibility'::"text", 'tenant_visibility'::"text"]))),
    CONSTRAINT "addon_catalog_fulfilment_quantity_check" CHECK (("fulfilment_quantity" > 0)),
    CONSTRAINT "addon_catalog_minor_unit_check" CHECK ((("minor_unit" >= 0) AND ("minor_unit" <= 4))),
    CONSTRAINT "addon_catalog_monthly_duration_months_check" CHECK (("monthly_duration_months" > 0))
);


--
-- Name: audit_logs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."audit_logs" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "user_id" "uuid",
    "action" "text",
    "metadata" "jsonb",
    "ip_address" "text",
    "user_agent" "text",
    "created_at" timestamp with time zone DEFAULT "now"(),
    "org_id" "uuid"
);


--
-- Name: bundle_features; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."bundle_features" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "bundle_id" "uuid" NOT NULL,
    "feature_key" "text" NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"()
);


--
-- Name: bundle_purchases; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."bundle_purchases" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "user_id" "uuid" NOT NULL,
    "product_id" "uuid",
    "bundle_id" "uuid" NOT NULL,
    "billing_period" character varying(20) NOT NULL,
    "price_at_purchase" numeric(10,2) NOT NULL,
    "discount_applied" integer DEFAULT 0,
    "razorpay_order_id" "text",
    "razorpay_payment_id" "text",
    "razorpay_signature" "text",
    "status" character varying(20) DEFAULT 'active'::character varying NOT NULL,
    "start_date" timestamp with time zone DEFAULT "now"() NOT NULL,
    "end_date" timestamp with time zone,
    "auto_renew" boolean DEFAULT true,
    "cancelled_at" timestamp with time zone,
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"()
);


--
-- Name: bundles; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."bundles" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "product_id" "uuid" NOT NULL,
    "name" character varying(255) NOT NULL,
    "slug" character varying(255) NOT NULL,
    "description" "text",
    "target_roles" "text"[] DEFAULT '{}'::"text"[],
    "monthly_price" numeric(10,2),
    "annual_price" numeric(10,2),
    "discount_percentage" integer DEFAULT 0,
    "is_active" boolean DEFAULT true,
    "display_order" integer DEFAULT 0,
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"()
);


--
-- Name: email_verifications; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."email_verifications" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "user_id" "uuid" NOT NULL,
    "token_hash" "text" NOT NULL,
    "used" boolean DEFAULT false,
    "expires_at" timestamp with time zone NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"()
);


--
-- Name: events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."events" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "event_id" "text" NOT NULL,
    "event_type" "text" NOT NULL,
    "status" "text" DEFAULT 'received'::"text" NOT NULL,
    "processed_at" timestamp with time zone,
    "error_message" "text",
    "retry_count" integer DEFAULT 0,
    "payload" "jsonb" NOT NULL,
    "user_id" "uuid",
    "subscription_id" "uuid",
    "razorpay_payment_id" "text",
    "created_at" timestamp with time zone DEFAULT "now"(),
    CONSTRAINT "events_status_check" CHECK (("status" = ANY (ARRAY['received'::"text", 'processing'::"text", 'completed'::"text", 'failed'::"text", 'skipped'::"text"])))
);


--
-- Name: feature_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."feature_keys" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "product_id" "uuid" NOT NULL,
    "key" "text" NOT NULL,
    "role" "text" NOT NULL,
    "nav_group" "text",
    "nav_label" "text" NOT NULL,
    "nav_path" "text" NOT NULL,
    "display_order" integer DEFAULT 0,
    "is_active" boolean DEFAULT true,
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"()
);


--
-- Name: TABLE "feature_keys"; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE "public"."feature_keys" IS 'Canonical catalog of grantable admin-dashboard feature keys, scoped per product and role. Source of truth for Hybrid-plan feature grants — see sanitizeHybridFeatures in hybrid-subscription.ts.';


--
-- Name: COLUMN "feature_keys"."key"; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN "public"."feature_keys"."key" IS 'Stable machine key, e.g. learner_enrollment. Unique per (product_id, role).';


--
-- Name: COLUMN "feature_keys"."role"; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN "public"."feature_keys"."role" IS 'The dashboard role this nav item belongs to, e.g. college_admin, school_admin, university_admin.';


--
-- Name: COLUMN "feature_keys"."is_active"; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN "public"."feature_keys"."is_active" IS 'Soft-disable a key without deleting history. Inactive keys are never offered for granting and never enforced.';


--
-- Name: invites; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."invites" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "email" "text" NOT NULL,
    "org_id" "uuid" NOT NULL,
    "role" "text"[] DEFAULT '{member}'::"text"[],
    "token_hash" "text",
    "expires_at" timestamp with time zone,
    "accepted" boolean DEFAULT false,
    "invited_by" "uuid",
    "accepted_at" timestamp with time zone,
    "created_at" timestamp with time zone DEFAULT "now"()
);


--
-- Name: membership_permission_grants; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."membership_permission_grants" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "membership_id" "uuid" NOT NULL,
    "permission_key" "text" NOT NULL,
    "granted_by" "uuid",
    "created_at" timestamp with time zone DEFAULT "now"() NOT NULL
);


--
-- Name: TABLE "membership_permission_grants"; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE "public"."membership_permission_grants" IS 'Additive per-member permission grants. Revocation = delete. granted_by is the granting user (revoke rights enforced in RPC: granter only, or org owner).';


--
-- Name: membership_products; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."membership_products" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "membership_id" "uuid" NOT NULL,
    "product_id" "uuid" NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"()
);


--
-- Name: membership_roles; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."membership_roles" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "membership_id" "uuid" NOT NULL,
    "role_id" "uuid" NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"()
);


--
-- Name: memberships; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."memberships" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "user_id" "uuid" NOT NULL,
    "org_id" "uuid" NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"(),
    "status" "text" DEFAULT 'active'::"text" NOT NULL,
    CONSTRAINT "memberships_status_check" CHECK (("status" = ANY (ARRAY['active'::"text", 'inactive'::"text", 'suspended'::"text", 'expired'::"text"])))
);


--
-- Name: oauth_accounts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."oauth_accounts" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "user_id" "uuid",
    "provider" "text" NOT NULL,
    "provider_user_id" "text" NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"()
);


--
-- Name: organization_products; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."organization_products" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "org_id" "uuid" NOT NULL,
    "product_id" "uuid" NOT NULL,
    "active" boolean DEFAULT true,
    "created_at" timestamp with time zone DEFAULT "now"()
);


--
-- Name: organizations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."organizations" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "name" "text",
    "slug" "text" NOT NULL,
    "created_by" "uuid",
    "created_at" timestamp with time zone DEFAULT "now"(),
    "metadata" "jsonb" DEFAULT '{}'::"jsonb",
    "deleted_at" timestamp with time zone
);


--
-- Name: COLUMN "organizations"."name"; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN "public"."organizations"."name" IS 'Organization name. Can be NULL temporarily during recruiter onboarding (first 24 hours after creation). Must be set during onboarding Step 1.';


--
-- Name: COLUMN "organizations"."deleted_at"; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN "public"."organizations"."deleted_at" IS 'Set by admin soft-delete. NULL means active. Application code must filter deleted_at IS NULL for normal listings.';


--
-- Name: password_resets; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."password_resets" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "user_id" "uuid" NOT NULL,
    "token_hash" "text" NOT NULL,
    "used" boolean DEFAULT false,
    "expires_at" timestamp with time zone NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"()
);


--
-- Name: permissions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."permissions" (
    "key" "text" NOT NULL,
    "label" "text" NOT NULL,
    "group_name" "text" NOT NULL,
    "delegable" boolean DEFAULT false NOT NULL,
    "is_active" boolean DEFAULT true NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"() NOT NULL
);


--
-- Name: TABLE "permissions"; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE "public"."permissions" IS 'Canonical catalog of action permission keys. Source of truth for role defaults, member grants, and subscription plan operation rules. Seeded by seed_permission_catalog.';


--
-- Name: plan_role_permissions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."plan_role_permissions" (
    "plan_id" "uuid" NOT NULL,
    "revision_id" "uuid" NOT NULL,
    "permission_key" "text" NOT NULL,
    "role_id" "uuid" NOT NULL
);


--
-- Name: TABLE "plan_role_permissions"; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE "public"."plan_role_permissions" IS 'Per-plan, per-revision allowed roles for subscription operation permissions (subscription.*). Backfilled from publication-event canonical_plan operationRoles (Phase D); replaces that embedded config as the enforcement source.';


--
-- Name: plans; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."plans" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "plan_code" "text" NOT NULL,
    "name" "text" NOT NULL,
    "business_type" "text" NOT NULL,
    "applicable_entities" "text"[] DEFAULT '{}'::"text"[] NOT NULL,
    "pricing_matrix" "jsonb" DEFAULT '{}'::"jsonb" NOT NULL,
    "base_features" "jsonb" DEFAULT '[]'::"jsonb",
    "entity_config" "jsonb" DEFAULT '{}'::"jsonb",
    "display_order" integer DEFAULT 0,
    "is_active" boolean DEFAULT true,
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"(),
    "product_id" "uuid" NOT NULL
);


--
-- Name: products; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."products" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "code" "text" NOT NULL,
    "name" "text" NOT NULL,
    "description" "text",
    "created_at" timestamp with time zone DEFAULT "now"()
);


--
-- Name: role_permissions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."role_permissions" (
    "role_id" "uuid" NOT NULL,
    "permission_key" "text" NOT NULL
);


--
-- Name: TABLE "role_permissions"; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON TABLE "public"."role_permissions" IS 'Default permission set per SSO role. A membership effective set = role defaults union member grants.';


--
-- Name: roles; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."roles" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "name" "text" NOT NULL,
    "description" "text",
    "created_at" timestamp with time zone DEFAULT "now"()
);


--
-- Name: sessions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."sessions" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "user_id" "uuid" NOT NULL,
    "refresh_token_hash" "text" NOT NULL,
    "user_agent" "text",
    "ip_address" "text",
    "expires_at" timestamp with time zone NOT NULL,
    "revoked" boolean DEFAULT false,
    "created_at" timestamp with time zone DEFAULT "now"(),
    "rotated_from" "uuid",
    "last_used_at" timestamp with time zone,
    "device_info" "jsonb",
    "org_id" "uuid",
    "family_id" "uuid",
    "family_created_at" timestamp with time zone,
    "replaced_by" "uuid"
);


--
-- Name: COLUMN "sessions"."family_id"; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN "public"."sessions"."family_id" IS 'Links related sessions together (e.g., sessions after org switch belong to same family)';


--
-- Name: COLUMN "sessions"."family_created_at"; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN "public"."sessions"."family_created_at" IS 'Timestamp when the session family was originally created';


--
-- Name: subscription_free_entry_activations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."subscription_free_entry_activations" (
    "intent_id" "uuid" NOT NULL,
    "subscription_id" "uuid" NOT NULL,
    "product_id" "uuid" NOT NULL,
    "revision_id" "uuid" NOT NULL,
    "subject" "jsonb" NOT NULL,
    "activated_at" timestamp with time zone NOT NULL
);


--
-- Name: subscription_free_entry_intents; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."subscription_free_entry_intents" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "user_id" "uuid" NOT NULL,
    "product_id" "uuid" NOT NULL,
    "subject" "jsonb" NOT NULL,
    "audience" "text" NOT NULL,
    "organization_type" "text",
    "created_at" timestamp with time zone DEFAULT "clock_timestamp"() NOT NULL,
    CONSTRAINT "subscription_free_entry_intents_subject_check" CHECK ((("jsonb_typeof"("subject") = 'object'::"text") AND (("subject" ->> 'kind'::"text") = ANY (ARRAY['user'::"text", 'organization'::"text"])) AND ("subject" ? 'id'::"text")))
);


--
-- Name: subscription_hybrid_offer_adoptions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."subscription_hybrid_offer_adoptions" (
    "operation_id" "uuid" NOT NULL,
    "product_id" "uuid" NOT NULL,
    "actor_id" "uuid" NOT NULL,
    "command" "jsonb" NOT NULL,
    "receipt" "jsonb" NOT NULL,
    "adopted_at" timestamp with time zone DEFAULT "clock_timestamp"() NOT NULL
);


--
-- Name: subscription_operations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."subscription_operations" (
    "operation_id" "uuid",
    "kind" "text" NOT NULL,
    "product_id" "uuid",
    "actor_id" "uuid",
    "command" "jsonb" NOT NULL,
    "receipt" "jsonb" NOT NULL,
    "committed_at" timestamp with time zone DEFAULT "clock_timestamp"() NOT NULL,
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "source_table" "text",
    "source_id" "text",
    CONSTRAINT "subscription_operations_kind_check" CHECK (("kind" = ANY (ARRAY['catalog_installation'::"text", 'catalog_transition'::"text", 'catalog_availability'::"text", 'subscription_commerce_operations'::"text", 'subscription_commerce_quotes'::"text", 'subscription_commerce_settlements'::"text", 'subscription_commerce_captures'::"text", 'subscription_commerce_refunds'::"text", 'subscription_commerce_refund_freezes'::"text", 'subscription_commerce_entry_contracts'::"text", 'subscription_commerce_usage_valuations'::"text", 'subscription_lifecycle_operations'::"text", 'subscription_commerce_capture_refunds'::"text"])))
);


--
-- Name: subscription_plan_drafts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."subscription_plan_drafts" (
    "id" "uuid" NOT NULL,
    "plan_id" "uuid" NOT NULL,
    "revision_number" bigint NOT NULL,
    "snapshot" "jsonb" NOT NULL,
    "included_credits" "jsonb",
    "staged_by" "uuid" NOT NULL,
    "staged_at" timestamp with time zone DEFAULT "clock_timestamp"() NOT NULL,
    CONSTRAINT "subscription_plan_drafts_credit_binding" CHECK (((((("snapshot" -> 'schemaVersion'::"text") = '1'::"jsonb") AND ("included_credits" IS NULL)) OR ((("snapshot" -> 'schemaVersion'::"text") = '2'::"jsonb") AND ("jsonb_typeof"("included_credits") = 'object'::"text") AND (("included_credits" -> 'schemaVersion'::"text") = '1'::"jsonb") AND (("included_credits" ->> 'funding'::"text") = 'included'::"text") AND (("included_credits" ->> 'revisionId'::"text") = ("id")::"text") AND ("jsonb_typeof"(("included_credits" -> 'rules'::"text")) = 'array'::"text"))) IS TRUE)),
    CONSTRAINT "subscription_plan_drafts_revision_number_check" CHECK ((("revision_number" >= 1) AND ("revision_number" <= '9007199254740991'::bigint))),
    CONSTRAINT "subscription_plan_drafts_snapshot_identity" CHECK (((("jsonb_typeof"("snapshot") = 'object'::"text") AND (("snapshot" -> 'schemaVersion'::"text") = ANY (ARRAY['1'::"jsonb", '2'::"jsonb"])) AND (("snapshot" ->> 'id'::"text") = ("id")::"text") AND (("snapshot" #>> '{plan,id}'::"text"[]) = ("plan_id")::"text") AND (("snapshot" #>> '{plan,code}'::"text"[]) ~ '^pln_[0-9a-f]{32}$'::"text") AND (("snapshot" -> 'revisionNumber'::"text") = "to_jsonb"("revision_number"))) IS TRUE))
);


--
-- Name: subscription_plan_publication_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."subscription_plan_publication_events" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "plan_id" "uuid" NOT NULL,
    "revision_id" "uuid" NOT NULL,
    "previous_revision_id" "uuid",
    "published_by" "uuid" NOT NULL,
    "published_at" timestamp with time zone NOT NULL,
    "canonical_plan" "jsonb" NOT NULL,
    CONSTRAINT "subscription_plan_publication_events_canonical_plan_check" CHECK (("jsonb_typeof"("canonical_plan") = 'object'::"text")),
    CONSTRAINT "subscription_plan_publication_events_check" CHECK (("revision_id" IS DISTINCT FROM "previous_revision_id"))
);


--
-- Name: subscription_plan_publications; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."subscription_plan_publications" (
    "plan_id" "uuid" NOT NULL,
    "revision_id" "uuid" NOT NULL,
    "previous_revision_id" "uuid",
    "published_by" "uuid" NOT NULL,
    "published_at" timestamp with time zone NOT NULL,
    CONSTRAINT "subscription_plan_publications_check" CHECK (("revision_id" IS DISTINCT FROM "previous_revision_id"))
);


--
-- Name: transactions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."transactions" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "subscription_id" "uuid",
    "user_id" "uuid" NOT NULL,
    "organization_id" "uuid",
    "razorpay_order_id" "text",
    "razorpay_payment_id" "text",
    "razorpay_signature" "text",
    "amount" numeric(10,2) NOT NULL,
    "currency" "text" DEFAULT 'INR'::"text" NOT NULL,
    "status" "text" DEFAULT 'pending'::"text" NOT NULL,
    "transaction_type" "text" DEFAULT 'subscription'::"text",
    "payment_method" "text",
    "organization_type" "text",
    "seat_count" integer DEFAULT 1,
    "is_bulk_purchase" boolean DEFAULT false,
    "failure_reason" "text",
    "refund_id" "text",
    "receipt" "text",
    "receipt_url" "text",
    "notes" "jsonb" DEFAULT '{}'::"jsonb",
    "metadata" "jsonb" DEFAULT '{}'::"jsonb",
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"(),
    "product_id" "uuid",
    "addon_purchase_id" "uuid",
    CONSTRAINT "transactions_status_check" CHECK (("status" = ANY (ARRAY['pending'::"text", 'completed'::"text", 'failed'::"text", 'refunded'::"text"]))),
    CONSTRAINT "transactions_transaction_type_check" CHECK (("transaction_type" = ANY (ARRAY['subscription'::"text", 'upgrade'::"text", 'addon'::"text", 'bundle'::"text", 'org'::"text", 'event'::"text"])))
);


--
-- Name: users; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."users" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "email" "text" NOT NULL,
    "password_hash" "text" NOT NULL,
    "is_email_verified" boolean DEFAULT false,
    "created_at" timestamp with time zone DEFAULT "now"(),
    "updated_at" timestamp with time zone DEFAULT "now"(),
    "last_login_at" timestamp with time zone,
    "is_blocked" boolean DEFAULT false,
    "user_metadata" "jsonb" DEFAULT '{}'::"jsonb"
);


--
-- Name: COLUMN "users"."user_metadata"; Type: COMMENT; Schema: public; Owner: -
--

COMMENT ON COLUMN "public"."users"."user_metadata" IS 'Additional user metadata stored as JSONB (e.g., firstName, lastName, phone, preferences)';


--
-- Name: zoho_candidate_administration_fences; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."zoho_candidate_administration_fences" (
    "source_org_id" "text" NOT NULL,
    "external_id" "text" NOT NULL,
    "administration_version" bigint DEFAULT 0 NOT NULL,
    "latest_request_id" "uuid",
    "pending_request_id" "uuid",
    "updated_at" timestamp with time zone DEFAULT "clock_timestamp"() NOT NULL,
    CONSTRAINT "zoho_candidate_administration_fenc_administration_version_check" CHECK ((("administration_version" >= 0) AND ("administration_version" <= '9007199254740991'::bigint))),
    CONSTRAINT "zoho_candidate_administration_fences_external_id_check" CHECK (("external_id" ~ '^[0-9]{1,40}$'::"text")),
    CONSTRAINT "zoho_candidate_administration_fences_source_org_id_check" CHECK (("source_org_id" ~ '^[0-9]{1,40}$'::"text"))
);


--
-- Name: zoho_candidate_administration_operations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."zoho_candidate_administration_operations" (
    "request_id" "uuid" NOT NULL,
    "actor_id" "uuid" NOT NULL,
    "context" "jsonb" NOT NULL,
    "review_hash" "text" NOT NULL,
    "receipt" "jsonb" NOT NULL,
    "created_at" timestamp with time zone DEFAULT "clock_timestamp"() NOT NULL,
    "administration_version" bigint DEFAULT 0 NOT NULL,
    "application_acknowledged_at" timestamp with time zone,
    "application_acknowledged_by" "uuid",
    CONSTRAINT "zoho_candidate_administration_oper_administration_version_check" CHECK ((("administration_version" >= 0) AND ("administration_version" <= '9007199254740991'::bigint))),
    CONSTRAINT "zoho_candidate_administration_operations_context_check" CHECK ((("jsonb_typeof"("context") = 'object'::"text") AND ("octet_length"(("context")::"text") <= 4096))),
    CONSTRAINT "zoho_candidate_administration_operations_review_hash_check" CHECK (("review_hash" ~ '^[a-f0-9]{64}$'::"text"))
);


--
-- Name: zoho_candidate_administration_reviews; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."zoho_candidate_administration_reviews" (
    "actor_id" "uuid" NOT NULL,
    "review_hash" "text" NOT NULL,
    "context" "jsonb" NOT NULL,
    "expires_at" timestamp with time zone DEFAULT ("clock_timestamp"() + '00:10:00'::interval) NOT NULL,
    CONSTRAINT "zoho_candidate_administration_reviews_context_check" CHECK ((("jsonb_typeof"("context") = 'object'::"text") AND ("octet_length"(("context")::"text") <= 4096))),
    CONSTRAINT "zoho_candidate_administration_reviews_review_hash_check" CHECK (("review_hash" ~ '^[a-f0-9]{64}$'::"text"))
);


--
-- Name: zoho_candidate_erased_operations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."zoho_candidate_erased_operations" (
    "operation_id" "uuid" NOT NULL,
    "erased_at" timestamp with time zone DEFAULT "clock_timestamp"() NOT NULL
);


--
-- Name: zoho_candidate_links; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."zoho_candidate_links" (
    "source_org_id" "text" NOT NULL,
    "external_id" "text" NOT NULL,
    "user_id" "uuid" NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"() NOT NULL,
    CONSTRAINT "zoho_candidate_links_external_id_check" CHECK (("external_id" ~ '^\d{1,40}$'::"text")),
    CONSTRAINT "zoho_candidate_links_source_org_id_check" CHECK (("source_org_id" ~ '^\d{1,40}$'::"text"))
);


--
-- Name: zoho_candidate_outbox; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."zoho_candidate_outbox" (
    "operation_id" "uuid" NOT NULL,
    "user_id" "uuid" NOT NULL,
    "event_type" "text" DEFAULT 'zoho.candidate.canonical_committed'::"text" NOT NULL,
    "payload" "jsonb" NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"() NOT NULL,
    "delivered_at" timestamp with time zone,
    "publication_attempts" integer DEFAULT 0 NOT NULL,
    "next_attempt_at" timestamp with time zone DEFAULT "now"() NOT NULL,
    "publication_lease" "uuid",
    "publication_expires_at" timestamp with time zone,
    "published_at" timestamp with time zone,
    "last_error" "text",
    CONSTRAINT "zoho_candidate_outbox_event_type_check" CHECK (("event_type" = 'zoho.candidate.canonical_committed'::"text")),
    CONSTRAINT "zoho_candidate_outbox_last_error_check" CHECK (("last_error" = ANY (ARRAY['PUBLICATION_FAILED'::"text", 'CONFIRMATION_PENDING'::"text"]))),
    CONSTRAINT "zoho_candidate_outbox_payload_check" CHECK ((("jsonb_typeof"("payload") = 'object'::"text") AND ("octet_length"(("payload")::"text") <= 131072) AND (("payload" ->> 'emailPolicy'::"text") = 'forbidden'::"text"))),
    CONSTRAINT "zoho_candidate_outbox_publication_attempts_check" CHECK ((("publication_attempts" >= 0) AND ("publication_attempts" <= 8)))
);


--
-- Name: zoho_candidate_receipts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."zoho_candidate_receipts" (
    "operation_id" "uuid" NOT NULL,
    "receipt_id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "connection_id" "uuid" NOT NULL,
    "record_id" "uuid" NOT NULL,
    "record_revision" integer NOT NULL,
    "approved_context" "jsonb" NOT NULL,
    "source_hash" "text" NOT NULL,
    "user_id" "uuid",
    "state" "text" DEFAULT 'projection_pending'::"text" NOT NULL,
    "identity_outcome" "text" NOT NULL,
    "activation_state" "text" NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"() NOT NULL,
    "projection_receipt_id" "uuid",
    "confirmed_projection_hash" "text",
    "projection_confirmed_at" timestamp with time zone,
    CONSTRAINT "zoho_candidate_receipts_activation_state_check" CHECK (("activation_state" = ANY (ARRAY['activation_pending'::"text", 'existing_sign_in_preserved'::"text"]))),
    CONSTRAINT "zoho_candidate_receipts_approved_context_check" CHECK (("jsonb_typeof"("approved_context") = 'object'::"text")),
    CONSTRAINT "zoho_candidate_receipts_identity_outcome_check" CHECK (("identity_outcome" = ANY (ARRAY['created'::"text", 'existing_access_preserved'::"text"]))),
    CONSTRAINT "zoho_candidate_receipts_record_revision_check" CHECK (("record_revision" > 0)),
    CONSTRAINT "zoho_candidate_receipts_source_hash_check" CHECK (("source_hash" ~ '^[a-f0-9]{64}$'::"text")),
    CONSTRAINT "zoho_candidate_receipts_state_check" CHECK (("state" = ANY (ARRAY['projection_pending'::"text", 'completed'::"text"])))
);


--
-- Name: zoho_candidate_reviews; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."zoho_candidate_reviews" (
    "actor_id" "uuid" NOT NULL,
    "review_hash" "text" NOT NULL,
    "context" "jsonb" NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"() NOT NULL,
    "expires_at" timestamp with time zone DEFAULT ("now"() + '00:10:00'::interval) NOT NULL,
    CONSTRAINT "zoho_candidate_reviews_context_check" CHECK ((("jsonb_typeof"("context") = 'object'::"text") AND ("octet_length"(("context")::"text") <= 4096))),
    CONSTRAINT "zoho_candidate_reviews_review_hash_check" CHECK (("review_hash" ~ '^[a-f0-9]{64}$'::"text"))
);


--
-- Name: zoho_candidate_suppressions; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."zoho_candidate_suppressions" (
    "source_org_id" "text" NOT NULL,
    "external_id" "text" NOT NULL,
    "user_id" "uuid" NOT NULL,
    "erased_at" timestamp with time zone DEFAULT "clock_timestamp"() NOT NULL,
    "released_at" timestamp with time zone,
    CONSTRAINT "zoho_candidate_suppressions_external_id_check" CHECK (("external_id" ~ '^\d{1,40}$'::"text")),
    CONSTRAINT "zoho_candidate_suppressions_source_org_id_check" CHECK (("source_org_id" ~ '^\d{1,40}$'::"text"))
);


--
-- Name: zoho_import_approvals; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE "public"."zoho_import_approvals" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "actor_id" "uuid" NOT NULL,
    "connection_id" "uuid" NOT NULL,
    "request_id" "uuid" NOT NULL,
    "manifest" "jsonb" NOT NULL,
    "created_at" timestamp with time zone DEFAULT "now"() NOT NULL,
    "expires_at" timestamp with time zone DEFAULT ("now"() + '24:00:00'::interval) NOT NULL,
    "revoked_at" timestamp with time zone,
    CONSTRAINT "zoho_import_approvals_manifest_check" CHECK ((("jsonb_typeof"("manifest") = 'object'::"text") AND ("octet_length"(("manifest")::"text") <= 65536)))
);


--
-- Name: addon_catalog addon_catalog_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."addon_catalog"
    ADD CONSTRAINT "addon_catalog_pkey" PRIMARY KEY ("id");


--
-- Name: addon_catalog addon_catalog_unique_feature; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."addon_catalog"
    ADD CONSTRAINT "addon_catalog_unique_feature" UNIQUE ("product_id", "feature_key");


--
-- Name: addon_purchases addon_purchases_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."addon_purchases"
    ADD CONSTRAINT "addon_purchases_pkey" PRIMARY KEY ("id");


--
-- Name: audit_logs audit_logs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."audit_logs"
    ADD CONSTRAINT "audit_logs_pkey" PRIMARY KEY ("id");


--
-- Name: bundle_features bundle_features_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."bundle_features"
    ADD CONSTRAINT "bundle_features_pkey" PRIMARY KEY ("id");


--
-- Name: bundle_features bundle_features_unique; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."bundle_features"
    ADD CONSTRAINT "bundle_features_unique" UNIQUE ("bundle_id", "feature_key");


--
-- Name: bundle_purchases bundle_purchases_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."bundle_purchases"
    ADD CONSTRAINT "bundle_purchases_pkey" PRIMARY KEY ("id");


--
-- Name: bundles bundles_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."bundles"
    ADD CONSTRAINT "bundles_pkey" PRIMARY KEY ("id");


--
-- Name: bundles bundles_unique_slug; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."bundles"
    ADD CONSTRAINT "bundles_unique_slug" UNIQUE ("product_id", "slug");


--
-- Name: email_verifications email_verifications_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."email_verifications"
    ADD CONSTRAINT "email_verifications_pkey" PRIMARY KEY ("id");


--
-- Name: email_verifications email_verifications_token_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."email_verifications"
    ADD CONSTRAINT "email_verifications_token_key" UNIQUE ("token_hash");


--
-- Name: events events_event_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."events"
    ADD CONSTRAINT "events_event_id_key" UNIQUE ("event_id");


--
-- Name: events events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."events"
    ADD CONSTRAINT "events_pkey" PRIMARY KEY ("id");


--
-- Name: feature_keys feature_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."feature_keys"
    ADD CONSTRAINT "feature_keys_pkey" PRIMARY KEY ("id");


--
-- Name: feature_keys feature_keys_product_role_key_unique; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."feature_keys"
    ADD CONSTRAINT "feature_keys_product_role_key_unique" UNIQUE ("product_id", "role", "key");


--
-- Name: invites invites_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."invites"
    ADD CONSTRAINT "invites_pkey" PRIMARY KEY ("id");


--
-- Name: invites invites_token_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."invites"
    ADD CONSTRAINT "invites_token_key" UNIQUE ("token_hash");


--
-- Name: membership_permission_grants membership_permission_grants_membership_id_permission_key_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."membership_permission_grants"
    ADD CONSTRAINT "membership_permission_grants_membership_id_permission_key_key" UNIQUE ("membership_id", "permission_key");


--
-- Name: membership_permission_grants membership_permission_grants_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."membership_permission_grants"
    ADD CONSTRAINT "membership_permission_grants_pkey" PRIMARY KEY ("id");


--
-- Name: membership_products membership_products_membership_id_product_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."membership_products"
    ADD CONSTRAINT "membership_products_membership_id_product_id_key" UNIQUE ("membership_id", "product_id");


--
-- Name: membership_products membership_products_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."membership_products"
    ADD CONSTRAINT "membership_products_pkey" PRIMARY KEY ("id");


--
-- Name: membership_roles membership_roles_membership_id_role_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."membership_roles"
    ADD CONSTRAINT "membership_roles_membership_id_role_id_key" UNIQUE ("membership_id", "role_id");


--
-- Name: membership_roles membership_roles_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."membership_roles"
    ADD CONSTRAINT "membership_roles_pkey" PRIMARY KEY ("id");


--
-- Name: memberships memberships_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."memberships"
    ADD CONSTRAINT "memberships_pkey" PRIMARY KEY ("id");


--
-- Name: memberships memberships_user_id_org_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."memberships"
    ADD CONSTRAINT "memberships_user_id_org_id_key" UNIQUE ("user_id", "org_id");


--
-- Name: oauth_accounts oauth_accounts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."oauth_accounts"
    ADD CONSTRAINT "oauth_accounts_pkey" PRIMARY KEY ("id");


--
-- Name: oauth_accounts oauth_accounts_provider_provider_user_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."oauth_accounts"
    ADD CONSTRAINT "oauth_accounts_provider_provider_user_id_key" UNIQUE ("provider", "provider_user_id");


--
-- Name: organization_products organization_products_org_id_product_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."organization_products"
    ADD CONSTRAINT "organization_products_org_id_product_id_key" UNIQUE ("org_id", "product_id");


--
-- Name: organization_products organization_products_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."organization_products"
    ADD CONSTRAINT "organization_products_pkey" PRIMARY KEY ("id");


--
-- Name: organizations organizations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."organizations"
    ADD CONSTRAINT "organizations_pkey" PRIMARY KEY ("id");


--
-- Name: organizations organizations_slug_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."organizations"
    ADD CONSTRAINT "organizations_slug_key" UNIQUE ("slug");


--
-- Name: password_resets password_resets_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."password_resets"
    ADD CONSTRAINT "password_resets_pkey" PRIMARY KEY ("id");


--
-- Name: password_resets password_resets_token_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."password_resets"
    ADD CONSTRAINT "password_resets_token_key" UNIQUE ("token_hash");


--
-- Name: permissions permissions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."permissions"
    ADD CONSTRAINT "permissions_pkey" PRIMARY KEY ("key");


--
-- Name: plan_role_permissions plan_role_permissions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."plan_role_permissions"
    ADD CONSTRAINT "plan_role_permissions_pkey" PRIMARY KEY ("plan_id", "revision_id", "permission_key", "role_id");


--
-- Name: plans plans_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."plans"
    ADD CONSTRAINT "plans_pkey" PRIMARY KEY ("id");


--
-- Name: plans plans_plan_code_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."plans"
    ADD CONSTRAINT "plans_plan_code_key" UNIQUE ("plan_code");


--
-- Name: products products_code_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."products"
    ADD CONSTRAINT "products_code_key" UNIQUE ("code");


--
-- Name: products products_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."products"
    ADD CONSTRAINT "products_pkey" PRIMARY KEY ("id");


--
-- Name: role_permissions role_permissions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."role_permissions"
    ADD CONSTRAINT "role_permissions_pkey" PRIMARY KEY ("role_id", "permission_key");


--
-- Name: roles roles_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."roles"
    ADD CONSTRAINT "roles_name_key" UNIQUE ("name");


--
-- Name: roles roles_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."roles"
    ADD CONSTRAINT "roles_pkey" PRIMARY KEY ("id");


--
-- Name: sessions sessions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."sessions"
    ADD CONSTRAINT "sessions_pkey" PRIMARY KEY ("id");


--
-- Name: subscription_free_entry_activations subscription_free_entry_activ_product_id_subject_revision_i_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_free_entry_activations"
    ADD CONSTRAINT "subscription_free_entry_activ_product_id_subject_revision_i_key" UNIQUE ("product_id", "subject", "revision_id");


--
-- Name: subscription_free_entry_activations subscription_free_entry_activations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_free_entry_activations"
    ADD CONSTRAINT "subscription_free_entry_activations_pkey" PRIMARY KEY ("intent_id");


--
-- Name: subscription_free_entry_activations subscription_free_entry_activations_subscription_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_free_entry_activations"
    ADD CONSTRAINT "subscription_free_entry_activations_subscription_id_key" UNIQUE ("subscription_id");


--
-- Name: subscription_free_entry_intents subscription_free_entry_intents_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_free_entry_intents"
    ADD CONSTRAINT "subscription_free_entry_intents_pkey" PRIMARY KEY ("id");


--
-- Name: subscription_free_entry_intents subscription_free_entry_intents_product_id_subject_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_free_entry_intents"
    ADD CONSTRAINT "subscription_free_entry_intents_product_id_subject_key" UNIQUE ("product_id", "subject");


--
-- Name: subscription_hybrid_offer_adoptions subscription_hybrid_offer_adoptions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_hybrid_offer_adoptions"
    ADD CONSTRAINT "subscription_hybrid_offer_adoptions_pkey" PRIMARY KEY ("operation_id");


--
-- Name: subscription_operations subscription_operations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_operations"
    ADD CONSTRAINT "subscription_operations_pkey" PRIMARY KEY ("id");


--
-- Name: subscription_plan_drafts subscription_plan_drafts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_drafts"
    ADD CONSTRAINT "subscription_plan_drafts_pkey" PRIMARY KEY ("id");


--
-- Name: subscription_plan_drafts subscription_plan_drafts_plan_revision_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_drafts"
    ADD CONSTRAINT "subscription_plan_drafts_plan_revision_key" UNIQUE ("plan_id", "revision_number");


--
-- Name: subscription_plan_publication_events subscription_plan_publication_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_publication_events"
    ADD CONSTRAINT "subscription_plan_publication_events_pkey" PRIMARY KEY ("id");


--
-- Name: subscription_plan_publication_events subscription_plan_publication_events_plan_id_revision_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_publication_events"
    ADD CONSTRAINT "subscription_plan_publication_events_plan_id_revision_id_key" UNIQUE ("plan_id", "revision_id");


--
-- Name: subscription_plan_publications subscription_plan_publications_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_publications"
    ADD CONSTRAINT "subscription_plan_publications_pkey" PRIMARY KEY ("plan_id");


--
-- Name: subscription_plan_publications subscription_plan_publications_revision_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_publications"
    ADD CONSTRAINT "subscription_plan_publications_revision_id_key" UNIQUE ("revision_id");


--
-- Name: subscriptions subscriptions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscriptions"
    ADD CONSTRAINT "subscriptions_pkey" PRIMARY KEY ("id");


--
-- Name: transactions transactions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."transactions"
    ADD CONSTRAINT "transactions_pkey" PRIMARY KEY ("id");


--
-- Name: users users_email_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."users"
    ADD CONSTRAINT "users_email_key" UNIQUE ("email");


--
-- Name: users users_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."users"
    ADD CONSTRAINT "users_pkey" PRIMARY KEY ("id");


--
-- Name: zoho_candidate_administration_fences zoho_candidate_administration_fences_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_administration_fences"
    ADD CONSTRAINT "zoho_candidate_administration_fences_pkey" PRIMARY KEY ("source_org_id", "external_id");


--
-- Name: zoho_candidate_administration_operations zoho_candidate_administration_operations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_administration_operations"
    ADD CONSTRAINT "zoho_candidate_administration_operations_pkey" PRIMARY KEY ("request_id");


--
-- Name: zoho_candidate_administration_reviews zoho_candidate_administration_reviews_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_administration_reviews"
    ADD CONSTRAINT "zoho_candidate_administration_reviews_pkey" PRIMARY KEY ("actor_id", "review_hash");


--
-- Name: zoho_candidate_erased_operations zoho_candidate_erased_operations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_erased_operations"
    ADD CONSTRAINT "zoho_candidate_erased_operations_pkey" PRIMARY KEY ("operation_id");


--
-- Name: zoho_candidate_links zoho_candidate_links_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_links"
    ADD CONSTRAINT "zoho_candidate_links_pkey" PRIMARY KEY ("source_org_id", "external_id");


--
-- Name: zoho_candidate_outbox zoho_candidate_outbox_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_outbox"
    ADD CONSTRAINT "zoho_candidate_outbox_pkey" PRIMARY KEY ("operation_id");


--
-- Name: zoho_candidate_receipts zoho_candidate_receipts_connection_id_record_id_record_revi_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_receipts"
    ADD CONSTRAINT "zoho_candidate_receipts_connection_id_record_id_record_revi_key" UNIQUE ("connection_id", "record_id", "record_revision");


--
-- Name: zoho_candidate_receipts zoho_candidate_receipts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_receipts"
    ADD CONSTRAINT "zoho_candidate_receipts_pkey" PRIMARY KEY ("operation_id");


--
-- Name: zoho_candidate_receipts zoho_candidate_receipts_receipt_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_receipts"
    ADD CONSTRAINT "zoho_candidate_receipts_receipt_id_key" UNIQUE ("receipt_id");


--
-- Name: zoho_candidate_reviews zoho_candidate_reviews_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_reviews"
    ADD CONSTRAINT "zoho_candidate_reviews_pkey" PRIMARY KEY ("actor_id", "review_hash");


--
-- Name: zoho_candidate_suppressions zoho_candidate_suppressions_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_suppressions"
    ADD CONSTRAINT "zoho_candidate_suppressions_pkey" PRIMARY KEY ("source_org_id", "external_id");


--
-- Name: zoho_import_approvals zoho_import_approvals_connection_id_request_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_import_approvals"
    ADD CONSTRAINT "zoho_import_approvals_connection_id_request_id_key" UNIQUE ("connection_id", "request_id");


--
-- Name: zoho_import_approvals zoho_import_approvals_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_import_approvals"
    ADD CONSTRAINT "zoho_import_approvals_pkey" PRIMARY KEY ("id");


--
-- Name: addon_purchases_catalog; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "addon_purchases_catalog" ON "public"."addon_purchases" USING "btree" ("addon_id");


--
-- Name: addon_purchases_pending_checkout; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "addon_purchases_pending_checkout" ON "public"."addon_purchases" USING "btree" ("user_id", "feature_key", "created_at") WHERE (("status")::"text" = 'pending'::"text");


--
-- Name: idx_addon_catalog_category; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_addon_catalog_category" ON "public"."addon_catalog" USING "btree" ("category");


--
-- Name: idx_addon_catalog_feature_key; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_addon_catalog_feature_key" ON "public"."addon_catalog" USING "btree" ("feature_key");


--
-- Name: idx_addon_catalog_product_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_addon_catalog_product_id" ON "public"."addon_catalog" USING "btree" ("product_id");


--
-- Name: idx_addon_purchases_feature_key; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_addon_purchases_feature_key" ON "public"."addon_purchases" USING "btree" ("feature_key");


--
-- Name: idx_addon_purchases_razorpay_order; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_addon_purchases_razorpay_order" ON "public"."addon_purchases" USING "btree" ("razorpay_order_id");


--
-- Name: idx_addon_purchases_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_addon_purchases_status" ON "public"."addon_purchases" USING "btree" ("status");


--
-- Name: idx_addon_purchases_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_addon_purchases_user_id" ON "public"."addon_purchases" USING "btree" ("user_id");


--
-- Name: idx_audit_org; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_audit_org" ON "public"."audit_logs" USING "btree" ("org_id");


--
-- Name: idx_audit_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_audit_user" ON "public"."audit_logs" USING "btree" ("user_id");


--
-- Name: idx_bundle_features_bundle_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_bundle_features_bundle_id" ON "public"."bundle_features" USING "btree" ("bundle_id");


--
-- Name: idx_bundle_features_feature_key; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_bundle_features_feature_key" ON "public"."bundle_features" USING "btree" ("feature_key");


--
-- Name: idx_bundle_purchases_bundle_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_bundle_purchases_bundle_id" ON "public"."bundle_purchases" USING "btree" ("bundle_id");


--
-- Name: idx_bundle_purchases_razorpay_order; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_bundle_purchases_razorpay_order" ON "public"."bundle_purchases" USING "btree" ("razorpay_order_id");


--
-- Name: idx_bundle_purchases_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_bundle_purchases_status" ON "public"."bundle_purchases" USING "btree" ("status");


--
-- Name: idx_bundle_purchases_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_bundle_purchases_user_id" ON "public"."bundle_purchases" USING "btree" ("user_id");


--
-- Name: idx_bundles_product_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_bundles_product_id" ON "public"."bundles" USING "btree" ("product_id");


--
-- Name: idx_bundles_slug; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_bundles_slug" ON "public"."bundles" USING "btree" ("slug");


--
-- Name: idx_email_verifications_token_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_email_verifications_token_hash" ON "public"."email_verifications" USING "btree" ("token_hash");


--
-- Name: idx_email_verifications_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_email_verifications_user" ON "public"."email_verifications" USING "btree" ("user_id");


--
-- Name: idx_events_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_events_created" ON "public"."events" USING "btree" ("created_at");


--
-- Name: idx_events_event_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_events_event_id" ON "public"."events" USING "btree" ("event_id");


--
-- Name: idx_events_type_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_events_type_status" ON "public"."events" USING "btree" ("event_type", "status");


--
-- Name: idx_events_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_events_user" ON "public"."events" USING "btree" ("user_id") WHERE ("user_id" IS NOT NULL);


--
-- Name: idx_feature_keys_product_role; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_feature_keys_product_role" ON "public"."feature_keys" USING "btree" ("product_id", "role") WHERE ("is_active" = true);


--
-- Name: idx_invites_email_org_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_invites_email_org_active" ON "public"."invites" USING "btree" ("email", "org_id", "accepted") WHERE ("accepted" = false);


--
-- Name: idx_invites_invited_by; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_invites_invited_by" ON "public"."invites" USING "btree" ("invited_by");


--
-- Name: idx_invites_org; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_invites_org" ON "public"."invites" USING "btree" ("org_id");


--
-- Name: idx_invites_token_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_invites_token_hash" ON "public"."invites" USING "btree" ("token_hash");


--
-- Name: idx_membership_products_mid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_membership_products_mid" ON "public"."membership_products" USING "btree" ("membership_id");


--
-- Name: idx_membership_products_pid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_membership_products_pid" ON "public"."membership_products" USING "btree" ("product_id");


--
-- Name: idx_membership_roles_mid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_membership_roles_mid" ON "public"."membership_roles" USING "btree" ("membership_id");


--
-- Name: idx_membership_roles_rid; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_membership_roles_rid" ON "public"."membership_roles" USING "btree" ("role_id");


--
-- Name: idx_memberships_org; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_memberships_org" ON "public"."memberships" USING "btree" ("org_id");


--
-- Name: idx_memberships_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_memberships_user" ON "public"."memberships" USING "btree" ("user_id");


--
-- Name: idx_oauth_accounts_user_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_oauth_accounts_user_id" ON "public"."oauth_accounts" USING "btree" ("user_id");


--
-- Name: idx_org_products_org; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_org_products_org" ON "public"."organization_products" USING "btree" ("org_id");


--
-- Name: idx_org_products_product; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_org_products_product" ON "public"."organization_products" USING "btree" ("product_id");


--
-- Name: idx_organizations_created_by; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_organizations_created_by" ON "public"."organizations" USING "btree" ("created_by");


--
-- Name: idx_organizations_deleted_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_organizations_deleted_at" ON "public"."organizations" USING "btree" ("deleted_at") WHERE ("deleted_at" IS NOT NULL);


--
-- Name: idx_password_resets_token_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_password_resets_token_hash" ON "public"."password_resets" USING "btree" ("token_hash");


--
-- Name: idx_password_resets_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_password_resets_user" ON "public"."password_resets" USING "btree" ("user_id");


--
-- Name: idx_plans_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_plans_active" ON "public"."plans" USING "btree" ("is_active") WHERE ("is_active" = true);


--
-- Name: idx_plans_business_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_plans_business_type" ON "public"."plans" USING "btree" ("business_type");


--
-- Name: idx_plans_code; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_plans_code" ON "public"."plans" USING "btree" ("plan_code");


--
-- Name: idx_plans_product_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_plans_product_id" ON "public"."plans" USING "btree" ("product_id");


--
-- Name: idx_sessions_active; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_sessions_active" ON "public"."sessions" USING "btree" ("user_id") WHERE ("revoked" = false);


--
-- Name: idx_sessions_expiry; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_sessions_expiry" ON "public"."sessions" USING "btree" ("expires_at");


--
-- Name: idx_sessions_family; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_sessions_family" ON "public"."sessions" USING "btree" ("family_id") WHERE ("revoked" = false);


--
-- Name: idx_sessions_family_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_sessions_family_id" ON "public"."sessions" USING "btree" ("family_id");


--
-- Name: idx_sessions_last_used; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_sessions_last_used" ON "public"."sessions" USING "btree" ("last_used_at");


--
-- Name: idx_sessions_org; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_sessions_org" ON "public"."sessions" USING "btree" ("org_id");


--
-- Name: idx_sessions_revoked; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_sessions_revoked" ON "public"."sessions" USING "btree" ("revoked");


--
-- Name: idx_sessions_rotated_from; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_sessions_rotated_from" ON "public"."sessions" USING "btree" ("rotated_from");


--
-- Name: idx_sessions_token; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_sessions_token" ON "public"."sessions" USING "btree" ("refresh_token_hash");


--
-- Name: idx_sessions_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_sessions_user" ON "public"."sessions" USING "btree" ("user_id");


--
-- Name: idx_subscriptions_active_user; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX "idx_subscriptions_active_user" ON "public"."subscriptions" USING "btree" ("user_id") WHERE (("status" = ANY (ARRAY['active'::"text", 'pending'::"text"])) AND ("is_organization_subscription" IS NOT TRUE) AND ("is_bulk_purchase" IS NOT TRUE));


--
-- Name: idx_subscriptions_org; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_subscriptions_org" ON "public"."subscriptions" USING "btree" ("organization_id") WHERE ("organization_id" IS NOT NULL);


--
-- Name: idx_subscriptions_plan; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_subscriptions_plan" ON "public"."subscriptions" USING "btree" ("plan_id");


--
-- Name: idx_subscriptions_product_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_subscriptions_product_id" ON "public"."subscriptions" USING "btree" ("product_id");


--
-- Name: idx_subscriptions_razorpay_order; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_subscriptions_razorpay_order" ON "public"."subscriptions" USING "btree" ("razorpay_order_id") WHERE ("razorpay_order_id" IS NOT NULL);


--
-- Name: idx_subscriptions_sales_dashboard; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_subscriptions_sales_dashboard" ON "public"."subscriptions" USING "btree" ("plan_type", "status", "created_at" DESC);


--
-- Name: idx_subscriptions_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_subscriptions_status" ON "public"."subscriptions" USING "btree" ("status");


--
-- Name: idx_subscriptions_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_subscriptions_user" ON "public"."subscriptions" USING "btree" ("user_id");


--
-- Name: idx_transactions_product_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_transactions_product_id" ON "public"."transactions" USING "btree" ("product_id");


--
-- Name: idx_transactions_razorpay_order; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_transactions_razorpay_order" ON "public"."transactions" USING "btree" ("razorpay_order_id") WHERE ("razorpay_order_id" IS NOT NULL);


--
-- Name: idx_transactions_razorpay_payment; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_transactions_razorpay_payment" ON "public"."transactions" USING "btree" ("razorpay_payment_id") WHERE ("razorpay_payment_id" IS NOT NULL);


--
-- Name: idx_transactions_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_transactions_status" ON "public"."transactions" USING "btree" ("status");


--
-- Name: idx_transactions_subscription; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_transactions_subscription" ON "public"."transactions" USING "btree" ("subscription_id");


--
-- Name: idx_transactions_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_transactions_type" ON "public"."transactions" USING "btree" ("transaction_type");


--
-- Name: idx_transactions_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_transactions_user" ON "public"."transactions" USING "btree" ("user_id");


--
-- Name: idx_unique_active_org_subscription; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX "idx_unique_active_org_subscription" ON "public"."subscriptions" USING "btree" ("organization_id") WHERE ("is_organization_subscription" AND ("status" = ANY (ARRAY['active'::"text", 'pending'::"text", 'grace_period'::"text"])) AND ("organization_id" IS NOT NULL));


--
-- Name: idx_unique_active_subscription; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX "idx_unique_active_subscription" ON "public"."subscriptions" USING "btree" ("user_id") WHERE (("status" = ANY (ARRAY['active'::"text", 'pending'::"text"])) AND ("is_organization_subscription" IS NOT TRUE) AND ("is_bulk_purchase" IS NOT TRUE));


--
-- Name: idx_unique_addon_payment; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX "idx_unique_addon_payment" ON "public"."addon_purchases" USING "btree" ("razorpay_payment_id") WHERE ("razorpay_payment_id" IS NOT NULL);


--
-- Name: idx_unique_bundle_payment; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX "idx_unique_bundle_payment" ON "public"."bundle_purchases" USING "btree" ("razorpay_payment_id") WHERE ("razorpay_payment_id" IS NOT NULL);


--
-- Name: idx_unique_subscription_order; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX "idx_unique_subscription_order" ON "public"."subscriptions" USING "btree" ("razorpay_order_id") WHERE ("razorpay_order_id" IS NOT NULL);


--
-- Name: idx_unique_subscription_payment; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX "idx_unique_subscription_payment" ON "public"."subscriptions" USING "btree" ("razorpay_payment_id") WHERE ("razorpay_payment_id" IS NOT NULL);


--
-- Name: idx_unique_transaction_payment; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX "idx_unique_transaction_payment" ON "public"."transactions" USING "btree" ("razorpay_payment_id") WHERE (("razorpay_payment_id" IS NOT NULL) AND ("status" = 'completed'::"text"));


--
-- Name: idx_users_email; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_users_email" ON "public"."users" USING "btree" ("email");


--
-- Name: idx_users_user_metadata; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "idx_users_user_metadata" ON "public"."users" USING "gin" ("user_metadata");


--
-- Name: plan_role_permissions_lookup_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "plan_role_permissions_lookup_idx" ON "public"."plan_role_permissions" USING "btree" ("plan_id", "revision_id", "permission_key");


--
-- Name: subscription_hybrid_offer_adoptions_actor_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "subscription_hybrid_offer_adoptions_actor_idx" ON "public"."subscription_hybrid_offer_adoptions" USING "btree" ("actor_id");


--
-- Name: subscription_hybrid_offer_adoptions_product_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "subscription_hybrid_offer_adoptions_product_idx" ON "public"."subscription_hybrid_offer_adoptions" USING "btree" ("product_id");


--
-- Name: subscription_operations_kind_operation_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX "subscription_operations_kind_operation_idx" ON "public"."subscription_operations" USING "btree" ("kind", "operation_id") WHERE ("operation_id" IS NOT NULL);


--
-- Name: subscription_operations_kind_source_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX "subscription_operations_kind_source_idx" ON "public"."subscription_operations" USING "btree" ("kind", "source_id") WHERE ("source_id" IS NOT NULL);


--
-- Name: subscription_operations_lifecycle_tx_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX "subscription_operations_lifecycle_tx_idx" ON "public"."subscription_operations" USING "btree" ((("command" ->> 'transaction_id'::"text"))) WHERE (("kind" = 'subscription_lifecycle_operations'::"text") AND (("command" ->> 'transaction_id'::"text") IS NOT NULL));


--
-- Name: subscription_operations_product_kind_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "subscription_operations_product_kind_idx" ON "public"."subscription_operations" USING "btree" ("product_id", "kind");


--
-- Name: subscription_plan_drafts_staged_by_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "subscription_plan_drafts_staged_by_idx" ON "public"."subscription_plan_drafts" USING "btree" ("staged_by");


--
-- Name: subscription_plan_publication_events_actor_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "subscription_plan_publication_events_actor_idx" ON "public"."subscription_plan_publication_events" USING "btree" ("published_by");


--
-- Name: subscription_plan_publication_events_previous_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "subscription_plan_publication_events_previous_idx" ON "public"."subscription_plan_publication_events" USING "btree" ("previous_revision_id");


--
-- Name: subscription_plan_publication_events_revision_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "subscription_plan_publication_events_revision_idx" ON "public"."subscription_plan_publication_events" USING "btree" ("revision_id");


--
-- Name: subscription_plan_publications_actor_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "subscription_plan_publications_actor_idx" ON "public"."subscription_plan_publications" USING "btree" ("published_by");


--
-- Name: subscription_plan_publications_previous_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "subscription_plan_publications_previous_idx" ON "public"."subscription_plan_publications" USING "btree" ("previous_revision_id");


--
-- Name: subscriptions_plan_revision_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "subscriptions_plan_revision_idx" ON "public"."subscriptions" USING "btree" ("plan_revision_id") WHERE ("plan_revision_id" IS NOT NULL);


--
-- Name: transaction_addon_purchase; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX "transaction_addon_purchase" ON "public"."transactions" USING "btree" ("addon_purchase_id") WHERE ("addon_purchase_id" IS NOT NULL);


--
-- Name: users_zoho_canonical_email; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "users_zoho_canonical_email" ON "public"."users" USING "btree" ("lower"(TRIM(BOTH FROM "email")));


--
-- Name: zoho_administration_pending_source; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "zoho_administration_pending_source" ON "public"."zoho_candidate_administration_operations" USING "btree" ((("context" ->> 'sourceOrgId'::"text")), "created_at" DESC, "request_id" DESC) WHERE ("application_acknowledged_at" IS NULL);


--
-- Name: zoho_candidate_administration_reviews_expiry; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "zoho_candidate_administration_reviews_expiry" ON "public"."zoho_candidate_administration_reviews" USING "btree" ("expires_at");


--
-- Name: zoho_candidate_delivery_due; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "zoho_candidate_delivery_due" ON "public"."zoho_candidate_outbox" USING "btree" ("next_attempt_at", "operation_id") WHERE (("delivered_at" IS NULL) AND ("publication_attempts" < 8));


--
-- Name: zoho_candidate_links_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "zoho_candidate_links_user" ON "public"."zoho_candidate_links" USING "btree" ("user_id");


--
-- Name: zoho_candidate_receipts_source; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "zoho_candidate_receipts_source" ON "public"."zoho_candidate_receipts" USING "btree" ((("approved_context" ->> 'sourceOrgId'::"text")), (("approved_context" ->> 'externalId'::"text")), "operation_id");


--
-- Name: zoho_candidate_receipts_user; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "zoho_candidate_receipts_user" ON "public"."zoho_candidate_receipts" USING "btree" ("user_id");


--
-- Name: zoho_candidate_reviews_expiry; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "zoho_candidate_reviews_expiry" ON "public"."zoho_candidate_reviews" USING "btree" ("expires_at");


--
-- Name: zoho_candidate_reviews_source; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX "zoho_candidate_reviews_source" ON "public"."zoho_candidate_reviews" USING "btree" ((("context" ->> 'sourceOrgId'::"text")), (("context" ->> 'externalId'::"text")));


--
-- Name: addon_purchases addon_purchase_terms_immutable; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "addon_purchase_terms_immutable" BEFORE UPDATE ON "public"."addon_purchases" FOR EACH ROW EXECUTE FUNCTION "public"."protect_addon_purchase_terms"();


--
-- Name: subscriptions guard_hybrid_capacity_reduction; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "guard_hybrid_capacity_reduction" BEFORE UPDATE OF "seat_count" ON "public"."subscriptions" FOR EACH ROW EXECUTE FUNCTION "public"."guard_hybrid_capacity_reduction"();


--
-- Name: transactions subscription_commerce_transaction_immutable; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_commerce_transaction_immutable" BEFORE DELETE OR UPDATE ON "public"."transactions" FOR EACH ROW EXECUTE FUNCTION "public"."guard_subscription_commerce_transaction"();


--
-- Name: subscription_free_entry_activations subscription_free_activations_immutable; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_free_activations_immutable" BEFORE DELETE OR UPDATE ON "public"."subscription_free_entry_activations" FOR EACH ROW EXECUTE FUNCTION "public"."reject_subscription_lifecycle_evidence_mutation"();


--
-- Name: subscription_free_entry_activations subscription_free_activations_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_free_activations_no_truncate" BEFORE TRUNCATE ON "public"."subscription_free_entry_activations" FOR EACH STATEMENT EXECUTE FUNCTION "public"."reject_subscription_lifecycle_evidence_mutation"();


--
-- Name: subscription_free_entry_intents subscription_free_intents_immutable; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_free_intents_immutable" BEFORE DELETE OR UPDATE ON "public"."subscription_free_entry_intents" FOR EACH ROW EXECUTE FUNCTION "public"."guard_free_entry_intent_mutation"();


--
-- Name: subscription_free_entry_intents subscription_free_intents_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_free_intents_no_truncate" BEFORE TRUNCATE ON "public"."subscription_free_entry_intents" FOR EACH STATEMENT EXECUTE FUNCTION "public"."reject_subscription_lifecycle_evidence_mutation"();


--
-- Name: subscription_plan_publication_events subscription_free_policy_publication; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_free_policy_publication" BEFORE INSERT ON "public"."subscription_plan_publication_events" FOR EACH ROW EXECUTE FUNCTION "public"."guard_free_subscription_lifecycle_policy"();


--
-- Name: subscriptions subscription_free_policy_state; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_free_policy_state" BEFORE INSERT OR UPDATE ON "public"."subscriptions" FOR EACH ROW EXECUTE FUNCTION "public"."guard_free_subscription_lifecycle_policy"();


--
-- Name: subscription_hybrid_offer_adoptions subscription_hybrid_offer_adoptions_immutable_rows; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_hybrid_offer_adoptions_immutable_rows" BEFORE DELETE OR UPDATE ON "public"."subscription_hybrid_offer_adoptions" FOR EACH ROW EXECUTE FUNCTION "public"."reject_subscription_hybrid_offer_adoption_mutation"();


--
-- Name: subscription_hybrid_offer_adoptions subscription_hybrid_offer_adoptions_immutable_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_hybrid_offer_adoptions_immutable_truncate" BEFORE TRUNCATE ON "public"."subscription_hybrid_offer_adoptions" FOR EACH STATEMENT EXECUTE FUNCTION "public"."reject_subscription_hybrid_offer_adoption_mutation"();


--
-- Name: subscriptions subscription_included_learner_capacity; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_included_learner_capacity" BEFORE INSERT OR UPDATE ON "public"."subscriptions" FOR EACH ROW EXECUTE FUNCTION "public"."bind_subscription_included_learner_capacity"();


--
-- Name: transactions subscription_lifecycle_consumed_transaction; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_lifecycle_consumed_transaction" BEFORE DELETE OR UPDATE ON "public"."transactions" FOR EACH ROW EXECUTE FUNCTION "public"."guard_consumed_subscription_transaction"();


--
-- Name: subscriptions subscription_lifecycle_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_lifecycle_no_truncate" BEFORE TRUNCATE ON "public"."subscriptions" FOR EACH STATEMENT EXECUTE FUNCTION "public"."guard_subscription_lifecycle_binding"();


--
-- Name: transactions subscription_lifecycle_transactions_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_lifecycle_transactions_no_truncate" BEFORE TRUNCATE ON "public"."transactions" FOR EACH STATEMENT EXECUTE FUNCTION "public"."guard_consumed_subscription_transaction"();


--
-- Name: subscription_plan_drafts subscription_plan_drafts_immutable_rows; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_plan_drafts_immutable_rows" BEFORE DELETE OR UPDATE ON "public"."subscription_plan_drafts" FOR EACH ROW EXECUTE FUNCTION "public"."reject_subscription_plan_draft_mutation"();


--
-- Name: subscription_plan_drafts subscription_plan_drafts_immutable_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_plan_drafts_immutable_truncate" BEFORE TRUNCATE ON "public"."subscription_plan_drafts" FOR EACH STATEMENT EXECUTE FUNCTION "public"."reject_subscription_plan_draft_mutation"();


--
-- Name: subscription_plan_publication_events subscription_plan_publication_events_immutable_rows; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_plan_publication_events_immutable_rows" BEFORE DELETE OR UPDATE ON "public"."subscription_plan_publication_events" FOR EACH ROW EXECUTE FUNCTION "public"."reject_subscription_publication_event_mutation"();


--
-- Name: subscription_plan_publication_events subscription_plan_publication_events_immutable_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "subscription_plan_publication_events_immutable_truncate" BEFORE TRUNCATE ON "public"."subscription_plan_publication_events" FOR EACH STATEMENT EXECUTE FUNCTION "public"."reject_subscription_publication_event_mutation"();


--
-- Name: subscriptions trg_auto_set_cancelled_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "trg_auto_set_cancelled_at" BEFORE UPDATE ON "public"."subscriptions" FOR EACH ROW EXECUTE FUNCTION "public"."auto_set_cancelled_at"();


--
-- Name: subscriptions trg_check_duplicate_active; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "trg_check_duplicate_active" BEFORE INSERT ON "public"."subscriptions" FOR EACH ROW EXECUTE FUNCTION "public"."check_duplicate_active_subscription"();


--
-- Name: plans trg_plans_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "trg_plans_updated_at" BEFORE UPDATE ON "public"."plans" FOR EACH ROW EXECUTE FUNCTION "public"."set_updated_at"();


--
-- Name: subscriptions trg_subscriptions_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "trg_subscriptions_updated_at" BEFORE UPDATE ON "public"."subscriptions" FOR EACH ROW EXECUTE FUNCTION "public"."set_updated_at"();


--
-- Name: transactions trg_transactions_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "trg_transactions_updated_at" BEFORE UPDATE ON "public"."transactions" FOR EACH ROW EXECUTE FUNCTION "public"."set_updated_at"();


--
-- Name: users trg_users_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "trg_users_updated_at" BEFORE UPDATE ON "public"."users" FOR EACH ROW EXECUTE FUNCTION "public"."set_updated_at"();


--
-- Name: subscriptions trg_validate_status_transition; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "trg_validate_status_transition" BEFORE UPDATE ON "public"."subscriptions" FOR EACH ROW WHEN (("old"."lifecycle_version" IS NULL)) EXECUTE FUNCTION "public"."validate_subscription_status_transition"();


--
-- Name: subscriptions zz_subscription_lifecycle_binding; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "zz_subscription_lifecycle_binding" BEFORE INSERT OR DELETE OR UPDATE ON "public"."subscriptions" FOR EACH ROW EXECUTE FUNCTION "public"."guard_subscription_lifecycle_binding"();


--
-- Name: subscriptions zzy_subscription_commerce_refund_freeze; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "zzy_subscription_commerce_refund_freeze" BEFORE DELETE OR UPDATE ON "public"."subscriptions" FOR EACH ROW EXECUTE FUNCTION "public"."guard_subscription_commerce_refund_freeze"();


--
-- Name: subscriptions zzz_subscription_refunded_cancellation; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER "zzz_subscription_refunded_cancellation" BEFORE DELETE OR UPDATE ON "public"."subscriptions" FOR EACH ROW EXECUTE FUNCTION "public"."guard_refunded_subscription_mutation"();


--
-- Name: addon_catalog addon_catalog_product_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."addon_catalog"
    ADD CONSTRAINT "addon_catalog_product_id_fkey" FOREIGN KEY ("product_id") REFERENCES "public"."products"("id");


--
-- Name: addon_purchases addon_purchases_addon_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."addon_purchases"
    ADD CONSTRAINT "addon_purchases_addon_id_fkey" FOREIGN KEY ("addon_id") REFERENCES "public"."addon_catalog"("id");


--
-- Name: addon_purchases addon_purchases_product_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."addon_purchases"
    ADD CONSTRAINT "addon_purchases_product_id_fkey" FOREIGN KEY ("product_id") REFERENCES "public"."products"("id");


--
-- Name: addon_purchases addon_purchases_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."addon_purchases"
    ADD CONSTRAINT "addon_purchases_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id");


--
-- Name: audit_logs audit_logs_org_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."audit_logs"
    ADD CONSTRAINT "audit_logs_org_id_fkey" FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE SET NULL;


--
-- Name: audit_logs audit_logs_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."audit_logs"
    ADD CONSTRAINT "audit_logs_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE SET NULL;


--
-- Name: bundle_features bundle_features_bundle_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."bundle_features"
    ADD CONSTRAINT "bundle_features_bundle_id_fkey" FOREIGN KEY ("bundle_id") REFERENCES "public"."bundles"("id") ON DELETE CASCADE;


--
-- Name: bundle_purchases bundle_purchases_bundle_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."bundle_purchases"
    ADD CONSTRAINT "bundle_purchases_bundle_id_fkey" FOREIGN KEY ("bundle_id") REFERENCES "public"."bundles"("id");


--
-- Name: bundle_purchases bundle_purchases_product_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."bundle_purchases"
    ADD CONSTRAINT "bundle_purchases_product_id_fkey" FOREIGN KEY ("product_id") REFERENCES "public"."products"("id");


--
-- Name: bundle_purchases bundle_purchases_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."bundle_purchases"
    ADD CONSTRAINT "bundle_purchases_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id");


--
-- Name: bundles bundles_product_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."bundles"
    ADD CONSTRAINT "bundles_product_id_fkey" FOREIGN KEY ("product_id") REFERENCES "public"."products"("id");


--
-- Name: email_verifications email_verifications_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."email_verifications"
    ADD CONSTRAINT "email_verifications_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE CASCADE;


--
-- Name: feature_keys feature_keys_product_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."feature_keys"
    ADD CONSTRAINT "feature_keys_product_id_fkey" FOREIGN KEY ("product_id") REFERENCES "public"."products"("id") ON DELETE CASCADE;


--
-- Name: invites invites_invited_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."invites"
    ADD CONSTRAINT "invites_invited_by_fkey" FOREIGN KEY ("invited_by") REFERENCES "public"."users"("id") ON DELETE SET NULL;


--
-- Name: invites invites_org_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."invites"
    ADD CONSTRAINT "invites_org_id_fkey" FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE CASCADE;


--
-- Name: membership_permission_grants membership_permission_grants_granted_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."membership_permission_grants"
    ADD CONSTRAINT "membership_permission_grants_granted_by_fkey" FOREIGN KEY ("granted_by") REFERENCES "public"."users"("id") ON DELETE SET NULL;


--
-- Name: membership_permission_grants membership_permission_grants_membership_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."membership_permission_grants"
    ADD CONSTRAINT "membership_permission_grants_membership_id_fkey" FOREIGN KEY ("membership_id") REFERENCES "public"."memberships"("id") ON DELETE CASCADE;


--
-- Name: membership_permission_grants membership_permission_grants_permission_key_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."membership_permission_grants"
    ADD CONSTRAINT "membership_permission_grants_permission_key_fkey" FOREIGN KEY ("permission_key") REFERENCES "public"."permissions"("key") ON DELETE CASCADE;


--
-- Name: membership_products membership_products_membership_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."membership_products"
    ADD CONSTRAINT "membership_products_membership_id_fkey" FOREIGN KEY ("membership_id") REFERENCES "public"."memberships"("id") ON DELETE CASCADE;


--
-- Name: membership_products membership_products_product_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."membership_products"
    ADD CONSTRAINT "membership_products_product_id_fkey" FOREIGN KEY ("product_id") REFERENCES "public"."products"("id") ON DELETE CASCADE;


--
-- Name: membership_roles membership_roles_membership_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."membership_roles"
    ADD CONSTRAINT "membership_roles_membership_id_fkey" FOREIGN KEY ("membership_id") REFERENCES "public"."memberships"("id") ON DELETE CASCADE;


--
-- Name: membership_roles membership_roles_role_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."membership_roles"
    ADD CONSTRAINT "membership_roles_role_id_fkey" FOREIGN KEY ("role_id") REFERENCES "public"."roles"("id") ON DELETE CASCADE;


--
-- Name: memberships memberships_org_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."memberships"
    ADD CONSTRAINT "memberships_org_id_fkey" FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE CASCADE;


--
-- Name: memberships memberships_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."memberships"
    ADD CONSTRAINT "memberships_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE CASCADE;


--
-- Name: oauth_accounts oauth_accounts_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."oauth_accounts"
    ADD CONSTRAINT "oauth_accounts_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE CASCADE;


--
-- Name: organization_products organization_products_org_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."organization_products"
    ADD CONSTRAINT "organization_products_org_id_fkey" FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE CASCADE;


--
-- Name: organization_products organization_products_product_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."organization_products"
    ADD CONSTRAINT "organization_products_product_id_fkey" FOREIGN KEY ("product_id") REFERENCES "public"."products"("id") ON DELETE CASCADE;


--
-- Name: organizations organizations_created_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."organizations"
    ADD CONSTRAINT "organizations_created_by_fkey" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE SET NULL;


--
-- Name: password_resets password_resets_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."password_resets"
    ADD CONSTRAINT "password_resets_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE CASCADE;


--
-- Name: plan_role_permissions plan_role_permissions_permission_key_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."plan_role_permissions"
    ADD CONSTRAINT "plan_role_permissions_permission_key_fkey" FOREIGN KEY ("permission_key") REFERENCES "public"."permissions"("key") ON DELETE CASCADE;


--
-- Name: plan_role_permissions plan_role_permissions_plan_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."plan_role_permissions"
    ADD CONSTRAINT "plan_role_permissions_plan_id_fkey" FOREIGN KEY ("plan_id") REFERENCES "public"."plans"("id") ON DELETE CASCADE;


--
-- Name: plan_role_permissions plan_role_permissions_role_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."plan_role_permissions"
    ADD CONSTRAINT "plan_role_permissions_role_id_fkey" FOREIGN KEY ("role_id") REFERENCES "public"."roles"("id") ON DELETE CASCADE;


--
-- Name: plans plans_product_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."plans"
    ADD CONSTRAINT "plans_product_id_fkey" FOREIGN KEY ("product_id") REFERENCES "public"."products"("id");


--
-- Name: role_permissions role_permissions_permission_key_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."role_permissions"
    ADD CONSTRAINT "role_permissions_permission_key_fkey" FOREIGN KEY ("permission_key") REFERENCES "public"."permissions"("key") ON DELETE CASCADE;


--
-- Name: role_permissions role_permissions_role_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."role_permissions"
    ADD CONSTRAINT "role_permissions_role_id_fkey" FOREIGN KEY ("role_id") REFERENCES "public"."roles"("id") ON DELETE CASCADE;


--
-- Name: sessions sessions_org_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."sessions"
    ADD CONSTRAINT "sessions_org_id_fkey" FOREIGN KEY ("org_id") REFERENCES "public"."organizations"("id") ON DELETE CASCADE;


--
-- Name: sessions sessions_replaced_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."sessions"
    ADD CONSTRAINT "sessions_replaced_by_fkey" FOREIGN KEY ("replaced_by") REFERENCES "public"."sessions"("id");


--
-- Name: sessions sessions_rotated_from_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."sessions"
    ADD CONSTRAINT "sessions_rotated_from_fkey" FOREIGN KEY ("rotated_from") REFERENCES "public"."sessions"("id");


--
-- Name: sessions sessions_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."sessions"
    ADD CONSTRAINT "sessions_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE CASCADE;


--
-- Name: subscription_free_entry_activations subscription_free_entry_activations_intent_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_free_entry_activations"
    ADD CONSTRAINT "subscription_free_entry_activations_intent_id_fkey" FOREIGN KEY ("intent_id") REFERENCES "public"."subscription_free_entry_intents"("id");


--
-- Name: subscription_free_entry_activations subscription_free_entry_activations_product_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_free_entry_activations"
    ADD CONSTRAINT "subscription_free_entry_activations_product_id_fkey" FOREIGN KEY ("product_id") REFERENCES "public"."products"("id");


--
-- Name: subscription_free_entry_activations subscription_free_entry_activations_revision_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_free_entry_activations"
    ADD CONSTRAINT "subscription_free_entry_activations_revision_id_fkey" FOREIGN KEY ("revision_id") REFERENCES "public"."subscription_plan_drafts"("id");


--
-- Name: subscription_free_entry_activations subscription_free_entry_activations_subscription_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_free_entry_activations"
    ADD CONSTRAINT "subscription_free_entry_activations_subscription_id_fkey" FOREIGN KEY ("subscription_id") REFERENCES "public"."subscriptions"("id");


--
-- Name: subscription_free_entry_intents subscription_free_entry_intents_product_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_free_entry_intents"
    ADD CONSTRAINT "subscription_free_entry_intents_product_id_fkey" FOREIGN KEY ("product_id") REFERENCES "public"."products"("id");


--
-- Name: subscription_free_entry_intents subscription_free_entry_intents_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_free_entry_intents"
    ADD CONSTRAINT "subscription_free_entry_intents_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE CASCADE;


--
-- Name: subscription_hybrid_offer_adoptions subscription_hybrid_offer_adoptions_actor_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_hybrid_offer_adoptions"
    ADD CONSTRAINT "subscription_hybrid_offer_adoptions_actor_id_fkey" FOREIGN KEY ("actor_id") REFERENCES "public"."users"("id");


--
-- Name: subscription_hybrid_offer_adoptions subscription_hybrid_offer_adoptions_product_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_hybrid_offer_adoptions"
    ADD CONSTRAINT "subscription_hybrid_offer_adoptions_product_id_fkey" FOREIGN KEY ("product_id") REFERENCES "public"."products"("id");


--
-- Name: subscription_operations subscription_operations_actor_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_operations"
    ADD CONSTRAINT "subscription_operations_actor_id_fkey" FOREIGN KEY ("actor_id") REFERENCES "public"."users"("id");


--
-- Name: subscription_operations subscription_operations_product_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_operations"
    ADD CONSTRAINT "subscription_operations_product_id_fkey" FOREIGN KEY ("product_id") REFERENCES "public"."products"("id");


--
-- Name: subscription_plan_drafts subscription_plan_drafts_plan_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_drafts"
    ADD CONSTRAINT "subscription_plan_drafts_plan_id_fkey" FOREIGN KEY ("plan_id") REFERENCES "public"."plans"("id") ON DELETE RESTRICT;


--
-- Name: subscription_plan_drafts subscription_plan_drafts_staged_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_drafts"
    ADD CONSTRAINT "subscription_plan_drafts_staged_by_fkey" FOREIGN KEY ("staged_by") REFERENCES "public"."users"("id") ON DELETE RESTRICT;


--
-- Name: subscription_plan_publication_events subscription_plan_publication_events_plan_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_publication_events"
    ADD CONSTRAINT "subscription_plan_publication_events_plan_id_fkey" FOREIGN KEY ("plan_id") REFERENCES "public"."plans"("id") ON DELETE RESTRICT;


--
-- Name: subscription_plan_publication_events subscription_plan_publication_events_previous_revision_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_publication_events"
    ADD CONSTRAINT "subscription_plan_publication_events_previous_revision_id_fkey" FOREIGN KEY ("previous_revision_id") REFERENCES "public"."subscription_plan_drafts"("id") ON DELETE RESTRICT;


--
-- Name: subscription_plan_publication_events subscription_plan_publication_events_published_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_publication_events"
    ADD CONSTRAINT "subscription_plan_publication_events_published_by_fkey" FOREIGN KEY ("published_by") REFERENCES "public"."users"("id") ON DELETE RESTRICT;


--
-- Name: subscription_plan_publication_events subscription_plan_publication_events_revision_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_publication_events"
    ADD CONSTRAINT "subscription_plan_publication_events_revision_id_fkey" FOREIGN KEY ("revision_id") REFERENCES "public"."subscription_plan_drafts"("id") ON DELETE RESTRICT;


--
-- Name: subscription_plan_publications subscription_plan_publications_plan_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_publications"
    ADD CONSTRAINT "subscription_plan_publications_plan_id_fkey" FOREIGN KEY ("plan_id") REFERENCES "public"."plans"("id") ON DELETE RESTRICT;


--
-- Name: subscription_plan_publications subscription_plan_publications_previous_revision_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_publications"
    ADD CONSTRAINT "subscription_plan_publications_previous_revision_id_fkey" FOREIGN KEY ("previous_revision_id") REFERENCES "public"."subscription_plan_drafts"("id") ON DELETE RESTRICT;


--
-- Name: subscription_plan_publications subscription_plan_publications_published_by_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_publications"
    ADD CONSTRAINT "subscription_plan_publications_published_by_fkey" FOREIGN KEY ("published_by") REFERENCES "public"."users"("id") ON DELETE RESTRICT;


--
-- Name: subscription_plan_publications subscription_plan_publications_revision_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscription_plan_publications"
    ADD CONSTRAINT "subscription_plan_publications_revision_id_fkey" FOREIGN KEY ("revision_id") REFERENCES "public"."subscription_plan_drafts"("id") ON DELETE RESTRICT;


--
-- Name: subscriptions subscriptions_plan_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscriptions"
    ADD CONSTRAINT "subscriptions_plan_id_fkey" FOREIGN KEY ("plan_id") REFERENCES "public"."plans"("id");


--
-- Name: subscriptions subscriptions_plan_revision_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscriptions"
    ADD CONSTRAINT "subscriptions_plan_revision_id_fkey" FOREIGN KEY ("plan_revision_id") REFERENCES "public"."subscription_plan_drafts"("id") ON DELETE RESTRICT;


--
-- Name: subscriptions subscriptions_product_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscriptions"
    ADD CONSTRAINT "subscriptions_product_id_fkey" FOREIGN KEY ("product_id") REFERENCES "public"."products"("id");


--
-- Name: subscriptions subscriptions_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."subscriptions"
    ADD CONSTRAINT "subscriptions_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE CASCADE;


--
-- Name: transactions transactions_addon_purchase_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."transactions"
    ADD CONSTRAINT "transactions_addon_purchase_id_fkey" FOREIGN KEY ("addon_purchase_id") REFERENCES "public"."addon_purchases"("id");


--
-- Name: transactions transactions_product_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."transactions"
    ADD CONSTRAINT "transactions_product_id_fkey" FOREIGN KEY ("product_id") REFERENCES "public"."products"("id");


--
-- Name: transactions transactions_subscription_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."transactions"
    ADD CONSTRAINT "transactions_subscription_id_fkey" FOREIGN KEY ("subscription_id") REFERENCES "public"."subscriptions"("id");


--
-- Name: transactions transactions_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."transactions"
    ADD CONSTRAINT "transactions_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE CASCADE;


--
-- Name: zoho_candidate_administration_operations zoho_candidate_administration_operations_actor_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_administration_operations"
    ADD CONSTRAINT "zoho_candidate_administration_operations_actor_id_fkey" FOREIGN KEY ("actor_id") REFERENCES "public"."users"("id");


--
-- Name: zoho_candidate_administration_reviews zoho_candidate_administration_reviews_actor_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_administration_reviews"
    ADD CONSTRAINT "zoho_candidate_administration_reviews_actor_id_fkey" FOREIGN KEY ("actor_id") REFERENCES "public"."users"("id") ON DELETE CASCADE;


--
-- Name: zoho_candidate_links zoho_candidate_links_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_links"
    ADD CONSTRAINT "zoho_candidate_links_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE CASCADE;


--
-- Name: zoho_candidate_outbox zoho_candidate_outbox_operation_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_outbox"
    ADD CONSTRAINT "zoho_candidate_outbox_operation_id_fkey" FOREIGN KEY ("operation_id") REFERENCES "public"."zoho_candidate_receipts"("operation_id");


--
-- Name: zoho_candidate_outbox zoho_candidate_outbox_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_outbox"
    ADD CONSTRAINT "zoho_candidate_outbox_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE CASCADE;


--
-- Name: zoho_candidate_receipts zoho_candidate_receipts_user_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_receipts"
    ADD CONSTRAINT "zoho_candidate_receipts_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "public"."users"("id") ON DELETE SET NULL;


--
-- Name: zoho_candidate_reviews zoho_candidate_reviews_actor_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_candidate_reviews"
    ADD CONSTRAINT "zoho_candidate_reviews_actor_id_fkey" FOREIGN KEY ("actor_id") REFERENCES "public"."users"("id") ON DELETE CASCADE;


--
-- Name: zoho_import_approvals zoho_import_approvals_actor_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY "public"."zoho_import_approvals"
    ADD CONSTRAINT "zoho_import_approvals_actor_id_fkey" FOREIGN KEY ("actor_id") REFERENCES "public"."users"("id") ON DELETE CASCADE;


--
-- Name: addon_catalog; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."addon_catalog" ENABLE ROW LEVEL SECURITY;

--
-- Name: addon_catalog addon_catalog_public_read; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "addon_catalog_public_read" ON "public"."addon_catalog" FOR SELECT USING (("is_active" = true));


--
-- Name: addon_purchases; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."addon_purchases" ENABLE ROW LEVEL SECURITY;

--
-- Name: addon_purchases addon_purchases_deny_anon; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "addon_purchases_deny_anon" ON "public"."addon_purchases" TO "anon" USING (false);


--
-- Name: addon_purchases addon_purchases_service_only; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "addon_purchases_service_only" ON "public"."addon_purchases" TO "service_role" USING (true);


--
-- Name: audit_logs; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."audit_logs" ENABLE ROW LEVEL SECURITY;

--
-- Name: bundle_features; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."bundle_features" ENABLE ROW LEVEL SECURITY;

--
-- Name: bundle_features bundle_features_public_read; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "bundle_features_public_read" ON "public"."bundle_features" FOR SELECT USING (true);


--
-- Name: bundle_features bundle_features_service_write; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "bundle_features_service_write" ON "public"."bundle_features" USING (true);


--
-- Name: bundle_purchases; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."bundle_purchases" ENABLE ROW LEVEL SECURITY;

--
-- Name: bundle_purchases bundle_purchases_deny_anon; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "bundle_purchases_deny_anon" ON "public"."bundle_purchases" TO "anon" USING (false);


--
-- Name: bundle_purchases bundle_purchases_service_only; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "bundle_purchases_service_only" ON "public"."bundle_purchases" TO "service_role" USING (true);


--
-- Name: bundles; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."bundles" ENABLE ROW LEVEL SECURITY;

--
-- Name: bundles bundles_public_read; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "bundles_public_read" ON "public"."bundles" FOR SELECT USING (("is_active" = true));


--
-- Name: bundles bundles_service_write; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "bundles_service_write" ON "public"."bundles" USING (true);


--
-- Name: audit_logs deny_all_audit_logs; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_audit_logs" ON "public"."audit_logs" TO "anon" USING (false) WITH CHECK (false);


--
-- Name: email_verifications deny_all_email_verifications; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_email_verifications" ON "public"."email_verifications" TO "anon" USING (false) WITH CHECK (false);


--
-- Name: invites deny_all_invites; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_invites" ON "public"."invites" TO "anon" USING (false) WITH CHECK (false);


--
-- Name: membership_products deny_all_membership_products; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_membership_products" ON "public"."membership_products" TO "anon" USING (false) WITH CHECK (false);


--
-- Name: membership_roles deny_all_membership_roles; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_membership_roles" ON "public"."membership_roles" TO "anon" USING (false) WITH CHECK (false);


--
-- Name: memberships deny_all_memberships; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_memberships" ON "public"."memberships" USING (false);


--
-- Name: oauth_accounts deny_all_oauth; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_oauth" ON "public"."oauth_accounts" USING (false);


--
-- Name: oauth_accounts deny_all_oauth_accounts; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_oauth_accounts" ON "public"."oauth_accounts" TO "anon" USING (false) WITH CHECK (false);


--
-- Name: organization_products deny_all_organization_products; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_organization_products" ON "public"."organization_products" TO "anon" USING (false) WITH CHECK (false);


--
-- Name: organizations deny_all_organizations; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_organizations" ON "public"."organizations" TO "anon" USING (false) WITH CHECK (false);


--
-- Name: organizations deny_all_orgs; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_orgs" ON "public"."organizations" USING (false);


--
-- Name: password_resets deny_all_password_resets; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_password_resets" ON "public"."password_resets" TO "anon" USING (false) WITH CHECK (false);


--
-- Name: products deny_all_products; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_products" ON "public"."products" TO "anon" USING (false) WITH CHECK (false);


--
-- Name: roles deny_all_roles; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_roles" ON "public"."roles" TO "anon" USING (false) WITH CHECK (false);


--
-- Name: sessions deny_all_sessions; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_sessions" ON "public"."sessions" USING (false);


--
-- Name: users deny_all_users; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "deny_all_users" ON "public"."users" USING (false);


--
-- Name: email_verifications; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."email_verifications" ENABLE ROW LEVEL SECURITY;

--
-- Name: events; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."events" ENABLE ROW LEVEL SECURITY;

--
-- Name: events events_deny_anon; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "events_deny_anon" ON "public"."events" TO "anon" USING (false) WITH CHECK (false);


--
-- Name: events events_service_only; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "events_service_only" ON "public"."events" TO "service_role" USING (true) WITH CHECK (true);


--
-- Name: invites; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."invites" ENABLE ROW LEVEL SECURITY;

--
-- Name: membership_products; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."membership_products" ENABLE ROW LEVEL SECURITY;

--
-- Name: membership_roles; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."membership_roles" ENABLE ROW LEVEL SECURITY;

--
-- Name: memberships; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."memberships" ENABLE ROW LEVEL SECURITY;

--
-- Name: oauth_accounts; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."oauth_accounts" ENABLE ROW LEVEL SECURITY;

--
-- Name: organization_products; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."organization_products" ENABLE ROW LEVEL SECURITY;

--
-- Name: organizations; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."organizations" ENABLE ROW LEVEL SECURITY;

--
-- Name: password_resets; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."password_resets" ENABLE ROW LEVEL SECURITY;

--
-- Name: plans; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."plans" ENABLE ROW LEVEL SECURITY;

--
-- Name: plans plans_public_read; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "plans_public_read" ON "public"."plans" FOR SELECT USING (("is_active" = true));


--
-- Name: plans plans_service_write; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "plans_service_write" ON "public"."plans" TO "service_role" USING (true) WITH CHECK (true);


--
-- Name: products; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."products" ENABLE ROW LEVEL SECURITY;

--
-- Name: roles; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."roles" ENABLE ROW LEVEL SECURITY;

--
-- Name: sessions; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."sessions" ENABLE ROW LEVEL SECURITY;

--
-- Name: subscriptions; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."subscriptions" ENABLE ROW LEVEL SECURITY;

--
-- Name: subscriptions subscriptions_deny_anon; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "subscriptions_deny_anon" ON "public"."subscriptions" TO "anon" USING (false) WITH CHECK (false);


--
-- Name: subscriptions subscriptions_service_only; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "subscriptions_service_only" ON "public"."subscriptions" TO "service_role" USING (true) WITH CHECK (true);


--
-- Name: transactions; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."transactions" ENABLE ROW LEVEL SECURITY;

--
-- Name: transactions transactions_deny_anon; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "transactions_deny_anon" ON "public"."transactions" TO "anon" USING (false) WITH CHECK (false);


--
-- Name: transactions transactions_service_only; Type: POLICY; Schema: public; Owner: -
--

CREATE POLICY "transactions_service_only" ON "public"."transactions" TO "service_role" USING (true) WITH CHECK (true);


--
-- Name: users; Type: ROW SECURITY; Schema: public; Owner: -
--

ALTER TABLE "public"."users" ENABLE ROW LEVEL SECURITY;

--
-- Name: SCHEMA "public"; Type: ACL; Schema: -; Owner: -
--

GRANT USAGE ON SCHEMA "public" TO "postgres";
GRANT USAGE ON SCHEMA "public" TO "anon";
GRANT USAGE ON SCHEMA "public" TO "authenticated";
GRANT USAGE ON SCHEMA "public" TO "service_role";


--
-- Name: FUNCTION "activate_published_free_subscription"("p_intent_id" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."activate_published_free_subscription"("p_intent_id" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."activate_published_free_subscription"("p_intent_id" "uuid") TO "service_role";


--
-- Name: FUNCTION "activate_subscription_commerce_contract"("p_identity" "jsonb", "p_contract_id" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."activate_subscription_commerce_contract"("p_identity" "jsonb", "p_contract_id" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."activate_subscription_commerce_contract"("p_identity" "jsonb", "p_contract_id" "uuid") TO "service_role";


--
-- Name: FUNCTION "addon_catalog_payload"("p_category" "text", "p_role" "text", "p_product_id" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."addon_catalog_payload"("p_category" "text", "p_role" "text", "p_product_id" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."addon_catalog_payload"("p_category" "text", "p_role" "text", "p_product_id" "uuid") TO "service_role";


--
-- Name: FUNCTION "addon_checkout_options"("p_addon_id" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."addon_checkout_options"("p_addon_id" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."addon_checkout_options"("p_addon_id" "uuid") TO "service_role";


--
-- Name: TABLE "addon_purchases"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."addon_purchases" TO "anon";
GRANT ALL ON TABLE "public"."addon_purchases" TO "authenticated";
GRANT ALL ON TABLE "public"."addon_purchases" TO "service_role";


--
-- Name: FUNCTION "addon_purchase_contract"("p" "public"."addon_purchases"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."addon_purchase_contract"("p" "public"."addon_purchases") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."addon_purchase_contract"("p" "public"."addon_purchases") TO "service_role";


--
-- Name: FUNCTION "adopt_subscription_hybrid_catalog_offer"("p_command" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."adopt_subscription_hybrid_catalog_offer"("p_command" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."adopt_subscription_hybrid_catalog_offer"("p_command" "jsonb") TO "service_role";


--
-- Name: FUNCTION "assert_free_subscription_lifecycle_policy"("p_policy" "jsonb", "p_product" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."assert_free_subscription_lifecycle_policy"("p_policy" "jsonb", "p_product" "uuid") FROM PUBLIC;


--
-- Name: FUNCTION "assert_subscription_commerce_scope"("p_identity" "jsonb", "p_quote" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."assert_subscription_commerce_scope"("p_identity" "jsonb", "p_quote" "jsonb") FROM PUBLIC;


--
-- Name: TABLE "subscriptions"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."subscriptions" TO "service_role";


--
-- Name: FUNCTION "assert_subscription_lifecycle_binding"("p_row" "public"."subscriptions"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."assert_subscription_lifecycle_binding"("p_row" "public"."subscriptions") FROM PUBLIC;


--
-- Name: FUNCTION "auto_set_cancelled_at"(); Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON FUNCTION "public"."auto_set_cancelled_at"() TO "anon";
GRANT ALL ON FUNCTION "public"."auto_set_cancelled_at"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."auto_set_cancelled_at"() TO "service_role";


--
-- Name: FUNCTION "bind_subscription_included_learner_capacity"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."bind_subscription_included_learner_capacity"() FROM PUBLIC;


--
-- Name: FUNCTION "check_duplicate_active_subscription"(); Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON FUNCTION "public"."check_duplicate_active_subscription"() TO "anon";
GRANT ALL ON FUNCTION "public"."check_duplicate_active_subscription"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."check_duplicate_active_subscription"() TO "service_role";


--
-- Name: FUNCTION "cleanup_expired_sessions"(); Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON FUNCTION "public"."cleanup_expired_sessions"() TO "anon";
GRANT ALL ON FUNCTION "public"."cleanup_expired_sessions"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."cleanup_expired_sessions"() TO "service_role";


--
-- Name: FUNCTION "cleanup_expired_tokens"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."cleanup_expired_tokens"() FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."cleanup_expired_tokens"() TO "service_role";


--
-- Name: FUNCTION "commit_subscription_catalog_availability"("p_command" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."commit_subscription_catalog_availability"("p_command" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."commit_subscription_catalog_availability"("p_command" "jsonb") TO "service_role";


--
-- Name: FUNCTION "commit_subscription_catalog_transition"("p_command" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."commit_subscription_catalog_transition"("p_command" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."commit_subscription_catalog_transition"("p_command" "jsonb") TO "service_role";


--
-- Name: FUNCTION "commit_subscription_lifecycle"("p_identity" "jsonb", "p_decision" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."commit_subscription_lifecycle"("p_identity" "jsonb", "p_decision" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."commit_subscription_lifecycle"("p_identity" "jsonb", "p_decision" "jsonb") TO "service_role";


--
-- Name: FUNCTION "complete_password_reset"("p_token_hash" "text", "p_password_hash" "text"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."complete_password_reset"("p_token_hash" "text", "p_password_hash" "text") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."complete_password_reset"("p_token_hash" "text", "p_password_hash" "text") TO "service_role";


--
-- Name: FUNCTION "complete_subscription_commerce_order"("p_identity" "jsonb", "p_order" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."complete_subscription_commerce_order"("p_identity" "jsonb", "p_order" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."complete_subscription_commerce_order"("p_identity" "jsonb", "p_order" "jsonb") TO "service_role";


--
-- Name: FUNCTION "confirm_subscription_commerce_refund"("p_identity" "jsonb", "p_settlement_id" "uuid", "p_refund" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."confirm_subscription_commerce_refund"("p_identity" "jsonb", "p_settlement_id" "uuid", "p_refund" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."confirm_subscription_commerce_refund"("p_identity" "jsonb", "p_settlement_id" "uuid", "p_refund" "jsonb") TO "service_role";


--
-- Name: FUNCTION "effective_permissions"("p_user_id" "uuid", "p_org_id" "uuid"); Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON FUNCTION "public"."effective_permissions"("p_user_id" "uuid", "p_org_id" "uuid") TO "anon";
GRANT ALL ON FUNCTION "public"."effective_permissions"("p_user_id" "uuid", "p_org_id" "uuid") TO "authenticated";
GRANT ALL ON FUNCTION "public"."effective_permissions"("p_user_id" "uuid", "p_org_id" "uuid") TO "service_role";


--
-- Name: FUNCTION "expire_old_subscriptions"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."expire_old_subscriptions"() FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."expire_old_subscriptions"() TO "service_role";


--
-- Name: FUNCTION "freeze_subscription_commerce_refund"("p_identity" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."freeze_subscription_commerce_refund"("p_identity" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."freeze_subscription_commerce_refund"("p_identity" "jsonb") TO "service_role";


--
-- Name: FUNCTION "fulfill_subscription_payment"("p_input" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."fulfill_subscription_payment"("p_input" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."fulfill_subscription_payment"("p_input" "jsonb") TO "service_role";


--
-- Name: FUNCTION "get_jwt_claims"("p_user_id" "uuid", "p_org_id" "uuid"); Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON FUNCTION "public"."get_jwt_claims"("p_user_id" "uuid", "p_org_id" "uuid") TO "anon";
GRANT ALL ON FUNCTION "public"."get_jwt_claims"("p_user_id" "uuid", "p_org_id" "uuid") TO "authenticated";
GRANT ALL ON FUNCTION "public"."get_jwt_claims"("p_user_id" "uuid", "p_org_id" "uuid") TO "service_role";


--
-- Name: FUNCTION "guard_consumed_subscription_transaction"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."guard_consumed_subscription_transaction"() FROM PUBLIC;


--
-- Name: FUNCTION "guard_free_entry_intent_mutation"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."guard_free_entry_intent_mutation"() FROM PUBLIC;


--
-- Name: FUNCTION "guard_free_subscription_lifecycle_policy"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."guard_free_subscription_lifecycle_policy"() FROM PUBLIC;


--
-- Name: FUNCTION "guard_hybrid_capacity_reduction"(); Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON FUNCTION "public"."guard_hybrid_capacity_reduction"() TO "anon";
GRANT ALL ON FUNCTION "public"."guard_hybrid_capacity_reduction"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."guard_hybrid_capacity_reduction"() TO "service_role";


--
-- Name: FUNCTION "guard_refunded_subscription_mutation"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."guard_refunded_subscription_mutation"() FROM PUBLIC;


--
-- Name: FUNCTION "guard_subscription_commerce_refund_freeze"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."guard_subscription_commerce_refund_freeze"() FROM PUBLIC;


--
-- Name: FUNCTION "guard_subscription_commerce_transaction"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."guard_subscription_commerce_transaction"() FROM PUBLIC;


--
-- Name: FUNCTION "guard_subscription_lifecycle_binding"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."guard_subscription_lifecycle_binding"() FROM PUBLIC;


--
-- Name: FUNCTION "initialize_subscription_lifecycle"("p_operation_id" "uuid", "p_state" "jsonb", "p_policy" "jsonb", "p_actor_id" "uuid", "p_activated_at" timestamp with time zone); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."initialize_subscription_lifecycle"("p_operation_id" "uuid", "p_state" "jsonb", "p_policy" "jsonb", "p_actor_id" "uuid", "p_activated_at" timestamp with time zone) FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."initialize_subscription_lifecycle"("p_operation_id" "uuid", "p_state" "jsonb", "p_policy" "jsonb", "p_actor_id" "uuid", "p_activated_at" timestamp with time zone) TO "service_role";


--
-- Name: FUNCTION "install_subscription_catalog_candidates"("p_command" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."install_subscription_catalog_candidates"("p_command" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."install_subscription_catalog_candidates"("p_command" "jsonb") TO "service_role";


--
-- Name: FUNCTION "is_new_hybrid_owner_contract"("publication" "jsonb", "draft" "jsonb", "subject" "jsonb", "evidence" "jsonb", "actor" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."is_new_hybrid_owner_contract"("publication" "jsonb", "draft" "jsonb", "subject" "jsonb", "evidence" "jsonb", "actor" "uuid") FROM PUBLIC;


--
-- Name: FUNCTION "issue_subscription_commerce_quote"("p_identity" "jsonb", "p_quote" "jsonb", "p_quote_adjustment" numeric); Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON FUNCTION "public"."issue_subscription_commerce_quote"("p_identity" "jsonb", "p_quote" "jsonb", "p_quote_adjustment" numeric) TO "anon";
GRANT ALL ON FUNCTION "public"."issue_subscription_commerce_quote"("p_identity" "jsonb", "p_quote" "jsonb", "p_quote_adjustment" numeric) TO "authenticated";
GRANT ALL ON FUNCTION "public"."issue_subscription_commerce_quote"("p_identity" "jsonb", "p_quote" "jsonb", "p_quote_adjustment" numeric) TO "service_role";


--
-- Name: FUNCTION "issue_subscription_commerce_retake_quote"("p_identity" "jsonb", "p_quote" "jsonb", "p_quote_adjustment" numeric); Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON FUNCTION "public"."issue_subscription_commerce_retake_quote"("p_identity" "jsonb", "p_quote" "jsonb", "p_quote_adjustment" numeric) TO "anon";
GRANT ALL ON FUNCTION "public"."issue_subscription_commerce_retake_quote"("p_identity" "jsonb", "p_quote" "jsonb", "p_quote_adjustment" numeric) TO "authenticated";
GRANT ALL ON FUNCTION "public"."issue_subscription_commerce_retake_quote"("p_identity" "jsonb", "p_quote" "jsonb", "p_quote_adjustment" numeric) TO "service_role";


--
-- Name: FUNCTION "prepare_addon_checkout"("p_user_id" "uuid", "p_addon_id" "uuid", "p_billing_period" "text", "p_organization_id" "uuid", "p_opportunity_id" bigint); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."prepare_addon_checkout"("p_user_id" "uuid", "p_addon_id" "uuid", "p_billing_period" "text", "p_organization_id" "uuid", "p_opportunity_id" bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."prepare_addon_checkout"("p_user_id" "uuid", "p_addon_id" "uuid", "p_billing_period" "text", "p_organization_id" "uuid", "p_opportunity_id" bigint) TO "service_role";


--
-- Name: FUNCTION "protect_addon_purchase_terms"(); Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON FUNCTION "public"."protect_addon_purchase_terms"() TO "anon";
GRANT ALL ON FUNCTION "public"."protect_addon_purchase_terms"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."protect_addon_purchase_terms"() TO "service_role";


--
-- Name: FUNCTION "publish_subscription_plan_revision"("p_plan_id" "uuid", "p_revision_id" "uuid", "p_expected_previous_revision_id" "uuid", "p_actor_id" "uuid", "p_expected_plan" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."publish_subscription_plan_revision"("p_plan_id" "uuid", "p_revision_id" "uuid", "p_expected_previous_revision_id" "uuid", "p_actor_id" "uuid", "p_expected_plan" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."publish_subscription_plan_revision"("p_plan_id" "uuid", "p_revision_id" "uuid", "p_expected_previous_revision_id" "uuid", "p_actor_id" "uuid", "p_expected_plan" "jsonb") TO "service_role";


--
-- Name: FUNCTION "record_addon_capture"("p_user_id" "uuid", "p_addon_id" "uuid", "p_billing_period" "text", "p_order_id" "text", "p_payment_id" "text", "p_amount_minor" bigint, "p_currency" "text", "p_signature" "text", "p_method" "text", "p_organization_id" "uuid", "p_opportunity_id" bigint, "p_prepared_purchase_id" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."record_addon_capture"("p_user_id" "uuid", "p_addon_id" "uuid", "p_billing_period" "text", "p_order_id" "text", "p_payment_id" "text", "p_amount_minor" bigint, "p_currency" "text", "p_signature" "text", "p_method" "text", "p_organization_id" "uuid", "p_opportunity_id" bigint, "p_prepared_purchase_id" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."record_addon_capture"("p_user_id" "uuid", "p_addon_id" "uuid", "p_billing_period" "text", "p_order_id" "text", "p_payment_id" "text", "p_amount_minor" bigint, "p_currency" "text", "p_signature" "text", "p_method" "text", "p_organization_id" "uuid", "p_opportunity_id" bigint, "p_prepared_purchase_id" "uuid") TO "service_role";


--
-- Name: FUNCTION "record_subscription_commerce_capture"("p_event" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."record_subscription_commerce_capture"("p_event" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."record_subscription_commerce_capture"("p_event" "jsonb") TO "service_role";


--
-- Name: FUNCTION "record_subscription_commerce_entry_contract"("p_contract" "jsonb", "p_actor_id" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."record_subscription_commerce_entry_contract"("p_contract" "jsonb", "p_actor_id" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."record_subscription_commerce_entry_contract"("p_contract" "jsonb", "p_actor_id" "uuid") TO "service_role";


--
-- Name: FUNCTION "record_subscription_commerce_payment"("p_identity" "jsonb", "p_settlement" "jsonb", "p_order" "jsonb", "p_payment" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."record_subscription_commerce_payment"("p_identity" "jsonb", "p_settlement" "jsonb", "p_order" "jsonb", "p_payment" "jsonb") FROM PUBLIC;


--
-- Name: FUNCTION "record_subscription_commerce_refund_without_settlement"("p_identity" "jsonb", "p_refund" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."record_subscription_commerce_refund_without_settlement"("p_identity" "jsonb", "p_refund" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."record_subscription_commerce_refund_without_settlement"("p_identity" "jsonb", "p_refund" "jsonb") TO "anon";
GRANT ALL ON FUNCTION "public"."record_subscription_commerce_refund_without_settlement"("p_identity" "jsonb", "p_refund" "jsonb") TO "authenticated";
GRANT ALL ON FUNCTION "public"."record_subscription_commerce_refund_without_settlement"("p_identity" "jsonb", "p_refund" "jsonb") TO "service_role";


--
-- Name: FUNCTION "recorded_addon_contract"("p_payment_id" "text", "p_purchase_id" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."recorded_addon_contract"("p_payment_id" "text", "p_purchase_id" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."recorded_addon_contract"("p_payment_id" "text", "p_purchase_id" "uuid") TO "service_role";


--
-- Name: FUNCTION "reject_subscription_hybrid_offer_adoption_mutation"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."reject_subscription_hybrid_offer_adoption_mutation"() FROM PUBLIC;


--
-- Name: FUNCTION "reject_subscription_lifecycle_evidence_mutation"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."reject_subscription_lifecycle_evidence_mutation"() FROM PUBLIC;


--
-- Name: FUNCTION "reject_subscription_plan_draft_mutation"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."reject_subscription_plan_draft_mutation"() FROM PUBLIC;


--
-- Name: FUNCTION "reject_subscription_publication_event_mutation"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."reject_subscription_publication_event_mutation"() FROM PUBLIC;


--
-- Name: FUNCTION "reserve_subscription_commerce_operation"("p_identity" "jsonb", "p_evidence" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."reserve_subscription_commerce_operation"("p_identity" "jsonb", "p_evidence" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."reserve_subscription_commerce_operation"("p_identity" "jsonb", "p_evidence" "jsonb") TO "service_role";


--
-- Name: FUNCTION "revoke_token_family"("p_family_id" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."revoke_token_family"("p_family_id" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."revoke_token_family"("p_family_id" "uuid") TO "service_role";


--
-- Name: FUNCTION "rls_auto_enable"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."rls_auto_enable"() FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."rls_auto_enable"() TO "service_role";


--
-- Name: FUNCTION "rotate_session"("p_old_hash" "text", "p_new_hash" "text", "p_new_user_agent" "text", "p_new_ip" "text", "p_token_ttl_ms" bigint, "p_absolute_lifetime_ms" bigint); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."rotate_session"("p_old_hash" "text", "p_new_hash" "text", "p_new_user_agent" "text", "p_new_ip" "text", "p_token_ttl_ms" bigint, "p_absolute_lifetime_ms" bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."rotate_session"("p_old_hash" "text", "p_new_hash" "text", "p_new_user_agent" "text", "p_new_ip" "text", "p_token_ttl_ms" bigint, "p_absolute_lifetime_ms" bigint) TO "service_role";


--
-- Name: FUNCTION "set_updated_at"(); Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON FUNCTION "public"."set_updated_at"() TO "anon";
GRANT ALL ON FUNCTION "public"."set_updated_at"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."set_updated_at"() TO "service_role";


--
-- Name: FUNCTION "settle_subscription_commerce_payment"("p_identity" "jsonb", "p_settlement" "jsonb", "p_order" "jsonb", "p_payment" "jsonb", "p_lifecycle_identity" "jsonb", "p_lifecycle_decision" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."settle_subscription_commerce_payment"("p_identity" "jsonb", "p_settlement" "jsonb", "p_order" "jsonb", "p_payment" "jsonb", "p_lifecycle_identity" "jsonb", "p_lifecycle_decision" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."settle_subscription_commerce_payment"("p_identity" "jsonb", "p_settlement" "jsonb", "p_order" "jsonb", "p_payment" "jsonb", "p_lifecycle_identity" "jsonb", "p_lifecycle_decision" "jsonb") TO "service_role";


--
-- Name: FUNCTION "signup_member"("p_email" "text", "p_password_hash" "text", "p_role" "text", "p_org_id" "uuid"); Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON FUNCTION "public"."signup_member"("p_email" "text", "p_password_hash" "text", "p_role" "text", "p_org_id" "uuid") TO "anon";
GRANT ALL ON FUNCTION "public"."signup_member"("p_email" "text", "p_password_hash" "text", "p_role" "text", "p_org_id" "uuid") TO "authenticated";
GRANT ALL ON FUNCTION "public"."signup_member"("p_email" "text", "p_password_hash" "text", "p_role" "text", "p_org_id" "uuid") TO "service_role";


--
-- Name: FUNCTION "signup_member"("p_email" "text", "p_password_hash" "text", "p_role" "text", "p_org_id" "uuid", "p_user_metadata" "jsonb"); Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON FUNCTION "public"."signup_member"("p_email" "text", "p_password_hash" "text", "p_role" "text", "p_org_id" "uuid", "p_user_metadata" "jsonb") TO "anon";
GRANT ALL ON FUNCTION "public"."signup_member"("p_email" "text", "p_password_hash" "text", "p_role" "text", "p_org_id" "uuid", "p_user_metadata" "jsonb") TO "authenticated";
GRANT ALL ON FUNCTION "public"."signup_member"("p_email" "text", "p_password_hash" "text", "p_role" "text", "p_org_id" "uuid", "p_user_metadata" "jsonb") TO "service_role";


--
-- Name: FUNCTION "signup_user"("p_email" "text", "p_password_hash" "text", "p_org_name" "text", "p_org_slug" "text", "p_role" "text"); Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON FUNCTION "public"."signup_user"("p_email" "text", "p_password_hash" "text", "p_org_name" "text", "p_org_slug" "text", "p_role" "text") TO "anon";
GRANT ALL ON FUNCTION "public"."signup_user"("p_email" "text", "p_password_hash" "text", "p_org_name" "text", "p_org_slug" "text", "p_role" "text") TO "authenticated";
GRANT ALL ON FUNCTION "public"."signup_user"("p_email" "text", "p_password_hash" "text", "p_org_name" "text", "p_org_slug" "text", "p_role" "text") TO "service_role";


--
-- Name: FUNCTION "signup_user"("p_email" "text", "p_password_hash" "text", "p_org_name" "text", "p_org_slug" "text", "p_role" "text", "p_user_metadata" "jsonb"); Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON FUNCTION "public"."signup_user"("p_email" "text", "p_password_hash" "text", "p_org_name" "text", "p_org_slug" "text", "p_role" "text", "p_user_metadata" "jsonb") TO "anon";
GRANT ALL ON FUNCTION "public"."signup_user"("p_email" "text", "p_password_hash" "text", "p_org_name" "text", "p_org_slug" "text", "p_role" "text", "p_user_metadata" "jsonb") TO "authenticated";
GRANT ALL ON FUNCTION "public"."signup_user"("p_email" "text", "p_password_hash" "text", "p_org_name" "text", "p_org_slug" "text", "p_role" "text", "p_user_metadata" "jsonb") TO "service_role";


--
-- Name: FUNCTION "signup_with_subscription_entry"("p_kind" "text", "p_signup" "jsonb", "p_policy" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."signup_with_subscription_entry"("p_kind" "text", "p_signup" "jsonb", "p_policy" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."signup_with_subscription_entry"("p_kind" "text", "p_signup" "jsonb", "p_policy" "jsonb") TO "service_role";


--
-- Name: FUNCTION "stage_subscription_plan_draft"("p_draft" "jsonb", "p_staged_by" "uuid", "p_included_credits" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."stage_subscription_plan_draft"("p_draft" "jsonb", "p_staged_by" "uuid", "p_included_credits" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."stage_subscription_plan_draft"("p_draft" "jsonb", "p_staged_by" "uuid", "p_included_credits" "jsonb") TO "service_role";


--
-- Name: FUNCTION "subscription_commerce_has_timely_capture"("p_quote" "jsonb", "p_payment_id" "text", "p_settlement_id" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."subscription_commerce_has_timely_capture"("p_quote" "jsonb", "p_payment_id" "text", "p_settlement_id" "uuid") FROM PUBLIC;


--
-- Name: FUNCTION "subscription_lifecycle_state_from_columns"("p_row" "jsonb", "p_policy" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."subscription_lifecycle_state_from_columns"("p_row" "jsonb", "p_policy" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."subscription_lifecycle_state_from_columns"("p_row" "jsonb", "p_policy" "jsonb") TO "service_role";


--
-- Name: FUNCTION "subscription_revision_change_approved"("p_changes" "jsonb", "p_from_plan_id" "uuid", "p_from" "uuid", "p_to_plan_id" "uuid", "p_to" "uuid", "p_operation" "text"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."subscription_revision_change_approved"("p_changes" "jsonb", "p_from_plan_id" "uuid", "p_from" "uuid", "p_to_plan_id" "uuid", "p_to" "uuid", "p_operation" "text") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."subscription_revision_change_approved"("p_changes" "jsonb", "p_from_plan_id" "uuid", "p_from" "uuid", "p_to_plan_id" "uuid", "p_to" "uuid", "p_operation" "text") TO "service_role";


--
-- Name: FUNCTION "subscription_revision_lineage"("p_plan_id" "uuid", "p_revision_id" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."subscription_revision_lineage"("p_plan_id" "uuid", "p_revision_id" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."subscription_revision_lineage"("p_plan_id" "uuid", "p_revision_id" "uuid") TO "service_role";


--
-- Name: FUNCTION "sweep_stuck_commerce_reservations"("p_before" timestamp with time zone); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."sweep_stuck_commerce_reservations"("p_before" timestamp with time zone) FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."sweep_stuck_commerce_reservations"("p_before" timestamp with time zone) TO "anon";
GRANT ALL ON FUNCTION "public"."sweep_stuck_commerce_reservations"("p_before" timestamp with time zone) TO "authenticated";
GRANT ALL ON FUNCTION "public"."sweep_stuck_commerce_reservations"("p_before" timestamp with time zone) TO "service_role";


--
-- Name: FUNCTION "validate_subscription_status_transition"(); Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON FUNCTION "public"."validate_subscription_status_transition"() TO "anon";
GRANT ALL ON FUNCTION "public"."validate_subscription_status_transition"() TO "authenticated";
GRANT ALL ON FUNCTION "public"."validate_subscription_status_transition"() TO "service_role";


--
-- Name: FUNCTION "verify_email_with_subscription_entry"("p_token_hash" "text"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."verify_email_with_subscription_entry"("p_token_hash" "text") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."verify_email_with_subscription_entry"("p_token_hash" "text") TO "service_role";


--
-- Name: FUNCTION "verify_oauth_with_subscription_entry"("p_user_id" "uuid", "p_provider_subject" "text", "p_email" "text"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."verify_oauth_with_subscription_entry"("p_user_id" "uuid", "p_provider_subject" "text", "p_email" "text") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."verify_oauth_with_subscription_entry"("p_user_id" "uuid", "p_provider_subject" "text", "p_email" "text") TO "service_role";


--
-- Name: FUNCTION "void_issued_unpaid_subscription_commerce_order"("p_identity" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."void_issued_unpaid_subscription_commerce_order"("p_identity" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."void_issued_unpaid_subscription_commerce_order"("p_identity" "jsonb") TO "anon";
GRANT ALL ON FUNCTION "public"."void_issued_unpaid_subscription_commerce_order"("p_identity" "jsonb") TO "authenticated";
GRANT ALL ON FUNCTION "public"."void_issued_unpaid_subscription_commerce_order"("p_identity" "jsonb") TO "service_role";


--
-- Name: FUNCTION "void_unissued_subscription_commerce_order"("p_identity" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."void_unissued_subscription_commerce_order"("p_identity" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."void_unissued_subscription_commerce_order"("p_identity" "jsonb") TO "service_role";


--
-- Name: FUNCTION "zoho_acknowledge_candidate_administration"("p_actor" "uuid", "p_request" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_acknowledge_candidate_administration"("p_actor" "uuid", "p_request" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_acknowledge_candidate_administration"("p_actor" "uuid", "p_request" "uuid") TO "service_role";


--
-- Name: FUNCTION "zoho_activate_candidate_oauth"("p_user" "uuid", "p_provider_subject" "text", "p_email" "text"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_activate_candidate_oauth"("p_user" "uuid", "p_provider_subject" "text", "p_email" "text") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_activate_candidate_oauth"("p_user" "uuid", "p_provider_subject" "text", "p_email" "text") TO "service_role";


--
-- Name: FUNCTION "zoho_assert_private_identity_boundary"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_assert_private_identity_boundary"() FROM PUBLIC;


--
-- Name: FUNCTION "zoho_assert_private_identity_boundary_before_administration"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_assert_private_identity_boundary_before_administration"() FROM PUBLIC;


--
-- Name: FUNCTION "zoho_assert_private_identity_boundary_before_recovery"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_assert_private_identity_boundary_before_recovery"() FROM PUBLIC;


--
-- Name: FUNCTION "zoho_candidate_administration_snapshot"("p_actor" "uuid", "p_context" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_candidate_administration_snapshot"("p_actor" "uuid", "p_context" "jsonb") FROM PUBLIC;


--
-- Name: FUNCTION "zoho_candidate_review_snapshot"("p_context" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_candidate_review_snapshot"("p_context" "jsonb") FROM PUBLIC;


--
-- Name: FUNCTION "zoho_candidate_review_snapshot_before_administration"("p_context" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_candidate_review_snapshot_before_administration"("p_context" "jsonb") FROM PUBLIC;


--
-- Name: FUNCTION "zoho_candidate_runtime_ready"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_candidate_runtime_ready"() FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_candidate_runtime_ready"() TO "service_role";


--
-- Name: FUNCTION "zoho_candidate_runtime_ready_before_administration"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_candidate_runtime_ready_before_administration"() FROM PUBLIC;


--
-- Name: FUNCTION "zoho_candidate_runtime_ready_before_recovery"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_candidate_runtime_ready_before_recovery"() FROM PUBLIC;


--
-- Name: FUNCTION "zoho_candidate_sync_policy"("p_user" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_candidate_sync_policy"("p_user" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_candidate_sync_policy"("p_user" "uuid") TO "service_role";


--
-- Name: FUNCTION "zoho_cleanup_candidate_reviews"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_cleanup_candidate_reviews"() FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_cleanup_candidate_reviews"() TO "service_role";


--
-- Name: FUNCTION "zoho_cleanup_candidate_reviews_before_administration"(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_cleanup_candidate_reviews_before_administration"() FROM PUBLIC;


--
-- Name: FUNCTION "zoho_confirm_candidate_projection"("p_operation" "uuid", "p_source_hash" "text", "p_projection_hash" "text", "p_receipt" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_confirm_candidate_projection"("p_operation" "uuid", "p_source_hash" "text", "p_projection_hash" "text", "p_receipt" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_confirm_candidate_projection"("p_operation" "uuid", "p_source_hash" "text", "p_projection_hash" "text", "p_receipt" "uuid") TO "service_role";


--
-- Name: FUNCTION "zoho_current_administration_receipt"("p_request" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_current_administration_receipt"("p_request" "uuid") FROM PUBLIC;


--
-- Name: FUNCTION "zoho_execute_candidate_administration"("p_actor" "uuid", "p_context" "jsonb", "p_review_hash" "text", "p_request" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_execute_candidate_administration"("p_actor" "uuid", "p_context" "jsonb", "p_review_hash" "text", "p_request" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_execute_candidate_administration"("p_actor" "uuid", "p_context" "jsonb", "p_review_hash" "text", "p_request" "uuid") TO "service_role";


--
-- Name: FUNCTION "zoho_execute_candidate_administration_before_recovery"("p_actor" "uuid", "p_context" "jsonb", "p_review_hash" "text", "p_request" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_execute_candidate_administration_before_recovery"("p_actor" "uuid", "p_context" "jsonb", "p_review_hash" "text", "p_request" "uuid") FROM PUBLIC;


--
-- Name: FUNCTION "zoho_find_candidate_administration"("p_actor" "uuid", "p_request" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_find_candidate_administration"("p_actor" "uuid", "p_request" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_find_candidate_administration"("p_actor" "uuid", "p_request" "uuid") TO "service_role";


--
-- Name: FUNCTION "zoho_find_candidate_receipt"("p_operation" "uuid", "p_source_hash" "text"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_find_candidate_receipt"("p_operation" "uuid", "p_source_hash" "text") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_find_candidate_receipt"("p_operation" "uuid", "p_source_hash" "text") TO "service_role";


--
-- Name: FUNCTION "zoho_find_candidate_receipt_before_administration"("p_operation" "uuid", "p_source_hash" "text"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_find_candidate_receipt_before_administration"("p_operation" "uuid", "p_source_hash" "text") FROM PUBLIC;


--
-- Name: FUNCTION "zoho_get_candidate_projection"("p_operation" "uuid", "p_source_hash" "text"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_get_candidate_projection"("p_operation" "uuid", "p_source_hash" "text") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_get_candidate_projection"("p_operation" "uuid", "p_source_hash" "text") TO "service_role";


--
-- Name: FUNCTION "zoho_get_candidate_projection_before_administration"("p_operation" "uuid", "p_source_hash" "text"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_get_candidate_projection_before_administration"("p_operation" "uuid", "p_source_hash" "text") FROM PUBLIC;


--
-- Name: FUNCTION "zoho_is_active_import_approver"("p_actor" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_is_active_import_approver"("p_actor" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_is_active_import_approver"("p_actor" "uuid") TO "service_role";


--
-- Name: FUNCTION "zoho_list_candidate_erased_operations"("p_actor" "uuid", "p_request" "uuid", "p_after" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_list_candidate_erased_operations"("p_actor" "uuid", "p_request" "uuid", "p_after" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_list_candidate_erased_operations"("p_actor" "uuid", "p_request" "uuid", "p_after" "uuid") TO "service_role";


--
-- Name: FUNCTION "zoho_list_candidate_erased_operations_before_recovery"("p_actor" "uuid", "p_request" "uuid", "p_after" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_list_candidate_erased_operations_before_recovery"("p_actor" "uuid", "p_request" "uuid", "p_after" "uuid") FROM PUBLIC;


--
-- Name: FUNCTION "zoho_list_pending_candidate_administrations"("p_actor" "uuid", "p_source_org" "text", "p_before_at" timestamp with time zone, "p_before_request" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_list_pending_candidate_administrations"("p_actor" "uuid", "p_source_org" "text", "p_before_at" timestamp with time zone, "p_before_request" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_list_pending_candidate_administrations"("p_actor" "uuid", "p_source_org" "text", "p_before_at" timestamp with time zone, "p_before_request" "uuid") TO "service_role";


--
-- Name: FUNCTION "zoho_preview_candidate_administration"("p_actor" "uuid", "p_context" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_preview_candidate_administration"("p_actor" "uuid", "p_context" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_preview_candidate_administration"("p_actor" "uuid", "p_context" "jsonb") TO "service_role";


--
-- Name: FUNCTION "zoho_preview_candidate_administration_before_recovery"("p_actor" "uuid", "p_context" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_preview_candidate_administration_before_recovery"("p_actor" "uuid", "p_context" "jsonb") FROM PUBLIC;


--
-- Name: FUNCTION "zoho_preview_candidate_review"("p_actor" "uuid", "p_context" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_preview_candidate_review"("p_actor" "uuid", "p_context" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_preview_candidate_review"("p_actor" "uuid", "p_context" "jsonb") TO "service_role";


--
-- Name: FUNCTION "zoho_private_boundary_safe_routine"("p_oid" "oid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_private_boundary_safe_routine"("p_oid" "oid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_private_boundary_safe_routine"("p_oid" "oid") TO "service_role";


--
-- Name: FUNCTION "zoho_provision_candidate"("p_grant" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_provision_candidate"("p_grant" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_provision_candidate"("p_grant" "jsonb") TO "service_role";


--
-- Name: FUNCTION "zoho_provision_candidate_before_administration"("p_grant" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_provision_candidate_before_administration"("p_grant" "jsonb") FROM PUBLIC;


--
-- Name: FUNCTION "zoho_record_candidate_publication"("p_operation" "uuid", "p_lease" "uuid", "p_published" boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_record_candidate_publication"("p_operation" "uuid", "p_lease" "uuid", "p_published" boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_record_candidate_publication"("p_operation" "uuid", "p_lease" "uuid", "p_published" boolean) TO "service_role";


--
-- Name: FUNCTION "zoho_record_candidate_publications"("p_operations" "uuid"[], "p_lease" "uuid", "p_published" boolean); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_record_candidate_publications"("p_operations" "uuid"[], "p_lease" "uuid", "p_published" boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_record_candidate_publications"("p_operations" "uuid"[], "p_lease" "uuid", "p_published" boolean) TO "service_role";


--
-- Name: FUNCTION "zoho_record_import_approval"("p_actor" "uuid", "p_manifest" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_record_import_approval"("p_actor" "uuid", "p_manifest" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_record_import_approval"("p_actor" "uuid", "p_manifest" "jsonb") TO "service_role";


--
-- Name: FUNCTION "zoho_reserve_candidate_deliveries"("p_lease" "uuid"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_reserve_candidate_deliveries"("p_lease" "uuid") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_reserve_candidate_deliveries"("p_lease" "uuid") TO "service_role";


--
-- Name: FUNCTION "zoho_validate_import_approval"("p_grant" "jsonb"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_validate_import_approval"("p_grant" "jsonb") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_validate_import_approval"("p_grant" "jsonb") TO "service_role";


--
-- Name: FUNCTION "zoho_verify_candidate_review"("p_actor" "uuid", "p_context" "jsonb", "p_review_hash" "text"); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION "public"."zoho_verify_candidate_review"("p_actor" "uuid", "p_context" "jsonb", "p_review_hash" "text") FROM PUBLIC;
GRANT ALL ON FUNCTION "public"."zoho_verify_candidate_review"("p_actor" "uuid", "p_context" "jsonb", "p_review_hash" "text") TO "service_role";


--
-- Name: TABLE "addon_catalog"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."addon_catalog" TO "anon";
GRANT ALL ON TABLE "public"."addon_catalog" TO "authenticated";
GRANT ALL ON TABLE "public"."addon_catalog" TO "service_role";


--
-- Name: TABLE "audit_logs"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."audit_logs" TO "anon";
GRANT ALL ON TABLE "public"."audit_logs" TO "authenticated";
GRANT ALL ON TABLE "public"."audit_logs" TO "service_role";


--
-- Name: TABLE "bundle_features"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."bundle_features" TO "anon";
GRANT ALL ON TABLE "public"."bundle_features" TO "authenticated";
GRANT ALL ON TABLE "public"."bundle_features" TO "service_role";


--
-- Name: TABLE "bundle_purchases"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."bundle_purchases" TO "anon";
GRANT ALL ON TABLE "public"."bundle_purchases" TO "authenticated";
GRANT ALL ON TABLE "public"."bundle_purchases" TO "service_role";


--
-- Name: TABLE "bundles"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."bundles" TO "anon";
GRANT ALL ON TABLE "public"."bundles" TO "authenticated";
GRANT ALL ON TABLE "public"."bundles" TO "service_role";


--
-- Name: TABLE "email_verifications"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."email_verifications" TO "anon";
GRANT ALL ON TABLE "public"."email_verifications" TO "authenticated";
GRANT ALL ON TABLE "public"."email_verifications" TO "service_role";


--
-- Name: TABLE "events"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."events" TO "anon";
GRANT ALL ON TABLE "public"."events" TO "authenticated";
GRANT ALL ON TABLE "public"."events" TO "service_role";


--
-- Name: TABLE "feature_keys"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."feature_keys" TO "anon";
GRANT ALL ON TABLE "public"."feature_keys" TO "authenticated";
GRANT ALL ON TABLE "public"."feature_keys" TO "service_role";


--
-- Name: TABLE "invites"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."invites" TO "anon";
GRANT ALL ON TABLE "public"."invites" TO "authenticated";
GRANT ALL ON TABLE "public"."invites" TO "service_role";


--
-- Name: TABLE "membership_permission_grants"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."membership_permission_grants" TO "anon";
GRANT ALL ON TABLE "public"."membership_permission_grants" TO "authenticated";
GRANT ALL ON TABLE "public"."membership_permission_grants" TO "service_role";


--
-- Name: TABLE "membership_products"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."membership_products" TO "service_role";


--
-- Name: TABLE "membership_roles"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."membership_roles" TO "service_role";


--
-- Name: TABLE "memberships"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."memberships" TO "service_role";


--
-- Name: TABLE "oauth_accounts"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."oauth_accounts" TO "service_role";


--
-- Name: TABLE "organization_products"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."organization_products" TO "anon";
GRANT ALL ON TABLE "public"."organization_products" TO "authenticated";
GRANT ALL ON TABLE "public"."organization_products" TO "service_role";


--
-- Name: TABLE "organizations"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."organizations" TO "anon";
GRANT ALL ON TABLE "public"."organizations" TO "authenticated";
GRANT ALL ON TABLE "public"."organizations" TO "service_role";


--
-- Name: TABLE "password_resets"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."password_resets" TO "anon";
GRANT ALL ON TABLE "public"."password_resets" TO "authenticated";
GRANT ALL ON TABLE "public"."password_resets" TO "service_role";


--
-- Name: TABLE "permissions"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."permissions" TO "anon";
GRANT ALL ON TABLE "public"."permissions" TO "authenticated";
GRANT ALL ON TABLE "public"."permissions" TO "service_role";


--
-- Name: TABLE "plan_role_permissions"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."plan_role_permissions" TO "anon";
GRANT ALL ON TABLE "public"."plan_role_permissions" TO "authenticated";
GRANT ALL ON TABLE "public"."plan_role_permissions" TO "service_role";


--
-- Name: TABLE "plans"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."plans" TO "anon";
GRANT ALL ON TABLE "public"."plans" TO "authenticated";
GRANT ALL ON TABLE "public"."plans" TO "service_role";


--
-- Name: TABLE "products"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."products" TO "anon";
GRANT ALL ON TABLE "public"."products" TO "authenticated";
GRANT ALL ON TABLE "public"."products" TO "service_role";


--
-- Name: TABLE "role_permissions"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."role_permissions" TO "anon";
GRANT ALL ON TABLE "public"."role_permissions" TO "authenticated";
GRANT ALL ON TABLE "public"."role_permissions" TO "service_role";


--
-- Name: TABLE "roles"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."roles" TO "anon";
GRANT ALL ON TABLE "public"."roles" TO "authenticated";
GRANT ALL ON TABLE "public"."roles" TO "service_role";


--
-- Name: TABLE "sessions"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."sessions" TO "anon";
GRANT ALL ON TABLE "public"."sessions" TO "authenticated";
GRANT ALL ON TABLE "public"."sessions" TO "service_role";


--
-- Name: TABLE "subscription_free_entry_activations"; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE "public"."subscription_free_entry_activations" TO "service_role";


--
-- Name: TABLE "subscription_free_entry_intents"; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE "public"."subscription_free_entry_intents" TO "service_role";


--
-- Name: TABLE "subscription_hybrid_offer_adoptions"; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE "public"."subscription_hybrid_offer_adoptions" TO "service_role";


--
-- Name: TABLE "subscription_operations"; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE "public"."subscription_operations" TO "service_role";


--
-- Name: TABLE "subscription_plan_drafts"; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE "public"."subscription_plan_drafts" TO "service_role";


--
-- Name: TABLE "subscription_plan_publication_events"; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE "public"."subscription_plan_publication_events" TO "service_role";


--
-- Name: TABLE "subscription_plan_publications"; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE "public"."subscription_plan_publications" TO "service_role";


--
-- Name: TABLE "transactions"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."transactions" TO "anon";
GRANT ALL ON TABLE "public"."transactions" TO "authenticated";
GRANT ALL ON TABLE "public"."transactions" TO "service_role";


--
-- Name: TABLE "users"; Type: ACL; Schema: public; Owner: -
--

GRANT ALL ON TABLE "public"."users" TO "service_role";


--
-- Name: DEFAULT PRIVILEGES FOR SEQUENCES; Type: DEFAULT ACL; Schema: public; Owner: -
--

ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON SEQUENCES TO "postgres";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON SEQUENCES TO "anon";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON SEQUENCES TO "authenticated";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON SEQUENCES TO "service_role";


--
-- Name: DEFAULT PRIVILEGES FOR SEQUENCES; Type: DEFAULT ACL; Schema: public; Owner: -
--

ALTER DEFAULT PRIVILEGES FOR ROLE "supabase_admin" IN SCHEMA "public" GRANT ALL ON SEQUENCES TO "postgres";
ALTER DEFAULT PRIVILEGES FOR ROLE "supabase_admin" IN SCHEMA "public" GRANT ALL ON SEQUENCES TO "anon";
ALTER DEFAULT PRIVILEGES FOR ROLE "supabase_admin" IN SCHEMA "public" GRANT ALL ON SEQUENCES TO "authenticated";
ALTER DEFAULT PRIVILEGES FOR ROLE "supabase_admin" IN SCHEMA "public" GRANT ALL ON SEQUENCES TO "service_role";


--
-- Name: DEFAULT PRIVILEGES FOR FUNCTIONS; Type: DEFAULT ACL; Schema: public; Owner: -
--

ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON FUNCTIONS TO "postgres";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON FUNCTIONS TO "anon";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON FUNCTIONS TO "authenticated";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON FUNCTIONS TO "service_role";


--
-- Name: DEFAULT PRIVILEGES FOR FUNCTIONS; Type: DEFAULT ACL; Schema: public; Owner: -
--

ALTER DEFAULT PRIVILEGES FOR ROLE "supabase_admin" IN SCHEMA "public" GRANT ALL ON FUNCTIONS TO "postgres";
ALTER DEFAULT PRIVILEGES FOR ROLE "supabase_admin" IN SCHEMA "public" GRANT ALL ON FUNCTIONS TO "anon";
ALTER DEFAULT PRIVILEGES FOR ROLE "supabase_admin" IN SCHEMA "public" GRANT ALL ON FUNCTIONS TO "authenticated";
ALTER DEFAULT PRIVILEGES FOR ROLE "supabase_admin" IN SCHEMA "public" GRANT ALL ON FUNCTIONS TO "service_role";


--
-- Name: DEFAULT PRIVILEGES FOR TABLES; Type: DEFAULT ACL; Schema: public; Owner: -
--

ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON TABLES TO "postgres";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON TABLES TO "anon";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON TABLES TO "authenticated";
ALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON TABLES TO "service_role";


--
-- Name: DEFAULT PRIVILEGES FOR TABLES; Type: DEFAULT ACL; Schema: public; Owner: -
--

ALTER DEFAULT PRIVILEGES FOR ROLE "supabase_admin" IN SCHEMA "public" GRANT ALL ON TABLES TO "postgres";
ALTER DEFAULT PRIVILEGES FOR ROLE "supabase_admin" IN SCHEMA "public" GRANT ALL ON TABLES TO "anon";
ALTER DEFAULT PRIVILEGES FOR ROLE "supabase_admin" IN SCHEMA "public" GRANT ALL ON TABLES TO "authenticated";
ALTER DEFAULT PRIVILEGES FOR ROLE "supabase_admin" IN SCHEMA "public" GRANT ALL ON TABLES TO "service_role";


--
-- PostgreSQL database dump complete
--


