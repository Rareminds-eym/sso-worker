-- Zoho candidate provisioning and administration grant the published individual
-- free plan (Discover) instead of the retired plan_code='freemium' row.
-- Schema-only: replaces functions, no data changes.

-- Latest published free offer for one product audience, or NULL unless exactly one.
CREATE OR REPLACE FUNCTION public.published_free_offer(p_product uuid, p_audience text)
 RETURNS jsonb
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
  SELECT CASE WHEN count(*)=1 THEN (array_agg(jsonb_build_object('canonical',e.canonical_plan,'draft',d.snapshot,'revision',e.revision_id)))[1] END
    FROM public.subscription_plan_publication_events e JOIN public.subscription_plan_drafts d ON d.id=e.revision_id AND d.plan_id=e.plan_id
    JOIN public.plans p ON p.id=e.plan_id AND p.product_id=p_product AND p.is_active=true
    WHERE e.canonical_plan->>'productId'=p_product::text AND e.canonical_plan->'audiences' ? p_audience
      AND d.snapshot->>'purchaseMode'='free' AND d.snapshot->'prices'='[]'::jsonb
      AND NOT EXISTS(SELECT 1 FROM public.subscription_plan_publication_events newer JOIN public.subscription_plan_drafts nd ON nd.id=newer.revision_id
        WHERE newer.plan_id=e.plan_id AND (nd.snapshot->>'revisionNumber')::integer>(d.snapshot->>'revisionNumber')::integer)
$function$;

-- Activates the published individual free plan for a learner whose identity was
-- approved by a Zoho import approver. Same subscription, free-entry evidence and
-- lifecycle as activate_published_free_subscription, without requiring a verified email.
CREATE OR REPLACE FUNCTION public.zoho_grant_discover(p_user uuid, p_product uuid, p_full_name text, p_actor uuid, p_metadata jsonb)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
DECLARE offer jsonb; canonical jsonb; draft jsonb; entry jsonb; policy jsonb; state jsonb; learner public.users%ROWTYPE;
  v_subject jsonb:=jsonb_build_object('kind','user','id',p_user::text); intent uuid;
  sub uuid:=gen_random_uuid(); operation uuid:=gen_random_uuid(); starts timestamptz; start_ms numeric; end_ms numeric; ends timestamptz;
BEGIN
  SELECT * INTO STRICT learner FROM public.users WHERE id=p_user AND is_blocked=false;
  offer:=public.published_free_offer(p_product,'individual');
  IF offer IS NULL THEN RAISE EXCEPTION 'Discover catalog requires validation' USING ERRCODE='22023'; END IF;
  canonical:=offer->'canonical'; draft:=offer->'draft';
  IF canonical->>'id' IS DISTINCT FROM draft#>>'{plan,id}' OR draft->>'id' IS DISTINCT FROM offer->>'revision' THEN
    RAISE EXCEPTION 'Free publication identity differs' USING ERRCODE='22023'; END IF;
  IF NOT EXISTS(SELECT 1 FROM jsonb_array_elements(canonical#>'{configuration,subscription_commerce_eligibility,bindings}') b
    WHERE b->>'audience'='individual' AND b->>'subjectKind'='user'
      AND EXISTS(SELECT 1 FROM public.membership_roles mr JOIN public.roles r ON r.id=mr.role_id JOIN public.memberships m ON m.id=mr.membership_id
        WHERE m.user_id=p_user AND m.status='active' AND b->'roles' ? r.name)) THEN
    RAISE EXCEPTION 'Learner is not eligible for Discover' USING ERRCODE='22023'; END IF;
  entry:=canonical#>'{configuration,subscription_entry}';
  starts:=date_trunc('milliseconds',clock_timestamp()); start_ms:=extract(epoch FROM starts)*1000;
  IF entry='{"schemaVersion":1,"validity":"perpetual"}'::jsonb THEN end_ms:=NULL; ends:=NULL;
  ELSIF entry->'schemaVersion'='1'::jsonb AND entry->>'validity'='fixed_duration'
    AND (SELECT count(*) FROM jsonb_object_keys(entry))=3 AND jsonb_typeof(entry->'durationDays')='number'
    AND (entry->>'durationDays')::numeric BETWEEN 1 AND 3650 AND (entry->>'durationDays')::numeric=trunc((entry->>'durationDays')::numeric) THEN
    end_ms:=start_ms+(entry->>'durationDays')::numeric*24*60*60*1000; ends:=to_timestamp(end_ms/1000);
  ELSE RAISE EXCEPTION 'Published free validity required' USING ERRCODE='22023'; END IF;
  IF EXISTS(SELECT 1 FROM public.subscriptions s WHERE s.product_id=p_product AND s.user_id=p_user AND s.is_organization_subscription IS NOT TRUE
    AND s.status IN ('active','pending','paused','grace_period')) THEN
    RAISE EXCEPTION 'Existing subscription requires an explicit transition' USING ERRCODE='22023'; END IF;
  -- One free entry per subject and product: reuse an unactivated signup intent, never a consumed one.
  SELECT i.id INTO intent FROM public.subscription_free_entry_intents i WHERE i.product_id=p_product AND i.subject=v_subject;
  IF intent IS NULL THEN
    INSERT INTO public.subscription_free_entry_intents(user_id,product_id,subject,audience) VALUES(p_user,p_product,v_subject,'individual') RETURNING id INTO intent;
  ELSIF EXISTS(SELECT 1 FROM public.subscription_free_entry_activations a WHERE a.intent_id=intent)
    OR NOT EXISTS(SELECT 1 FROM public.subscription_free_entry_intents i WHERE i.id=intent AND i.audience='individual') THEN
    RAISE EXCEPTION 'Free entry already used' USING ERRCODE='22023';
  END IF;
  INSERT INTO public.subscriptions(id,user_id,organization_id,is_organization_subscription,is_bulk_purchase,purchased_by,plan_id,product_id,email,full_name,
    plan_code,plan_type,plan_amount,billing_cycle,features,status,auto_renew,subscription_start_date,subscription_end_date,metadata)
    VALUES(sub,p_user,NULL,false,false,p_user,(canonical->>'id')::uuid,p_product,learner.email,p_full_name,canonical->>'code',draft->>'name',
      0,'free',draft->'features','active',false,starts,ends,
      p_metadata||jsonb_build_object('subscription_execution',jsonb_build_object('audience','individual','subscriptionEndsAt',end_ms)));
  INSERT INTO public.subscription_free_entry_activations(intent_id,subscription_id,product_id,revision_id,subject,activated_at)
    VALUES(intent,sub,p_product,(offer->>'revision')::uuid,v_subject,starts);
  policy:=canonical#>'{configuration,subscription_lifecycle}';
  state:=jsonb_build_object('id',sub,'subject',v_subject,'planId',canonical->'id','revisionId',offer->'revision',
    'productId',p_product,'version',1,'status','active','periodStartsAt',start_ms,'periodEndsAt',end_ms,
    'trialEndsAt',CASE WHEN entry->>'validity'='fixed_duration' THEN end_ms ELSE NULL END,
    'renewalEnabled',false,'cancelledAt',NULL,'paymentFailedAt',NULL,'scheduledChange',NULL);
  IF end_ms IS NULL THEN state:=state||jsonb_build_object('validity','perpetual'); END IF;
  IF policy ? 'readOnlyDurationMs' THEN state:=state||jsonb_build_object('downgradedAt',NULL); END IF;
  PERFORM public.initialize_subscription_lifecycle(operation,state,policy,p_actor,starts);
  RETURN sub;
END;
$function$;

REVOKE ALL ON FUNCTION public.published_free_offer(uuid,text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.zoho_grant_discover(uuid,uuid,text,uuid,jsonb) FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.zoho_candidate_runtime_ready_before_administration()
 RETURNS boolean
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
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
    OR public.published_free_offer(product,'individual') IS NULL
  THEN RETURN false; END IF;
  RETURN true;
EXCEPTION WHEN OTHERS THEN
  -- Missing/partially upgraded dependencies and private-boundary violations fail
  -- closed without exposing canonical catalog or deployment details over RPC.
  RETURN false;
END;
$function$;

CREATE OR REPLACE FUNCTION public.zoho_candidate_review_snapshot_before_administration(p_context jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
#variable_conflict use_variable
DECLARE email text; u public.users; product uuid; matched integer; linked uuid; private_state jsonb;
  decision text:='blocked'; blockers jsonb:='[]'; learner_access boolean:=false;
  plans jsonb:='[]'; personal integer:=0; paid boolean:=false; organization_access boolean:=false;
  identity jsonb; entitlements jsonb; body jsonb; catalog boolean:=false; offer jsonb;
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
  offer:=public.published_free_offer(product,'individual');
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
    SELECT offer IS NOT NULL
      AND EXISTS(SELECT 1 FROM public.organization_products WHERE org_id='00000000-0000-0000-0000-000000000001' AND product_id=product AND active IS TRUE)
      AND EXISTS(SELECT 1 FROM public.roles WHERE name='learner') INTO catalog;
    IF NOT catalog THEN blockers:=blockers||'"discover_catalog_unavailable"'::jsonb; END IF;
    IF blockers='[]'::jsonb THEN decision:='create'; END IF;
  END IF;
  identity:=jsonb_build_object('outcome',CASE WHEN matched>1 THEN 'ambiguous_identity' WHEN u.id IS NULL THEN 'new_identity' ELSE 'existing_identity' END,
    'targetId',u.id,'email',email,'name',p_context->'data'->>'name',
    'activationState',CASE WHEN decision='create' THEN 'activation_pending' WHEN decision='preserve_existing' THEN
      CASE WHEN coalesce(u.user_metadata->>'activation_pending','false')='true' THEN 'activation_pending' ELSE 'existing_sign_in_preserved' END ELSE 'blocked' END,
    'profileAction',CASE WHEN decision='create' THEN 'create' ELSE 'preserve' END);
  entitlements:=jsonb_build_object('action',CASE WHEN decision='create' THEN 'grant_discover' WHEN decision='preserve_existing' THEN 'preserve' ELSE 'blocked' END,
    'planCodes',CASE WHEN decision='create' THEN jsonb_build_array(offer#>>'{canonical,code}') ELSE plans END,'learnerAccess',(decision='create' OR learner_access),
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
      AND ((u.id IS NULL AND p.id::text=offer#>>'{canonical,id}') OR p.id IN(SELECT sub.plan_id FROM public.subscriptions sub WHERE sub.user_id=u.id))),
    'roleDefinitions',(SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY r.id),'[]') FROM public.roles r WHERE (u.id IS NULL AND r.name='learner')
      OR r.id IN(SELECT mr.role_id FROM public.membership_roles mr JOIN public.memberships m ON m.id=mr.membership_id WHERE m.user_id=u.id)),
    'product',(SELECT to_jsonb(p) FROM public.products p WHERE p.id=product),
    'freeOfferRevision',offer->'revision',
    'linkedUser',linked);
  body:=jsonb_build_object('version',1,'recordId',p_context->'recordId','revision',p_context->'revision','sourceHash',p_context->'sourceHash',
    'configRevision',p_context->'configRevision','targetId',p_context->'targetId','decision',decision,'identity',identity,'entitlements',entitlements,'blockers',blockers);
  RETURN body||jsonb_build_object('reviewHash',encode(sha256(convert_to(jsonb_build_object('context',p_context,'state',private_state,'review',body)::text,'UTF8')),'hex'));
EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN RETURN NULL;
END;
$function$;

CREATE OR REPLACE FUNCTION public.zoho_provision_candidate_before_administration(p_grant jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
#variable_conflict use_variable
DECLARE op uuid; actor uuid; target uuid; email text; display_name text; u public.users;
  product uuid; learner_role uuid; membership uuid; subscription uuid;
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
    subscription:=public.zoho_grant_discover(u.id,product,display_name,actor,'{"origin":"zoho_recruit","emailPolicy":"forbidden"}');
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
$function$;

CREATE OR REPLACE FUNCTION public.zoho_candidate_administration_snapshot(p_actor uuid, p_context jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
#variable_conflict use_variable
DECLARE target uuid; action text; u public.users; product uuid; platform uuid:='00000000-0000-0000-0000-000000000001';
 linked uuid; blocked boolean:=false; learner boolean; entitled boolean; discover boolean; evidence boolean;
 membership uuid; body jsonb; state jsonb; grant_free boolean:=false;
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
   discover:=public.published_free_offer(product,'individual') IS NOT NULL AND NOT EXISTS(SELECT 1 FROM public.subscription_free_entry_activations a
     WHERE a.product_id=product AND a.subject=jsonb_build_object('kind','user','id',target::text));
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
END $function$;

CREATE OR REPLACE FUNCTION public.zoho_execute_candidate_administration_before_recovery(p_actor uuid, p_context jsonb, p_review_hash text, p_request uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public'
AS $function$
#variable_conflict use_variable
DECLARE prior public.zoho_candidate_administration_operations; snapshot jsonb; target uuid; product uuid; role_id uuid; membership uuid;
 u public.users; receipt jsonb; action text; linked uuid; erased_ids jsonb:='[]'; erased_count integer:=0;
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
   PERFORM public.zoho_grant_discover(target,product,
    coalesce(nullif(trim(concat_ws(' ',u.user_metadata->>'first_name',u.user_metadata->>'last_name')),''),'Learner'),p_actor,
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
END $function$;
