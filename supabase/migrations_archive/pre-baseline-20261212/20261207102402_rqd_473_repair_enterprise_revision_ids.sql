-- RQD-473: supersede the four UUIDv8 revisions from the original price backfill.
-- Apply only after the matching SkillPassport projection repair is deployed.
DO $repair$
DECLARE
  target record;
  prior_draft record;
  prior_event record;
  repaired_revision_id uuid;
  repaired_credit_id uuid;
BEGIN
  -- A fresh database installs the catalog schema later and repairs it in the ordered seed chain.
  IF to_regclass('public.subscription_plan_drafts') IS NULL
     AND to_regclass('public.subscription_plan_publications') IS NULL
     AND to_regclass('public.subscription_plan_publication_events') IS NULL THEN
    RETURN;
  END IF;

  FOR target IN
    SELECT plan_id, revision_id FROM public.subscription_plan_publications
    WHERE revision_id IN (
    '001af27c-2517-8ed3-80a6-0bbc9ea62870',
    '877a740b-fa91-8ed8-838e-2b94263e8435',
    'a2516fa5-1586-8df8-8949-5b85d2326417',
    '4c624329-62ea-8d14-80e6-98081674a22e'
    )
    ORDER BY plan_id
  LOOP
    SELECT * INTO STRICT prior_draft FROM public.subscription_plan_drafts
    WHERE plan_id = target.plan_id AND id = target.revision_id;
    SELECT * INTO STRICT prior_event FROM public.subscription_plan_publication_events
    WHERE plan_id = target.plan_id AND revision_id = target.revision_id;

    -- Use the immutable legacy ID as the UUIDv5 namespace in both databases.
    repaired_revision_id := extensions.uuid_generate_v5(target.revision_id, 'rqd-473:revision');
    repaired_credit_id := extensions.uuid_generate_v5(target.revision_id, 'rqd-473:included-credits');

    PERFORM public.stage_subscription_plan_draft(
      prior_draft.snapshot || jsonb_build_object(
        'id', repaired_revision_id, 'revisionNumber', prior_draft.revision_number + 1),
      prior_draft.staged_by,
      prior_draft.included_credits || jsonb_build_object(
        'id', repaired_credit_id, 'revisionId', repaired_revision_id));
    PERFORM public.publish_subscription_plan_revision(
      target.plan_id, repaired_revision_id, target.revision_id,
      prior_event.published_by, prior_event.canonical_plan);
  END LOOP;
END
$repair$;
