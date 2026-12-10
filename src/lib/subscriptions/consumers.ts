import type { Env } from '../../types';
import { db, type DbClient } from '../db';
import { authorizeSubscriptionAdministrator, createPlanAuthoringRegistry } from './authoring';
import { validatePlanAuthoringSnapshot } from './authoring-context';
import { validateCreditAuthoringContext } from './credit-authoring-context';
import { readSubscriptionActionBindings, readSubscriptionActor, readSubscriptionExecutionForOwner, SubscriptionExecutionDenied } from './credit-execution';
import { evidenceRows } from './operations-read';
import { publicationPresentationKeys, readAddOnFeatureKeys, readCourseLtePreview, readFeatureDisclosures, readSalesStartingPrice, validatePlanPublicationCompleteness } from './publication-readiness';
import { readPlanRevisionBundles } from './revision-bundle';
import type { PlanRevisionBundle } from './revision-bundle';
import { loadCatalogAudiences, resolveCatalogAudience } from './catalog-audience';
import { loadCatalogOwnerInputs } from './catalog-owner-inputs';
import { MAX_PROMO_ADJUSTMENT_MINOR } from './commerce';
import { loadTaxPolicy, type TaxPolicy } from './tax-policy';
import { array, choice, integer, invalid, record, text, uuid } from './validation';
import { subscriptionTrace, traced } from './trace';

export interface PresentationCopy {
  readonly tagline: string; readonly positioning: string; readonly description: string;
  readonly priceText: string; readonly termsNote: string; readonly highlights: readonly string[];
}

export function validatePresentationCopy(value: unknown, path: string): PresentationCopy {
  const input = record(value, path, ['tagline', 'positioning', 'description', 'priceText', 'termsNote', 'highlights']);
  const field = (key: string, max: number) => { const result = text(input[key], `${path}.${key}`); if (result.length > max) invalid(`${path}.${key}`, 'copy too long'); return result; };
  const highlights = array(input.highlights, `${path}.highlights`).map((item, index) => text(item, `${path}.highlights[${index}]`));
  if (!highlights.length || highlights.length > 12 || highlights.some(item => item.length > 120)) invalid(`${path}.highlights`, 'one to twelve short highlights required');
  return Object.freeze({ tagline: field('tagline', 120), positioning: field('positioning', 60), description: field('description', 600),
    priceText: field('priceText', 40), termsNote: field('termsNote', 300), highlights: Object.freeze(highlights) });
}

const PAGE_SIZE = 50; // Operational response budget, not a commercial limit.
const lifecycleOperations = ['upgrade', 'renew', 'downgrade', 'cancel', 'expire', 'payment_failed', 'suspend', 'reactivate'] as const;
const statuses = ['active', 'pending', 'paused', 'cancelled', 'expired', 'grace_period'] as const;
function cursorValue(value: unknown): string | null {
  return value === null || value === undefined ? null : uuid(value, 'cursor');
}

/** Discover only canonical subjects bound to the signed actor's live organization. */
export async function listSubscriptionExecutions(env: Env, token: unknown, productId: unknown, cursor?: unknown) {
  const trace = subscriptionTrace(env, 'listSubscriptionExecutions');
  trace('start', { cursor: cursor !== null && cursor !== undefined });
  const owner = await readSubscriptionActor(env, token, trace), product = uuid(productId, 'product'), after = cursorValue(cursor);
  const rows = await traced(trace, 'subscriptions', () => owner.database.query<Record<string, unknown>>(
    'subscriptions?select=id,user_id,organization_id,is_organization_subscription,product_id,plan_id,status,lifecycle_version,plan_revision_id'
    + `&product_id=eq.${product}&or=(and(is_organization_subscription.is.true,organization_id.eq.${owner.orgId}),and(is_organization_subscription.not.is.true,user_id.eq.${owner.actorId}))`
    + `&order=id.asc&limit=${PAGE_SIZE}` + (after ? `&id=gt.${after}` : ''), undefined, 'json-array'));
  if (!Array.isArray(rows) || rows.length > PAGE_SIZE) throw new Error('Subscription discovery exceeded response budget');
  const items: {
    id: string; planId: string; productId: string; subject: { kind: 'user' | 'organization'; id: string };
    status: typeof statuses[number]; kind: 'initialized' | 'uninitialized'; revisionId: string | null;
    version: number | null; lifecycleOperations: typeof lifecycleOperations[number][]
  }[] = [];
  let last = after;
  for (const raw of rows) {
    const row = record(raw, 'subscription', ['id', 'user_id', 'organization_id', 'is_organization_subscription', 'product_id', 'plan_id', 'status', 'lifecycle_version', 'plan_revision_id']);
    const id = uuid(row.id, 'subscription.id'), planId = uuid(row.plan_id, 'subscription.planId');
    const subject = row.is_organization_subscription === true
      ? { kind: 'organization' as const, id: uuid(row.organization_id, 'subscription.organization') }
      : { kind: 'user' as const, id: uuid(row.user_id, 'subscription.user') };
    if ((last && id <= last) || row.product_id !== product
      || (subject.kind === 'user' ? subject.id !== owner.actorId : subject.id !== owner.orgId)) {
      throw new Error('Subscription discovery returned an inconsistent scope or cursor');
    }
    last = id;
    const status = choice(row.status, 'subscription.status', statuses);
    if (row.lifecycle_version === null || row.lifecycle_version === undefined) {
      if (row.plan_revision_id !== null) throw new Error('Incomplete lifecycle binding');
      items.push({ id, planId, productId: product, subject, status, kind: 'uninitialized', revisionId: null, version: null, lifecycleOperations: [] });
      continue;
    }
    trace('row', { index: items.length, initialized: true });
    try {
      const context = await readSubscriptionExecutionForOwner(owner, id, product);
      if (context.state.planId !== planId || context.state.revisionId !== row.plan_revision_id
        || context.state.status !== status || context.subject.id !== subject.id || context.subject.kind !== subject.kind) {
        throw new Error('Subscription discovery changed while reading authoritative state');
      }
      const roles = record(context.execution.operationRoles, 'execution.operationRoles',
        context.execution.operationRoles && typeof context.execution.operationRoles === 'object'
          ? Object.keys(context.execution.operationRoles) : []);
      const permitted = lifecycleOperations.filter(operation => {
        // Pre-reactivate catalogs imply reactivate from cancel (see credit-execution).
        const key = operation === 'reactivate' && !Object.hasOwn(roles, 'reactivate') ? 'cancel' : operation;
        if (!Object.hasOwn(roles, key)) return false; // Absent permission is never granted.
        const configured = array(roles[key], 'execution.operationRoles').map(value => {
          if (typeof value !== 'string' || !value.trim() || value !== value.trim()) invalid('execution.role', 'explicit role required');
          return value;
        });
        return configured.some(role => context.roles.includes(role));
      });
      items.push({
        id, planId, productId: product, subject, status, kind: 'initialized', revisionId: context.state.revisionId,
        version: integer(context.state.version, 'subscription.version', 1), lifecycleOperations: permitted
      });
    } catch (error) {
      trace('row-error', { error: error instanceof Error ? error.name : typeof error, denied: error instanceof SubscriptionExecutionDenied });
      // Denied rows are excluded, but owner failures cannot become a misleading empty catalog.
      if (!(error instanceof SubscriptionExecutionDenied)) throw error;
    }
  }
  trace('return', { items: items.length, rows: rows.length });
  // A short page may be a PostgREST row cap; continue until an actual empty page.
  return { schemaVersion: 1 as const, actorId: owner.actorId, productId: product, items, nextCursor: rows.length ? last : null };
}

/** Published display terms only; no raw configuration, authorization grant or checkout quote. */
/**
 * Display terms recorded in the immutable published configuration. Every published offer must carry them,
 * so all surfaces render the same badge, "From" label and tax display; none is inferred from plan names.
 */
export function publishedPresentation(configuration: Record<string, unknown>, tax: TaxPolicy) {
  const value = record(configuration.subscription_presentation, 'publication.presentation', publicationPresentationKeys);
  if (value.schemaVersion !== 1) invalid('publication.presentation.schemaVersion', 'unsupported schema version');
  const taxInclusive = value.taxInclusive;
  if (typeof taxInclusive !== 'boolean' || taxInclusive !== (tax.priceDisplay === 'inclusive')) invalid('publication.presentation.taxInclusive', 'published tax display differs from the tax policy');
  const salesStartingPrice = readSalesStartingPrice(value);
  const courseLtePreview = readCourseLtePreview(value);
  const addOnFeatureKeys = readAddOnFeatureKeys(value);
  const featureDisclosures = readFeatureDisclosures(value);
  return {
    priceLabel: choice(value.priceLabel, 'publication.presentation.priceLabel', ['exact', 'starting_at'] as const), taxInclusive,
    badge: value.badge === null ? null : text(value.badge, 'publication.presentation.badge'),
    // Optional owner card copy (e.g. Hybrid); absent copy is published as null, never invented.
    copy: value.copy === undefined ? null : validatePresentationCopy(value.copy, 'publication.presentation.copy'),
    ...(salesStartingPrice ? { salesStartingPrice } : {}),
    ...(courseLtePreview ? { courseLtePreview } : {}),
    ...(addOnFeatureKeys ? { addOnFeatureKeys } : {}),
    ...(featureDisclosures ? { featureDisclosures } : {}),
  };
}

function assessmentQuotaPeriod(configuration: Record<string, unknown>, draft: PlanRevisionBundle['draft']) {
  const grant = draft.features.find(feature => feature.key === 'assessment_attempts');
  if (grant?.type !== 'numeric_limit' || !grant.enabled || grant.limit.kind !== 'finite' || grant.limit.value === 0
    || configuration.subscription_actions === undefined) return undefined;
  const starts = readSubscriptionActionBindings(configuration.subscription_actions).filter(binding =>
    binding.actionKey === 'assessment.start' && binding.mode === 'write');
  const base = starts.find(binding => binding.assessmentCategory === undefined);
  const period = base?.quota?.period;
  if ((period !== 'billing_period' && period !== 'subscription') || starts.some(binding =>
    binding.featureKey !== grant.key || binding.paymentRequired === true || binding.quota?.period !== period
    || binding.quota.countingEvent !== 'assessment_start')) {
    invalid('publication.assessmentQuotaPeriod', 'included starts must share one configured assessment allocation window');
  }
  return period;
}

/**
 * The single published-catalog reader for every surface: customer cards, quotes and the admin view read the same
 * immutable published terms. `audience` null with `allAudiences` false lists nothing (fail closed).
 */
async function readPublishedPage(database: DbClient, product: string, features: unknown, after: string | null,
  include: (audiences: readonly string[]) => boolean,
  promo?: { planId: string; audience: string; priceAdjustmentMinor: number }, extendedPresentation = true) {
  const tax = loadTaxPolicy();
  const rows = await database.query<Record<string, unknown>>(
    'subscription_plan_publications?select=plan_id,revision_id,plans!inner(id,product_id,is_active)'
    + `&plans.product_id=eq.${product}&plans.is_active=eq.true&order=plan_id.asc&limit=${PAGE_SIZE}`
    + (after ? `&plan_id=gt.${after}` : ''), undefined, 'json-array');
  if (!Array.isArray(rows) || rows.length > PAGE_SIZE) throw new Error('Published catalog exceeded response budget');
  let last = after;
  const pointers = rows.map(raw => {
    const pointer = record(raw, 'publication.pointer', ['plan_id', 'revision_id', 'plans']);
    const planId = uuid(pointer.plan_id, 'publication.planId'), revisionId = uuid(pointer.revision_id, 'publication.revisionId');
    const plan = record(pointer.plans, 'publication.plan', ['id', 'product_id', 'is_active']);
    if (plan.id !== planId || plan.product_id !== product || plan.is_active !== true || (last && planId <= last)) {
      throw new Error('Published catalog pointer differs');
    }
    last = planId;
    return { planId, revisionId };
  });
  // Capture pointers once. Events and drafts are immutable, so a later publication cannot mix revisions.
  const events = pointers.length ? await database.query<Record<string, unknown>>(
    'subscription_plan_publication_events?select=plan_id,revision_id,canonical_plan'
    + `&or=(${pointers.map(item => `and(plan_id.eq.${item.planId},revision_id.eq.${item.revisionId})`).join(',')})&limit=${pointers.length + 1}`,
    undefined, 'json-array') : [];
  if (!Array.isArray(events) || events.length !== pointers.length) throw new Error('Published catalog event unavailable');
  const expected = new Map(pointers.map(item => [item.revisionId, item.planId]));
  if (expected.size !== pointers.length) throw new Error('Published catalog revision differs');
  const byRevision = new Map<string, Record<string, unknown>>();
  for (const raw of events) {
    const event = record(raw, 'publication.event', ['plan_id', 'revision_id', 'canonical_plan']);
    const revisionId = uuid(event.revision_id, 'publication.event.revisionId');
    if (expected.get(revisionId) !== event.plan_id || byRevision.has(revisionId)) throw new Error('Published catalog event unavailable');
    byRevision.set(revisionId, event);
  }
  const contexts = pointers.map(({ planId, revisionId }) => {
    const canonical = record(byRevision.get(revisionId)!.canonical_plan, 'publication.canonical', ['id', 'code', 'productId', 'audiences', 'configuration']);
    const snapshot = validatePlanAuthoringSnapshot({
      id: canonical.id, plan_code: canonical.code, product_id: canonical.productId,
      applicable_entities: canonical.audiences, entity_config: canonical.configuration
    }, planId);
    if (snapshot.context.plan.productId !== product) throw new Error('Published catalog product differs');
    const credit = validateCreditAuthoringContext(snapshot.context, snapshot.configuration);
    const registry = createPlanAuthoringRegistry(credit, product, features);
    return { planId, revisionId, snapshot, credit, registry };
  });
  const revisions = await readPlanRevisionBundles(database, contexts);
  const plans = [];
  for (const { planId, revisionId, snapshot, credit, registry } of contexts) {
    const staged = revisions.get(revisionId)!;
    const bundle = validatePlanPublicationCompleteness(staged.bundle, credit, snapshot.configuration, registry);
    if (bundle.draft.id !== revisionId || bundle.draft.plan.id !== planId || bundle.draft.plan.productId !== product) throw new Error('Published catalog revision differs');
    const { id: _, schemaVersion: _schema, ...terms } = bundle.draft;
    if (!include(terms.audiences)) continue;
    // SkillPassport decides whether/how much to adjust (sole authority on promo validity,
    // eligibility and quota); this worker only ever narrows down to a bounded amount, applied
    // only to the one plan and audience-matching price(s) SkillPassport named, and never accepts
    // an adjustment leaving a non-positive price. Every other plan/price is untouched.
    let prices = terms.prices;
    if (promo && promo.planId === planId && promo.priceAdjustmentMinor <= MAX_PROMO_ADJUSTMENT_MINOR) {
      prices = terms.prices.map(price => {
        if (!price.audiences.includes(promo.audience)) return price;
        const adjustedAmountMinor = price.amountMinor + promo.priceAdjustmentMinor;
        return adjustedAmountMinor < 1 ? price : { ...price, amountMinor: adjustedAmountMinor };
      });
    }
    const { salesStartingPrice, courseLtePreview, addOnFeatureKeys, featureDisclosures, ...basePresentation } =
      publishedPresentation(snapshot.configuration, tax);
    const quotaPeriod = extendedPresentation ? assessmentQuotaPeriod(snapshot.configuration, bundle.draft) : undefined;
    const presentation = extendedPresentation ? { ...basePresentation,
      ...(salesStartingPrice ? { salesStartingPrice } : {}),
      ...(courseLtePreview ? { courseLtePreview } : {}),
      ...(addOnFeatureKeys ? { addOnFeatureKeys } : {}),
      ...(featureDisclosures ? { featureDisclosures } : {}),
      ...(quotaPeriod ? { assessmentQuotaPeriod: quotaPeriod } : {}),
    } : basePresentation;
    plans.push({ ...terms, prices, revisionId, presentation });
  }
  return { tax: { kind: tax.kind, rateBasisPoints: tax.rateBasisPoints, priceDisplay: tax.priceDisplay }, plans, nextCursor: rows.length ? last : null };
}

export async function listPublishedSubscriptionPlans(env: Env, token: unknown, productId: unknown, features: unknown, cursor?: unknown,
  promoPlanId?: unknown, priceAdjustmentMinor?: unknown, extendedPresentation = true) {
  const owner = await readSubscriptionActor(env, token), product = uuid(productId, 'product'), after = cursorValue(cursor);
  const inputs = loadCatalogOwnerInputs();
  // Each buyer browses only its own audience (owner decision); no organization type means no plans.
  const organizations = await owner.database.query<{ id: string; metadata: unknown }>(
    `organizations?select=id,metadata&id=eq.${owner.orgId}&deleted_at=is.null&limit=2`, undefined, 'json-array');
  if (organizations.length > 1 || (organizations.length === 1 && organizations[0].id !== owner.orgId)) throw new Error('Actor organization differs');
  const audience = resolveCatalogAudience(organizations[0] ?? null, owner.roles, inputs, loadCatalogAudiences(inputs));
  // SkillPassport decides and names both the one plan and the bounded amount; both are optional
  // and ignored unless both are present and the buyer's own resolved audience is known.
  const promo = audience !== null && promoPlanId !== undefined && priceAdjustmentMinor !== undefined
    ? { planId: uuid(promoPlanId, 'commerce.promoPlanId'), audience, priceAdjustmentMinor: integer(priceAdjustmentMinor, 'commerce.priceAdjustmentMinor') }
    : undefined;
  const page = await readPublishedPage(owner.database, product, features, after,
    audiences => audience !== null && audiences.includes(audience), promo, extendedPresentation);
  return {
    // The buyer subject for this audience (owner input): individuals buy for themselves, institutions for the organization.
    schemaVersion: 1 as const, actorId: owner.actorId, productId: product, audience,
    subjectKind: audience === null ? null : inputs.audiences.get(audience)!.subjectKind, ...page,
  };
}

/** Super-administrator view of every published, available offer across audiences, from the same reader as customers. */
export async function listPublishedCatalogForAdministration(env: Env, token: unknown, productId: unknown, features: unknown, cursor?: unknown) {
  const actorId = await authorizeSubscriptionAdministrator(env, token);
  const product = uuid(productId, 'product'), after = cursorValue(cursor);
  return { schemaVersion: 1 as const, actorId, productId: product, ...(await readPublishedPage(db(env), product, features, after, () => true)) };
}

const commerceQuoteKeys = ['id','actorId','subscriptionId','productId','subject','audience','stateVersion','expectedRevisionId','planId','revisionId','purpose','referenceId','priceId','amountMinor','currency','minorUnit','periodStartsAt','periodEndsAt','createdAt','validUntil'] as const;

/**
 * Server-side checkout recovery: the newest unfinished quote operation for this
 * actor (+product), with its linked order/settle operations. Replaces browser
 * session-storage journals as the recovery source (the journal remains a
 * same-tab tamper-evidence cache; the server operations log is authoritative).
 * Returns { pending: false } when nothing is recoverable.
 */
export async function readPendingCommerceCheckout(env: Env, token: unknown, productId: unknown) {
  const trace = subscriptionTrace(env, 'getPendingCommerceCheckout');
  trace('start');
  const owner = await readSubscriptionActor(env, token, trace), product = uuid(productId, 'product');
  const now = Date.now();
  const operations = (filter: string, stage = 'operations') => traced(trace, stage, () => evidenceRows(owner.database, 'subscription_commerce_operations', filter));
  const quotes = await operations(
    `command->identity->>actorId=eq.${owner.actorId}&command->identity->>productId=eq.${product}`
    + `&command->identity->request->>kind=eq.quote&order=committed_at.desc&limit=5`, 'quotes');
  for (const candidate of quotes) {
    const quote = record(candidate.evidence, 'pending.quote', commerceQuoteKeys);
    const identity = record(candidate.identity, 'pending.identity', ['operationId','actorId','subject','audience','productId','request']);
    const subject = record(quote.subject, 'pending.quote.subject', ['kind', 'id']);
    if (quote.actorId !== owner.actorId || quote.productId !== product
      || (subject.kind === 'user' ? subject.id !== owner.actorId : subject.id !== owner.orgId)) continue;
    const quoteId = uuid(quote.id, 'pending.quote.id');
    const byQuote = (kind: string) => operations(
      `command->identity->>actorId=eq.${owner.actorId}&command->identity->request->>kind=eq.${kind}`
      + `&command->identity->request->>quoteId=eq.${quoteId}&order=committed_at.desc&limit=2`, kind);
    const settles = await byQuote('settle');
    if (settles.some(row => row.receipt !== null && row.receipt !== undefined)) return { pending: false } as const;
    const orders = await byQuote('order');
    const orderRow = orders.find(row => row.receipt !== null && row.receipt !== undefined);
    const validUntil = integer(quote.validUntil, 'pending.quote.validUntil');
    if (!orderRow && validUntil <= now) continue; // abandoned expired quote: keep scanning older candidates
    const settleRow = settles[0];
    const settleRequest = settleRow ? record(record(settleRow.identity, 'pending.settleIdentity', ['operationId','actorId','subject','audience','productId','request']).request, 'pending.settleRequest',
      ['kind','subscriptionId','subject','expectedVersion','expectedRevisionId','quoteId','paymentId','reconcile']) : null;
    return {
      pending: true as const,
      quoteOperationId: uuid(candidate.operationId, 'pending.quoteOperationId'),
      orderOperationId: orderRow ? uuid(orderRow.operation_id, 'pending.orderOperationId') : null,
      settlementOperationId: settleRow ? uuid(settleRow.operation_id, 'pending.settlementOperationId') : null,
      phase: orderRow || settleRow ? 'order_requested' as const : 'quote' as const,
      intent: record(identity.request, 'pending.intent', Object.keys(record(identity.request, 'pending.intent.keys', ['kind','purpose','subscriptionId','subject','expectedVersion','expectedRevisionId','revisionId','priceId','referenceId','priceAdjustmentMinor']))),
      quote,
      order: orderRow ? record(orderRow.receipt, 'pending.orderReceipt', ['kind','operationId','quoteId','order']) : null,
      paymentId: typeof settleRequest?.paymentId === 'string' ? settleRequest.paymentId : null,
      settlementRequest: settleRow ? settleRequest : null,
    };
  }
  trace('return', { pending: false });
  return { pending: false } as const;
}
