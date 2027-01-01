// Offline only. Supply a read-only catalog snapshot (same shape as reset-catalog.json).
// The checked-in reset snapshot is suitable for testing, not for approving a QA rollout.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { createPlanAuthoringRegistry } from '../src/lib/subscriptions/authoring';
import { validatePlanAuthoringSnapshot } from '../src/lib/subscriptions/authoring-context';
import { loadBrdCatalog } from '../src/lib/subscriptions/brd-catalog';
import { loadCatalogOwnerInputs } from '../src/lib/subscriptions/catalog-owner-inputs';
import { validateCreditAuthoringContext } from '../src/lib/subscriptions/credit-authoring-context';
import { createPlanPublicationProjection, verifyPlanPublicationProjection } from '../src/lib/subscriptions/publication-projection';
import { readSalesStartingPrice } from '../src/lib/subscriptions/publication-readiness';
import type { PlanRevisionBundle } from '../src/lib/subscriptions/revision-bundle';
import type { FeatureType } from '../src/lib/subscriptions/types';

type CanonicalPlan = {
  id: string;
  code: string;
  productId: string;
  audiences: string[];
  configuration: Record<string, unknown> & { subscription_presentation: Record<string, unknown> };
};

type Snapshot = {
  source: { kind: 'read_only_published_catalog'; capturedAt: string };
  productId: string;
  profiles: { reference: string; planId: string }[];
  sso: {
    plans: { id: string; plan_code: string; product_id: string; applicable_entities: string[];
      entity_config: CanonicalPlan['configuration']; is_active: boolean }[];
    publications: { plan_id: string; revision_id: string }[];
    events: { plan_id: string; revision_id: string; canonical_plan: CanonicalPlan }[];
    drafts: { plan_id: string; id: string; revision_number: number; snapshot: PlanRevisionBundle['draft'];
      included_credits: PlanRevisionBundle['includedCredits'] }[];
  };
  application: {
    features: { id: string; feature_key: string; feature_type: FeatureType; value_options: string[] | null }[];
    projections: { plan_id: string; revision_id: string; projection: unknown }[];
  };
};

function exactlyOne<T>(rows: T[], label: string): T {
  assert.equal(rows.length, 1, `Expected exactly one ${label}`);
  return rows[0];
}

const [snapshotPath, ...extra] = process.argv.slice(2).filter((value: string) => value !== '--');
assert.ok(snapshotPath && !extra.length, 'Supply exactly one read-only snapshot path');
const snapshot = JSON.parse(readFileSync(snapshotPath, 'utf8')) as Snapshot;
assert.equal(snapshot.source.kind, 'read_only_published_catalog');
assert.ok(Number.isFinite(Date.parse(snapshot.source.capturedAt)), 'Snapshot must have a capture time');
const catalog = loadBrdCatalog();
const owner = loadCatalogOwnerInputs();
const sources = catalog.profiles.filter(source => source.price.kind === 'starting_at'
  && !owner.selfServeStartingAt.has(source.reference));
assert.ok(sources.length, 'No negotiated starting-price sources');
const definitions = snapshot.application.features.map(feature => ({
  id: feature.id, key: feature.feature_key, type: feature.feature_type,
  ...(feature.value_options ? { options: feature.value_options } : {}),
}));
const targetIds = new Set<string>();
const entries = sources.map(source => {
  const { planId } = exactlyOne(snapshot.profiles.filter(profile => profile.reference === source.reference), source.reference);
  assert.ok(!targetIds.has(planId), 'Starting-price sources must map to distinct plans');
  targetIds.add(planId);
  const plan = exactlyOne(snapshot.sso.plans.filter(row => row.id === planId), 'plan');
  assert.equal(plan.is_active, true, 'Refusing to change an inactive plan');
  assert.equal(plan.product_id, snapshot.productId);
  const { revision_id: previousRevisionId } = exactlyOne(snapshot.sso.publications.filter(row => row.plan_id === planId), 'current pointer');
  const { canonical_plan: published } = exactlyOne(snapshot.sso.events.filter(row => row.plan_id === planId
    && row.revision_id === previousRevisionId), 'current publication event');
  const canonical: CanonicalPlan = { id: plan.id, code: plan.plan_code, productId: plan.product_id,
    audiences: plan.applicable_entities, configuration: plan.entity_config };
  assert.deepEqual(canonical, published, 'Live plan differs from the published snapshot; reconcile before revising');
  const drafts = snapshot.sso.drafts.filter(row => row.plan_id === planId);
  const previous = exactlyOne(drafts.filter(row => row.id === previousRevisionId), 'published draft');
  assert.equal(previous.snapshot.revisionNumber, previous.revision_number);
  assert.equal(previous.snapshot.name, source.displayName, 'BRD mapping does not match published offer');
  assert.equal(previous.snapshot.purchaseMode, 'contact_sales');
  assert.deepEqual(previous.snapshot.prices, []);
  const presentation = canonical.configuration.subscription_presentation;
  assert.equal(presentation.priceLabel, source.price.kind);
  const salesStartingPrice = { currency: catalog.currency.code, minorUnit: catalog.currency.minorUnit,
    amountMinor: source.price.amountMinor, intervalUnit: source.price.intervalUnit };
  const authoring = validatePlanAuthoringSnapshot({
    id: plan.id, plan_code: plan.plan_code, product_id: plan.product_id,
    applicable_entities: plan.applicable_entities, entity_config: plan.entity_config,
  }, planId);
  const context = validateCreditAuthoringContext(authoring.context, canonical.configuration);
  const registry = createPlanAuthoringRegistry(context, canonical.productId, definitions.map(({ id: _, ...terms }) => terms));
  const features = definitions.filter(feature => registry.catalog.featureTypes.has(feature.key))
    .map(({ id, key, type }) => ({ id, key, type }));
  const { projection: previousProjection } = exactlyOne(snapshot.application.projections.filter(row => row.plan_id === planId
    && row.revision_id === previousRevisionId), 'current application projection');
  const previousBundle: PlanRevisionBundle = { schemaVersion: 1, draft: previous.snapshot, includedCredits: previous.included_credits };
  const previousVerified = verifyPlanPublicationProjection(previousProjection, previousBundle, context, canonical.configuration, registry, features);
  const target = { reference: source.reference, displayName: source.displayName, planId, expectedPreviousRevisionId: previousRevisionId,
    salesStartingPrice };
  if (isDeepStrictEqual(readSalesStartingPrice(presentation), salesStartingPrice)) {
    return { ...target, status: 'already_current' };
  }
  const configuration = { ...canonical.configuration, subscription_presentation: { ...presentation, salesStartingPrice } };
  const revisionId = randomUUID();
  const revisionNumber = Math.max(...drafts.map(row => row.revision_number)) + 1;
  const bundle: PlanRevisionBundle = { schemaVersion: 1,
    draft: { ...previous.snapshot, id: revisionId, revisionNumber },
    includedCredits: { ...previous.included_credits, id: randomUUID(), revisionId } };
  const projection = createPlanPublicationProjection(bundle, context, configuration, registry, features);
  assert.deepEqual(projection.entitlements, previousVerified.entitlements, 'A presentation change must not change entitlements');
  return { ...target, status: 'prepared_not_applied', expectedCanonicalPlan: published, configuration, bundle, projection };
});

process.stdout.write(JSON.stringify({
  schemaVersion: 1, status: 'prepared_not_applied', capturedAt: snapshot.source.capturedAt,
  productId: snapshot.productId, entries,
}, null, 2) + '\n');
