import { describe, expect, it } from 'vitest';
import saved from '../../../audit-evidence/local-subscription-db-audit/catalog-rollout.json';
import inputsJson from '../../config/subscriptions/owner-inputs.json';
import runtimeContracts from '../../config/subscriptions/runtime-contracts.json';
import { loadBrdCatalog } from '../lib/subscriptions/brd-catalog';
import type { SavedCatalogProfile } from '../lib/subscriptions/catalog-owner-inputs';
import { loadCatalogOwnerInputs, resolveCatalogOwnerContract, validateCatalogOwnerInputs } from '../lib/subscriptions/catalog-owner-inputs';
import { materializeCatalogContract } from '../lib/subscriptions/catalog-rollout';
import type { CreditPolicyRegistry } from '../lib/subscriptions/credit-policy';
import type { FeatureType } from '../lib/subscriptions/types';
import approvedPolicy from '../../config/subscriptions/approved-policy.json';

// Live SSO role registry (public.roles), read 2026-11-21. The registry, not this list, is the authority at publication.
const liveRoles = new Set(['admin', 'college_admin', 'college_educator', 'company_admin', 'educator', 'hr', 'learner', 'member', 'owner',
  'recruiter', 'rm_admin', 'rm_manager', 'school_admin', 'school_educator', 'super_admin', 'university_admin']);
const catalog = loadBrdCatalog();
const inputs = loadCatalogOwnerInputs();
const profiles = saved.profiles as unknown as SavedCatalogProfile[];

function registryFor(profile: SavedCatalogProfile): CreditPolicyRegistry {
  const bundle = profile.bundle as {
    draft: { plan: { productId: string }; audiences: string[]; features: { key: string; type: string }[] };
    includedCredits: { rules: { poolKey: string; featureKey: string; recipient: string; audiences: string[] }[] }
  };
  return {
    catalog: {
      productIds: new Set([bundle.draft.plan.productId]), audienceKeys: new Set(bundle.draft.audiences),
      currencies: new Map([[catalog.currency.code, catalog.currency.minorUnit]]),
      featureTypes: new Map(bundle.draft.features.map(feature => [feature.key, feature.type as FeatureType])),
      featureOptions: new Map(runtimeContracts.features.map(feature => [feature.key, new Set(feature.terms.map(term => term.value))]))
    },
    pools: new Map(bundle.includedCredits.rules.map(rule => [rule.poolKey,
    { featureKey: rule.featureKey, recipient: rule.recipient as 'subscriber' | 'organization' | 'managed_learner', audiences: new Set(rule.audiences) }])),
    timePolicyIds: new Set([inputs.monthlyTimePolicy.id]), rolloverApprovalIds: new Set(), expiryApprovalIds: new Set(),
  };
}
function compile(reference: string, override = inputs) {
  const source = catalog.profiles.find(profile => profile.reference === reference)!;
  const profile = profiles.find(value => value.reference === reference)!;
  const resolved = resolveCatalogOwnerContract(source, profile, override, catalog.currency);
  const draft = (resolved.proposal.bundle as { draft: { plan: never; audiences: string[] } }).draft;
  return materializeCatalogContract(source, resolved.proposal, {
    context: {
      schemaVersion: 1, plan: draft.plan, audiences: draft.audiences,
      currencies: [{ code: catalog.currency.code, minorUnit: catalog.currency.minorUnit }]
    },
    configuration: resolved.configuration, registry: registryFor(profile), registeredRoles: liveRoles, monthlyTimePolicyId: resolved.monthlyTimePolicyId
  });
}

describe('approved catalog owner inputs', () => {
  it('binds approved institution trial capacity without changing other published grants or credits', () => {
    for (const [reference, capacity] of inputs.trialLearnerCapacities) {
      const prior = profiles.find(p => p.reference === reference)!;
      const source = catalog.profiles.find(p => p.reference === reference)!;
      const before = structuredClone(prior);
      const resolved = resolveCatalogOwnerContract(source, prior, inputs, catalog.currency);
      const compiled = compile(reference);
      const original = prior.bundle as typeof compiled;
      expect(capacity).toBe(25);
      expect(compiled.draft.features.find(f => f.key === 'included_learner_capacity')).toEqual({
        key: 'included_learner_capacity', type: 'numeric_limit', enabled: true, limit: { kind: 'finite', value: capacity }
      });
      expect(prior).toEqual(before);
      expect(compiled.draft.features.filter(f => f.key !== 'included_learner_capacity'))
        .toEqual(original.draft.features.filter(f => f.key !== 'included_learner_capacity'));
      expect(compiled.includedCredits).toEqual(original.includedCredits);
      expect(resolved.proposal.cells.find(c => c.featureKeys.includes('included_learner_capacity'))).toMatchObject({
        disposition: 'approved_override', evidence: 'ownerInputs.trialLearnerCapacities'
      });
    }
    for (const capacities of [{}, { ...inputsJson.trialLearnerCapacities, 'brd:7:1': 0 },
      { ...inputsJson.trialLearnerCapacities, 'brd:7:1': 1.5 },
      { ...inputsJson.trialLearnerCapacities, 'brd:6:1': 25 },
      { ...inputsJson.trialLearnerCapacities, unknown: 25 }]) {
      expect(() => compile('brd:7:1', validateCatalogOwnerInputs({ ...inputsJson, trialLearnerCapacities: capacities }))).toThrow();
    }
  });
  it('compiles every BRD profile with no unresolved owner input', () => {
    expect(profiles).toHaveLength(catalog.profiles.length);
    for (const source of catalog.profiles) expect(() => compile(source.reference)).not.toThrow();
  });

  it('discloses BRD annual terms and finite-plus-custom limits without granting free assessments or retakes', () => {
    for (const [reference, expected] of [
      ['brd:6:4', ['8 full assessments/year', 'Up to 25 courses/LTE tracks/year; additional by add-on']],
      ['brd:7:4', ['20 admins or custom', '5 assessments/learner/year or custom']],
      ['brd:8:4', ['Up to 5,000 learners or custom', '50 admins or custom']],
      ['brd:9:4', ['Custom LTE/course ecosystem and governance', 'Custom dashboards and governance reports']],
    ] as const) {
      const source = catalog.profiles.find(profile => profile.reference === reference)!;
      const saved = profiles.find(profile => profile.reference === reference)!;
      const { configuration } = resolveCatalogOwnerContract(source, saved, inputs, catalog.currency);
      expect(configuration.subscription_presentation).toHaveProperty('featureDisclosures',
        expect.arrayContaining(expected.map(description => expect.objectContaining({ description }))));
    }
    const source = catalog.profiles.find(profile => profile.reference === 'brd:6:1')!;
    const saved = profiles.find(profile => profile.reference === source.reference)!;
    const { configuration } = resolveCatalogOwnerContract(source, saved, inputs, catalog.currency);
    expect(configuration.subscription_presentation).not.toHaveProperty('featureDisclosures');
  });
  it('publishes exactly the three BRD add-on mappings without enabling excluded base terms', () => {
    const expected = new Map([
      ['brd:6:4', 'course_lte_assignments'],
      ['brd:8:2', 'institution_recruiter_access'],
      ['brd:9:2', 'lms_api_integration'],
    ]);
    for (const source of catalog.profiles) {
      const saved = profiles.find(profile => profile.reference === source.reference)!;
      const { configuration } = resolveCatalogOwnerContract(source, saved, inputs, catalog.currency);
      const key = expected.get(source.reference);
      if (!key) {
        expect(configuration.subscription_presentation).not.toHaveProperty('addOnFeatureKeys');
        continue;
      }
      expect(configuration.subscription_presentation).toHaveProperty('addOnFeatureKeys', [key]);
      expect(compile(source.reference).draft.features.find(feature => feature.key === key))
        .toMatchObject({ enabled: key === 'course_lte_assignments' });
    }
  });
  it('publishes the mapped Course/LTE preview without enabling the assignment grant', () => {
    for (const source of catalog.profiles) {
      const row = source.cells.find(cell => cell.label === 'Course/LTE access');
      const preview = row?.text === 'Preview only' ? 'preview_only' : row?.text === 'Sample listing view' ? 'sample_listing' : undefined;
      const saved = profiles.find(profile => profile.reference === source.reference)!;
      const { configuration } = resolveCatalogOwnerContract(source, saved, inputs, catalog.currency);
      if (!preview) {
        expect(configuration.subscription_presentation).not.toHaveProperty('courseLtePreview');
        continue;
      }
      expect(configuration.subscription_presentation).toMatchObject({ courseLtePreview: preview });
      expect(compile(source.reference).draft.features.find(feature => feature.key === 'course_lte_assignments'))
        .toMatchObject({ type: 'numeric_limit', enabled: false, limit: { kind: 'finite', value: 0 } });
    }
  });
  it('makes institution Starter and Professional self-serve at the advertised floor and keeps Enterprise contact-sales', () => {
    for (const source of catalog.profiles.filter(profile => profile.price.kind === 'starting_at')) {
      const bundle = compile(source.reference);
      const saved = profiles.find(profile => profile.reference === source.reference)!;
      const { configuration } = resolveCatalogOwnerContract(source, saved, inputs, catalog.currency);
      if (inputs.selfServeStartingAt.has(source.reference)) {
        expect(bundle.draft.purchaseMode).toBe('self_service');
        expect(bundle.draft.prices).toHaveLength(1);
        expect(bundle.draft.prices[0]).toMatchObject({ amountMinor: source.price.amountMinor, intervalUnit: source.price.intervalUnit, quantityBasis: 'subscription' });
        expect(configuration.subscription_presentation).not.toHaveProperty('salesStartingPrice');
      } else {
        expect(bundle.draft.purchaseMode).toBe('contact_sales');
        expect(bundle.draft.prices).toEqual([]);
        expect(configuration.subscription_presentation).toMatchObject({ salesStartingPrice: {
          amountMinor: source.price.amountMinor, intervalUnit: source.price.intervalUnit,
          currency: catalog.currency.code, minorUnit: catalog.currency.minorUnit,
        } });
        expect(bundle.draft.features.some(grant => grant.type === 'numeric_limit' && grant.limit.kind === 'contract_required' && grant.enabled)).toBe(true);
        // Negotiated contracts are invoiced offline: no grace, no payment retries, 30 days read-only.
        expect(configuration.subscription_lifecycle).toMatchObject(inputsJson.negotiatedLifecycle);
        expect(configuration.subscription_lifecycle).toMatchObject({ graceDurationMs: 0, readOnlyDurationMs: 30 * 24 * 60 * 60 * 1000, paymentRetryOffsetsMs: [] });
      }
    }
    expect([...inputs.selfServeStartingAt.keys()].sort()).toEqual(['brd:7:2', 'brd:7:3', 'brd:8:2', 'brd:8:3', 'brd:9:2', 'brd:9:3']);
  });
  it('rejects negotiated lifecycle terms that expect online payment', () => {
    expect(() => validateCatalogOwnerInputs({ ...inputsJson, negotiatedLifecycle: { ...inputsJson.negotiatedLifecycle, billing: undefined } }))
      .toThrow(/negotiatedLifecycle/);
  });
  it('binds approved free entry: permanent Discover and Recruiter Free, 30-day trials', () => {
    for (const source of catalog.profiles.filter(profile => profile.price.amountMinor === 0)) {
      const profile = profiles.find(value => value.reference === source.reference)!;
      const { configuration } = resolveCatalogOwnerContract(source, profile, inputs, catalog.currency);
      const expected = source.section === 6 || source.section === 10 ? { schemaVersion: 1, validity: 'perpetual' } : { schemaVersion: 1, validity: 'fixed_duration', durationDays: 30 };
      expect(configuration.subscription_entry).toEqual(expected);
      expect(configuration.subscription_lifecycle).toEqual({ ...inputsJson.freeLifecycle, productId: saved.productId,
        graceAccess: 'read_only', expiredAccess: 'read_only',
        graceDurationMs: approvedPolicy.retention.graceDays * 86400000,
        readOnlyDurationMs: approvedPolicy.retention.readOnlyDays * 86400000 });
      expect(compile(source.reference).draft.purchaseMode).toBe('free');
    }
  });
  it('grants only approved manager roles commerce and lifecycle operations, and members read/consume only', () => {
    const { configuration } = resolveCatalogOwnerContract(catalog.profiles.find(p => p.reference === 'brd:10:3')!,
      profiles.find(p => p.reference === 'brd:10:3')!, inputs, catalog.currency);
    const roles = (configuration.subscription_execution as { operationRoles: Record<string, string[]> }).operationRoles;
    expect(roles.upgrade).toEqual(['owner', 'company_admin']);
    expect(roles.consume).toEqual(['owner', 'company_admin', 'recruiter', 'hr']);
    for (const operation of ['allocate', 'expire', 'payment_failed', 'suspend']) expect(roles).not.toHaveProperty(operation);
    expect(roles.reactivate).toEqual(['owner', 'company_admin']);
    expect((configuration.subscription_commerce as { quoteValidityMs: number }).quoteValidityMs).toBe(inputsJson.quoteValidityMs);
  });
  it('places one contextual BRD section 19 badge per audience and none elsewhere', () => {
    for (const source of catalog.profiles) {
      const { configuration } = resolveCatalogOwnerContract(source, profiles.find(p => p.reference === source.reference)!, inputs, catalog.currency);
      expect((configuration.subscription_presentation as { badge: string | null }).badge).toBe(inputs.presentationBadges.get(source.reference) ?? null);
    }
    expect(inputs.presentationBadges.size).toBe(5);
  });
  it('owns recruiter and institution pools by the organization subject the application debits', () => {
    // skillpassport/functions/shared/lib/subscription-access.ts selects only organization-recipient pools for recruiter credits.
    for (const source of catalog.profiles.filter(profile => profile.section >= 7)) {
      const rules = compile(source.reference).includedCredits.rules.filter(rule => rule.recipient !== 'managed_learner');
      expect(rules.length).toBeGreaterThan(0);
      for (const rule of rules) expect(rule.recipient).toBe('organization');
    }
    for (const source of catalog.profiles.filter(profile => profile.section === 6)) {
      for (const rule of compile(source.reference).includedCredits.rules) expect(rule.recipient).toBe('subscriber');
    }
  });
  it('gives the free recruiter invite pool the BRD annual window without changing paid billing periods', () => {
    const yearly = compile('brd:10:1').includedCredits.rules.filter(rule => rule.cadence.kind === 'yearly');
    expect(yearly).toHaveLength(1);
    expect(yearly[0]).toMatchObject({ featureKey: 'candidate_invites', recipient: 'organization',
      quantity: { kind: 'finite', value: 25 }, cadence: { kind: 'yearly', timePolicyId: inputs.monthlyTimePolicy.id },
      expiry: { kind: 'allocation_period_end' }, rollover: { kind: 'none' } });
    expect(compile('brd:10:2').includedCredits.rules.find(rule => rule.featureKey === 'candidate_invites')?.cadence.kind)
      .toBe('subscription_period');
    for (const reference of ['brd:10:2', 'brd:10:3', 'brd:10:4']) {
      const rules = compile(reference).includedCredits.rules.filter(rule => rule.quantity.kind === 'finite' && rule.quantity.value > 0);
      expect(rules.length).toBeGreaterThan(0);
      for (const rule of rules) expect(rule.expiry.kind).toBe('allocation_period_end');
    }
  });
  it('publishes one scoped tariff and no numeric quota only for finite positive contact unlock plans', () => {
    for (const reference of ['brd:10:1', 'brd:10:2', 'brd:10:3', 'brd:10:4', 'brd:10:5']) {
      const source = catalog.profiles.find(profile => profile.reference === reference)!;
      const saved = profiles.find(profile => profile.reference === reference)!;
      const { configuration } = resolveCatalogOwnerContract(source, saved, inputs, catalog.currency);
      const bundle = compile(reference);
      const pool = bundle.includedCredits.rules.find(rule => rule.featureKey === 'contact_unlocks')!;
      const tariffs = (configuration.subscription_execution as { consumptionTariffs: Array<{ actionKey: string }> }).consumptionTariffs
        .filter(tariff => tariff.actionKey === 'recruiter.contact.unlock');
      const actions = (configuration.subscription_actions as { bindings: Array<{actionKey: string}> }).bindings;
      const unlock = actions.find(action => action.actionKey === 'recruiter.contact.unlock');
      if (pool.quantity.kind !== 'finite' || pool.quantity.value === 0) {
        expect(tariffs).toEqual([]);
        expect(unlock).toBeUndefined();
      } else {
        expect(tariffs).toEqual([{ actionKey: 'recruiter.contact.unlock', poolKey: pool.poolKey, featureKey: pool.featureKey, ...inputs.contactUnlockTariff }]);
        expect(unlock).toEqual({ actionKey: 'recruiter.contact.unlock', featureKey: pool.featureKey, mode: 'write' });
      }
      expect(actions).toContainEqual(expect.objectContaining({ actionKey: 'recruiter.contact.read' }));
    }
  });
  it('binds job boost only to a resolved positive organization allowance', () => {
    for (const source of catalog.profiles.filter(profile => profile.cells.some(cell => cell.label === 'Job boost credits'))) {
      const saved = profiles.find(profile => profile.reference === source.reference)!;
      const { configuration } = resolveCatalogOwnerContract(source, saved, inputs, catalog.currency);
      const pool = compile(source.reference).includedCredits.rules.find(rule => rule.featureKey === 'job_boost_credits')!;
      const actions = (configuration.subscription_actions as { bindings: Array<{actionKey: string}> }).bindings;
      const tariffs = (configuration.subscription_execution as { consumptionTariffs: Array<{actionKey: string}> }).consumptionTariffs;
      const action = actions.find(binding => binding.actionKey === 'recruiter.job.boost');
      const tariff = tariffs.find(binding => binding.actionKey === 'recruiter.job.boost');
      if (pool.quantity.kind === 'finite' && pool.quantity.value > 0) {
        expect(action).toEqual({ actionKey: 'recruiter.job.boost', featureKey: pool.featureKey, mode: 'write' });
        expect(tariff).toEqual({ actionKey: 'recruiter.job.boost', featureKey: pool.featureKey, poolKey: pool.poolKey, ...inputs.jobBoostTariff });
      } else {
        expect(action).toBeUndefined();
        expect(tariff).toBeUndefined();
      }
    }
  });
  it('binds every monthly credit rule to the approved monthly time policy and refuses a different one', () => {
    let monthly = 0;
    for (const source of catalog.profiles) {
      const profile = profiles.find(p => p.reference === source.reference)!;
      const { proposal } = resolveCatalogOwnerContract(source, profile, inputs, catalog.currency);
      for (const rule of (proposal.bundle as { includedCredits: { rules: { cadence: { kind: string; timePolicyId?: string } }[] } }).includedCredits.rules) {
        if (rule.cadence.kind !== 'monthly') continue;
        monthly++;
        expect(rule.cadence.timePolicyId).toBe(inputs.monthlyTimePolicy.id);
      }
    }
    expect(monthly).toBeGreaterThan(0);
    const source = catalog.profiles.find(p => p.reference === 'brd:6:1')!;
    const profile = structuredClone(profiles.find(p => p.reference === 'brd:6:1')!);
    (profile.bundle as { includedCredits: { rules: { cadence: { timePolicyId: string } }[] } }).includedCredits.rules[0].cadence.timePolicyId = '00000000-0000-4000-8000-000000000009';
    expect(() => resolveCatalogOwnerContract(source, profile, inputs, catalog.currency)).toThrow('another time policy');
  });
  it('rejects unregistered roles, missing quote lifetime and ambiguous free terms', () => {
    const bad = (patch: Record<string, unknown>) => validateCatalogOwnerInputs({ ...inputsJson, ...patch });
    expect(() => compile('brd:8:2', bad({ audiences: { ...inputsJson.audiences, college: { subjectKind: 'organization', businessType: 'b2b', managerRoles: ['unregistered_role'], memberRoles: [] } } }))).toThrow('registered roles');
    expect(() => bad({ quoteValidityMs: 0 })).toThrow();
    expect(() => bad({ freeLifecycle: undefined })).toThrow('freeLifecycle');
    expect(() => bad({ freeLifecycle: { ...inputsJson.freeLifecycle, paymentRetryOffsetsMs: [1000] } })).toThrow('freeLifecycle');
    expect(() => bad({ freeLifecycle: { ...inputsJson.freeLifecycle, reactivationApprovalRequired: 'yes' } })).toThrow('freeLifecycle');
    expect(() => bad({ freeEntry: { ...inputsJson.freeEntry, 'brd:6:1': { validity: 'perpetual', durationDays: 30 } } })).toThrow('perpetual');
    expect(() => bad({ freeEntry: { ...inputsJson.freeEntry, 'brd:7:1': { validity: 'fixed_duration' } } })).toThrow();
    const { 'brd:10:1': _omitted, ...missingFree } = inputsJson.freeEntry;
    expect(() => compile('brd:10:1', bad({ freeEntry: missingFree }))).toThrow('exactly the free profiles');
    expect(() => compile('brd:10:5', bad({ selfServeStartingAt: { ...inputsJson.selfServeStartingAt, 'brd:6:2': { priceId: '00000000-0000-4000-8000-000000000001' } } }))).not.toThrow();
    expect(() => compile('brd:6:2', bad({ selfServeStartingAt: { ...inputsJson.selfServeStartingAt, 'brd:6:2': { priceId: '00000000-0000-4000-8000-000000000001' } } }))).toThrow('only starting-at');
  });
  it('grants learner read-only execution access on educational B2B plans while reserving write/commerce for staff', () => {
    for (const ref of ['brd:7:2', 'brd:8:2', 'brd:9:2']) {
      const { configuration } = resolveCatalogOwnerContract(catalog.profiles.find(p => p.reference === ref)!,
        profiles.find(p => p.reference === ref)!, inputs, catalog.currency);
      const roles = (configuration.subscription_execution as { operationRoles: Record<string, string[]> }).operationRoles;
      expect(roles.read).toContain('learner');
      expect(roles.consume).not.toContain('learner');
      expect(roles.cancel).not.toContain('learner');
      expect(roles.upgrade).not.toContain('learner');
    }
  });
});
