import { describe, expect, it } from 'vitest';
import { validateCommerceUsagePolicy } from '../lib/subscriptions/usage-valuation';

describe('purchase-attributed monetary usage policy', () => {
  it('requires an explicit single retained basis and rejects inferred credit conversion', () => {
    for (const basis of ['time_proportional_service', 'recorded_usage']) expect(validateCommerceUsagePolicy({ schemaVersion: 1, basis }).basis).toBe(basis);
    for (const policy of [undefined, {}, { schemaVersion: 2, basis: 'recorded_usage' }, { schemaVersion: 1, basis: 'credits' },
      { schemaVersion: 1, basis: 'recorded_usage', unitCost: 1 }]) expect(() => validateCommerceUsagePolicy(policy)).toThrow();
  });
});
