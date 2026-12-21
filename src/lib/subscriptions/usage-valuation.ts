import { choice, invalid, record } from './validation';

/** These bases are mutually exclusive: bundled credits are never converted to money. */
export interface CommerceUsagePolicy {
  schemaVersion: 1;
  basis: 'time_proportional_service' | 'recorded_usage';
}

export function validateCommerceUsagePolicy(value: unknown): CommerceUsagePolicy {
  const policy = record(value, 'commerce.usagePolicy', ['schemaVersion', 'basis']);
  if (policy.schemaVersion !== 1) invalid('commerce.usagePolicy', 'unsupported version');
  return { schemaVersion: 1, basis: choice(policy.basis, 'commerce.usagePolicy.basis', ['time_proportional_service', 'recorded_usage']) };
}

