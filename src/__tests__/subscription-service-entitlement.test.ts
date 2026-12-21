import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Env } from '../types';

const io = vi.hoisted(() => ({ query: vi.fn(), lifecycle: vi.fn(), access: vi.fn() }));
vi.mock('../lib/db', () => ({ db: () => ({ query: io.query }) }));
vi.mock('../lib/subscriptions/lifecycle-persistence', () => ({ readSubscriptionLifecycle: io.lifecycle }));
vi.mock('../lib/subscriptions/lifecycle', () => ({ evaluateSubscriptionAccess: io.access }));

import { hasServiceFeatureEntitlement, getServiceNumericLimit } from '../lib/subscriptions/service-entitlement';

const user = '10000000-0000-4000-8000-000000000001';
const product = '20000000-0000-4000-8000-000000000001';
const sub = '30000000-0000-4000-8000-000000000001';
const rev = '40000000-0000-4000-8000-000000000001';
const env = {} as Env;

function setup(features: unknown[], access = 'full') {
  io.query.mockImplementation(async (path: string) => {
    if (path.startsWith('memberships?')) return [];
    if (path.startsWith('subscriptions?')) return [{ id: sub, is_organization_subscription: false, user_id: user, organization_id: null }];
    if (path.startsWith('subscription_plan_drafts?')) return [{ snapshot: { features } }];
    if (path.startsWith('addon_purchases?')) return [];
    throw new Error('Unexpected ' + path);
  });
  io.lifecycle.mockResolvedValue({ state: { id: sub, revisionId: rev }, policy: {}, activatedAt: 0 });
  io.access.mockReturnValue(access);
}

beforeEach(() => { vi.clearAllMocks(); });

describe('service feature entitlement (background caller)', () => {
  it('denies malformed identities without touching the database', async () => {
    setup([]);
    expect(await hasServiceFeatureEntitlement(env, 'not-a-uuid', product, 'ai_job_matching')).toEqual({ allowed: false });
    expect(await hasServiceFeatureEntitlement(env, user, 'not-a-uuid', 'ai_job_matching')).toEqual({ allowed: false });
    expect(io.query).not.toHaveBeenCalled();
  });

  it('allows an enabled boolean grant on an initialized subscription', async () => {
    setup([{ key: 'ai_job_matching', type: 'boolean', enabled: true }]);
    expect(await hasServiceFeatureEntitlement(env, user, product, 'ai_job_matching')).toEqual({ allowed: true });
  });

  it('denies a disabled grant, a suspended subscription, and malformed identities', async () => {
    setup([{ key: 'ai_job_matching', type: 'boolean', enabled: false }]);
    expect(await hasServiceFeatureEntitlement(env, user, product, 'ai_job_matching')).toEqual({ allowed: false });
    setup([{ key: 'ai_job_matching', type: 'boolean', enabled: true }], 'suspended');
    expect(await hasServiceFeatureEntitlement(env, user, product, 'ai_job_matching')).toEqual({ allowed: false });
    expect(await hasServiceFeatureEntitlement(env, 'not-a-uuid', product, 'ai_job_matching')).toEqual({ allowed: false });
  });

  it('allows a live purchased add-on when the plan grant is absent', async () => {
    setup([]);
    io.query.mockImplementation(async (path: string) => {
      if (path.startsWith('addon_purchases?')) return [{ status: 'active', end_date: null }];
      return setupQuery(path);
    });
    async function setupQuery(path: string) {
      if (path.startsWith('memberships?')) return [];
      if (path.startsWith('subscriptions?')) return [];
      if (path.startsWith('subscription_plan_drafts?')) return [];
      throw new Error('Unexpected ' + path);
    }
    expect(await hasServiceFeatureEntitlement(env, user, product, 'ai_job_matching')).toEqual({ allowed: true });
  });

  it('resolves numeric limits from plan grants and purchased quantities', async () => {
    setup([{ key: 'active_job_posts', type: 'numeric_limit', enabled: true, limit: { kind: 'finite', value: 15 } }]);
    io.query.mockImplementation(async (path: string) => {
      if (path.startsWith('addon_purchases?')) return [{ status: 'active', end_date: null, quantity: 2 }];
      if (path.startsWith('memberships?')) return [];
      if (path.startsWith('subscriptions?')) return [{ id: sub, is_organization_subscription: false, user_id: user, organization_id: null }];
      if (path.startsWith('subscription_plan_drafts?')) return [{ snapshot: { features: [{ key: 'active_job_posts', type: 'numeric_limit', enabled: true, limit: { kind: 'finite', value: 15 } }] } }];
      throw new Error('Unexpected ' + path);
    });
    expect(await getServiceNumericLimit(env, user, product, 'active_job_posts')).toEqual({ limit: 17, enabled: true });
    expect(await getServiceNumericLimit(env, user, product, 'missing_feature')).toBeNull();
  });
});
