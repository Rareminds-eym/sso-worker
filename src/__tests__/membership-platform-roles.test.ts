import { beforeEach, describe, expect, it, vi } from 'vitest';
import { PLATFORM_ORG_ID } from '../lib/constants';

const state = vi.hoisted(() => ({ orgId: '', roleName: '', mutate: vi.fn() }));
vi.mock('../lib/db', () => ({
  db: () => ({
    queryOne: async (query: string) => query.startsWith('memberships')
      ? { user_id: 'user-1', org_id: state.orgId }
      : query.startsWith('roles') ? (state.roleName ? { name: state.roleName } : null) : null,
    query: async () => [],
    mutate: state.mutate,
  }),
}));
vi.mock('../lib/hash', () => ({ hashPassword: async () => 'hashed' }));

import { performAssignMembershipRole } from '../routes/membership';

const CUSTOMER_ORG = '22222222-2222-4222-8222-222222222222';
const assign = () => performAssignMembershipRole({} as never, { membership_id: 'm-1', role_id: 'r-1' });

describe('platform roles are only assignable in the platform organization', () => {
  beforeEach(() => { state.mutate.mockReset(); });

  it.each(['super_admin', 'rm_admin', 'rm_manager'])('refuses %s in a customer organization', async (role) => {
    state.orgId = CUSTOMER_ORG; state.roleName = role;
    await expect(assign()).rejects.toThrow('Platform roles can only be assigned in the platform organization');
    expect(state.mutate).not.toHaveBeenCalled();
  });

  it('allows a platform role in the platform organization', async () => {
    state.orgId = PLATFORM_ORG_ID; state.roleName = 'super_admin';
    await expect(assign()).resolves.toEqual({ success: true });
    expect(state.mutate).toHaveBeenCalledWith('membership_roles', { membership_id: 'm-1', role_id: 'r-1' });
  });

  it('keeps assigning ordinary roles in customer organizations', async () => {
    state.orgId = CUSTOMER_ORG; state.roleName = 'recruiter';
    await expect(assign()).resolves.toEqual({ success: true });
    expect(state.mutate).toHaveBeenCalledOnce();
  });

  it('refuses an unknown role or membership without writing', async () => {
    state.orgId = CUSTOMER_ORG; state.roleName = '';
    await expect(assign()).rejects.toThrow('Membership or role not found');
    expect(state.mutate).not.toHaveBeenCalled();
  });
});
