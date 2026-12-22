import { describe, expect, it, vi } from 'vitest';
import { performSignup } from '../routes/signup';
import { performSignupMember } from '../routes/signup-member';
import { signupWithFreeEntry } from '../lib/subscriptions/free-entry';

const env = {} as never, ctx = {} as never;
const credentials = { email: 'synthetic@example.invalid', password: 'SyntheticPassword123!' } as const;

describe('self-signup role allowlist', () => {
  it.each(['super_admin', 'rm_admin', 'admin', 'company_admin', 'learner'])('rejects organization signup role %s', async role => {
    expect(await performSignup(env, ctx, { ...credentials, role } as never)).toEqual({ error: 'Invalid role specified', status: 400 });
  });
  it.each(['super_admin', 'owner', 'college_admin', 'company_admin', 'educator'])('rejects member signup role %s', async role => {
    expect(await performSignupMember(env, ctx, { ...credentials, role } as never)).toEqual({ error: 'Invalid role specified', status: 400 });
  });
  it('rejects a caller-chosen organization for member signup', async () => {
    expect(await performSignupMember(env, ctx, { ...credentials, role: 'learner', org_id: '00000000-0000-4000-8000-000000000009' } as never))
      .toEqual({ error: 'Invalid role specified', status: 400 });
  });
  it('keeps the invited-recruiter member signup on its existing RPC', async () => {
    const rpc = vi.fn(async () => ({ user_id: 'u', org_id: 'o' }));
    await signupWithFreeEntry({ rpc } as never, 'member', { p_role: 'recruiter' });
    expect(rpc).toHaveBeenCalledExactlyOnceWith('signup_member', { p_role: 'recruiter' });
    await expect(signupWithFreeEntry({ rpc } as never, 'organization', { p_role: 'recruiter' })).rejects.toThrow('Invalid role');
  });
  it('never sends an unrouted role to the signup RPCs', async () => {
    const rpc = vi.fn();
    await expect(signupWithFreeEntry({ rpc } as never, 'member', { p_role: 'super_admin' })).rejects.toThrow('Invalid role');
    expect(rpc).not.toHaveBeenCalled();
  });
});
