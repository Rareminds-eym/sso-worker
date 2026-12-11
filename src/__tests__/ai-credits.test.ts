import { beforeEach, describe, expect, it, vi } from 'vitest';
import { aiCreditWallet, type ReserveAiCreditsInput } from '@/lib/ai-credits';
import { db } from '@/lib/db';
import type { Env } from '@/types';

vi.mock('@/lib/db', () => ({ db: vi.fn() }));
const rpc = vi.fn(async () => ({ ok: true }));
const wallet = aiCreditWallet({} as Env);
const user = '10000000-0000-4000-8000-000000000001';
const product = '20000000-0000-4000-8000-000000000001';
const input: ReserveAiCreditsInput = { userId: user, productId: product,
  featureKey: 'new_platform.future_feature', operationId: 'turn-1', executionId: 'execution-1',
  payloadHash: 'signed-payload-hash', maxCredits: '1.000000000001' };

beforeEach(() => { vi.clearAllMocks(); vi.mocked(db).mockReturnValue({ rpc } as never); });
describe('generic AI wallet boundary', () => {
  it('uses a scoped read-only snapshot for UI reads rather than the starter initializer', async () => {
    await wallet.balance(user, product);
    expect(rpc).toHaveBeenCalledExactlyOnceWith('get_ai_wallet_balance', { p_user_id: user, p_product_id: product });
    expect(() => wallet.balance('invalid', product)).toThrow();
  });
  it('passes arbitrary registered feature keys and decimal strings unchanged', async () => {
    await wallet.reserve(input);
    expect(rpc).toHaveBeenCalledWith('reserve_ai_wallet_operation', {
      p_user_id: user, p_product_id: product, p_feature_key: input.featureKey,
      p_operation_id: input.operationId, p_execution_id: input.executionId,
      p_payload_hash: input.payloadHash, p_max_credits: '1.000000000001',
    });
  });
  it.each(['NaN', '-1', '1e3', '0', '0.0000000000001', '1000000000000', '01', '1.2;select'])('rejects unsafe reservation %s', value => {
    expect(() => wallet.reserve({ ...input, maxCredits: value })).toThrow();
    expect(rpc).not.toHaveBeenCalled();
  });
  it('does not accept JS numbers in place of decimal strings', () => {
    expect(() => wallet.reserve({ ...input, maxCredits: 1 as never })).toThrow();
  });
  it('requires valid identity and bounded feature keys', () => {
    expect(() => wallet.get('', product)).toThrow();
    expect(() => wallet.reserve({ ...input, featureKey: '../unknown' })).toThrow();
    expect(() => wallet.reserve({ ...input, featureKey: undefined as never })).toThrow();
  });
  it('requires resolution evidence and forbids evidence on preparation', async () => {
    const invocation = { operationRecordId: user, invocationId: product, model: 'model-registry-alias' };
    expect(() => wallet.record({ ...invocation, transition: 'resolved' })).toThrow();
    expect(() => wallet.record({ ...invocation, transition: 'prepared', costUsd: '0' })).toThrow();
    await wallet.record({ ...invocation, transition: 'resolved', logId: 'verified-log', costUsd: '0.000000000001' });
    expect(rpc).toHaveBeenCalledWith('record_ai_wallet_invocation', expect.objectContaining({ p_cost_usd: '0.000000000001' }));
  });
  it('forwards denials without turning them into success', async () => {
    rpc.mockResolvedValueOnce({ ok: false, error: 'LEGACY_MIGRATION_REQUIRED' } as never);
    expect(await wallet.get(user, product)).toEqual({ ok: false, error: 'LEGACY_MIGRATION_REQUIRED' });
  });
  it('scopes recovery reads to both user and product', async () => {
    await wallet.operation(user, product, 'lost-ack');
    expect(rpc).toHaveBeenCalledWith('get_ai_wallet_operation', {
      p_user_id: user, p_product_id: product, p_operation_id: 'lost-ack',
    });
  });
  it('requires explicit boolean no-dispatch proof', async () => {
    expect(() => wallet.finalize(user, 'true' as never)).toThrow();
    await wallet.finalize(user);
    expect(rpc).toHaveBeenCalledWith('finalize_ai_wallet_operation', { p_operation_id: user, p_no_dispatch: false });
  });
});

it('begins generic execution with SSO policy-selected hold and no client amount', async()=>{
 const {maxCredits,...execution}=input;await wallet.begin(execution);
 expect(rpc).toHaveBeenCalledWith('begin_ai_wallet_execution',{p_user_id:user,p_product_id:product,p_feature_key:input.featureKey,
 p_operation_id:input.operationId,p_execution_id:input.executionId,p_payload_hash:input.payloadHash});
 expect(()=>wallet.begin({...execution,userId:'invalid'})).toThrow();
});
