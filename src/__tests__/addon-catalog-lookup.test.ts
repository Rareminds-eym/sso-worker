import { beforeEach, expect, it, vi } from 'vitest';
const mocks=vi.hoisted(()=>({lookup:vi.fn()}));
vi.mock('../routes/addon-catalog',()=>({performGetAddonByFeatureKey:mocks.lookup}));
import { SsoWorker } from '../index';
const worker=()=>new SsoWorker({waitUntil:vi.fn(),passThroughOnException:vi.fn()} as never,{} as never);
beforeEach(()=>vi.resetAllMocks());
it('returns null for a missing catalog entry without throwing across RPC',async()=>{
 mocks.lookup.mockResolvedValue({error:'Addon not found',status:404});
 expect(await worker().getAddonByFeatureKey('missing')).toBeNull();
});
it('preserves an available catalog entry',async()=>{
 const addon={id:'fixture',feature_key:'fixture',billing_options:[]};mocks.lookup.mockResolvedValue(addon);
 expect(await worker().getAddonByFeatureKey('fixture')).toBe(addon);
});
it('does not hide infrastructure or validation errors as missing catalog entries',async()=>{
 mocks.lookup.mockResolvedValue({error:'Feature key required',status:400});
 await expect(worker().getAddonByFeatureKey('')).rejects.toThrow('Feature key required');
 mocks.lookup.mockRejectedValue(new Error('Database unavailable'));
 await expect(worker().getAddonByFeatureKey('fixture')).rejects.toThrow('Database unavailable');
});
