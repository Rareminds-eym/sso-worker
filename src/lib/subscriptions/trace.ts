import type { Env } from '../../types';

/**
 * TEMPORARY QA diagnostic for subscription RPCs that the Workers runtime cancels
 * as hung (listSubscriptionExecutions, getPendingCommerceCheckout,
 * executeSubscriptionCommerce). Logs one line per step so the last line before
 * the cancel names the await that never settles.
 *
 * Enabled only when SUBSCRIPTION_TRACE === 'true' (set in [env.qa.vars]); a no-op
 * everywhere else. Logs step names, counts and elapsed milliseconds only: never
 * tokens, claims, payloads or database rows. Remove once the hang is fixed.
 */
export type SubscriptionTrace = (stage: string, detail?: Record<string, string | number | boolean | null>) => void;

export const noTrace: SubscriptionTrace = () => {};

export function subscriptionTrace(env: Pick<Env, 'SUBSCRIPTION_TRACE'>, rpc: string): SubscriptionTrace {
  if (env.SUBSCRIPTION_TRACE !== 'true') return noTrace;
  const started = Date.now();
  return (stage, detail) => {
    console.log(`[subscription-trace] ${JSON.stringify({ rpc, stage, ms: Date.now() - started, ...detail })}`);
  };
}

// The trace travels with the per-request actor object without being a property of it,
// so it can never leak into a spread context or an RPC result (functions are not
// serializable). Keys are per-request objects; entries are collected with them.
const actorTraces = new WeakMap<object, SubscriptionTrace>();
export function attachTrace<T extends object>(owner: T, trace: SubscriptionTrace): T {
  if (trace !== noTrace) actorTraces.set(owner, trace);
  return owner;
}
export function traceOf(owner: object): SubscriptionTrace {
  return actorTraces.get(owner) ?? noTrace;
}

/** Run one awaited step with before/after lines, and log (then rethrow) its failure. */
export async function traced<T>(trace: SubscriptionTrace, stage: string, step: () => Promise<T>): Promise<T> {
  if (trace === noTrace) return step();
  trace(`${stage}:start`);
  try {
    const value = await step();
    trace(`${stage}:done`, Array.isArray(value) ? { count: value.length } : undefined);
    return value;
  } catch (error) {
    trace(`${stage}:error`, { error: error instanceof Error ? error.name : typeof error });
    throw error;
  }
}
