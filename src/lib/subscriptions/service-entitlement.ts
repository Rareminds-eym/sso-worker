import type { Env } from '../../types';
import { db } from '../db';
import { evaluateSubscriptionAccess } from './lifecycle';
import { readSubscriptionLifecycle } from './lifecycle-persistence';
import { text, uuid } from './validation';

// Trust model: these functions are reachable only through the SSO_SERVICE
// Cloudflare service binding (named entrypoint `SsoWorker`, declared at deploy
// time in the caller's wrangler config). Per Cloudflare's RPC security model,
// binding-only entrypoints authenticate the caller at the platform level, so
// no shared secret is checked here. Fail-closed behavior on any input/DB
// failure is unchanged.

type Grant = { key?: unknown; type?: unknown; enabled?: unknown; value?: unknown; limit?: unknown };

function grantAllows(grants: Grant[], featureKey: string, acceptedValues: readonly string[] | undefined): boolean {
  const grant = grants.find(g => g && typeof g === 'object' && g.key === featureKey);
  if (!grant || grant.enabled !== true) return false;
  if (grant.type === 'boolean') return true;
  if (grant.type === 'enum' && acceptedValues) return typeof grant.value === 'string' && acceptedValues.includes(grant.value);
  return false;
}

function numericLimitOf(grant: Grant | undefined): { enabled: boolean; limit: number | null } | null {
  if (!grant || grant.type !== 'numeric_limit') return null;
  const enabled = grant.enabled === true;
  const raw = grant.limit && typeof grant.limit === 'object' ? (grant.limit as Record<string, unknown>) : null;
  if (raw?.kind === 'finite' && typeof raw.value === 'number' && Number.isFinite(raw.value)) {
    return { enabled, limit: Math.trunc(raw.value) };
  }
  if (raw?.kind === 'unlimited') return { enabled, limit: null };
  return { enabled, limit: null };
}

interface ServiceCandidate { state: Awaited<ReturnType<typeof readSubscriptionLifecycle>>['state']; access: string; grants: Grant[] }

async function serviceCandidates(env: Env, userId: string, productId: string): Promise<ServiceCandidate[]> {
  const database = db(env);
  const memberships = await database.query<Record<string, unknown>>(
    `memberships?select=org_id&user_id=eq.${userId}&status=eq.active&limit=100`, undefined, 'json-array');
  const orgIds = (Array.isArray(memberships) ? memberships : [])
    .map(row => row.org_id).filter((v): v is string => typeof v === 'string');

  const candidates: Record<string, unknown>[] = [];
  const personal = await database.query<Record<string, unknown>>(
    `subscriptions?select=id,is_organization_subscription,user_id,organization_id&product_id=eq.${productId}&user_id=eq.${userId}&is_organization_subscription=not.is.true&lifecycle_version=not.is.null&limit=100`,
    undefined, 'json-array');
  if (Array.isArray(personal)) candidates.push(...personal);
  if (orgIds.length) {
    const orgRows = await database.query<Record<string, unknown>>(
      `subscriptions?select=id,is_organization_subscription,user_id,organization_id&product_id=eq.${productId}&organization_id=in.(${orgIds.join(',')})&is_organization_subscription=is.true&lifecycle_version=not.is.null&limit=100`,
      undefined, 'json-array');
    if (Array.isArray(orgRows)) candidates.push(...orgRows);
  }

  const resolved: ServiceCandidate[] = [];
  for (const row of candidates) {
    const subject = row.is_organization_subscription === true
      ? { kind: 'organization' as const, id: uuid(row.organization_id, 'service.orgId') }
      : { kind: 'user' as const, id: uuid(row.user_id, 'service.userId') };
    try {
      const { state, policy } = await readSubscriptionLifecycle(database, uuid(row.id, 'service.subscriptionId'), productId, subject);
      const drafts = await database.query<Record<string, unknown>>(
        `subscription_plan_drafts?select=snapshot&id=eq.${state.revisionId}&limit=2`, undefined, 'json-array');
      if (!Array.isArray(drafts) || drafts.length !== 1) continue;
      const snapshot = drafts[0].snapshot as Record<string, unknown> | undefined;
      const grants = Array.isArray(snapshot?.features) ? (snapshot.features as Grant[]) : [];
      resolved.push({ state, access: evaluateSubscriptionAccess(state, policy, Date.now()) as string, grants });
    } catch {
      continue; // uninitialized or inconsistent candidate never grants
    }
  }
  return resolved;
}

async function addonNumericGrant(env: Env, userId: string, featureKey: string): Promise<number> {
  const database = db(env);
  const encoded = encodeURIComponent(featureKey);
  const rows = await database.query<Record<string, unknown>>(
    `addon_purchases?select=end_date,status,quantity&user_id=eq.${userId}&or=(feature_key.eq.${encoded},target_feature_key.eq.${encoded})&limit=100`,
    undefined, 'json-array');
  if (!Array.isArray(rows)) return 0;
  const now = Date.now();
  return rows.reduce((sum, row) => {
    if (typeof row.status === 'string' && ['cancelled', 'expired', 'refunded', 'failed'].includes(row.status)) return sum;
    if (row.end_date !== null && row.end_date !== undefined && !(Date.parse(String(row.end_date)) > now)) return sum;
    const qty = Number(row.quantity ?? 0);
    return sum + (Number.isFinite(qty) && qty > 0 ? Math.trunc(qty) : 0);
  }, 0);
}

async function hasLiveAddon(env: Env, userId: string, featureKey: string): Promise<boolean> {
  const database = db(env);
  const encoded = encodeURIComponent(featureKey);
  const addons = await database.query<Record<string, unknown>>(
    `addon_purchases?select=end_date,status&user_id=eq.${userId}&or=(feature_key.eq.${encoded},target_feature_key.eq.${encoded})&limit=100`,
    undefined, 'json-array');
  if (!Array.isArray(addons)) return false;
  const now = Date.now();
  return addons.some(row => {
    if (typeof row.status === 'string' && ['cancelled', 'expired', 'refunded', 'failed'].includes(row.status)) return false;
    return row.end_date === null || row.end_date === undefined || Date.parse(String(row.end_date)) > now;
  });
}

/**
 * Server-to-server entitlement check for background/batch callers that have no
 * user token (cron dispatchers). Reachable only through the Cloudflare service
 * binding; every failure mode resolves to deny. Additive across the subject's
 * initialized subscriptions
 * (personal, then organization memberships), mirroring the retired Gen1 shadow
 * resolver's composition including purchased add-ons.
 */
export async function hasServiceFeatureEntitlement(
  env: Env,
  userIdValue: unknown,
  productIdValue: string,
  featureKeyValue: string,
  acceptedValuesValue?: readonly string[] | null,
): Promise<{ allowed: boolean }> {
  try {
    const userId = uuid(userIdValue, 'service.userId');
    const productId = uuid(productIdValue, 'service.productId');
    const featureKey = text(featureKeyValue, 'service.featureKey');
    const acceptedValues = acceptedValuesValue && acceptedValuesValue.length ? [...acceptedValuesValue] : undefined;

    for (const candidate of await serviceCandidates(env, userId, productId)) {
      if (candidate.access === 'suspended') continue;
      if (grantAllows(candidate.grants, featureKey, acceptedValues)) return { allowed: true };
    }
    if (await hasLiveAddon(env, userId, featureKey)) return { allowed: true };
    return { allowed: false };
  } catch {
    return { allowed: false };
  }
}

/**
 * Backend-only numeric-limit resolution for quota gates without a user token.
 * Returns null when no initialized subscription grants the feature (fail-closed
 * at callers); explicit null limit means unlimited. Includes purchased add-on
 * quantity grants, mirroring the retired shadow resolver.
 */
export async function getServiceNumericLimit(
  env: Env,
  userIdValue: unknown,
  productIdValue: string,
  featureKeyValue: string,
): Promise<{ limit: number | null; enabled: boolean } | null> {
  try {
    const userId = uuid(userIdValue, 'service.userId');
    const productId = uuid(productIdValue, 'service.productId');
    const featureKey = text(featureKeyValue, 'service.featureKey');
    for (const candidate of await serviceCandidates(env, userId, productId)) {
      if (candidate.access === 'suspended') continue;
      const grant = candidate.grants.find(g => g && typeof g === 'object' && g.key === featureKey);
      const resolved = numericLimitOf(grant);
      if (!resolved) continue;
      const bonus = await addonNumericGrant(env, userId, featureKey);
      return { limit: resolved.limit === null ? null : resolved.limit + bonus, enabled: resolved.enabled };
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Resolve a subscription's owning organization + seat capacity (SSO source of
 * truth). Replaces SP shadow lookups by subscription id in seat/license flows.
 * Binding-only; null on any failure or when the subscription is not an org row.
 */
export async function getServiceSubscriptionOrg(
  env: Env,
  subscriptionIdValue: unknown,
): Promise<{ organizationId: string; seatCount: number | null } | null> {
  try {
    const subscriptionId = uuid(subscriptionIdValue, 'service.subscriptionId');
    const database = db(env);
    const rows = await database.query<Record<string, unknown>>(
      `subscriptions?select=organization_id,seat_count,is_organization_subscription&id=eq.${subscriptionId}&limit=2`,
      undefined, 'json-array');
    if (!Array.isArray(rows) || rows.length !== 1) return null;
    const row = rows[0];
    if (row.is_organization_subscription !== true || typeof row.organization_id !== 'string') return null;
    const seatCount = typeof row.seat_count === 'number' && Number.isFinite(row.seat_count) ? Math.trunc(row.seat_count) : null;
    return { organizationId: row.organization_id, seatCount };
  } catch {
    return null;
  }
}

/**
 * Full contracted-capacity snapshot for one subscription from the SSO source
 * of truth. Binding-only; null on any failure or non-org row. SP stores this in
 * `subscription_capacity_snapshots` as the local enforcement source.
 */
export async function getServiceSubscriptionCapacity(
  env: Env,
  subscriptionIdValue: unknown,
): Promise<{
  subscriptionId: string; organizationId: string; userId: string | null;
  status: string; isOrganizationSubscription: boolean;
  seatCount: number | null; assignedSeats: number | null; planId: string | null; planRevisionId: string | null;
  productId: string | null;
  subscriptionStartDate: string | null; subscriptionEndDate: string | null;
  billingCycle: string | null; lifecycleVersion: number | null;
} | null> {
  try {
    const subscriptionId = uuid(subscriptionIdValue, 'service.subscriptionId');
    const database = db(env);
    const rows = await database.query<Record<string, unknown>>(
      `subscriptions?select=id,user_id,organization_id,is_organization_subscription,status,seat_count,assigned_seats,plan_id,plan_revision_id,product_id,subscription_start_date,subscription_end_date,billing_cycle,lifecycle_version&id=eq.${subscriptionId}&limit=2`,
      undefined, 'json-array');
    if (!Array.isArray(rows) || rows.length !== 1) return null;
    const row = rows[0];
    if (row.is_organization_subscription !== true || typeof row.organization_id !== 'string') return null;
    const str = (v: unknown) => typeof v === 'string' ? v : null;
    const num = (v: unknown) => typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null;
    return {
      subscriptionId,
      organizationId: row.organization_id,
      userId: str(row.user_id),
      status: str(row.status) ?? '',
      isOrganizationSubscription: true,
      seatCount: num(row.seat_count),
      assignedSeats: num(row.assigned_seats),
      planId: str(row.plan_id),
      planRevisionId: str(row.plan_revision_id),
      productId: str(row.product_id),
      subscriptionStartDate: str(row.subscription_start_date),
      subscriptionEndDate: str(row.subscription_end_date),
      billingCycle: str(row.billing_cycle),
      lifecycleVersion: num(row.lifecycle_version),
    };
  } catch {
    return null;
  }
}

// Staged revision drafts are immutable, so a revision's plan name never changes. Per isolate, bounded.
const planNames = new Map<string, string | null>();
const PLAN_NAME_CACHE_SIZE = 500;
function rememberPlanName(revisionId: string, name: string | null) {
  if (planNames.size >= PLAN_NAME_CACHE_SIZE) planNames.delete(planNames.keys().next().value!);
  planNames.set(revisionId, name);
}

/**
 * Resolve a user's newest active/pending subscription display row (plan names
 * from the published revision). Replaces SP shadow reads for account/display
 * surfaces. Binding-only; null when the user has no such subscription.
 */
export async function getServiceUserSubscription(
  env: Env,
  userIdValue: unknown,
  productIdValue: string,
): Promise<Record<string, unknown> | null> {
  try {
    const userId = uuid(userIdValue, 'service.userId');
    const productId = uuid(productIdValue, 'service.productId');
    const database = db(env);
    const rows = await database.query<Record<string, unknown>>(
      `subscriptions?select=id,user_id,organization_id,is_organization_subscription,product_id,plan_id,plan_revision_id,status,auto_renew,subscription_start_date,subscription_end_date,cancelled_at,plan_amount,billing_cycle,seat_count,plan_code,plan_type,email&product_id=eq.${productId}&user_id=eq.${userId}&status=in.(active,pending)&order=subscription_start_date.desc&limit=2`,
      undefined, 'json-array');
    if (!Array.isArray(rows) || rows.length !== 1) return null;
    const row = rows[0];
    let planName: string | null = null;
    if (typeof row.plan_revision_id === 'string') {
      const revisionId = uuid(row.plan_revision_id, 'service.revisionId');
      if (planNames.has(revisionId)) planName = planNames.get(revisionId)!;
      else {
        // Only the name, not the whole snapshot.
        const drafts = await database.query<Record<string, unknown>>(
          `subscription_plan_drafts?select=name:snapshot->name&id=eq.${revisionId}&limit=2`, undefined, 'json-array');
        if (Array.isArray(drafts) && drafts.length === 1) {
          planName = typeof drafts[0].name === 'string' ? drafts[0].name : null;
          rememberPlanName(revisionId, planName);
        }
      }
    }
    return { ...row, plan_name: planName, features: [] };
  } catch {
    return null;
  }
}
