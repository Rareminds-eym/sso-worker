import type { Env } from "../types";
import type { LteSubscriptionSnapshot } from "../types/sso-code";
import { db } from "./db";
import { readSubscriptionLifecycle } from './subscriptions/lifecycle-persistence';
import { subscriptionStateFromColumns } from './subscriptions/lifecycle';

interface SubscriptionRow {
  is_organization_subscription: boolean;
  plan_revision_id: string | null;
  lifecycle_state: Record<string, unknown> | null;
  lifecycle_version: number | null;
  trial_ends_at: string | null;
  payment_failed_at: string | null;
  scheduled_change: unknown;
  downgraded_at: string | null;
  validity: string | null;
  auto_renew: boolean | null;
  cancelled_at: string | null;
  lifecycle_policy: Record<string, unknown> | null;
  lifecycle_activated_at: string | null;
  id: string;
  user_id: string;
  organization_id: string | null;
  plan_id: string | null;
  plan_code: string | null;
  plan_type: string | null;
  plan_amount: number | string | null;
  billing_cycle: string | null;
  status: string;
  features: unknown;
  product_id: string | null;
  subscription_start_date: string | null;
  subscription_end_date: string | null;
  updated_at: string | null;
  created_at: string | null;
}

interface PlanRow {
  id: string;
  name: string | null;
  plan_code: string | null;
  product_id: string | null;
  base_features: unknown;
}

const LTE_FEATURE_KEYS = new Set([
  "course_lte_access",
  "lte_course_assignment",
  "lte_assignment_and_tracking",
]);

export async function getLteSubscriptionSnapshot(
  env: Env,
  userId: string,
): Promise<LteSubscriptionSnapshot | null> {
  const database = db(env);
  const lteProduct = await database.queryOne<{ id: string }>(
    "products?code=eq.lte&select=id&limit=1",
  );

  const subscriptions = await database.query<SubscriptionRow>(
    `subscriptions?user_id=eq.${encodeURIComponent(userId)}&status=in.(active,pending)&order=created_at.desc`,
  );

  // Batch-fetch all plan records at once to avoid N+1 queries in the loop
  const planIds = subscriptions
    .map((s) => s.plan_id)
    .filter((id): id is string => typeof id === "string");

  let plans: PlanRow[] = [];
  if (planIds.length > 0) {
    try {
      plans = await database.query<PlanRow>(
        `plans?id=in.(${planIds.map((id) => encodeURIComponent(id)).join(",")})&select=id,name,plan_code,product_id,base_features`,
      ) ?? [];
    } catch (error) {
      console.error("[SSO] Failed to fetch LTE subscription plans:", error);
      plans = [];
    }
  }
  const planMap = new Map<string, PlanRow>(plans.map((p) => [p.id, p]));

  let selectedSubscription: SubscriptionRow | null = null;
  let selectedPlan: PlanRow | null = null;

  // First, try to find an LTE-specific subscription
  for (const subscription of subscriptions) {
    const plan = subscription.plan_id
      ? planMap.get(subscription.plan_id) || null
      : null;

    if (
      (lteProduct && subscription.product_id === lteProduct.id) ||
      hasLteFeature(subscription.features) ||
      hasLteFeature(plan?.base_features)
    ) {
      selectedSubscription = subscription;
      selectedPlan = plan;
      break;
    }
  }

  // If no LTE-specific subscription found, but user has LTE access,
  // use their most recent active subscription (this function is only called
  // after LTE entitlement has been verified)
  if (!selectedSubscription && subscriptions.length > 0) {
    selectedSubscription = subscriptions[0]; // Most recent by created_at desc
    if (selectedSubscription.plan_id) {
      selectedPlan = planMap.get(selectedSubscription.plan_id) || null;
    }
  }

  if (!selectedSubscription) return null;

  let revisionBinding: Pick<LteSubscriptionSnapshot, 'plan_revision_id' | 'lifecycle_state' | 'lifecycle_policy' | 'lifecycle_activated_at'> = {};
  const revisionId = selectedSubscription.plan_revision_id;
  if (revisionId !== null && revisionId !== undefined) {
    const subscription = selectedSubscription;
    if (!subscription.product_id || subscription.lifecycle_version === null || subscription.lifecycle_version === undefined || !subscription.lifecycle_policy || !subscription.lifecycle_activated_at) {
      throw new Error('Incomplete subscription revision snapshot');
    }
    if (subscription.is_organization_subscription && !subscription.organization_id) throw new Error('Subscription snapshot organization missing');
    const owner = subscription.is_organization_subscription && subscription.organization_id
      ? { kind: 'organization' as const, id: subscription.organization_id }
      : { kind: 'user' as const, id: subscription.user_id };
    const current = await readSubscriptionLifecycle(database, subscription.id, subscription.product_id, owner);
    if (current.state.revisionId !== revisionId || current.state.planId !== subscription.plan_id
      || current.state.status !== subscription.status || current.state.version !== subscription.lifecycle_version) {
      throw new Error('Subscription snapshot revision differs');
    }
    revisionBinding = { plan_revision_id: revisionId, lifecycle_state: subscriptionStateFromColumns(subscription as unknown as Record<string, unknown>, subscription.lifecycle_policy),
      lifecycle_policy: subscription.lifecycle_policy, lifecycle_activated_at: subscription.lifecycle_activated_at };
  }

  return {
    ...revisionBinding,
    id: selectedSubscription.id,
    user_id: selectedSubscription.user_id,
    organization_id: selectedSubscription.organization_id,
    plan_id: selectedSubscription.plan_id,
    plan_code: selectedSubscription.plan_code ?? selectedPlan?.plan_code ?? null,
    plan_name: selectedPlan?.name ?? null,
    plan_type: selectedSubscription.plan_type,
    plan_amount: toNullableNumber(selectedSubscription.plan_amount),
    billing_cycle: selectedSubscription.billing_cycle,
    status: selectedSubscription.status,
    features: toFeatureArray(selectedSubscription.features),
    product_code: "lte",
    product_id: selectedSubscription.product_id ?? selectedPlan?.product_id ?? lteProduct?.id ?? null,
    subscription_start_date: selectedSubscription.subscription_start_date,
    subscription_end_date: selectedSubscription.subscription_end_date,
    updated_at: selectedSubscription.updated_at ?? new Date().toISOString(),
  };
}

function toNullableNumber(value: number | string | null): number | null {
  if (typeof value === "number") {
    return value;
  }

  if (typeof value === "string") {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : null;
  }

  return null;
}

function hasLteFeature(features: unknown): boolean {
  return toFeatureArray(features).some((feature) => (
    typeof feature === "string" && LTE_FEATURE_KEYS.has(feature)
  ));
}

function toFeatureArray(features: unknown): unknown[] {
  return Array.isArray(features) ? features : [];
}
