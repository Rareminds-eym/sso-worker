import { WorkerEntrypoint } from "cloudflare:workers";
import { aiCreditWallet, type ReserveAiCreditsInput, type RecordAiCreditInvocationInput, type BeginAiCreditExecutionInput } from '@/lib/ai-credits';
import { signLteAccessToken } from "./lib/app-token";
import { audit } from "./lib/audit";
import {
  assertAllowedRedirectUri,
  assertTargetApp,
  createAuthorizationCode,
  getAuthorizationCodeStub,
  hashAuthorizationValue,
} from "./lib/authorization-code";
import { getBatch, type BatchMetadata } from "./lib/batch-kv";
import { PLATFORM_ORG_ID, SESSION_TTL_MS } from "./lib/constants";
import { addMonths, parseDurationMonths } from "./lib/date";
import { db, restHeaders } from "./lib/db";
import { fetchWithTimeout } from "./lib/fetch-timeout";
import { generateRefreshToken, hashToken } from "./lib/hash";
import { exportPemAsJwk, getPublicJWK, signAccessToken, verifyAccessToken } from "./lib/jwt";
import { requireLteEntitlement } from "./lib/lte-entitlement";
import { endpointRateLimit } from "./lib/rate-limit";
import { resolveEffectivePermissions, resolveEffectiveRoles } from "./lib/roles";
import { mintAccessToken, rotateRefreshToken } from "./lib/session-rotation";
import { getLteSubscriptionSnapshot } from "./lib/subscription-snapshot";
import {
  currentSubscriptionExecution,
  executeSubscriptionCommerce,
  executeSubscriptionLifecycle,
  listPublishedSubscriptionPlans,
  listSubscriptionExecutions,
  preparePlanPublication,
  prepareSubscriptionCreditExecution,
  prepareSubscriptionRetakeSettlement,
  publishPlanRevision,
  readCanonicalPlanInventory,
  readCreditAuthoringContext,
  readPlanAuthoringContext,
  readSubscriptionAudit,
  stageOrdinaryPlanRevision,
  subscriptionActionContext,
  SubscriptionExecutionDenied
} from "./lib/subscriptions";
import { hasServiceFeatureEntitlement, getServiceNumericLimit, getServiceSubscriptionOrg, getServiceSubscriptionCapacity, getServiceUserSubscription } from './lib/subscriptions/service-entitlement';
import { AuthoringForbidden, authorizeSubscriptionAdministrator, registerSubscriptionCommerceEntryContract } from './lib/subscriptions/authoring';
import { installSubscriptionCatalog, makeSubscriptionCatalogAvailable, retireLegacySubscriptionCatalog } from './lib/subscriptions/catalog-administration';
import { parseCommerceRequest } from './lib/subscriptions/commerce';
import { CommerceRejection, recoverCapturedCommercePayment, refundCapturedCommercePayment } from './lib/subscriptions/commerce-persistence';
import { listPublishedCatalogForAdministration, readPendingCommerceCheckout } from './lib/subscriptions/consumers';
import { publishCommittedSubscription, readPlanSyncInventory, withSubscriptionLifecycleState } from "./lib/subscriptions/projection-sync";
import { CatalogValidationError } from './lib/subscriptions/validation';
import { publishSyncEvent } from "./lib/sync-queue";
import { handleQueueBatch } from "./queue/queue-router";
import { performQueueBulkFacultyUpload, performQueueBulkLearnerUpload, performQueueBulkTeacherUpload } from "./routes/bulk-upload";
import { performCreateLearnerUser } from "./routes/learner-admission";
import {
  performCreateHybridOrganization,
  performCreateHybridSubscription,
  performListOrganizationsWithSubscriptions,
  performUpdateHybridSubscription,
} from "./routes/hybrid-subscription";
import { performCreateCandidateUser } from "./routes/candidate-admission";
import { checkLearnerSeatAvailability, type SeatAvailability } from "./lib/seat-limit";
import { performAssignMembershipRole, performCreateMember, performCreateMembership, performRemoveMembershipRole, performUpdateMembershipStatus } from "./routes/membership";
import {
  performGetMemberPermissions,
  performGrantMemberPermission,
  performListOrgMembersWithPermissions,
  performListPermissionCatalog,
  performRevokeMemberPermission,
} from "./routes/permissions";
import { performCreateOrganization, performUpdateOrganization, performUpdateOrganizationDetails } from "./routes/organization";
import {
  performHardDeleteOrganization,
  performInspectOrganizationForDeletion,
  performSoftDeleteOrganization,
} from "./routes/organization-deletion";
import { performQueueUserSync } from "./routes/user-sync";
import type {
  AccessTokenPayload,
  CareerCreditBalance,
  Env,
  FinishCareerOperationResult,
  JwtClaims,
  Membership,
  MessageBatch,
  Organization,
  RegisterCareerInvocationResult,
  Session,
  SettleCareerInvocationResult,
} from "./types";
import type {
  ExchangeAuthorizationCodeRequest,
  ExchangeAuthorizationCodeResponse,
  GenerateAuthorizationCodeRequest,
  GenerateAuthorizationCodeResponse,
} from "./types/sso-code";
export { AuthorizationCodeStore } from "./durable-objects/AuthorizationCodeStore";
export { ZohoApproverAuthority } from "./rpc/zoho-approver-authority";

import { createSsoAuthority } from "./rpc/authority";
import type {
  AllLogoutRpcInput,
  AllLogoutRpcOutcome,
  Correlated,
  CurrentLogoutRpcInput,
  CurrentLogoutRpcOutcome,
  LoginRpcInput,
  OAuthAuthenticateRpcInput,
  OAuthAuthenticateRpcOutcome,
  SessionIssueRpcOutcome,
  SessionRotateRpcOutcome,
  SignupMemberRpcInput,
  SignupRpcInput,
  SsoJwksRpcOutcome,
  SsoServiceBinding
} from "./rpc/contracts";

/** Error type, message and top stack frames, plus the command shape (no ids, token or amounts). */
function commerceFailureDetails(error: unknown, request: unknown) {
  const command = request && typeof request === 'object' ? request as Record<string, unknown> : {};
  const failure = error instanceof Error ? error : new Error(String(error));
  return {
    name: failure.name, constructor: failure.constructor?.name, message: failure.message.slice(0, 300),
    stack: (failure.stack ?? '').split('\n').slice(1, 6).map(line => line.trim()),
    kind: typeof command.kind === 'string' ? command.kind : null,
    purpose: typeof command.purpose === 'string' ? command.purpose : null,
    expectedVersion: typeof command.expectedVersion === 'number' ? command.expectedVersion : null,
    subjectKind: command.subject && typeof command.subject === 'object' ? (command.subject as Record<string, unknown>).kind ?? null : null,
  };
}

// ─── WorkerEntrypoint ─────────────────────────────────────────
export class SsoWorker extends WorkerEntrypoint<Env> {
  // WorkerEntrypoint supplies these at runtime; keep the private binding
  // contract explicit when local tooling cannot resolve cloudflare:workers.
  declare protected env: Env;
  declare protected ctx: ExecutionContext<{}>;
  // ── Scheduled (cron) ──────────────────────────────────────────
  async scheduled(_event: ScheduledEvent): Promise<void> {
    const database = db(this.env);

    // Clean up expired or revoked tokens (verifications, password resets, etc.)
    const deletedTokens = await database.rpc<number>("cleanup_expired_tokens");
    console.log(`[SSO] Cleaned up ${deletedTokens} expired token rows`);

    // Clean up expired sessions to prevent unbounded database growth
    const deletedSessions = await database.rpc<number>("cleanup_expired_sessions");
    console.log(`[SSO] Cleaned up ${deletedSessions} expired session rows`);

    try {
      await database.rpc<number>('zoho_cleanup_candidate_reviews');
    } catch {
      // Older deployments stay operational during an ordered schema rollout.
      console.error('[SSO] Candidate review cleanup unavailable');
    }

    try {
      const result = await database.rpc<{ count: number }[]>("expire_old_subscriptions");
      const expired = Array.isArray(result) ? result[0]?.count ?? 0 : 0;
      if (expired > 0) console.log(`[SSO] Expired ${expired} subscription(s)`);
    } catch (err: unknown) {
      const errMessage = err instanceof Error ? err.message : String(err);
      console.error(`[SSO] Failed to expire subscriptions: ${errMessage}`);
    }

    try {
      const swept = await database.rpc<Record<string, number>>('sweep_stuck_commerce_reservations',
        { p_before: new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString() });
      const total = Object.values(swept ?? {}).reduce((sum, value) => sum + (typeof value === 'number' ? value : 0), 0);
      if (total > 0) console.log(`[SSO] Swept ${total} stuck commerce reservation(s)`);
    } catch (err: unknown) {
      const errMessage = err instanceof Error ? err.message : String(err);
      console.error(`[SSO] Commerce reservation sweep unavailable: ${errMessage}`);
    }

    try {
      const pendingEvents = await database.query<Record<string, unknown>>(
        "events?status=eq.received&order=created_at.asc&limit=10"
      );
      if (pendingEvents && pendingEvents.length > 0) {
        for (const event of pendingEvents) {
          const eventId = event.id as string;
          const eventType = event.event_type as string;
          const eventPublicId = event.event_id as string;
          const eventRetryCount = event.retry_count as number | null;

          await database.update("events", { id: `eq.${encodeURIComponent(eventId)}` }, { status: "processing" });
          try {
            if (eventType === 'payment.captured' || eventType === 'order.paid') {
              if (!this.env.SKILLPASSPORT_URL || !this.env.INTERNAL_WEBHOOK_SECRET) {
                throw new Error("SKILLPASSPORT URL or INTERNAL_WEBHOOK_SECRET not configured. Cannot dispatch webhook.");
              }

              const targetUrl = `${this.env.SKILLPASSPORT_URL}/api/internal/webhooks/payment`;
              const dispatchResponse = await fetchWithTimeout(targetUrl, {
                method: 'POST',
                headers: {
                  'Content-Type': 'application/json',
                  'Authorization': `Bearer ${this.env.INTERNAL_WEBHOOK_SECRET}`,
                  'X-Webhook-Event': eventType
                },
                body: JSON.stringify(event.payload)
              }, 10000); // 10 second timeout for webhook dispatch

              if (!dispatchResponse.ok) {
                const resBody = await dispatchResponse.text();
                throw new Error(`Fulfillment failed with status ${dispatchResponse.status}: ${resBody}`);
              }
            }

            // Mark as completed since fulfillment succeeded (or event type was ignored)
            await database.update("events", { id: `eq.${encodeURIComponent(eventId)}` }, {
              status: "completed",
              processed_at: new Date().toISOString()
            });
            console.log(`[SSO] Processed webhook event ${eventPublicId} of type ${eventType}`);
          } catch (processErr: unknown) {
            const processErrMessage = processErr instanceof Error ? processErr.message : String(processErr);
            await database.update("events", { id: `eq.${encodeURIComponent(eventId)}` }, {
              status: "failed",
              error_message: processErrMessage || "Unknown error",
              retry_count: (eventRetryCount || 0) + 1
            });
          }
        }
      }
    } catch (err: unknown) {
      const errMessage = err instanceof Error ? err.message : String(err);
      console.error(`[SSO] Failed to process webhook events: ${errMessage}`);
    }

    // Credit balances are read canonically; retired cache-sync rows remain in SQL.

  }

  // ══════════════════════════════════════════════════════════════
  // RPC METHODS — callable via service binding only
  // ══════════════════════════════════════════════════════════════

  // ── Subscription Management ─────────────────────────────────

  // ── Queue Handler (Asynchronous Events) ─────────────────────
  async queue(batch: MessageBatch): Promise<void> {
    if (batch.messages.length === 0) {
      console.log('[SSO] Empty batch received, skipping');
      return;
    }

    try {
      await handleQueueBatch(this.env, batch);
    } catch (err) {
      const errorMsg = err instanceof Error ? err.message : String(err);
      console.error('[SSO] Queue batch processing failed:', errorMsg);
      // Re-throw to trigger batch-level retry by Cloudflare Queues
      throw err;
    }
  }


  async queueUserSync(userId: string): Promise<{ queued: boolean; reason: string }> {
    return performQueueUserSync(this.env, userId);
  }

  // ══════════════════════════════════════════════════════════════
  // RPC METHODS — callable via service binding only
  // ══════════════════════════════════════════════════════════════

  // ── Subscription Management ─────────────────────────────────

  async createSubscription(data: {
    user_id: string;
    plan_id: string;
    plan_code: string;
    plan_type: string;
    plan_amount: number;
    billing_cycle: string;
    features: unknown[];
    full_name: string;
    email: string;
    razorpay_order_id?: string;
    razorpay_payment_id?: string;
    organization_id?: string;
    organization_type?: string;
    seat_count?: number;
    is_organization_subscription?: boolean;
    is_bulk_purchase?: boolean;
    purchased_by?: string;
  }): Promise<Record<string, unknown>> {
    if (!data.user_id || !data.plan_id || !data.plan_code || !data.email) {
      throw new Error("user_id, plan_id, plan_code, and email are required");
    }

    const billingCycle = data.billing_cycle || "lifetime";
    const now = new Date();
    const endDate = addMonths(now, parseDurationMonths(billingCycle));

    const database = db(this.env);
    const selectedPlan = await database.queryOne<{
      product_id: string | null; business_type: string; is_active: boolean;
      entity_config?: Record<string, { max_users?: number } | undefined> | string;
    }>(`plans?id=eq.${encodeURIComponent(data.plan_id)}`);
    if (!selectedPlan?.is_active || !['b2b', 'b2c'].includes(selectedPlan.business_type)) {
      throw new Error('Selected plan is unavailable or its audience is not configured');
    }
    if (data.is_bulk_purchase && !data.organization_id) throw new Error('Bulk purchases require an organization');
    let organizationId = data.organization_id || null;
    let organizationType = data.organization_type || null;
    let isOrgSub = data.is_organization_subscription || false;
    let purchasedBy = data.purchased_by || null;

    if (selectedPlan.business_type === 'b2c' && !data.is_bulk_purchase) {
      organizationId = null;
      organizationType = null;
      isOrgSub = false;
      purchasedBy = null;
    }
    if (selectedPlan.business_type === 'b2b' && !organizationId && data.user_id) {
      try {
        const org = await database.queryOne<{ id: string; metadata?: Record<string, unknown> }>(
          `organizations?created_by=eq.${encodeURIComponent(data.user_id)}`,
        );
        if (org?.id) {
          organizationId = org.id;
          organizationType = (org.metadata?.organization_type as string) || null;
          isOrgSub = true;
          // The org's creator is the purchaser in this auto-derived case; never
          // override an explicitly provided purchased_by.
          purchasedBy = purchasedBy || data.user_id;
        } else {
          const member = await database.queryOne<{ org_id: string }>(
            `memberships?user_id=eq.${encodeURIComponent(data.user_id)}&status=eq.active`,
          );
          if (member?.org_id) {
            organizationId = member.org_id;
            isOrgSub = true;
          }
        }
      } catch (lookupErr) {
        throw new Error("Unable to resolve the organization for this subscription", { cause: lookupErr });
      }
    }

    if (selectedPlan.business_type === 'b2b' && !organizationId) throw new Error('Organization plan requires an organization');
    if (selectedPlan.business_type === 'b2b' || data.is_bulk_purchase) isOrgSub = true;
    let seatCount = data.seat_count || 1;
    let productId: string | null = null;
    if (data.plan_id) {
      try {
        const planRow = selectedPlan;
        productId = planRow?.product_id ?? null;
        if (!data.is_bulk_purchase && (!data.seat_count || data.seat_count === 1) && planRow?.entity_config) {
          let entityConfig: Record<string, { max_users?: number } | undefined> = {};
          if (typeof planRow.entity_config === 'string') {
            try {
              entityConfig = JSON.parse(planRow.entity_config);
            } catch (parseErr) {
              console.warn('[sso] Failed to parse entity_config JSON:', parseErr instanceof Error ? parseErr.message : String(parseErr));
              entityConfig = {};
            }
          } else {
            entityConfig = planRow.entity_config;
          }
          const firstEntityWithSeats = Object.values(entityConfig).find(
            (config) => config?.max_users,
          );
          if (firstEntityWithSeats?.max_users) {
            seatCount = Number(firstEntityWithSeats.max_users);
          }
        }
      } catch (planErr) {
        console.warn("[sso] Failed to resolve plan details:", planErr instanceof Error ? planErr.message : String(planErr));
      }
    }

    const subscription = await database.mutate("subscriptions", {
      user_id: data.user_id,
      plan_id: data.plan_id,
      plan_code: data.plan_code,
      plan_type: data.plan_type || data.plan_code,
      plan_amount: data.plan_amount || 0,
      billing_cycle: billingCycle,
      features: data.features || [],
      full_name: data.full_name || "",
      email: data.email,
      status: "active",
      auto_renew: billingCycle !== "lifetime",
      subscription_start_date: now.toISOString(),
      subscription_end_date: billingCycle === "lifetime" ? null : endDate.toISOString(),
      razorpay_order_id: data.razorpay_order_id || null,
      razorpay_payment_id: data.razorpay_payment_id || null,
      organization_id: organizationId,
      organization_type: organizationType,
      seat_count: seatCount,
      is_organization_subscription: isOrgSub,
      is_bulk_purchase: data.is_bulk_purchase || false,
      purchased_by: purchasedBy,
      product_id: productId,
    });

    publishSyncEvent(this.env.SYNC_QUEUE, this.ctx, 'subscription.created', {
      id: (subscription as { id: string }).id,
      user_id: data.user_id,
      organization_id: organizationId,
      organization_type: organizationType,
      plan_id: data.plan_id,
      plan_code: data.plan_code,
      plan_type: data.plan_type || data.plan_code,
      plan_amount: data.plan_amount || 0,
      billing_cycle: billingCycle,
      features: data.features || [],
      status: 'active',
      subscription_start_date: now.toISOString(),
      subscription_end_date: billingCycle === 'lifetime' ? null : endDate.toISOString(),
      is_organization_subscription: isOrgSub,
      seat_count: seatCount,
      assigned_seats: 0,
      product_id: productId,
      updated_at: now.toISOString(),
    });

    return subscription as Record<string, unknown>;
  }

  /**
   * Preview what a delete would affect (member/subscription counts) before
   * the admin picks soft or hard delete.
   */
  async inspectOrganizationForDeletion(organizationId: string): Promise<Record<string, unknown>> {
    return performInspectOrganizationForDeletion(this.env, organizationId);
  }

  /**
   * Admin soft-delete: marks deleted_at, deactivates memberships. Reversible,
   * non-destructive. See performSoftDeleteOrganization for the active-
   * subscription guard.
   */
  async softDeleteOrganization(params: {
    organization_id: string;
    admin_user_id: string;
    force?: boolean;
  }): Promise<Record<string, unknown>> {
    return performSoftDeleteOrganization(this.env, this.ctx, params);
  }

  /**
   * Admin hard-delete: irreversibly removes the organization, its
   * subscriptions/transactions, memberships, and any user who is only a
   * member of this org. See performHardDeleteOrganization for the full
   * cascade order and the active-subscription guard.
   */
  async hardDeleteOrganization(params: {
    organization_id: string;
    admin_user_id: string;
    force?: boolean;
  }) {
    return performHardDeleteOrganization(this.env, this.ctx, params);
  }

  /**
   * Admin-create a member user (e.g. a school admin adding a teacher).
   *
   * Creates an SSO user with a temporary password, joins them to the given org
   * with an ACTIVE membership, and assigns the supplied role. No subscription is
   * created — members get access through their organization's subscription/seats.
   *
   * Callable only via the SSO_SERVICE binding (the binding is the trust boundary).
   *
   * @returns { user_id, org_id, membership_id } from the signup_member RPC.
   * @throws if email/password/role/org_id are missing, the role is invalid, or
   *   the email already exists (duplicate).
   */
  async createMember(data: {
    email: string;
    password: string;
    role: string;
    org_id: string;
    user_metadata?: Record<string, unknown>;
  }): Promise<{ user_id: string; org_id: string; membership_id: string }> {
    return performCreateMember(this.env, data);
  }

  async getUserSubscription(userId: string): Promise<{
    subscription: Record<string, unknown> | null;
    plan: Record<string, unknown> | null;
  }> {
    if (!userId) throw new Error("User ID required");

    const database = db(this.env);
    const subscription = await database.queryOne<{ plan_id: string }>(
      `subscriptions?user_id=eq.${encodeURIComponent(userId)}&status=in.(active,pending)&order=created_at.desc`,
    );

    if (!subscription) {
      return { subscription: null, plan: null };
    }

    const plan = await database.queryOne(
      `plans?id=eq.${encodeURIComponent(subscription.plan_id)}`,
    );

    return { subscription: subscription as Record<string, unknown>, plan: plan as Record<string, unknown> };
  }

  async getOrgSubscription(orgId: string): Promise<{
    subscriptions: Record<string, unknown>[];
  }> {
    if (!orgId) throw new Error("Organization ID required");

    const database = db(this.env);
    const subscriptions = await database.query(
      `subscriptions?organization_id=eq.${encodeURIComponent(orgId)}&is_organization_subscription=eq.true&status=in.(active,pending)&order=created_at.desc`,
    );

    return { subscriptions: (subscriptions || []) as Record<string, unknown>[] };
  }

  async updateSubscriptionStatus(subscriptionId: string, data: {
    status: string;
    cancellation_reason?: string;
    cancellation_feedback?: string;
    cancelled_by?: string;
    paused_until?: string;
    receipt_url?: string;
  }): Promise<Record<string, unknown>> {
    if (!subscriptionId) throw new Error("Subscription ID required");
    if (!data.status) throw new Error("status is required");

    const database = db(this.env);
    const updateData: Record<string, unknown> = {
      status: data.status,
      updated_at: new Date().toISOString(),
    };

    if (data.cancellation_reason) updateData.cancellation_reason = data.cancellation_reason;
    if (data.cancellation_feedback) updateData.cancellation_feedback = data.cancellation_feedback;
    if (data.cancelled_by) updateData.cancelled_by = data.cancelled_by;
    if (data.paused_until) updateData.paused_until = data.paused_until;
    if (data.receipt_url) updateData.receipt_url = data.receipt_url;

    if (data.status === "paused") {
      updateData.paused_at = new Date().toISOString();
    }

    await database.update(
      "subscriptions",
      { id: `eq.${encodeURIComponent(subscriptionId)}` },
      updateData,
    );

    const updated = await database.queryOne(
      `subscriptions?id=eq.${encodeURIComponent(subscriptionId)}`,
    );

    return updated as Record<string, unknown>;
  }

  /**
   * Fetch subscription data for sales dashboard
   * @param searchParams Record of query parameters
   */
  async getSalesSubscriptions(searchParamsStr: string): Promise<any> {
    const { performGetSalesSubscriptions } = await import("./routes/sales-subscriptions");
    const result = await performGetSalesSubscriptions(this.env, new URLSearchParams(searchParamsStr));
    if ('error' in result && result.error) {
      throw new Error(result.error);
    }
    return result;
  }

  /**
   * Get filter metadata for sales dashboard (distinct values from DB)
   */
  async getSalesFilterMeta(): Promise<{
    planTypes: string[];
    statuses: string[];
    clientTypes: string[];
  }> {
    const database = db(this.env);
    const [planTypeRows, statusRows, roleRows] = await Promise.all([
      database.query<{ plan_type: string }>("subscriptions?select=plan_type"),
      database.query<{ status: string }>("subscriptions?select=status"),
      database.query<{ name: string }>("roles?select=name"),
    ]);
    return {
      planTypes: [...new Set(planTypeRows.map(r => r.plan_type))].sort(),
      statuses: [...new Set(statusRows.map(r => r.status))].sort(),
      clientTypes: roleRows.map(r => r.name).sort(),
    };
  }

  async cancelSubscription(subscriptionId: string, data?: {
    reason?: string;
    feedback?: string;
    cancelled_by?: string;
  }): Promise<Record<string, unknown>> {
    if (!subscriptionId) throw new Error("Subscription ID required");

    const database = db(this.env);
    await database.update(
      "subscriptions",
      { id: `eq.${encodeURIComponent(subscriptionId)}` },
      {
        status: "cancelled",
        cancellation_reason: data?.reason || null,
        cancellation_feedback: data?.feedback || null,
        cancelled_by: data?.cancelled_by || "user",
        updated_at: new Date().toISOString(),
      },
    );

    const updated = await database.queryOne(
      `subscriptions?id=eq.${encodeURIComponent(subscriptionId)}`,
    );

    return updated as Record<string, unknown>;
  }

  async updateSubscriptionField(
    subscriptionId: string,
    data: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    if (!subscriptionId) throw new Error("Subscription ID required");
    if (data.status !== undefined && !['active', 'pending', 'paused', 'cancelled', 'expired', 'grace_period'].includes(String(data.status))) {
      throw new Error('Invalid subscription status');
    }

    const allowed = new Set([
      "plan_id", "plan_code", "plan_type", "plan_amount", "billing_cycle",
      "features", "razorpay_order_id", "razorpay_payment_id",
      "subscription_start_date", "subscription_end_date", "auto_renew",
      "receipt_url", "seat_count", "metadata", "status",
    ]);

    const updateData: Record<string, unknown> = { updated_at: new Date().toISOString() };
    for (const [key, value] of Object.entries(data)) {
      if (allowed.has(key)) updateData[key] = value;
    }

    const database = db(this.env);
    await database.update("subscriptions", { id: `eq.${encodeURIComponent(subscriptionId)}` }, updateData);

    const updated = await database.queryOne<Record<string, unknown>>(`subscriptions?id=eq.${encodeURIComponent(subscriptionId)}`);
    if (updated) {
      publishSyncEvent(this.env.SYNC_QUEUE, this.ctx, 'subscription.updated', withSubscriptionLifecycleState(updated));
    }
    return updated as Record<string, unknown>;
  }

  // ── Transactions ──────────────────────────────────────────────

  async getSubscriptionPaymentFulfillment(data: import('./lib/subscription-payment').SubscriptionPaymentReference): Promise<import('./lib/subscription-payment').SubscriptionPaymentResult | null> {
    const { readSubscriptionPayment } = await import('./lib/subscription-payment');
    return readSubscriptionPayment(db(this.env), data);
  }

  async fulfillSubscriptionPayment(data: import('./lib/subscription-payment').SubscriptionPaymentInput): Promise<import('./lib/subscription-payment').SubscriptionPaymentResult> {
    const { fulfillSubscriptionPayment } = await import('./lib/subscription-payment');
    const result = await fulfillSubscriptionPayment(db(this.env), data);
    if (!result.already_fulfilled) publishSyncEvent(this.env.SYNC_QUEUE, this.ctx,
      result.is_upgrade ? 'subscription.updated' : 'subscription.created', withSubscriptionLifecycleState(result.subscription as Record<string, unknown>));
    return result;
  }

  async recordTransaction(data: {
    subscription_id?: string;
    user_id: string;
    razorpay_order_id?: string;
    razorpay_payment_id?: string;
    razorpay_signature?: string;
    amount: number;
    currency?: string;
    status: string;
    transaction_type?: string;
    payment_method?: string;
    failure_reason?: string;
    product_id?: string;
    organization_id?: string;
    organization_type?: string;
    seat_count?: number;
    is_bulk_purchase?: boolean;
    receipt?: string;
    receipt_url?: string;
    notes?: Record<string, unknown>;
    metadata?: Record<string, unknown>;
  }): Promise<Record<string, unknown>> {
    if (!data.user_id || data.amount === undefined || !data.status) {
      throw new Error("user_id, amount, and status are required");
    }

    const database = db(this.env);

    let productId = data.product_id;
    let organizationId = data.organization_id;
    let organizationType = data.organization_type;
    let isBulkPurchase = data.is_bulk_purchase;
    let seatCount = data.seat_count;

    if (!productId || !organizationId) {
      let subRow: {
        product_id: string | null;
        plan_id: string | null;
        organization_id?: string | null;
        organization_type?: string | null;
        is_bulk_purchase?: boolean | null;
        seat_count?: number | null;
      } | null = null;

      if (data.subscription_id) {
        subRow = await database.queryOne(
          `subscriptions?id=eq.${encodeURIComponent(data.subscription_id)}&select=product_id,plan_id,organization_id,organization_type,is_bulk_purchase,seat_count`,
        );
      }

      if (!productId) {
        productId = subRow?.product_id ?? undefined;
        if (!productId && subRow?.plan_id) {
          const plan = await database.queryOne<{ product_id: string | null }>(
            `plans?id=eq.${encodeURIComponent(subRow.plan_id)}&select=product_id`,
          );
          productId = plan?.product_id ?? undefined;
        }
      }

      // Fallback: when the caller omits organization_id but the transaction is
      // linked to a subscription, inherit organization attribution from that
      // subscription rather than leaving it permanently null. Only activates
      // when organization_id is absent — an explicit value always wins.
      if (!organizationId && subRow?.organization_id) {
        organizationId = subRow.organization_id;
        organizationType = organizationType ?? subRow.organization_type ?? undefined;
        isBulkPurchase = isBulkPurchase ?? subRow.is_bulk_purchase ?? undefined;
        seatCount = seatCount ?? subRow.seat_count ?? undefined;
      }
    }

    const transaction = await database.mutate("transactions", {
      subscription_id: data.subscription_id || null,
      user_id: data.user_id,
      razorpay_order_id: data.razorpay_order_id || null,
      razorpay_payment_id: data.razorpay_payment_id || null,
      razorpay_signature: data.razorpay_signature || null,
      amount: data.amount,
      currency: data.currency || "INR",
      status: data.status,
      transaction_type: data.transaction_type || "subscription",
      payment_method: data.payment_method || null,
      failure_reason: data.failure_reason || null,
      product_id: productId || null,
      organization_id: organizationId || null,
      organization_type: organizationType || null,
      seat_count: seatCount || 1,
      is_bulk_purchase: isBulkPurchase || false,
      receipt: data.receipt || null,
      receipt_url: data.receipt_url || null,
      notes: data.notes || {},
      metadata: data.metadata || {},
    });

    return transaction as Record<string, unknown>;
  }

  async updateTransaction(transactionId: string, data: {
    receipt_url?: string;
    status?: string;
    metadata?: Record<string, unknown>;
  }): Promise<Record<string, unknown>> {
    if (!transactionId) throw new Error("transactionId is required");

    const database = db(this.env);

    const fields: Record<string, unknown> = {};
    if (data.receipt_url !== undefined) fields.receipt_url = data.receipt_url;
    if (data.status !== undefined) fields.status = data.status;
    if (data.metadata !== undefined) fields.metadata = data.metadata;

    if (Object.keys(fields).length === 0) throw new Error("No fields to update");

    await database.update("transactions", { id: `eq.${encodeURIComponent(transactionId)}` }, fields);

    const updated = await database.queryOne<Record<string, unknown>>(
      `transactions?id=eq.${encodeURIComponent(transactionId)}`
    );

    if (!updated) {
      throw new Error(`Transaction not found: ${transactionId}`);
    }

    return updated;
  }

  async getUserTransactions(userId: string, subscriptionId?: string): Promise<Record<string, unknown>[]> {
    if (!userId) throw new Error("user_id is required");

    const database = db(this.env);
    let query = `transactions?user_id=eq.${encodeURIComponent(userId)}&order=created_at.desc`;
    if (subscriptionId) {
      query += `&subscription_id=eq.${encodeURIComponent(subscriptionId)}`;
    }

    const transactions = await database.query(query);
    return (transactions || []) as Record<string, unknown>[];
  }

  // ── Sync Operations ───────────────────────────────────────────

  async syncSubscription(userId: string): Promise<{
    subscription: Record<string, unknown> | null;
    plan: Record<string, unknown> | null;
  }> {
    if (!userId) throw new Error("user_id is required");

    const database = db(this.env);
    let subscription = await database.queryOne<{ plan_id: string }>(
      `subscriptions?user_id=eq.${encodeURIComponent(userId)}&status=in.(active,pending)&order=created_at.desc`,
    );

    // If no direct user subscription, check active organization subscriptions
    if (!subscription) {
      const membership = await database.queryOne<{ org_id: string }>(
        `memberships?user_id=eq.${encodeURIComponent(userId)}&status=eq.active&order=created_at.desc`,
      );
      if (membership?.org_id) {
        subscription = await database.queryOne<{ plan_id: string }>(
          `subscriptions?organization_id=eq.${encodeURIComponent(membership.org_id)}&status=in.(active,pending)&order=created_at.desc`,
        );
      }
    }

    if (!subscription) {
      return { subscription: null, plan: null };
    }

    const plan = await database.queryOne(
      `plans?id=eq.${encodeURIComponent(subscription.plan_id)}`,
    );

    return { subscription: subscription as Record<string, unknown>, plan: plan as Record<string, unknown> };
  }

  async syncPlans(): Promise<{ plans: Record<string, unknown>[] }> {
    return { plans: await readPlanSyncInventory(db(this.env)) };
  }

  /** Private binding inventory for administration; no publication or entitlement decision. */
  async getSubscriptionCatalogInventory() {
    return { schemaVersion: 1 as const, plans: await readCanonicalPlanInventory(db(this.env)) };
  }

  /** Private service transport; the dashboard must authorize the administrator before calling. */
  async getSubscriptionPlanAuthoringContext(planId: string) {
    return readPlanAuthoringContext(db(this.env), planId);
  }

  async getSubscriptionCreditAuthoringContext(planId: string) {
    return readCreditAuthoringContext(db(this.env), planId);
  }

  /** Private dashboard transport. A signed/live administrator is required independently of binding access. */
  async stageSubscriptionPlanRevisionBundle(accessToken: string, bundle: unknown, productId: string, featureDefinitions: unknown) {
    return stageOrdinaryPlanRevision(this.env, accessToken, bundle, productId, featureDefinitions);
  }

  async prepareSubscriptionPlanPublication(accessToken: string, planId: string, revisionId: string,
    productId: string, featureDefinitions: unknown) {
    return preparePlanPublication(this.env, accessToken, planId, revisionId, productId, featureDefinitions);
  }

  /** Private dashboard transport; each operation independently requires a signed live platform super_admin. */
  async installSubscriptionCatalog(accessToken: string, productId: string, request: unknown, featureDefinitions: unknown) {
    return installSubscriptionCatalog(this.env, accessToken, productId, request, featureDefinitions);
  }
  async makeSubscriptionCatalogAvailable(accessToken: string, productId: string, request: unknown, featureDefinitions: unknown) {
    const result = await makeSubscriptionCatalogAvailable(this.env, accessToken, productId, request, featureDefinitions);
    if (result.kind === 'available') for (const id of result.receipt.activatedPlanIds) {
      publishSyncEvent(this.env.SYNC_QUEUE, this.ctx, 'plan.updated', { id });
    }
    return result;
  }
  async retireLegacySubscriptionCatalog(accessToken: string, productId: string, request: unknown) {
    const result = await retireLegacySubscriptionCatalog(this.env, accessToken, productId, request);
    if (result.kind === 'retired') for (const id of result.receipt.retiredPlanIds) {
      publishSyncEvent(this.env.SYNC_QUEUE, this.ctx, 'plan.updated', { id });
    }
    return result;
  }
  async publishSubscriptionPlanRevision(accessToken: string, planId: string, revisionId: string,
    expectedPreviousRevisionId: string | null, productId: string, featureDefinitions: unknown) {
    const result = await publishPlanRevision(this.env, accessToken, planId, revisionId, expectedPreviousRevisionId, productId, featureDefinitions);
    if (result.kind === 'published') publishSyncEvent(this.env.SYNC_QUEUE, this.ctx, 'plan.updated', { id: result.receipt.planId });
    return result;
  }

  /**
   * List the canonical authorization roles (single source of truth).
   *
   * Mirrors {@link syncPlans}: read-only pull of `public.roles` used by the
   * skillpassport app DB to keep its read-only `roles` shadow in sync
   * (`functions/lib/sync-shadow.ts` → `syncRolesShadow`). Called by the
   * skillpassport scheduled reconcile and on-demand cache-miss refresh.
   *
   * The shadow is NOT an authorization source — Cloudflare Functions enforce
   * authz from the verified JWT; this list only mirrors role metadata for the
   * app-side type generator (task 18) and reference data (task 17).
   *
   * @returns `{ roles }` — each role's `id`, `name`, and `description`.
   */
  /** Delegable catalog entries the caller may grant (permission-based access, Phase C). Caller-verified. */
  async listPermissionCatalog(accessToken: string, targetMembershipId?: string) {
    return performListPermissionCatalog(this.env, accessToken, targetMembershipId);
  }

  /** A member's role defaults, grants (with stale flags), and effective set. Caller-verified. */
  async getMemberPermissions(accessToken: string, membershipId: string) {
    return performGetMemberPermissions(this.env, accessToken, membershipId);
  }

  /** Grant one delegable permission to a member. Caller-verified; see routes/permissions.ts rules. */
  async grantMemberPermission(accessToken: string, membershipId: string, permissionKey: string) {
    return performGrantMemberPermission(this.env, accessToken, membershipId, permissionKey);
  }

  /** Revoke a grant. Granter-only, or org owner. Caller-verified. */
  async revokeMemberPermission(accessToken: string, membershipId: string, permissionKey: string) {
    return performRevokeMemberPermission(this.env, accessToken, membershipId, permissionKey);
  }

  /** Org members with roles + effective permissions. Caller-verified. */
  async listOrgMembersWithPermissions(accessToken: string, orgId: string, cursor?: string) {
    return performListOrgMembersWithPermissions(this.env, accessToken, orgId, cursor);
  }

  async listRoles(): Promise<{
    roles: { id: string; name: string; description: string | null }[];
  }> {
    const database = db(this.env);
    const roles = await database.query<{ id: string; name: string; description: string | null }>(
      "roles?select=id,name,description&order=name.asc",
    );
    return { roles: (roles || []) as { id: string; name: string; description: string | null }[] };
  }

  async createHybridSubscription(data: {
    organization_id: string;
    plan_amount: number;
    seat_count: number;
    billing_cycle?: string;
    features?: unknown[];
    notes?: string;
    admin_user_id: string;
  }): Promise<Record<string, unknown>> {
    return performCreateHybridSubscription(this.env, this.ctx, data);
  }

  async updateHybridSubscription(data: {
    organization_id: string;
    plan_amount: number;
    seat_count: number;
    billing_cycle?: string;
    features?: unknown[];
    notes?: string;
    admin_user_id: string;
  }): Promise<Record<string, unknown>> {
    return performUpdateHybridSubscription(this.env, this.ctx, data);
  }

  async createHybridOrganization(data: {
    org_name: string;
    org_type: "school" | "college" | "university";
    owner_email: string;
    owner_password: string;
    owner_name?: string;
    owner_phone?: string;
    plan_amount: number;
    seat_count: number;
    billing_cycle?: string;
    features?: unknown[];
    notes?: string;
    admin_user_id: string;
  }): Promise<Record<string, unknown>> {
    return performCreateHybridOrganization(this.env, this.ctx, data);
  }

  async listOrganizationsWithSubscriptions(params: {
    search?: string;
    plan_code?: string;
    status?: string;
    page?: number;
    limit?: number;
  }): Promise<Record<string, unknown>> {
    return performListOrganizationsWithSubscriptions(this.env, params);
  }

  /**
   * List the canonical admin-dashboard feature key catalog (single source
   * of truth for the admin feature keys skillpassport previously mirrored
   * into its read-only `feature_keys_cache` shadow).
   *
   * Returns the full catalog across all products/roles; the caller
   * filters by product/role as needed, same as `syncPlans` does.
   *
   * @returns `{ featureKeys }` — each row's key, role, nav metadata, and order.
   */
  async listFeatureKeys() {
    const database = db(this.env);
    // Include inactive keys so consumers distinguish retirement from a missing catalog.
    const featureKeys = await database.query<{
      id: string; product_id: string; key: string; role: string;
      nav_group: string | null; nav_label: string; nav_path: string;
      display_order: number; is_active: boolean; products: { code: string };
    }>(
      "feature_keys?select=id,product_id,key,role,nav_group,nav_label,nav_path,display_order,is_active,products!inner(code)&order=role.asc,display_order.asc",
    );
    return { featureKeys: featureKeys.map(({ products, ...row }) => ({ ...row, product_code: products.code })) };
  }

  async syncReconcile(userIds: string[]): Promise<{ subscriptions: Record<string, unknown>[] }> {
    if (!userIds || !Array.isArray(userIds)) {
      throw new Error("user_ids array is required");
    }

    const database = db(this.env);
    const userIdList = userIds.map((id) => encodeURIComponent(id)).join(",");
    const subscriptions = await database.query(
      `subscriptions?user_id=in.(${userIdList})&status=in.(active,pending)&order=created_at.desc`,
    );

    return { subscriptions: (subscriptions || []) as Record<string, unknown>[] };
  }

  async executeSubscriptionLifecycle(accessToken: string, productId: string, operationId: string, request: unknown) {
    try {
      const receipt = await executeSubscriptionLifecycle(this.env, accessToken, productId, operationId, request);
      this.ctx.waitUntil(publishCommittedSubscription(db(this.env), this.env.SYNC_QUEUE, this.ctx, receipt.decision.next.id, 'subscription.updated')
        .catch(() => console.error('[SUBSCRIPTION_SYNC] Committed lifecycle projection unavailable')));
      return receipt;
    }
    catch (error) {
      if (error instanceof SubscriptionExecutionDenied) return { kind: 'forbidden' as const };
      if (error instanceof CommerceRejection) return { kind: 'rejected' as const, reason: error.code };
      throw error;
    }
  }

  async listSubscriptionExecutions(accessToken: string, productId: string, cursor: string | null) {
    try { return await listSubscriptionExecutions(this.env, accessToken, productId, cursor); }
    catch (error) { if (error instanceof SubscriptionExecutionDenied) return { kind: 'forbidden' as const }; throw error; }
  }

  /** Server-side pending-checkout recovery for the signed actor (replaces browser-storage journals). */
  async getPendingCommerceCheckout(accessToken: string, productId: string) {
    try { return await readPendingCommerceCheckout(this.env, accessToken, productId); }
    catch (error) { if (error instanceof SubscriptionExecutionDenied) return { kind: 'forbidden' as const }; throw error; }
  }

  /** Backend-only entitlement check for cron/batch callers without a user token. Binding-only (named entrypoint), fail-closed. */
  async getServiceFeatureEntitlement(userId: string, productId: string, featureKey: string, acceptedValues?: readonly string[] | null) {
    return hasServiceFeatureEntitlement(this.env, userId, productId, featureKey, acceptedValues);
  }

  /** Backend-only numeric-limit resolution for quota gates without a user token. Null = no granting subscription (fail-closed at callers). */
  async getServiceNumericLimit(userId: string, productId: string, featureKey: string) {
    return getServiceNumericLimit(this.env, userId, productId, featureKey);
  }

  /** Backend-only subscription→organization + seat capacity resolution for seat/license flows. */
  async getServiceSubscriptionOrg(subscriptionId: string) {
    return getServiceSubscriptionOrg(this.env, subscriptionId);
  }

  /** Backend-only full contracted-capacity snapshot for one subscription (SP seat enforcement source). */
  async getServiceSubscriptionCapacity(subscriptionId: string) {
    return getServiceSubscriptionCapacity(this.env, subscriptionId);
  }

  /** Backend-only newest active/pending subscription display row for a user. */
  async getServiceUserSubscription(userId: string, productId: string) {
    return getServiceUserSubscription(this.env, userId, productId);
  }

  /** Private dashboard transport: the same published terms customers see, across audiences, for a live super_admin. */
  async listPublishedCatalogForAdministration(accessToken: string, productId: string, features: unknown, cursor: string | null) {
    try { return await listPublishedCatalogForAdministration(this.env, accessToken, productId, features, cursor); }
    catch (error) {
      if (error instanceof AuthoringForbidden) return { kind: 'forbidden' as const };
      if (error instanceof CatalogValidationError) return { kind: 'invalid' as const };
      throw error;
    }
  }

  async listPublishedSubscriptionPlans(accessToken: string, productId: string, features: unknown, cursor: string | null,
    promoPlanId?: string, priceAdjustmentMinor?: number, extendedPresentation?: boolean) {
    try { return await listPublishedSubscriptionPlans(this.env, accessToken, productId, features, cursor, promoPlanId, priceAdjustmentMinor, extendedPresentation === true); }
    catch (error) { if (error instanceof SubscriptionExecutionDenied) return { kind: 'forbidden' as const }; throw error; }
  }

  async getCurrentSubscriptionExecution(accessToken: string, subscriptionId: string, productId: string) {
    try { return await currentSubscriptionExecution(this.env, accessToken, subscriptionId, productId); }
    catch (error) { if (error instanceof SubscriptionExecutionDenied) return { kind: 'forbidden' as const }; throw error; }
  }

  async getSubscriptionActionContext(accessToken: string, subscriptionId: string, productId: string) {
    try { return await subscriptionActionContext(this.env, accessToken, subscriptionId, productId); }
    catch (error) { if (error instanceof SubscriptionExecutionDenied) return { kind: 'forbidden' as const }; throw error; }
  }

  async getSubscriptionAudit(accessToken: string, subscriptionId: string, productId: string, cursor: string | null) {
    try { return await readSubscriptionAudit(this.env, accessToken, subscriptionId, productId, cursor); }
    catch (error) { if (error instanceof SubscriptionExecutionDenied) return { kind: 'forbidden' as const }; throw error; }
  }

  async prepareSubscriptionRetakeSettlement(accessToken: string, productId: string, request: unknown) {
    try { return await prepareSubscriptionRetakeSettlement(this.env, accessToken, productId, request); }
    catch (error) { if (error instanceof SubscriptionExecutionDenied) return { kind: 'forbidden' as const }; throw error; }
  }

  async executeSubscriptionCommerce(accessToken: string, productId: string, operationId: string, request: unknown) {
    try {
      const receipt = await executeSubscriptionCommerce(this.env, accessToken, productId, operationId, request);
      const command = parseCommerceRequest(request);
      if (['activate', 'settle', 'refund'].includes(command.kind)) {
        this.ctx.waitUntil(publishCommittedSubscription(db(this.env), this.env.SYNC_QUEUE, this.ctx, command.subscriptionId,
          command.kind === 'activate' ? 'subscription.created' : 'subscription.updated')
          .catch(() => console.error('[SUBSCRIPTION_SYNC] Committed commerce projection unavailable')));
      }
      return receipt;
    }
    catch (error) {
      if (error instanceof SubscriptionExecutionDenied) return { kind: 'forbidden' as const };
      // Deterministic rejections cross the RPC boundary as data; error classes do not survive it.
      if (error instanceof CommerceRejection) return { kind: 'rejected' as const, reason: error.code };
      // Unexpected failures surface to the caller as a 503 and in Workers logs only as a generic
      // "hung" exception, so record what failed. No token, actor or request body is logged.
      console.error('[SUBSCRIPTION_COMMERCE] unexpected failure', JSON.stringify(commerceFailureDetails(error, request)));
      throw error;
    }
  }

  /** Operator capture recovery (super_admin only, re-verified here): settle a
   * captured payment whose purchase never completed. */
  async recoverCapturedCommercePayment(accessToken: string, productId: string, input: unknown) {
    try {
      const operator = await authorizeSubscriptionAdministrator(this.env, accessToken);
      const result = await recoverCapturedCommercePayment(db(this.env), this.env.PAYMENT_WORKER, operator, productId, input);
      if (result.kind === 'settled') {
        this.ctx.waitUntil(publishCommittedSubscription(db(this.env), this.env.SYNC_QUEUE, this.ctx, result.subscriptionId,
          result.purpose === 'purchase' ? 'subscription.created' : 'subscription.updated')
          .catch(() => console.error('[SUBSCRIPTION_SYNC] Committed commerce projection unavailable')));
      }
      return result;
    }
    catch (error) {
      if (error instanceof AuthoringForbidden) return { kind: 'forbidden' as const };
      if (error instanceof CommerceRejection) return { kind: 'rejected' as const, reason: error.code };
      if (error instanceof CatalogValidationError) return { kind: 'invalid' as const };
      throw error;
    }
  }

  /** Operator refund-without-settlement for stranded captures (super_admin only). */
  async refundCapturedCommercePayment(accessToken: string, productId: string, input: unknown) {
    try {
      const operator = await authorizeSubscriptionAdministrator(this.env, accessToken);
      return await refundCapturedCommercePayment(db(this.env), this.env.PAYMENT_WORKER, operator, productId, input);
    }
    catch (error) {
      if (error instanceof AuthoringForbidden) return { kind: 'forbidden' as const };
      if (error instanceof CommerceRejection) return { kind: 'rejected' as const, reason: error.code };
      if (error instanceof CatalogValidationError) return { kind: 'invalid' as const };
      throw error;
    }
  }

  /** Private application transport; signed/live commercial administration is checked by the owner. */
  async registerSubscriptionCommerceEntryContract(accessToken: string, productId: string, contract: unknown) {
    return registerSubscriptionCommerceEntryContract(this.env, accessToken, productId, contract);
  }

  async prepareSubscriptionCreditExecution(accessToken: string, productId: string, request: unknown, features: unknown) {
    try { return await prepareSubscriptionCreditExecution(this.env, accessToken, productId, request, features); }
    catch (error) { if (error instanceof SubscriptionExecutionDenied) return { kind: 'forbidden' as const }; throw error; }
  }

  /**
   * Replay guard helper: return the subscription (if any) already recorded for
   * a Razorpay payment id. Used by org subscription verification so a replayed
   * verify call converges on the existing fulfilment instead of creating a
   * second org subscription + second plan allocation.
   */
  async getSubscriptionByPayment(paymentId: string): Promise<Record<string, unknown> | null> {
    if (!paymentId) throw new Error("paymentId is required");
    const database = db(this.env);
    const rows = await database.query<Record<string, unknown>>(
      `subscriptions?razorpay_payment_id=eq.${encodeURIComponent(paymentId)}&select=*&order=created_at.desc&limit=1`,
    );
    return (rows && rows[0]) || null;
  }

  // ── Career AI credits (30-credit allowance) ─────────────────────────────
  //
  // Canonical wallet for the Career AI credit system. Called by ai-worker
  // over the SSO_SERVICE binding *after* it verifies the Pages execution
  // assertion — user identity arrives via verified claims, never from the
  // browser. Amounts cross the boundary as decimal strings (numeric(24,12)
  // never crosses JSON numbers). Denials are data ({ok:false,error}), not
  // throws, so the worker can map them to protocol codes; transport failures
  // throw. Full atomicity lives in the SQL functions (see
  // supabase/migrations/20261008000001_ai_credit_functions.sql).

  async getCareerCredits(userId: string): Promise<CareerCreditBalance> {
    if (!userId) throw new Error("userId is required");
    return db(this.env).rpc<CareerCreditBalance>("get_career_credits", { p_user_id: userId });
  }

  // Generic AI wallet service-binding methods; no HTTP exposure. Product and
  // feature authority must be verified by the calling platform/AI gateway.
  async getAiCredits(userId: string, productId: string) {
    return aiCreditWallet(this.env).get(userId, productId);
  }

  async getAiCreditBalance(userId: string, productId: string) {
    return aiCreditWallet(this.env).balance(userId, productId);
  }

  async reserveAiCredits(input: ReserveAiCreditsInput) {
    return aiCreditWallet(this.env).reserve(input);
  }
  async beginAiCreditExecution(input: BeginAiCreditExecutionInput) {
    return aiCreditWallet(this.env).begin(input);
  }

  async getAiCreditOperation(userId: string, productId: string, operationId: string) {
    return aiCreditWallet(this.env).operation(userId, productId, operationId);
  }

  async recordAiCreditInvocation(input: RecordAiCreditInvocationInput) {
    return aiCreditWallet(this.env).record(input);
  }

  async finalizeAiCredits(input: { operationRecordId: string; noDispatch?: boolean }) {
    return aiCreditWallet(this.env).finalize(input.operationRecordId, input.noDispatch);
  }

  async registerCareerInvocation(input: {
    operationRecordId: string; invocationId: string; model: string;
  }): Promise<RegisterCareerInvocationResult> {
    if (!input?.operationRecordId || !input.invocationId || !input.model) {
      throw new Error("operationRecordId, invocationId and model are required");
    }
    return db(this.env).rpc<RegisterCareerInvocationResult>("register_career_invocation", {
      p_operation_record_id: input.operationRecordId,
      p_invocation_id: input.invocationId,
      p_model: input.model,
    });
  }

  async settleCareerInvocation(input: {
    invocationId: string; logId: string | null; costUsd: string | null;
    inputTokens: number | null; outputTokens: number | null;
    invocationStatus: string; durationMs: number | null; costState?: string;
  }): Promise<SettleCareerInvocationResult> {
    if (!input?.invocationId || !input.invocationStatus) {
      throw new Error("invocationId and invocationStatus are required");
    }
    return db(this.env).rpc<SettleCareerInvocationResult>("settle_career_invocation", {
      p_invocation_id: input.invocationId,
      p_log_id: input.logId,
      p_cost_usd: input.costUsd,
      p_input_tokens: input.inputTokens,
      p_output_tokens: input.outputTokens,
      p_invocation_status: input.invocationStatus,
      p_duration_ms: input.durationMs,
      p_cost_state: input.costState ?? "resolved",
    });
  }

  async finishCareerOperation(input: {
    operationRecordId: string; state: string;
  }): Promise<FinishCareerOperationResult> {
    if (!input?.operationRecordId || !input.state) {
      throw new Error("operationRecordId and state are required");
    }
    return db(this.env).rpc<FinishCareerOperationResult>("finish_career_operation", {
      p_operation_record_id: input.operationRecordId,
      p_state: input.state,
    });
  }

  async cancelCareerExecution(input: {userId: string; executionId: string}): Promise<FinishCareerOperationResult> {
    if (!input.userId || !input.executionId) throw new Error("userId and executionId are required");
    return db(this.env).rpc<FinishCareerOperationResult>("cancel_career_execution", {
      p_user_id: input.userId, p_execution_id: input.executionId,
    });
  }

  /**
   * Explicit operator waiver for unrecoverable Gateway cost. Ops-only:
   * reachable solely via the SSO_SERVICE binding (no HTTP route, no browser
   * surface). Requires operator identity + reason; audited in user_ai_usage
   * (resolved_by/resolution_reason) and the ledger.
   */
  async waiveCareerInvocation(input: {
    invocationId: string; operator: string; reason: string;
  }): Promise<{ ok: boolean; cost_state?: string; error?: string }> {
    if (!input?.invocationId || !input.operator || !input.reason) {
      throw new Error("invocationId, operator and reason are required");
    }
    return db(this.env).rpc("waive_career_invocation", {
      p_invocation_id: input.invocationId,
      p_operator: input.operator,
      p_reason: input.reason,
    });
  }

  // ── Addon / Bundle Purchase Recording ─────────────────────────

  async recordAddonPurchase(data: {
    user_id: string;
    feature_key?: string;
    price_at_purchase?: number;
    addon_id?: string;
    billing_period: string;
    amount_minor?: number;
    currency?: string;
    razorpay_order_id: string;
    razorpay_payment_id: string;
    razorpay_signature?: string;
    payment_method?: string;
    organization_id?: string | null;
    opportunity_id?: number | null;
    prepared_purchase_id?: string;
  }): Promise<Record<string, unknown>> {
    let addonId = data.addon_id,
      amount = data.amount_minor,
      currency = data.currency;
    // Preserve the existing internal RPC contract during a staged rollout.
    // Legacy callers supply the provider-verified major amount; catalog units
    // determine conversion. New callers send the captured minor amount directly.
    if (!addonId && data.feature_key) {
      const addon = await this.getAddonByFeatureKey(data.feature_key);
      if (!addon) throw new Error('Captured purchase catalog entry is unavailable');
      const option = addon.billing_options?.find(
        (entry: { billing_period: string }) =>
          entry.billing_period === data.billing_period,
      );
      if (!option || data.price_at_purchase === undefined)
        throw new Error('Captured purchase terms are required');
      addonId = addon.id;
      amount = Math.round(data.price_at_purchase * 10 ** option.minor_unit);
      currency = option.currency;
    }
    if (!addonId || !Number.isSafeInteger(amount) || !currency)
      throw new Error('Captured purchase terms are required');
    return db(this.env).rpc('record_addon_capture', {
      p_user_id: data.user_id,
      p_addon_id: addonId,
      p_billing_period: data.billing_period,
      p_order_id: data.razorpay_order_id,
      p_payment_id: data.razorpay_payment_id,
      p_amount_minor: amount,
      p_currency: currency,
      p_signature: data.razorpay_signature || null,
      p_method: data.payment_method || null,
      p_organization_id: data.organization_id || null,
      p_opportunity_id: data.opportunity_id ?? null,
      p_prepared_purchase_id: data.prepared_purchase_id || null,
    });
  }

  async activateAddonPurchase(id: string): Promise<void> {
    const database = db(this.env);
    const purchase = await database.queryOne<{
      status: string;
      razorpay_payment_id: string;
    }>(`addon_purchases?id=eq.${encodeURIComponent(id)}`);
    if (!purchase?.razorpay_payment_id)
      throw new Error('Captured purchase not found');
    if (purchase.status === 'pending')
      await database.update(
        'addon_purchases',
        { id: `eq.${id}`, status: 'eq.pending' },
        { status: 'active', updated_at: new Date().toISOString() },
      );
  }

  async getAddonCheckout(id: string): Promise<Record<string, unknown> | null> {
    return db(this.env).rpc('recorded_addon_contract', { p_purchase_id: id });
  }

  async prepareAddonCheckout(data: {
    user_id: string;
    addon_id: string;
    billing_period: string;
    organization_id: string | null;
    opportunity_id: number | null;
  }): Promise<Record<string, unknown>> {
    return db(this.env).rpc('prepare_addon_checkout', {
      p_user_id: data.user_id,
      p_addon_id: data.addon_id,
      p_billing_period: data.billing_period,
      p_organization_id: data.organization_id,
      p_opportunity_id: data.opportunity_id,
    });
  }

  async bindAddonOrder(id: string, orderId: string): Promise<void> {
    const database = db(this.env);
    const existing = await database.queryOne<{
      razorpay_order_id: string | null;
      status: string;
    }>(`addon_purchases?id=eq.${encodeURIComponent(id)}`);
    if (
      !existing ||
      (existing.razorpay_order_id && existing.razorpay_order_id !== orderId)
    )
      throw new Error('Checkout order conflict');
    if (!existing.razorpay_order_id)
      await database.update(
        'addon_purchases',
        { id: `eq.${id}`, razorpay_order_id: 'is.null' },
        { razorpay_order_id: orderId, updated_at: new Date().toISOString() },
      );
  }

  async discardUnopenedAddonCheckout(id: string): Promise<void> {
    await db(this.env).update(
      'addon_purchases',
      {
        id: `eq.${id}`,
        razorpay_order_id: 'is.null',
        razorpay_payment_id: 'is.null',
        status: 'eq.pending',
      },
      { status: 'failed', updated_at: new Date().toISOString() },
    );
  }

  async getRecordedAddonPurchase(
    paymentId: string,
  ): Promise<Record<string, unknown> | null> {
    return db(this.env).rpc('recorded_addon_contract', {
      p_payment_id: paymentId,
    });
  }

  async getActiveAddonPurchase(
    userId: string,
    featureKey: string,
  ): Promise<Record<string, unknown> | null> {
    return db(this.env).queryOne(
      `addon_purchases?user_id=eq.${encodeURIComponent(userId)}&feature_key=eq.${encodeURIComponent(featureKey)}&status=in.(active,grace_period,cancelled)&end_date=gt.${encodeURIComponent(new Date().toISOString())}&limit=1`,
    );
  }

  async getPendingAddonPurchase(
    userId: string,
    featureKey: string,
  ): Promise<Record<string, unknown> | null> {
    return db(this.env).queryOne(
      `addon_purchases?user_id=eq.${encodeURIComponent(userId)}&feature_key=eq.${encodeURIComponent(featureKey)}&status=eq.pending&order=created_at.asc&limit=1`,
    );
  }

  async recordBundlePurchase(data: {
    user_id: string;
    bundle_id: string;
    billing_period: string;
    price_at_purchase: number;
    discount_applied?: number;
    razorpay_order_id?: string;
    razorpay_payment_id?: string;
    razorpay_signature?: string;
    start_date?: string;
    end_date?: string;
  }): Promise<Record<string, unknown>> {
    if (!data.user_id || !data.bundle_id || !data.billing_period || data.price_at_purchase === undefined) {
      throw new Error("user_id, bundle_id, billing_period, and price_at_purchase are required");
    }

    const database = db(this.env);
    const bundle = await database.queryOne<{ product_id?: string | null; discount_percentage?: number }>(
      `bundles?id=eq.${encodeURIComponent(data.bundle_id)}`,
    );

    if (!bundle) {
      throw new Error("Bundle not found");
    }

    const now = new Date();
    const endDate = data.billing_period === "annual"
      ? addMonths(now, 12)
      : addMonths(now, 1);

    const purchase = await database.mutate("bundle_purchases", {
      user_id: data.user_id,
      product_id: bundle.product_id || null,
      bundle_id: data.bundle_id,
      billing_period: data.billing_period,
      price_at_purchase: data.price_at_purchase,
      discount_applied: data.discount_applied || bundle.discount_percentage || 0,
      razorpay_order_id: data.razorpay_order_id || null,
      razorpay_payment_id: data.razorpay_payment_id || null,
      razorpay_signature: data.razorpay_signature || null,
      status: "active",
      start_date: data.start_date || now.toISOString(),
      end_date: data.end_date || endDate.toISOString(),
    });

    return purchase as Record<string, unknown>;
  }

  // ── Membership Sync ─────────────────────────────────────────

  async getUserMemberships(userId: string): Promise<{
    memberships: { id: string; org_id: string; role: string; roles: string[]; status: string }[];
  }> {
    if (!userId) throw new Error("userId is required");
    const database = db(this.env);

    const rows = await database.query<{
      id: string;
      org_id: string;
      status: string;
      membership_roles?: { roles?: { name: string } }[];
    }>(`memberships?user_id=eq.${encodeURIComponent(userId)}&select=id,org_id,status,membership_roles(roles(name))`);

    return {
      memberships: (rows || []).map((r) => {
        const mrole = r.membership_roles?.[0]?.roles;
        return {
          id: r.id,
          org_id: r.org_id,
          status: r.status,
          role: mrole?.name || "member",
          roles: [...new Set((r.membership_roles ?? []).flatMap(
            (entry) => entry.roles?.name ? [entry.roles.name] : [],
          ))],
        };
      }),
    };
  }

  // ── User Lookup ──────────────────────────────────────────────

  /**
   * Look up a user by their email address.
   * Queries the SSO database's `users` table.
   * Returns user info or null if not found.
   */
  async getUserByEmail(email: string): Promise<{ id: string; email: string; is_email_verified: boolean } | null> {
    if (!email) throw new Error("email is required");
    const database = db(this.env);
    const normalized = email.toLowerCase().trim();

    const users = await database.query<{ id: string; email: string; is_email_verified: boolean }>(
      `users?email=eq.${encodeURIComponent(normalized)}&select=id,email,is_email_verified`,
    );

    return users?.[0] ?? null;
  }

  /**
   * Look up a user by ID with metadata.
   * Returns full user row for app DB self-heal (role/org from user_metadata).
   */
  async getUserById(userId: string): Promise<{ id: string; email: string; is_email_verified: boolean; is_blocked: boolean; user_metadata: Record<string, unknown> | null; created_at: string; last_login_at: string | null } | null> {
    if (!userId) throw new Error("userId is required");
    const database = db(this.env);
    const user = await database.queryOne<{ id: string; email: string; is_email_verified: boolean; is_blocked: boolean; user_metadata: Record<string, unknown> | null; created_at: string; last_login_at: string | null }>(
      `users?id=eq.${encodeURIComponent(userId)}&select=id,email,is_email_verified,is_blocked,user_metadata,created_at,last_login_at`,
    );
    return (user as any) || null;
  }

  async getOrganizationById(orgId: string): Promise<{ id: string; name: string; slug: string | null; metadata: Record<string, unknown> | null; created_at: string } | null> {
    if (!orgId) throw new Error("orgId is required");
    const database = db(this.env);
    const org = await database.queryOne<{ id: string; name: string; slug: string | null; metadata: Record<string, unknown> | null; created_at: string }>(
      `organizations?id=eq.${encodeURIComponent(orgId)}&select=id,name,slug,metadata,created_at`,
    );
    return (org as any) || null;
  }

  // ── Membership RPC Methods ────────────────────────────────────

  async createMembership(data: {
    user_id: string;
    org_id: string;
    status: string;
  }): Promise<{ id: string; status: string }> {
    return performCreateMembership(this.env, data);
  }

  async updateMembershipStatus(data: {
    membership_id: string;
    status: string;
  }): Promise<{ success: boolean }> {
    return performUpdateMembershipStatus(this.env, data);
  }

  async assignMembershipRole(data: {
    membership_id: string;
    role_id: string;
  }): Promise<{ success: boolean }> {
    return performAssignMembershipRole(this.env, data);
  }

  async removeMembershipRole(data: {
    membership_id: string;
    role_id: string;
  }): Promise<{ success: boolean }> {
    return performRemoveMembershipRole(this.env, data);
  }

  // ── Organization RPC Methods ──────────────────────────────────

  async createOrganization(data: {
    name: string;
    slug: string;
    created_by: string;
    metadata?: Record<string, unknown>;
  }): Promise<{ success: boolean; org_id?: string; error?: string }> {
    return performCreateOrganization(this.env, data);
  }

  async updateOrganization(data: {
    id: string;
    name: string;
  }): Promise<{ success: boolean }> {
    return performUpdateOrganization(this.env, data);
  }

  async updateOrganizationDetails(data: {
    id: string;
    metadata: Record<string, unknown>;
  }): Promise<{ success: boolean; error?: string }> {
    return performUpdateOrganizationDetails(this.env, data);
  }

  // ── Learner Admission RPC Methods ─────────────────────────────

  async createLearnerUser(data: {
    email: string;
    name: string;
    organization_id: string;
    contact_number?: string;
    enrollment_number?: string;
    program_id?: string;
    metadata?: Record<string, unknown>;
  }): Promise<{ success: boolean; user_id?: string; temp_password?: string; error?: string; errorCode?: string; sync_warning?: string }> {
    return performCreateLearnerUser(this.env, data);
  }

  async createCandidateUser(data: {
    email: string;
    name: string;
  }): Promise<{ success: boolean; user_id?: string; temp_password?: string; error?: string; errorCode?: string; sync_warning?: string }> {
    return performCreateCandidateUser(this.env, data);
  }

  async queueBulkLearnerUpload(data: {
    csv_data: string;
    organization_id: string;
    admin_id: string;
  }): Promise<{ success: boolean; batch_id?: string; error?: string; errorCode?: string }> {
    return performQueueBulkLearnerUpload(this.env, data);
  }

  async getLearnerSeatAvailability(organizationId: string): Promise<SeatAvailability> {
    if (!organizationId) {
      throw new Error("organizationId is required");
    }
    return checkLearnerSeatAvailability(db(this.env), organizationId, 0);
  }

  async queueBulkFacultyUpload(data: {
    csv_data: string;
    organization_id: string;
    admin_id: string;
  }): Promise<{ success: boolean; batch_id?: string; error?: string }> {
    return performQueueBulkFacultyUpload(this.env, data);
  }

  async queueBulkTeacherUpload(data: {
    csv_data: string;
    organization_id: string;
    admin_id: string;
  }): Promise<{ success: boolean; batch_id?: string; error?: string }> {
    return performQueueBulkTeacherUpload(this.env, data);
  }

  async getBulkUploadStatus(batchId: string): Promise<BatchMetadata | null> {
    if (!batchId) {
      throw new Error('batchId is required');
    }
    try {
      const result = await getBatch(this.env, batchId);
      return result;
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error(`[SSO] getBulkUploadStatus error for ${batchId}:`, msg);
      return null;
    }
  }

  // ── Auth RPC Methods ──────────────────────────────────────────

  async getJWKS(): Promise<{ keys: Record<string, unknown>[] }> {
    const keys = [await getPublicJWK(this.env)];
    if (this.env.JWT_PUBLIC_KEY_PREVIOUS && this.env.JWT_KID_PREVIOUS) {
      try {
        const prevJwk = await exportPemAsJwk(this.env.JWT_PUBLIC_KEY_PREVIOUS, this.env.JWT_KID_PREVIOUS);
        keys.push(prevJwk);
      } catch (err) {
        console.warn("[SSO] Failed to export previous JWKS key:", err);
      }
    }
    return { keys };
  }

  /** Private clean-contract JWKS publication with finite authoritative metadata. */
  async getJwks(input: Correlated): Promise<SsoJwksRpcOutcome> {
    return createSsoAuthority(this.env, this.ctx).getJwks(input);
  }

  /** Validate credentials and issue a new authoritative session. */
  async login(input: LoginRpcInput): Promise<SessionIssueRpcOutcome> {
    return createSsoAuthority(this.env, this.ctx).login(input);
  }

  /**
   * Authenticate a Google OAuth identity via true RPC.
   *
   * Called by trusted gateways AFTER the OAuth authorization code has been
   * exchanged server-side and the profile fetched from Google's userinfo
   * endpoint. Links or provisions the user, then issues a session exactly
   * like `login`.
   */
  async oauthAuthenticate(input: OAuthAuthenticateRpcInput): Promise<OAuthAuthenticateRpcOutcome> {
    return createSsoAuthority(this.env, this.ctx).oauthAuthenticate(input);
  }

  /** Create an identity and issue its initial authoritative session. */
  async signup(input: SignupRpcInput): Promise<SessionIssueRpcOutcome> {
    return createSsoAuthority(this.env, this.ctx).signup(input);
  }

  /** Create a member identity and issue its initial authoritative session. */
  async signupMember(input: SignupMemberRpcInput): Promise<SessionIssueRpcOutcome> {
    return createSsoAuthority(this.env, this.ctx).signupMember(input);
  }

  /** Atomically rotate the current refresh session and classify overlap or replay. */
  async refreshCurrentSession(input: import("./rpc/contracts").RefreshCurrentRpcInput): Promise<SessionRotateRpcOutcome> {
    return createSsoAuthority(this.env, this.ctx).refreshCurrentSession(input);
  }

  /** Revoke only the session row represented by the supplied opaque credential. */
  async logoutCurrentSession(input: CurrentLogoutRpcInput): Promise<CurrentLogoutRpcOutcome> {
    return createSsoAuthority(this.env, this.ctx).logoutCurrentSession(input);
  }

  /** Derive identity from the active session and revoke all of its active sessions. */
  async logoutAllSessions(input: AllLogoutRpcInput): Promise<AllLogoutRpcOutcome> {
    return createSsoAuthority(this.env, this.ctx).logoutAllSessions(input);
  }

  /** Replace the current session after an authoritative organization change. */
  async changeOrganization(input: Parameters<SsoServiceBinding["changeOrganization"]>[0]): Promise<Awaited<ReturnType<SsoServiceBinding["changeOrganization"]>>> {
    return createSsoAuthority(this.env, this.ctx).changeOrganization(input);
  }

  async listOrganizations(input: Parameters<SsoServiceBinding["listOrganizations"]>[0]): Promise<Awaited<ReturnType<SsoServiceBinding["listOrganizations"]>>> {
    return createSsoAuthority(this.env, this.ctx).listOrganizations(input);
  }

  async createInvite(input: Parameters<SsoServiceBinding["createInvite"]>[0]): Promise<Awaited<ReturnType<SsoServiceBinding["createInvite"]>>> {
    return createSsoAuthority(this.env, this.ctx).createInvite(input);
  }

  async acceptInvite(input: Parameters<SsoServiceBinding["acceptInvite"]>[0]): Promise<Awaited<ReturnType<SsoServiceBinding["acceptInvite"]>>> {
    return createSsoAuthority(this.env, this.ctx).acceptInvite(input);
  }

  async cancelInvite(input: Parameters<SsoServiceBinding["cancelInvite"]>[0]): Promise<Awaited<ReturnType<SsoServiceBinding["cancelInvite"]>>> {
    return createSsoAuthority(this.env, this.ctx).cancelInvite(input);
  }

  async resendInvite(input: Parameters<SsoServiceBinding["resendInvite"]>[0]): Promise<Awaited<ReturnType<SsoServiceBinding["resendInvite"]>>> {
    return createSsoAuthority(this.env, this.ctx).resendInvite(input);
  }

  async listInvites(input: Parameters<SsoServiceBinding["listInvites"]>[0]): Promise<Awaited<ReturnType<SsoServiceBinding["listInvites"]>>> {
    return createSsoAuthority(this.env, this.ctx).listInvites(input);
  }

  async requestVerification(input: Parameters<SsoServiceBinding["requestVerification"]>[0]): Promise<Awaited<ReturnType<SsoServiceBinding["requestVerification"]>>> {
    return createSsoAuthority(this.env, this.ctx).requestVerification(input);
  }

  async verifyEmail(input: Parameters<SsoServiceBinding["verifyEmail"]>[0]): Promise<Awaited<ReturnType<SsoServiceBinding["verifyEmail"]>>> {
    return createSsoAuthority(this.env, this.ctx).verifyEmail(input);
  }

  async forgotPassword(input: Parameters<SsoServiceBinding["forgotPassword"]>[0]): Promise<Awaited<ReturnType<SsoServiceBinding["forgotPassword"]>>> {
    return createSsoAuthority(this.env, this.ctx).forgotPassword(input);
  }

  async resetPassword(input: Parameters<SsoServiceBinding["resetPassword"]>[0]): Promise<Awaited<ReturnType<SsoServiceBinding["resetPassword"]>>> {
    return createSsoAuthority(this.env, this.ctx).resetPassword(input);
  }

  async revokeAllSessionsForUser(input: Parameters<SsoServiceBinding["revokeAllSessionsForUser"]>[0]): Promise<Awaited<ReturnType<SsoServiceBinding["revokeAllSessionsForUser"]>>> {
    return createSsoAuthority(this.env, this.ctx).revokeAllSessionsForUser(input);
  }


  async getIdentity(input: Parameters<SsoServiceBinding["getIdentity"]>[0]): Promise<Awaited<ReturnType<SsoServiceBinding["getIdentity"]>>> {
    return createSsoAuthority(this.env, this.ctx).getIdentity(input);
  }



  /**
   * Delete account RPC
   * Called by skillpassport via RPC
   */
  async deleteAccount(params: {
    user_id: string;
    org_id?: string;
    ip?: string;
    ua?: string;
  }): Promise<{ success: true; deleted?: boolean }> {
    const { performDeleteAccount } = await import('./routes/delete-account');
    const result = await performDeleteAccount(
      this.env,
      this.ctx,
      {
        user_id: params.user_id,
        org_id: params.org_id,
      },
      params.ip || null,
      params.ua || null
    );

    if (result.error) {
      throw new Error(result.error);
    }

    return { success: true, deleted: result.deleted };
  }

  /**
   * Change password RPC
   * Called by skillpassport and lte via RPC
   */
  async changePassword(params: {
    access_token: string;
    current_refresh_token?: string;
    current_password: string;
    new_password: string;
    org_id?: string;
    ip?: string;
    ua?: string;
  }): Promise<{ success: true; message?: string }> {
    if (!params.access_token) {
      throw new Error("access_token is required");
    }

    let payload: AccessTokenPayload;
    try {
      payload = await verifyAccessToken(params.access_token, this.env);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error("[SSO] Access token verification failed:", msg);
      throw new Error("Invalid or expired access token");
    }

    const { performChangePassword } = await import('./routes/change-password');
    const result = await performChangePassword(
      this.env,
      this.ctx,
      {
        user_id: payload.sub,
        current_refresh_token: params.current_refresh_token,
        current_password: params.current_password,
        new_password: params.new_password,
        org_id: params.org_id,
      },
      params.ip || null,
      params.ua || null
    );

    if (result.error) {
      throw new Error(result.error);
    }

    return { success: true, message: result.message };
  }

  /**
   * Admin reset password RPC
   * Called by skillpassport via RPC
   */
  async adminResetPassword(params: {
    admin_user_id: string;
    admin_org_id?: string;
    target_user_id: string;
    new_password: string;
    ip?: string;
    ua?: string;
  }): Promise<{ success: true; message?: string }> {
    const { performAdminResetPassword } = await import('./routes/change-password');
    const result = await performAdminResetPassword(
      this.env,
      this.ctx,
      {
        admin_user_id: params.admin_user_id,
        admin_org_id: params.admin_org_id,
        target_user_id: params.target_user_id,
        new_password: params.new_password,
      },
      params.ip || null,
      params.ua || null
    );

    if (result.error) {
      throw new Error(result.error);
    }

    return { success: true, message: result.message };
  }



  /**
   * RPC entry point for refresh-token rotation, callable via service binding.
   *
   * Thin adapter over the shared rotation module
   * (`lib/session-rotation.ts::rotateRefreshToken`). Accepts the presented
   * refresh token plus optional IP/UA context, delegates rotation logic to the
   * shared module, then translates the `RotationOutcome` into the RPC return
   * shape `{ access_token, refresh_token }` or throws errors.
   *
   * The behavioral contract (what succeeds, what fails) is now identical to the
   * `POST /auth/refresh` HTTP route because both call the same shared module
   * (Requirement 4.2, Property 7).
   *
   * @param refreshToken The opaque refresh token presented by the caller.
   * @param ip Optional client IP address forwarded from auth-core.
   * @param ua Optional User-Agent forwarded from auth-core.
   * @returns `{ access_token, refresh_token }` on successful rotation or
   *   benign overlap.
   * @throws Error on invalid, revoked (theft), lifetime-exceeded, or
   *   session-expired outcomes, preserving the existing failure contract so
   *   auth-core's consumers continue to work.
   */
  async refreshSession(refreshToken: string, ip?: string, ua?: string): Promise<{ access_token: string, refresh_token: string }> {
    if (!refreshToken) throw new Error("No refresh token provided");

    // Build rotation context from ip/ua arguments (Requirement 4.3, task 4.3).
    const rotationCtx = { ip: ip ?? null, ua: ua ?? null };

    // Delegate to the shared rotation module (Requirement 4.1).
    const outcome = await rotateRefreshToken(this.env, this.ctx, refreshToken, rotationCtx);

    // Translate RotationOutcome into RPC return shape or throw (Requirement 4.3).
    switch (outcome.kind) {
      case "rotated":
      case "overlap":
        // Success outcomes: return the pair. Both "rotated" and "overlap" produce
        // a valid access+refresh token pair; the RPC caller does not distinguish.
        return {
          access_token: outcome.accessToken,
          refresh_token: outcome.refreshToken,
        };

      case "theft":
        // Family-scoped revocation already performed by rotateRefreshToken.
        // Throw the same error message as the old inline logic so auth-core
        // consumers see consistent behavior.
        throw new Error("Refresh token reuse detected. All sessions revoked.");

      case "blocked":
        // Account blocked.
        throw new Error("Account is blocked");

      case "expired_lifetime":
        // Absolute session lifetime exceeded (Requirement 5.2).
        throw new Error("Session expired");

      case "session_expired":
        // Per-token TTL expiry.
        throw new Error("Session expired");

      case "invalid":
        // Missing session row, unresolvable token, or user deleted mid-rotation.
        throw new Error("Invalid refresh token");

      default: {
        // Compile-time guard: if RotationOutcome ever gains a new "kind", this
        // line fails to typecheck until it's handled explicitly above.
        const _exhaustive: never = outcome;
        throw new Error("Invalid refresh token");
      }
    }
  }

  async validateSession(refreshToken: string): Promise<{ valid: boolean; roles: string[] }> {
    if (!refreshToken) return { valid: false, roles: [] };

    const database = db(this.env);
    const tokenHash = await hashToken(refreshToken);

    const session = await database.queryOne<{ user_id: string; org_id: string | null; expires_at: string }>(
      `sessions?refresh_token_hash=eq.${encodeURIComponent(tokenHash)}&revoked=eq.false&select=user_id,org_id,expires_at`
    );

    if (!session) {
      return { valid: false, roles: [] };
    }

    if (new Date(session.expires_at) < new Date()) {
      return { valid: false, roles: [] };
    }

    const user = await database.queryOne<{ is_blocked: boolean; user_metadata?: Record<string, unknown> }>(
      `users?id=eq.${encodeURIComponent(session.user_id)}&select=is_blocked,user_metadata`
    );

    if (!user || user.is_blocked) {
      return { valid: false, roles: [] };
    }

    const claims = await database.rpc<{ roles: string[] }>("get_jwt_claims", {
      p_user_id: session.user_id,
      p_org_id: session.org_id,
    });

    const effectiveRoles = resolveEffectiveRoles({ claims });

    return { valid: true, roles: effectiveRoles };
  }

  async authenticateSharedSession(
    refreshToken: string,
    targetApp: string,
    _ip?: string,
    _ua?: string,
  ): Promise<{ success: boolean; access_token?: string; refresh_token?: string; error?: string }> {
    if (!refreshToken) {
      return { success: false, error: "No refresh token provided" };
    }

    const database = db(this.env);
    let activeToken = refreshToken;
    const tokenHash = await hashToken(activeToken);

    let session = await database.queryOne<Session>(
      `sessions?refresh_token_hash=eq.${encodeURIComponent(tokenHash)}&select=id,user_id,org_id,expires_at,revoked,family_id`,
    );

    // If no direct session or session is revoked, check if token was rotated within KV grace window
    if ((!session || session.revoked) && this.env.RATE_LIMIT_KV) {
      try {
        const replacementToken = await this.env.RATE_LIMIT_KV.get(`grace:${tokenHash}`);
        if (replacementToken) {
          const replacementHash = await hashToken(replacementToken);
          const activeSession = await database.queryOne<Session>(
            `sessions?refresh_token_hash=eq.${encodeURIComponent(replacementHash)}&revoked=eq.false&select=id,user_id,org_id,expires_at,revoked,family_id`,
          );
          if (activeSession) {
            session = activeSession;
            activeToken = replacementToken;
          }
        }
      } catch (kvErr) {
        console.warn("[SSO] KV grace resolution failed:", kvErr);
      }
    }

    // Fallback: If session was marked revoked, resolve latest unrevoked session in family
    if (session?.revoked && session.family_id) {
      const activeSession = await database.queryOne<Session>(
        `sessions?family_id=eq.${encodeURIComponent(session.family_id)}&revoked=eq.false&order=created_at.desc&limit=1&select=id,user_id,org_id,expires_at,revoked,family_id`,
      );
      if (activeSession) {
        session = activeSession;
      }
    }

    if (!session || session.revoked) {
      console.log("[SSO] Shared session is invalid or revoked for app:", targetApp);
      return { success: false, error: "Invalid or revoked session" };
    }

    if (new Date(session.expires_at) < new Date()) {
      return { success: false, error: "Session expired" };
    }

    if (targetApp === "lte") {
      let entitlement;
      try {
        entitlement = await requireLteEntitlement(this.env, {
          sub: session.user_id,
          org_id: session.org_id,
        });
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        return { success: false, error: errMsg };
      }

      const claims = entitlement.claims;
      const lteProducts = claims.products.includes("lte") ? claims.products : [...claims.products, "lte"];
      const accessToken = await signLteAccessToken(
        {
          sub: session.user_id,
          email: entitlement.user.email,
          org_id: (session.org_id && session.org_id.length > 0) ? session.org_id : PLATFORM_ORG_ID,
          roles: claims.roles,
          products: lteProducts,
          permissions: claims.permissions ?? [],
          membership_status: claims.membership_status,
          is_email_verified: entitlement.user.is_email_verified,
          user_metadata: entitlement.user.user_metadata ?? {},
        },
        this.env,
      );

      return {
        success: true,
        access_token: accessToken,
        refresh_token: activeToken,
      };
    }

    const result = await mintAccessToken(database, this.env, session.user_id, session.org_id);

    if (result === "blocked") return { success: false, error: "Account is blocked" };
    if (result === "not_found") return { success: false, error: "User not found" };
    if (!result || typeof result !== "object") {
      return { success: false, error: "Failed to mint access token" };
    }

    const payload = await verifyAccessToken(result.token, this.env);
    if (!payload.products.includes(targetApp) && targetApp !== "sso") {
      return { success: false, error: `Access denied for product: ${targetApp}` };
    }

    // Always include user_metadata so app clients can normalize a stable user shape.
    return {
      success: true,
      access_token: result.token,
      refresh_token: activeToken,
    };
  }

  async getMe(accessToken: string): Promise<Record<string, unknown>> {
    if (!accessToken) throw new Error("No access token provided");
    let payload: AccessTokenPayload;
    try {
      payload = await verifyAccessToken(accessToken, this.env);
    } catch {
      throw new Error("Invalid or expired access token");
    }
    return {
      sub: payload.sub,
      email: payload.email,
      org_id: payload.org_id,
      roles: payload.roles,
      products: payload.products,
      membership_status: payload.membership_status,
      is_email_verified: payload.is_email_verified,
      user_metadata: payload.user_metadata ?? {},
    };
  }

  async generateAuthorizationCode(
    params: GenerateAuthorizationCodeRequest,
  ): Promise<GenerateAuthorizationCodeResponse> {
    if (!params.accessToken) {
      throw new Error("No access token provided");
    }

    assertTargetApp(params.targetApp);
    assertAllowedRedirectUri(params.redirectUri, this.env);

    let payload: AccessTokenPayload;
    try {
      payload = await verifyAccessToken(params.accessToken, this.env);
    } catch {
      throw new Error("Invalid or expired access token");
    }

    await requireLteEntitlement(this.env, payload);

    const generated = await createAuthorizationCode(params.redirectUri);
    const stub = getAuthorizationCodeStub(this.env, generated.codeHash);
    const now = Date.now();

    try {
      await stub.store({
        codeHash: generated.codeHash,
        stateHash: generated.stateHash,
        userId: payload.sub,
        orgId: payload.org_id,
        targetApp: params.targetApp,
        redirectUri: params.redirectUri,
        expiresAt: Date.parse(generated.expiresAt),
        createdAt: now,
      });
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      console.error("[SSO] Failed to store authorization code:", errMsg);
      throw new Error(`Failed to store authorization code: ${errMsg}`);
    }

    audit(this.ctx, this.env, "authorization_code.generated", {
      user_id: payload.sub,
      org_id: payload.org_id,
      ip_address: params.ip,
      user_agent: params.ua,
      metadata: { target_app: params.targetApp, redirect_uri: params.redirectUri },
    });

    return {
      code: generated.code,
      state: generated.state,
      redirectUrl: generated.redirectUrl,
      codeExpiresAt: generated.expiresAt,
    };
  }

  async exchangeAuthorizationCode(
    params: ExchangeAuthorizationCodeRequest,
  ): Promise<ExchangeAuthorizationCodeResponse> {
    if (!params.code || !params.state) {
      throw new Error("Authorization code and state are required");
    }

    assertTargetApp(params.targetApp);
    assertAllowedRedirectUri(params.redirectUri, this.env);

    const [codeHash, stateHash] = await Promise.all([
      hashAuthorizationValue(params.code),
      hashAuthorizationValue(params.state),
    ]);
    const stub = getAuthorizationCodeStub(this.env, codeHash);
    let consumeResult;
    try {
      consumeResult = await stub.consume({
        codeHash,
        stateHash,
        redirectUri: params.redirectUri,
        now: Date.now(),
      });
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      console.error("[SSO] Failed to consume authorization code:", errMsg);
      throw new Error(`Failed to consume authorization code: ${errMsg}`);
    }

    if (!consumeResult.success) {
      const reason = consumeResult.reason || "unknown";
      audit(this.ctx, this.env, "authorization_code.exchange_failed", {
        ip_address: params.ip,
        user_agent: params.ua,
        metadata: { target_app: params.targetApp, reason },
      });
      throw new Error(`Authorization code exchange failed: ${reason}`);
    }

    const record = consumeResult.record;
    if (record.targetApp !== params.targetApp) {
      throw new Error("Authorization code target app mismatch");
    }

    const entitlement = await requireLteEntitlement(this.env, {
      sub: record.userId,
      org_id: record.orgId,
    });
    if (!entitlement) {
      throw new Error("Failed to resolve LTE entitlement");
    }

    const refreshToken = generateRefreshToken();
    const refreshHash = await hashToken(refreshToken);
    const sessionId = crypto.randomUUID();
    const now = new Date().toISOString();

    await db(this.env).mutate("sessions", {
      id: sessionId,
      user_id: record.userId,
      org_id: record.orgId,
      refresh_token_hash: refreshHash,
      user_agent: params.ua,
      ip_address: params.ip,
      revoked: false,
      expires_at: new Date(Date.now() + SESSION_TTL_MS).toISOString(),
      family_id: sessionId,
      family_created_at: now,
      device_info: { app: "lte" },
    });

    const claims: JwtClaims = entitlement.claims;
    const lteProducts = claims.products.includes("lte") ? claims.products : [...claims.products, "lte"];
    const accessToken = await signLteAccessToken(
      {
        sub: record.userId,
        email: entitlement.user.email,
        org_id: record.orgId,
        roles: claims.roles,
        products: lteProducts,
        permissions: claims.permissions ?? [],
        membership_status: claims.membership_status,
        is_email_verified: entitlement.user.is_email_verified,
        user_metadata: entitlement.user.user_metadata ?? {},
      },
      this.env,
    );

    let subscription = null;
    try {
      subscription = await getLteSubscriptionSnapshot(this.env, record.userId);
    } catch (err) {
      console.warn("[SSO] Failed to fetch LTE subscription snapshot:", err);
    }

    audit(this.ctx, this.env, "authorization_code.exchanged", {
      user_id: record.userId,
      org_id: record.orgId,
      ip_address: params.ip,
      user_agent: params.ua,
      metadata: { target_app: "lte", session_id: sessionId },
    });

    return {
      access_token: accessToken,
      refresh_token: refreshToken,
      user: {
        sub: record.userId,
        email: entitlement.user.email,
        org_id: record.orgId,
        roles: claims.roles,
        products: lteProducts,
        permissions: claims.permissions ?? [],
        membership_status: claims.membership_status,
        is_email_verified: entitlement.user.is_email_verified,
        user_metadata: entitlement.user.user_metadata ?? {},
      },
      subscription,
      expires_in: 900,
    };
  }

  async listOrgs(accessToken: string): Promise<any> {
    if (!accessToken) throw new Error("No access token provided");

    let payload: AccessTokenPayload;
    try {
      payload = await verifyAccessToken(accessToken, this.env);
    } catch {
      throw new Error("Invalid or expired access token");
    }

    const database = db(this.env);

    // Only active memberships
    const memberships = await database.query<Membership>(
      `memberships?user_id=eq.${encodeURIComponent(payload.sub)}&status=eq.active&select=*&order=created_at.asc`,
    );

    const orgIds = memberships.map((m) => m.org_id);
    const orgs = orgIds.length
      ? await database.query<Organization>(
        `organizations?id=in.(${orgIds.map(id => encodeURIComponent(id)).join(",")})&select=*`,
      )
      : [];

    const orgMap = new Map(orgs.map((o) => [o.id, o]));

    // Fetch roles for each membership via join table
    const membershipIds = memberships.map((m) => m.id);
    const roleRows = membershipIds.length
      ? await database.query<{ membership_id: string; role_id: { name: string } | null }>(
        `membership_roles?membership_id=in.(${membershipIds.map(id => encodeURIComponent(id)).join(",")})&select=membership_id,role_id(name)`,
      )
      : [];

    // PostgREST returns nested objects for FK selects — flatten
    const roleMap = new Map<string, string[]>();
    for (const row of roleRows) {
      if (!row.role_id) continue;

      const mid = row.membership_id;
      let roles = roleMap.get(mid);
      if (!roles) {
        roles = [];
        roleMap.set(mid, roles);
      }
      roles.push(row.role_id.name);
    }

    return {
      organizations: memberships.map((m) => ({
        org_id: m.org_id,
        roles: roleMap.get(m.id) ?? [],
        name: orgMap.get(m.org_id)?.name ?? null,
        slug: orgMap.get(m.org_id)?.slug ?? null,
        is_active: m.org_id === payload.org_id,
      })),
    };
  }

  async switchOrg(params: { access_token?: string; org_id?: string; ip?: string; ua?: string }): Promise<{ access_token: string; org_id: string; roles: string[]; refresh_token?: string }> {
    if (!params.access_token || !params.org_id) {
      throw new Error("access_token and org_id are required");
    }

    let payload: AccessTokenPayload;
    try {
      payload = await verifyAccessToken(params.access_token, this.env);
    } catch {
      throw new Error("Invalid or expired access token");
    }

    const database = db(this.env);
    const rateLimited = await endpointRateLimit(this.env, `switch-org:user:${payload.sub}`, 30, 60);
    if (rateLimited) throw new Error("Rate limit exceeded");

    // Verify ACTIVE membership in target org and check if user is blocked
    const [membership, user] = await Promise.all([
      database.queryOne<Membership>(
        `memberships?user_id=eq.${encodeURIComponent(payload.sub)}&org_id=eq.${encodeURIComponent(params.org_id)}&status=eq.active&select=*`,
      ),
      database.queryOne<{ is_blocked: boolean }>(
        `users?id=eq.${encodeURIComponent(payload.sub)}&select=is_blocked`,
      )
    ]);

    if (user?.is_blocked) {
      throw new Error("Account is blocked");
    }

    if (!membership) {
      throw new Error("You are not an active member of this organization");
    }

    // Revoke old session and create new one
    const familyId = crypto.randomUUID();
    const familyCreatedAt = new Date().toISOString();

    // Get RBAC claims for the target org
    const claims = await database.rpc<JwtClaims>("get_jwt_claims", {
      p_user_id: payload.sub,
      p_org_id: params.org_id,
    });

    if (!claims) {
      throw new Error("Failed to resolve membership claims");
    }

    const refreshToken = generateRefreshToken();
    const refreshHash = await hashToken(refreshToken);
    const sessionId = crypto.randomUUID();

    await database.mutate("sessions", {
      id: sessionId,
      user_id: payload.sub,
      org_id: params.org_id,
      refresh_token_hash: refreshHash,
      user_agent: params.ua,
      ip_address: params.ip,
      revoked: false,
      expires_at: new Date(Date.now() + SESSION_TTL_MS).toISOString(),
      family_id: familyId,
      family_created_at: familyCreatedAt,
    });

    const accessToken = await signAccessToken(
      {
        sub: payload.sub,
        email: payload.email,
        org_id: params.org_id,
        roles: claims.roles,
        products: claims.products,
        permissions: claims.permissions ?? [],
        membership_status: claims.membership_status,
        is_email_verified: payload.is_email_verified,
        user_metadata: payload.user_metadata ?? {},
      },
      this.env,
    );

    audit(this.ctx, this.env, "switch_org", {
      user_id: payload.sub,
      org_id: params.org_id,
      ip_address: params.ip,
      user_agent: params.ua,
      metadata: { from_org: payload.org_id, to_org: params.org_id },
    });

    return {
      access_token: accessToken,
      org_id: params.org_id,
      roles: claims.roles,
      refresh_token: refreshToken,
    };
  }



  async listAddonCatalog(params?: { category?: string; role?: string; product?: string }): Promise<any> {
    const { performListAddonCatalog } = await import("./routes/addon-catalog");
    return performListAddonCatalog(this.env, params);
  }

  async getAddonByFeatureKey(featureKey: string): Promise<any> {
    const { performGetAddonByFeatureKey } = await import("./routes/addon-catalog");
    const result = await performGetAddonByFeatureKey(this.env, featureKey);

    // Catalog absence is an expected lookup result, not an RPC transport error.
    if (result.status === 404) return null;
    if (result.error) {
      const err = new Error(result.error);
      (err as any).status = result.status || (result.error.toLowerCase().includes("not found") ? 404 : 500);
      throw err;
    }

    return result;
  }

  async listBundles(params?: { role?: string }): Promise<any> {
    const { performListBundles } = await import("./routes/addon-catalog");
    return performListBundles(this.env, params);
  }

  async logoutSession(refreshToken: string, ip?: string, ua?: string): Promise<{ success: boolean }> {
    if (!refreshToken) return { success: true };

    const database = db(this.env);
    const tokenHash = await hashToken(refreshToken);

    const session = await database.queryOne<Session>(
      `sessions?refresh_token_hash=eq.${encodeURIComponent(tokenHash)}&select=user_id,org_id,family_id`,
    );

    if (session) {
      // Global SSO logout: revoke all sessions for this user across all apps
      // WARNING: this revokes every active session for the user, not only the presented refresh token.
      await database.update(
        "sessions",
        { user_id: `eq.${encodeURIComponent(session.user_id)}` },
        { revoked: true },
      ).catch((err) => {
        console.warn("[SSO] User sessions revocation failed on logout:", err);
      });

      audit(this.ctx, this.env, "logout", {
        user_id: session.user_id,
        org_id: session.org_id,
        ip_address: ip || null,
        user_agent: ua || null,
        metadata: { global_logout: true, family_id: session.family_id },
      });
    }

    return { success: true };
  }



  // ─── LTE Product Provisioning ──────────────────────────────────────────────
  /**
   * Idempotently provisions LTE product access for a user's org and membership.
   * Called by the LTE exchange endpoint on first SSO code exchange so that
   * get_jwt_claims() returns products: ["lte"] for all rotated tokens.
   *
   * Does NOT depend on pre-seeded products table data — it upserts the product
   * row itself if missing, so it works in a blank local dev DB.
   */
  async provisionLteAccess(params: {
    userId: string;
    orgId: string;
  }): Promise<{ success: boolean; alreadyProvisioned?: boolean }> {
    const base = `${this.env.SUPABASE_URL}/rest/v1`;
    const headers = {
      ...restHeaders(this.env),
      Prefer: "resolution=merge-duplicates,return=representation",
    };
    const database = db(this.env);

    try {
      // 1. Upsert the lte product (safe no-op if already exists).
      //    We upsert instead of query so a blank dev DB is never a blocker.
      //    PostgREST requires ?on_conflict=<col> in the URL for merge-duplicates to work.
      const productRes = await fetch(`${base}/products?on_conflict=code`, {
        method: "POST",
        headers,
        body: JSON.stringify({ code: "lte", name: "LTE" }),
      });
      if (!productRes.ok) {
        const text = await productRes.text();
        console.error("[provisionLteAccess] Failed to upsert lte product", text);
        return { success: false };
      }
      const productRows = await productRes.json() as { id: string }[];
      const productId = productRows[0]?.id;
      if (!productId) {
        console.error("[provisionLteAccess] No product id returned after upsert");
        return { success: false };
      }

      // 2. Resolve the membership id for this user + org pair
      const membership = await database.queryOne<{ id: string }>(
        `memberships?user_id=eq.${encodeURIComponent(params.userId)}&org_id=eq.${encodeURIComponent(params.orgId)}&select=id`,
      );
      if (!membership) {
        console.error("[provisionLteAccess] No membership found for user/org pair", params);
        return { success: false };
      }
      const membershipId = membership.id;

      // 3. Check & provision organization_products (skip POST if already present and active)
      const existingOrgProd = await database.queryOne<{ id: string }>(
        `organization_products?org_id=eq.${encodeURIComponent(params.orgId)}&product_id=eq.${encodeURIComponent(productId)}&active=eq.true&select=id`,
      );
      if (!existingOrgProd) {
        const opRes = await fetch(`${base}/organization_products?on_conflict=org_id,product_id`, {
          method: "POST",
          headers,
          body: JSON.stringify({ org_id: params.orgId, product_id: productId, active: true }),
        });
        if (!opRes.ok) {
          const text = await opRes.text();
          console.error("[provisionLteAccess] organization_products upsert failed", text);
          return { success: false };
        }
      }

      // 4. Check & provision membership_products (skip POST if already present)
      const existingMemProd = await database.queryOne<{ id: string }>(
        `membership_products?membership_id=eq.${encodeURIComponent(membershipId)}&product_id=eq.${encodeURIComponent(productId)}&select=id`,
      );
      if (!existingMemProd) {
        const mpRes = await fetch(`${base}/membership_products?on_conflict=membership_id,product_id`, {
          method: "POST",
          headers,
          body: JSON.stringify({ membership_id: membershipId, product_id: productId }),
        });
        if (!mpRes.ok) {
          const text = await mpRes.text();
          console.error("[provisionLteAccess] membership_products upsert failed", text);
          return { success: false };
        }
      }

      const alreadyProvisioned = Boolean(existingOrgProd && existingMemProd);

      if (!alreadyProvisioned) {
        console.log("[provisionLteAccess] LTE product provisioned", {
          userId: params.userId,
          orgId: params.orgId,
          membershipId,
          productId,
        });
      }

      return { success: true, alreadyProvisioned };
    } catch (err) {
      console.error("[provisionLteAccess] Unexpected error", err);
      return { success: false };
    }
  }
}

export default SsoWorker;

export { ZohoCandidateProvisioner } from "./rpc/zoho-candidate-provisioner";
