import { earlierSubscriptionEnd } from './entry-validity';
import { errors } from 'jose';
import type { Env } from '../../types';
import { db } from '../db';
import { verifyAccessToken } from '../jwt';
import { readPublicationRows, readRevisionLineage, readSubscriptionLifecycleRows, subscriptionLifecycleFrom, verifyLifecyclePublication, commitSubscriptionLifecycle, readSubscriptionLifecyclePayment, readSubscriptionLifecycleReplay } from './lifecycle-persistence';
import { evaluateSubscriptionAccess, type LifecycleCapture, type LifecycleQuote, type LifecycleSettlement, type LifecycleApproval } from './lifecycle';
import { preparePublishedIncludedCreditOccurrence } from './publication';
import { validatePlanAuthoringSnapshot } from './authoring-context';
import { createPlanAuthoringRegistry } from './authoring';
import { readPlanRevisionBundle } from './revision-bundle';
import { validateCreditAuthoringContext } from './credit-authoring-context';
import { array, choice, integer, invalid, record, text, uuid, databaseUuid } from './validation';
import { commerceFreezeFrom, readCommerceFreezeRows, readRefundCancellationRows, refundCancellationFrom, readSettledRetake, executeSubscriptionCommerce as executeCommerce } from './commerce-persistence';
import { parseCommerceRequest } from './commerce';
import { evidenceRows } from './operations-read';
import { buildOperationRoles } from './operation-roles';
import { prepareIncludedCreditRefresh } from './credit-occurrences';

export class SubscriptionExecutionDenied extends Error {}
const object = (value: unknown, path: string) => record(value, path,
  value && typeof value === 'object' ? Object.keys(value) : []);

/** Resolve commerce identity from signed membership and retained owner eligibility only. */
export async function executeSubscriptionCommerce(env: Env, token: unknown, productId: unknown, operationId: unknown, input: unknown) {
  const request = parseCommerceRequest(input), product = uuid(productId, 'commerce.productId');
  if (request.kind !== 'activate' && !env.PAYMENT_WORKER) throw new Error('Subscription payment owner unavailable');
  if (request.expectedVersion !== 0) {
    const context = await readSubscriptionExecution(env, token, request.subscriptionId, product, `commerce_${request.kind === 'checkout' || request.kind === 'void_order' ? 'order' : request.kind}`);
    // Refund confirmation reads provider evidence for billing reconciliation after access revocation.
    if ((context.refundedCancellation || context.commerceFrozen) && request.kind !== 'refund_confirm') throw new SubscriptionExecutionDenied();
    const receipt = await executeCommerce(context.database, env.PAYMENT_WORKER,
      { actorId: context.actorId, subject: context.subject, audience: context.audience }, product, uuid(operationId, 'commerce.operationId'), request);
    if (request.kind === 'settle') {
      const saved = record(receipt, 'commerce.receipt', ['kind', 'operationId', 'quoteId', 'settlement']);
      const settlement = record(saved.settlement, 'commerce.settlement', ['id', 'quoteId', 'subscriptionId', 'productId', 'subject', 'purpose', 'referenceId', 'providerPaymentId', 'amountMinor', 'currency', 'settledAt']);
      if (saved.kind !== 'settlement' || saved.operationId !== operationId || saved.quoteId !== request.quoteId
        || settlement.id !== operationId || settlement.quoteId !== request.quoteId || settlement.subscriptionId !== context.state.id
        || settlement.productId !== product || !equal(settlement.subject, context.subject)) throw new Error('Commerce settlement acknowledgement differs');
      const purpose = choice(settlement.purpose, 'commerce.settlement.purpose', ['renew', 'upgrade', 'retake'] as const);
      if (purpose !== 'retake') {
        // Settlement is durable before fulfillment. Explicit same-operation replay resumes
        // this owner transition; a failed transition never becomes a fulfilled acknowledgement.
        await executeSubscriptionLifecycle(env, token, product, operationId, { operation: purpose,
          subscriptionId: context.state.id, subject: context.subject, expectedVersion: request.expectedVersion,
          expectedRevisionId: request.expectedRevisionId, quoteId: request.quoteId, settlementId: operationId,
          reason: purpose === 'renew' ? 'Paid subscription renewal' : 'Paid subscription upgrade' });
      }
    }
    return receipt;
  }
  const owner = await readSubscriptionActor(env, token);
  if (request.subject.kind === 'user' ? request.subject.id !== owner.actorId : request.subject.id !== owner.orgId) throw new SubscriptionExecutionDenied();
  const rows = await owner.database.query<Record<string, unknown>>(
    `subscription_plan_publication_events?select=plan_id,revision_id,canonical_plan&revision_id=eq.${uuid(request.expectedRevisionId, 'commerce.revisionId')}&limit=2`, undefined, 'json-array');
  if (rows.length !== 1 || rows[0].revision_id !== request.expectedRevisionId) throw new Error('Commerce publication unavailable');
  const canonical = record(rows[0].canonical_plan, 'commerce.publication', ['id', 'code', 'productId', 'audiences', 'configuration']);
  if (canonical.productId !== product || canonical.id !== rows[0].plan_id) throw new SubscriptionExecutionDenied();
  const config = object(canonical.configuration, 'commerce.configuration');
  const eligibility = record(config.subscription_commerce_eligibility, 'commerce.eligibility', ['schemaVersion', 'bindings']);
  if (eligibility.schemaVersion !== 1) invalid('commerce.eligibility', 'unsupported version');
  const audiences = array(canonical.audiences, 'commerce.audiences').map(value => text(value, 'commerce.audience'));
  const matches = array(eligibility.bindings, 'commerce.eligibility.bindings').map(value => {
    const binding = record(value, 'commerce.eligibility.binding', ['audience', 'subjectKind', 'roles']);
    return { audience: text(binding.audience, 'commerce.eligibility.audience'),
      subjectKind: choice(binding.subjectKind, 'commerce.eligibility.subjectKind', ['user', 'organization'] as const),
      roles: array(binding.roles, 'commerce.eligibility.roles').map(role => text(role, 'commerce.eligibility.role')) };
  }).filter(binding => binding.subjectKind === request.subject.kind && audiences.includes(binding.audience)
    && binding.roles.some(role => owner.roles.includes(role)));
  if (matches.length !== 1) throw new SubscriptionExecutionDenied();
  const receipt = await executeCommerce(owner.database, env.PAYMENT_WORKER,
    { actorId: owner.actorId, subject: request.subject, audience: matches[0].audience }, product, uuid(operationId, 'commerce.operationId'), request);
  if (request.kind === 'activate') {
    const saved = record(receipt, 'commerce.activation', ['kind', 'operationId', 'contractId', 'subscriptionId', 'productId', 'subject', 'revisionId']);
    if (saved.kind !== 'activation' || saved.operationId !== operationId || saved.contractId !== request.contractId
      || saved.subscriptionId !== request.subscriptionId || saved.productId !== product
      || saved.revisionId !== request.expectedRevisionId || !equal(saved.subject, request.subject)) {
      throw new Error('Commerce activation acknowledgement differs');
    }
  }
  return receipt;
}
function equal(left: unknown, right: unknown): boolean {
  if (left === right) return true;
  if (!left || !right || typeof left !== 'object' || typeof right !== 'object') return false;
  if (Array.isArray(left) || Array.isArray(right)) return Array.isArray(left) && Array.isArray(right)
    && left.length === right.length && left.every((v, i) => equal(v, right[i]));
  const a = left as Record<string, unknown>, b = right as Record<string, unknown>;
  return Object.keys(a).length === Object.keys(b).length && Object.keys(a).every(k => Object.hasOwn(b, k) && equal(a[k], b[k]));
}

/**
 * Reads run in parallel, but each result is used (and each failure surfaces) at the point the
 * sequential checks reach it, so a request gets the same answer as when the reads ran in turn.
 */
export function take<T>(result: PromiseSettledResult<T>): T {
  if (result.status === 'rejected') throw result.reason;
  return result.value;
}

/** Signed identity plus live canonical membership; no caller-supplied roles or actor. */
export async function readSubscriptionActor(env: Env, token: unknown) {
  return readLiveActor(await verifySubscriptionActorToken(env, token));
}

/** Local token checks only (no IO). */
export async function verifySubscriptionActorToken(env: Env, token: unknown) {
  if (typeof token !== 'string' || !token) throw new SubscriptionExecutionDenied();
  let claims;
  try { claims = await verifyAccessToken(token, env); }
  catch (error) { if (error instanceof errors.JOSEError) throw new SubscriptionExecutionDenied(); throw error; }
  if (!('exp' in claims) || typeof claims.exp !== 'number' || claims.exp <= Date.now() / 1000
    || claims.membership_status !== 'active' || claims.is_email_verified !== true) throw new SubscriptionExecutionDenied();
  const actorId = uuid(claims.sub, 'actor'), orgId = databaseUuid(claims.org_id, 'actor.organization');
  return { database: db(env), actorId, orgId };
}

/** The user row and live claims, read together. */
export async function readLiveActor({ database, actorId, orgId }: Awaited<ReturnType<typeof verifySubscriptionActorToken>>) {
  const [usersRead, claimsRead] = await Promise.allSettled([
    database.query<Record<string, unknown>>(
      `users?select=id,is_blocked,is_email_verified,user_metadata&id=eq.${actorId}&limit=2`, undefined, 'json-array'),
    database.rpc('get_jwt_claims', { p_user_id: actorId, p_org_id: orgId }),
  ]);
  const users = take(usersRead);
  if (users.length !== 1 || users[0].id !== actorId || users[0].is_blocked !== false || users[0].is_email_verified !== true
    || (users[0].user_metadata !== null && object(users[0].user_metadata, 'actor.metadata').must_change_password === true)) throw new SubscriptionExecutionDenied();
  const live = object(take(claimsRead), 'actor.claims');
  if (live.membership_status !== 'active') throw new SubscriptionExecutionDenied();
  const roles = array(live.roles, 'actor.roles').map(v => text(v, 'actor.role'));
  return { database, actorId, orgId, roles };
}

/** Internal trusted application transport. Product and feature inventory come from the app owner. */
export async function readSubscriptionExecution(env: Env, token: unknown, subscriptionId: unknown, productId: unknown,
  operation: string = 'read') {
  const verified = await verifySubscriptionActorToken(env, token);
  const owner = readLiveActor(verified);
  // The subscription reads need only its id, so they start with the actor reads. An invalid id
  // starts nothing here; the owner read below rejects it after the actor checks, as before.
  let id: string | undefined;
  try { id = uuid(subscriptionId, 'subscription.id'); } catch { id = undefined; }
  const reads = id === undefined ? undefined : startSubscriptionReads(verified.database, id);
  return readSubscriptionExecutionForOwner(await owner, subscriptionId, productId, operation, { reads });
}

export type SubscriptionReads = [PromiseSettledResult<Record<string, unknown>[]>, PromiseSettledResult<Record<string, unknown>[]>,
  PromiseSettledResult<Record<string, unknown>[]>];
/** Everything that needs only the subscription id: its row, refunds and refund freezes. Never rejects. */
export function startSubscriptionReads(database: Awaited<ReturnType<typeof readSubscriptionActor>>['database'], id: string) {
  return Promise.allSettled([readSubscriptionLifecycleRows(database, id), readRefundCancellationRows(database, id),
    readCommerceFreezeRows(database, id)]) as Promise<SubscriptionReads>;
}

export type PublicationReads = [PromiseSettledResult<Record<string, unknown>[]>,
  PromiseSettledResult<{ permission_key: string; role_id: { name: string } }[]>];
/** Everything that needs only the plan revision: its publication event and role permissions. Never rejects. */
export function startPublicationReads(database: Awaited<ReturnType<typeof readSubscriptionActor>>['database'],
  revision: { planId: string; revisionId: string }) {
  return Promise.allSettled([
    readPublicationRows(database, revision),
    database.query<{ permission_key: string; role_id: { name: string } }>(
      'plan_role_permissions?select=permission_key,role_id(name)'
      + `&plan_id=eq.${revision.planId}&revision_id=eq.${revision.revisionId}&limit=200`, undefined, 'json-array'),
  ]) as Promise<PublicationReads>;
}

/**
 * Reads a caller may start early. `publication` is used only if its plan revision matches the
 * subscription row; otherwise the revision is read after the row checks, as without a prefetch.
 */
export interface SubscriptionPrefetch {
  reads?: Promise<SubscriptionReads>;
  publication?: { planId: string; revisionId: string; reads: Promise<PublicationReads> };
}

/**
 * Same owner read with the actor already resolved for this request. Discovery
 * lists many subscriptions for one actor; resolving the actor (token verify +
 * live claims) once per list instead of once per row is the entire point —
 * per-row authorization against the shared actor is unchanged.
 */
export async function readSubscriptionExecutionForOwner(
  owner: Awaited<ReturnType<typeof readSubscriptionActor>>, subscriptionId: unknown, productId: unknown,
  operation: string = 'read', prefetch: SubscriptionPrefetch = {}) {
  const id = uuid(subscriptionId, 'subscription.id'), product = uuid(productId, 'product.id');
  const [rowsRead, refundsRead, freezesRead] = await (prefetch.reads ?? startSubscriptionReads(owner.database, id));
  // One full row serves both the owner check and the lifecycle checks (formerly two reads).
  const rows = take(rowsRead);
  if (!Array.isArray(rows) || rows.length !== 1 || rows[0].id !== id || rows[0].product_id !== product) throw new SubscriptionExecutionDenied();
  const row = rows[0];
  const subject = row.is_organization_subscription === true
    ? { kind: 'organization' as const, id: uuid(row.organization_id, 'subscription.organization') }
    : { kind: 'user' as const, id: uuid(row.user_id, 'subscription.user') };
  if ((subject.kind === 'user' && subject.id !== owner.actorId)
    || (subject.kind === 'organization' && subject.id !== owner.orgId)) throw new SubscriptionExecutionDenied();
  const lifecycle = subscriptionLifecycleFrom(rows, id, product, subject);
  // The publication event and the role permissions need only the plan revision; read both together.
  const early = prefetch.publication;
  const [eventsRead, permissionsRead] = await (early && early.planId === lifecycle.state.planId && early.revisionId === lifecycle.state.revisionId
    ? early.reads : startPublicationReads(owner.database, lifecycle.state));
  const events = take(eventsRead) as Record<string, unknown>[];
  const stored = verifyLifecyclePublication(lifecycle, events);
  const { state, policy } = stored;
  // The same event, now checked against the execution terms (formerly read a second time).
  if (events.length !== 1 || events[0].plan_id !== state.planId || events[0].revision_id !== state.revisionId) throw new Error('Published subscription terms unavailable');
  const canonical = record(events[0].canonical_plan, 'publication', ['id', 'code', 'productId', 'audiences', 'configuration']);
  const snapshot = validatePlanAuthoringSnapshot({ id: canonical.id, plan_code: canonical.code, product_id: canonical.productId,
    applicable_entities: canonical.audiences, entity_config: canonical.configuration }, state.planId);
  if (snapshot.context.plan.productId !== product || !equal(snapshot.configuration.subscription_lifecycle, policy)) throw new Error('Published lifecycle policy differs');
  const execution = record(snapshot.configuration.subscription_execution, 'execution', ['schemaVersion', 'operationRoles', 'recipientRoles', 'consumptionTariffs']);
  if (execution.schemaVersion !== 1) invalid('execution.schemaVersion', 'unsupported schema version');
  // Phase D: enforcement source is plan_role_permissions (backfilled from the
  // snapshot's operationRoles, reactivate implication materialized as rows).
  // The snapshot field is still validated above for revision integrity; it no
  // longer authorizes. Rows come from seed 20270401000000_seed_plan_role_permissions
  // (existing revisions) and from publication (new revisions).
  const permissionRows = take(permissionsRead);
  if (permissionRows.length === 0) {
    // A published revision with no rows is missing data, not a denial. Fail loudly and
    // name it: this surfaced on QA as a runtime "hung" cancel with no usable error.
    console.error(`[SUBSCRIPTION] plan_role_permissions missing for plan ${state.planId} revision ${state.revisionId}; apply seed 20270401000000_seed_plan_role_permissions.sql`);
    throw new Error('Plan role permissions missing for published revision');
  }
  const operationRoles = buildOperationRoles(permissionRows);
  const allowed = array(operationRoles[operation], 'execution.operationRoles.operation').map(v => text(v, 'execution.role'));
  const binding = record(object(row.metadata, 'subscription.metadata').subscription_execution, 'subscription.execution', ['audience', 'subscriptionEndsAt']);
  const audience = text(binding.audience, 'subscription.audience'), subscriptionEndsAt = binding.subscriptionEndsAt === null ? null : integer(binding.subscriptionEndsAt, 'subscription.endsAt', 1);
  if (!snapshot.context.audiences.includes(audience) || (state.periodEndsAt === null ? subscriptionEndsAt !== null : subscriptionEndsAt === null || subscriptionEndsAt < state.periodEndsAt)) throw new Error('Subscription commercial binding differs');
  const isEducationalLearnerRead = operation === 'read' && subject.kind === 'organization'
    && ['school', 'college', 'university'].includes(audience) && owner.roles.includes('learner');
  if ((!allowed.length || !owner.roles.some(role => allowed.includes(role))) && !isEducationalLearnerRead) throw new SubscriptionExecutionDenied();
  const refundedCancellation = refundCancellationFrom(take(refundsRead), id, product, subject);
  const commerceFrozen = commerceFreezeFrom(take(freezesRead), id, product, subject);
  const lifecycleAccess = evaluateSubscriptionAccess(state, policy, Date.now());
  const effectiveExecution: Record<string, unknown> = { ...execution, operationRoles };
  return { ...owner, ...stored, subject, productId: product, audience, subscriptionEndsAt, configuration: snapshot.configuration,
    execution: effectiveExecution, authoringContext: snapshot.context, refundedCancellation, commerceFrozen,
    access: refundedCancellation ? 'suspended' as const : commerceFrozen && lifecycleAccess === 'full' ? 'read_only' as const : lifecycleAccess };
}

export function readSubscriptionActionBindings(value: unknown) {
  const configured = record(value, 'actions', ['schemaVersion', 'bindings']);
  if (configured.schemaVersion !== 1) invalid('actions.schemaVersion', 'unsupported schema version');
  const seen = new Set<string>();
  return array(configured.bindings, 'actions.bindings').map(value => {
    const binding = record(value, 'actions.binding', ['actionKey', 'featureKey', 'mode', 'assessmentCategory', 'paymentRequired', 'acceptedValues', 'quota']);
    const actionKey = text(binding.actionKey, 'actions.actionKey');
    const result = {
      actionKey, featureKey: text(binding.featureKey, 'actions.featureKey'),
      mode: choice(binding.mode, 'actions.mode', ['read', 'write'] as const),
      ...(binding.assessmentCategory === undefined ? {} : { assessmentCategory: text(binding.assessmentCategory, 'actions.assessmentCategory') }),
      ...(binding.paymentRequired === undefined ? {} : { paymentRequired: binding.paymentRequired }),
      ...(binding.acceptedValues === undefined ? {} : { acceptedValues: array(binding.acceptedValues, 'actions.acceptedValues').map(v => text(v, 'actions.acceptedValue')) }),
      ...(binding.quota === undefined ? {} : { quota: (() => {
        const quota = record(binding.quota, 'actions.quota', ['period', 'countingEvent']);
        return { period: choice(quota.period, 'actions.quota.period', ['subscription', 'billing_period', 'concurrent'] as const),
          countingEvent: text(quota.countingEvent, 'actions.quota.countingEvent') };
      })() }),
    };
    const identity = JSON.stringify([result.actionKey, result.mode, result.assessmentCategory ?? null]);
    if (seen.has(identity)) invalid('actions.actionKey', 'duplicate action/category');
    seen.add(identity);
    if (result.paymentRequired !== undefined && typeof result.paymentRequired !== 'boolean') invalid('actions.paymentRequired', 'expected boolean');
    if (result.acceptedValues && (!result.acceptedValues.length || new Set(result.acceptedValues).size !== result.acceptedValues.length)) invalid('actions.acceptedValues', 'expected unique non-empty values');
    if (result.mode === 'read' && (result.quota || result.paymentRequired === true)) invalid('actions.binding', 'read actions cannot charge or reserve quota');
    return result;
  });
}

/** Rules travel from the retained canonical revision; applications own action execution. */
export async function subscriptionActionContext(env: Env, token: unknown, subscriptionId: unknown, productId: unknown) {
  const context = await readSubscriptionExecution(env, token, subscriptionId, productId);
  const bindings = readSubscriptionActionBindings(context.configuration.subscription_actions);
  return { schemaVersion: 1 as const, actorId: context.actorId, state: context.state, access: context.access,
    audience: context.audience, activatedAt: context.activatedAt, subscriptionEndsAt: context.subscriptionEndsAt,
    actions: { schemaVersion: 1 as const, bindings } };
}

/** Trusted application transport only. The application consumes this evidence once with its attempt. */
export async function prepareSubscriptionRetakeSettlement(env: Env, token: unknown, productId: unknown, input: unknown) {
  const request = record(input, 'retake', ['subscriptionId', 'settlementId', 'referenceId']);
  const context = await readSubscriptionExecution(env, token, request.subscriptionId, productId, 'commerce_retake');
  const validUntil = earlierSubscriptionEnd(context.state.periodEndsAt, context.subscriptionEndsAt);
  if (context.access !== 'full' || validUntil === null || validUntil <= Date.now()) throw new SubscriptionExecutionDenied();
  const referenceId = uuid(request.referenceId, 'retake.referenceId'), settlementId = uuid(request.settlementId, 'retake.settlementId');
  const settlement = record(await readSettledRetake(context.database, settlementId, context.state.id, context.productId, context.subject, referenceId),
    'retake.settlement', ['id', 'quoteId', 'subscriptionId', 'productId', 'subject', 'purpose', 'referenceId', 'providerPaymentId', 'amountMinor', 'currency', 'settledAt']);
  const quoteId = uuid(settlement.quoteId, 'retake.quoteId');
  const rows = await evidenceRows(context.database, 'subscription_commerce_quotes', `command->>id=eq.${quoteId}&limit=2`);
  if (rows.length !== 1) throw new Error('Retake purchase provenance unavailable');
  const quote = object(rows[0].quote, 'retake.quote');
  if (quote.id !== quoteId || quote.actorId !== context.actorId || quote.subscriptionId !== context.state.id
    || quote.productId !== context.productId || quote.audience !== context.audience || !equal(quote.subject, context.subject)
    || quote.purpose !== 'retake' || quote.referenceId !== referenceId || settlement.id !== settlementId
    || settlement.subscriptionId !== context.state.id || settlement.productId !== context.productId || !equal(settlement.subject, context.subject)
    || settlement.purpose !== 'retake' || settlement.referenceId !== referenceId
    || settlement.amountMinor !== quote.amountMinor || settlement.currency !== quote.currency) throw new SubscriptionExecutionDenied();
  integer(settlement.amountMinor, 'retake.amountMinor', 1);
  const settledAt = integer(settlement.settledAt, 'retake.settledAt');
  if (settledAt > Date.now() || settledAt < integer(quote.createdAt, 'retake.createdAt')
    || !/^[A-Z]{3}$/.test(text(settlement.currency, 'retake.currency'))
    || !/^pay_[A-Za-z0-9]+$/.test(text(settlement.providerPaymentId, 'retake.paymentId'))) throw new Error('Retake payment evidence differs');
  return { schemaVersion: 1 as const, actorId: context.actorId, subscriptionId: context.state.id, productId: context.productId,
    subject: context.subject, stateVersion: context.state.version, validUntil, settlement };
}

async function recipientFor(context: Awaited<ReturnType<typeof readSubscriptionExecution>>, poolKey: string, recipientId: unknown) {
  const credit = validateCreditAuthoringContext(context.authoringContext, context.configuration);
  const pool = credit.credit.pools.find(p => p.key === poolKey && p.audiences.includes(context.audience));
  if (!pool) invalid('credit.pool', 'published pool unavailable for this audience');
  const id = uuid(recipientId, 'credit.recipientId');
  if (pool.recipient === 'subscriber' && (context.subject.kind !== 'user' || id !== context.subject.id)) throw new SubscriptionExecutionDenied();
  if (pool.recipient === 'organization' && (context.subject.kind !== 'organization' || id !== context.subject.id)) throw new SubscriptionExecutionDenied();
  if (pool.recipient === 'managed_learner') {
    if (context.subject.kind !== 'organization') throw new SubscriptionExecutionDenied();
    const roles = array(object(context.execution.recipientRoles, 'execution.recipientRoles')[poolKey], 'execution.recipientRoles.pool')
      .map(v => text(v, 'execution.recipientRole'));
    if (!roles.length) invalid('execution.recipientRoles.pool', 'explicit recipient roles required');
    const live = object(await context.database.rpc('get_jwt_claims', { p_user_id: id, p_org_id: context.subject.id }), 'recipient.claims');
    if (live.membership_status !== 'active' || !array(live.roles, 'recipient.roles').some(role => roles.includes(String(role)))) throw new SubscriptionExecutionDenied();
    const users = await context.database.query<Record<string, unknown>>(`users?select=id,is_blocked&id=eq.${id}&limit=2`, undefined, 'json-array');
    if (users.length !== 1 || users[0].id !== id || users[0].is_blocked !== false) throw new SubscriptionExecutionDenied();
  }
  return { pool, recipient: { kind: pool.recipient, id } };
}

/** Historical terms are read only after immutable lifecycle evidence binds them to this subscription. */
async function historicalCreditContext(context: Awaited<ReturnType<typeof readSubscriptionExecution>>, revisionId: unknown) {
  const revision = uuid(revisionId, 'history.revisionId');
  if (revision === context.state.revisionId) return context;
  const operations = await evidenceRows(context.database, 'subscription_lifecycle_operations',
    `command->>subscription_id=eq.${context.state.id}`
    + `&or=(command->receipt->state->>revisionId.eq.${revision},command->receipt->decision->next->>revisionId.eq.${revision})&limit=1`);
  if (!Array.isArray(operations) || operations.length !== 1) throw new SubscriptionExecutionDenied();
  const row = record(operations[0], 'history.operation', ['kind', 'receipt']);
  const receipt = object(row.receipt, 'history.receipt');
  const previous = object(row.kind === 'initialize' ? receipt.state
    : row.kind === 'transition' ? object(receipt.decision, 'history.decision').next : null, 'history.state');
  if (previous.id !== context.state.id || previous.productId !== context.productId
    || previous.revisionId !== revision || !equal(previous.subject, context.subject)
    || integer(previous.version, 'history.version', 1) > context.state.version) throw new SubscriptionExecutionDenied();
  const planId = uuid(previous.planId, 'history.planId');
  const events = await context.database.query<Record<string, unknown>>(
    `subscription_plan_publication_events?select=plan_id,revision_id,canonical_plan&plan_id=eq.${planId}&revision_id=eq.${revision}&limit=2`, undefined, 'json-array');
  if (!Array.isArray(events) || events.length !== 1 || events[0].plan_id !== planId || events[0].revision_id !== revision) throw new Error('Historical publication unavailable');
  const canonical = record(events[0].canonical_plan, 'history.publication', ['id', 'code', 'productId', 'audiences', 'configuration']);
  if (canonical.id !== planId || canonical.productId !== context.productId) throw new SubscriptionExecutionDenied();
  const snapshot = validatePlanAuthoringSnapshot({ id: canonical.id, plan_code: canonical.code, product_id: canonical.productId,
    applicable_entities: canonical.audiences, entity_config: canonical.configuration }, planId);
  if (!snapshot.context.audiences.includes(context.audience)) throw new SubscriptionExecutionDenied();
  const execution = record(snapshot.configuration.subscription_execution, 'history.execution', ['schemaVersion', 'operationRoles', 'recipientRoles', 'consumptionTariffs']);
  if (execution.schemaVersion !== 1) invalid('history.execution', 'unsupported version');
  return { ...context, configuration: snapshot.configuration, authoringContext: snapshot.context,
    execution };
}

const recruiterResourceCreditActions = new Set(['recruiter.contact.unlock', 'recruiter.job.boost']);

function assertResourceCreditAction(context: Awaited<ReturnType<typeof readSubscriptionExecution>>, actionKey: string, featureKey: string) {
  if (context.subject.kind !== 'organization' || context.audience !== 'recruitment'
    || !recruiterResourceCreditActions.has(actionKey)) throw new SubscriptionExecutionDenied();
  const bindings = readSubscriptionActionBindings(context.configuration.subscription_actions);
  if (!bindings.some(binding => binding.mode === 'write' && binding.actionKey === actionKey && binding.featureKey === featureKey)) {
    throw new SubscriptionExecutionDenied();
  }
}

export async function prepareSubscriptionCreditExecution(env: Env, token: unknown, productId: unknown, input: unknown, features: unknown) {
  const request = record(input, 'credit', ['kind', 'subscriptionId', 'recipientId', 'ruleId', 'occurrenceIndex', 'actionKey', 'poolKey', 'operationId', 'revisionId', 'cursor']);
  // Resource variants are invoked only over the trusted binding by the resource owner.
  const kind = choice(request.kind, 'credit.kind', ['allocate', 'refresh', 'consume', 'usage', 'replay', 'allocation_replay', 'history', 'history_pools',
    'resource_refresh', 'resource_consume']);
  const refreshing = kind === 'refresh' || kind === 'resource_refresh';
  if (!refreshing && Object.hasOwn(request, 'cursor')) invalid('credit.cursor', 'refresh only');
  const historical = kind === 'history' || kind === 'history_pools';
  if (!historical && Object.hasOwn(request, 'revisionId')) invalid('credit.revisionId', 'historical reads only');
  const operation = historical || kind === 'usage' ? 'read'
    : kind === 'replay' || kind === 'resource_refresh' || kind === 'resource_consume' ? 'consume'
    : kind === 'allocation_replay' || kind === 'refresh' ? 'allocate' : kind;
  const context = await readSubscriptionExecution(env, token, request.subscriptionId, productId, operation);
  if (historical) {
    if (context.access === 'suspended') throw new SubscriptionExecutionDenied();
    const allowed = kind === 'history_pools' ? ['kind', 'subscriptionId', 'revisionId'] : ['kind', 'subscriptionId', 'revisionId', 'poolKey', 'recipientId'];
    if (Object.keys(request).some(key => !allowed.includes(key))) invalid('credit.history', 'unsupported historical field');
    const retained = await historicalCreditContext(context, request.revisionId);
    if (kind === 'history_pools') {
      const credit = validateCreditAuthoringContext(retained.authoringContext, retained.configuration);
      return { kind, actorId: context.actorId, productId: context.productId, subscriptionId: context.state.id,
        revisionId: uuid(request.revisionId, 'history.revisionId'), audience: context.audience,
        pools: credit.credit.pools.filter(pool => pool.audiences.includes(context.audience)) };
    }
    const { pool, recipient } = await recipientFor(retained, text(request.poolKey, 'history.poolKey'), request.recipientId);
    return { kind: 'usage' as const, actorId: context.actorId, scope: { productId: context.productId,
      subscriptionId: context.state.id, recipient, featureKey: pool.featureKey, poolKey: pool.key } };
  }
  // Finite retention ends domain-data access as well as new spending. Account/billing
  // management may still read its access status through currentSubscriptionExecution.
  if (context.refundedCancellation || (context.policy.readOnlyDurationMs !== undefined && context.access === 'suspended')) throw new SubscriptionExecutionDenied();
  if (kind !== 'usage' && kind !== 'replay' && kind !== 'allocation_replay' && context.access !== 'full') throw new SubscriptionExecutionDenied();
  const common = { productId: context.productId, subscriptionId: context.state.id };
  if (kind === 'allocate' || kind === 'allocation_replay' || refreshing) {
    if (['poolKey', 'operationId'].some(k => Object.hasOwn(request, k))
      || (kind !== 'resource_refresh' && Object.hasOwn(request, 'actionKey'))) invalid('credit', 'fields do not apply to allocation');
    // The occurrence reader resolves the exact rule from the retained immutable bundle.
    const ruleId = uuid(request.ruleId, 'credit.ruleId');
    const credit = validateCreditAuthoringContext(context.authoringContext, context.configuration);
    const registry = createPlanAuthoringRegistry(credit, context.productId, features);
    const staged = await readPlanRevisionBundle(context.database, context.state.revisionId, registry);
    if (staged.bundle.draft.plan.id !== context.state.planId) throw new Error('Credit revision scope differs');
    const rule = staged.bundle.includedCredits.rules.find(value => value.id === ruleId);
    if (!rule) invalid('credit.ruleId', 'published allocation rule unavailable');
    const { recipient, pool } = await recipientFor(context, rule.poolKey, request.recipientId);
    if (refreshing) {
      if (Object.hasOwn(request, 'occurrenceIndex')) invalid('credit.refresh', 'refresh derives due occurrences');
      if (kind === 'resource_refresh') {
        assertResourceCreditAction(context, text(request.actionKey, 'credit.actionKey'), pool.featureKey);
        if (recipient.kind !== 'organization' || request.cursor !== null || !rule.audiences.includes(context.audience)
          || rule.cadence.kind !== 'subscription_period' || rule.expiry.kind !== 'allocation_period_end'
          || rule.quantity.kind !== 'finite' || rule.quantity.value === 0) {
          throw new SubscriptionExecutionDenied();
        }
      }
      const page = await prepareIncludedCreditRefresh(staged.bundle, registry,
        { ...common, planId: context.state.planId, revisionId: context.state.revisionId, ruleId, audience: context.audience,
          recipient, activatedAt: context.activatedAt, subscriptionEndsAt: context.subscriptionEndsAt,
          periodStartsAt: context.state.periodStartsAt, periodEndsAt: context.state.periodEndsAt,
          cursor: request.cursor === null ? 0 : integer(request.cursor, 'credit.cursor'), now: Date.now() }, credit.credit.timePolicies);
      return { kind: 'refresh' as const, actorId: context.actorId, ...page };
    }
    const occurrence = await preparePublishedIncludedCreditOccurrence(context.database, context.state.planId,
      context.state.revisionId, context.productId, features, { ...common, planId: context.state.planId, revisionId: context.state.revisionId,
        ruleId, audience: context.audience, recipient,
        activatedAt: context.activatedAt, subscriptionEndsAt: context.subscriptionEndsAt, periodStartsAt: context.state.periodStartsAt,
        periodEndsAt: context.state.periodEndsAt, occurrenceIndex: integer(request.occurrenceIndex, 'credit.occurrenceIndex') });
    if (occurrence.poolKey !== pool.key || occurrence.featureKey !== pool.featureKey
      || occurrence.recipient.kind !== recipient.kind || occurrence.recipient.id !== recipient.id) throw new Error('Prepared allocation scope differs');
    return { kind, actorId: context.actorId, occurrence };
  }
  if (['ruleId', 'occurrenceIndex'].some(k => Object.hasOwn(request, k))) invalid('credit', 'fields do not apply to consumption or usage');
  const { pool, recipient } = await recipientFor(context, text(request.poolKey, 'credit.poolKey'), request.recipientId);
  const scope = { ...common, recipient, featureKey: pool.featureKey, poolKey: pool.key };
  if (kind === 'usage') {
    if (['actionKey', 'operationId'].some(k => Object.hasOwn(request, k))) invalid('credit', 'fields do not apply to usage');
    return { kind, actorId: context.actorId, scope };
  }
  const actionKey = text(request.actionKey, 'credit.actionKey');
  if (kind === 'resource_consume') {
    if (recipient.kind !== 'organization') throw new SubscriptionExecutionDenied();
    assertResourceCreditAction(context, actionKey, pool.featureKey);
  } else if (recruiterResourceCreditActions.has(actionKey)) {
    throw new SubscriptionExecutionDenied();
  }
  if (kind === 'replay') return { kind, actorId: context.actorId, scope, actionKey,
    operationId: uuid(request.operationId, 'credit.operationId') };
  const tariffs = array(context.execution.consumptionTariffs, 'execution.consumptionTariffs').map(value =>
    record(value, 'execution.tariff', ['actionKey', 'poolKey', 'featureKey', 'amount', 'spendingOrder']));
  const matches = tariffs.filter(t => t.actionKey === actionKey && t.poolKey === pool.key && t.featureKey === pool.featureKey);
  if (matches.length !== 1) invalid('execution.tariff', 'action requires exactly one explicit tariff');
  const tariff = matches[0], amount = integer(tariff.amount, 'execution.tariff.amount', 1);
  if (amount > 2147483647) invalid('execution.tariff.amount', 'outside ledger integer range');
  return { kind: 'consume' as const, actorId: context.actorId, command: { ...scope, operationId: uuid(request.operationId, 'credit.operationId'), amount,
    actionKey, spendingOrder: choice(tariff.spendingOrder, 'execution.tariff.spendingOrder', ['expires_first', 'oldest_first']) } };
}

export async function currentSubscriptionExecution(env: Env, token: unknown, subscriptionId: unknown, productId: unknown) {
  const context = await readSubscriptionExecution(env, token, subscriptionId, productId);
  const credit = validateCreditAuthoringContext(context.authoringContext, context.configuration);
  return { schemaVersion: 1 as const, actorId: context.actorId, state: context.state, access: context.access,
    audience: context.audience, activatedAt: context.activatedAt, subscriptionEndsAt: context.subscriptionEndsAt,
    pools: credit.credit.pools.filter(pool => pool.audiences.includes(context.audience)) };
}

/** Evidence is loaded by its owner; request fields remain references, never quote/payment objects. */
export async function executeSubscriptionLifecycle(env: Env, token: unknown, productId: unknown, operationId: unknown, input: unknown) {
  const request = record(input, 'lifecycle.request', ['operation', 'subscriptionId', 'subject', 'expectedVersion', 'expectedRevisionId',
    'reason', 'targetRevisionId', 'timing', 'quoteId', 'settlementId', 'approvalId']);
  const operation = choice(request.operation, 'lifecycle.operation', ['upgrade', 'renew', 'downgrade', 'cancel', 'expire', 'payment_failed', 'suspend', 'reactivate']);
  const context = await readSubscriptionExecution(env, token, request.subscriptionId, productId, operation);
  const replay = await readSubscriptionLifecycleReplay(context.database, uuid(operationId, 'lifecycle.operationId'),
    request, context.actorId, context.subject, context.productId, new Set([operation]));
  if (replay) return replay;
  if (context.refundedCancellation || context.commerceFrozen) throw new SubscriptionExecutionDenied();
  const publishedRevisions = new Map([[context.state.revisionId, { planId: context.state.planId, revisionId: context.state.revisionId, productId: context.productId }]]);
  const changes = array(context.configuration.subscription_revision_changes, 'lifecycle.revisionChanges').map(value => {
    const item = record(value, 'lifecycle.change', ['fromRevisionId', 'toRevisionId', 'operation']);
    return { fromRevisionId: uuid(item.fromRevisionId, 'lifecycle.change.from'), toRevisionId: uuid(item.toRevisionId, 'lifecycle.change.to'),
      operation: choice(item.operation, 'lifecycle.change.operation', ['upgrade', 'downgrade']) };
  });
  const now = Date.now(), quotes = new Map<string, LifecycleQuote>(), settlements = new Map<string, LifecycleSettlement>(),captures=new Map<string,LifecycleCapture>();
  if (operation === 'upgrade' || operation === 'renew') {
    const verified = await readSubscriptionLifecyclePayment(context.database, uuid(request.settlementId, 'lifecycle.settlementId'),
      uuid(request.quoteId, 'lifecycle.quoteId'), context.state, now);
    // The paid quote is the contract amendment. Persistence extends the commercial
    // end atomically with this exact settlement and retains the original operation evidence.
    quotes.set(verified.quote.id, verified.quote); settlements.set(verified.settlement.id, verified.settlement);
    if(verified.capture)captures.set(verified.settlement.id,verified.capture);
    publishedRevisions.set(verified.quote.revisionId, { planId: verified.quote.planId, revisionId: verified.quote.revisionId, productId: verified.quote.productId });
  }
  const targets = new Set<string>();
  if (request.targetRevisionId !== undefined) targets.add(uuid(request.targetRevisionId, 'lifecycle.target'));
  if (context.state.scheduledChange) targets.add(context.state.scheduledChange.revisionId);
  for (const id of targets) {
    const rows = await context.database.query<Record<string, unknown>>(
      `subscription_plan_publication_events?select=plan_id,revision_id,canonical_plan&revision_id=eq.${id}&limit=2`, undefined, 'json-array');
    if (rows.length !== 1 || rows[0].revision_id !== id) throw new Error('Published target unavailable');
    const canonical = object(rows[0].canonical_plan, 'lifecycle.target');
    if (canonical.productId !== context.productId || canonical.id !== rows[0].plan_id) throw new Error('Published target product differs');
    publishedRevisions.set(id, { planId: uuid(rows[0].plan_id, 'lifecycle.target.plan'), revisionId: id, productId: context.productId });
  }
  // Approved changes into an earlier revision of a target's plan also approve the target.
  // Only upgrades (to the paid quote revision) and downgrades (to the request target) are checked.
  const revisionLineage = new Map<string, readonly string[]>();
  const checked = operation === 'upgrade' ? quotes.values().next().value?.revisionId
    : operation === 'downgrade' && request.targetRevisionId !== undefined ? uuid(request.targetRevisionId, 'lifecycle.target') : undefined;
  const checkedRevision = checked === undefined ? undefined : publishedRevisions.get(checked);
  if (checkedRevision) {
    const [targetLineage, sourceLineage] = await Promise.all([
      readRevisionLineage(context.database, checkedRevision.planId, checkedRevision.revisionId),
      readRevisionLineage(context.database, context.state.planId, context.state.revisionId)]);
    revisionLineage.set(checkedRevision.revisionId, targetLineage).set(context.state.revisionId, sourceLineage);
  }
  // No approval owner exists for this path (WS6: approval branches removed).
  // Suspend/reactivate proceed without approval evidence; the empty map means
  // a fabricated approvalId can never resolve to anything.
  // Paid evidence above must already exist in the completed payment owner's records.
  const domain = {
    now, actorId: context.actorId, subject: context.subject, allowedOperations: new Set([operation]),
    quotes, settlements, captures, approvals: new Map<string, LifecycleApproval>(), publishedRevisions, revisionChanges: changes, revisionLineage,
  };
  return commitSubscriptionLifecycle(context.database, uuid(operationId, 'lifecycle.operationId'), context.state, request, context.policy, domain);
}
