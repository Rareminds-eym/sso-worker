import type { DbClient } from '../db';
import {
  calculateCommerceRefund, CommerceRejection, createCommerceQuote, includedLearnerCapacity, inspectCommerceCheckout, MAX_PROMO_ADJUSTMENT_MINOR, parseCommerceRequest, proratedUpgradeCreditMinor,
  reconcileCommercePayment,
  validateCommercePolicy, verifyCommerceOrder, verifyCommercePayment,
  type CommerceActor, type CommerceCapture, type CommerceOrder, type CommercePayment,
  type CommerceProvider, type CommerceQuote, type CommerceRejectionReason, type CommerceSettlement, type CommerceSubject
} from './commerce';
export { CommerceRejection };
import { approvedRevisionChange, publishedRevisionChanges, validateSubscriptionLifecyclePolicy, type LifecycleCapture, type LifecycleQuote, type LifecycleSettlement } from './lifecycle';
import { prepareLifecycleCommit, readRevisionLineage, readSubscriptionLifecycle } from './lifecycle-persistence';
import { CatalogPersistenceError } from './repository';
import type { PriceOption } from './types';
import { validateCommerceUsagePolicy } from './usage-valuation';
import { array, choice, integer, record, text, uuid } from './validation';
import { evidenceRows } from './operations-read';

type Database = Pick<DbClient, 'query' | 'rpc' | 'queryOne'>;
const fail = (reason: string): never => { throw new CatalogPersistenceError(reason); };
const reject = (code: CommerceRejectionReason, message: string): never => { throw new CommerceRejection(code, message); };
async function assertInitialPurchaseAvailable(database: Database, actor: CommerceActor, productId: string) {
  const owner = actor.subject.kind === 'organization'
    ? `organization_id=eq.${actor.subject.id}&is_organization_subscription=is.true`
    : `user_id=eq.${actor.subject.id}&is_organization_subscription=not.is.true`;
  const rows = await database.query<Record<string, unknown>>(`subscriptions?select=id&product_id=eq.${productId}&${owner}&status=in.(active,pending,grace_period,paused)&limit=1`, undefined, 'json-array');
  if (!Array.isArray(rows)) fail('Current subscription evidence unavailable');
  if (rows.length) reject('existing_subscription', 'Existing subscription requires explicit lifecycle transition');
}
const same = (a: unknown, b: unknown): boolean => {
  if (a === b) return true;
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return false;
  if (Array.isArray(a) || Array.isArray(b)) return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((v, i) => same(v, b[i]));
  const x = a as Record<string, unknown>, y = b as Record<string, unknown>;
  return Object.keys(x).length === Object.keys(y).length && Object.keys(x).every(k => Object.hasOwn(y, k) && same(x[k], y[k]));
};
async function one(database: Database, query: string): Promise<Record<string, unknown>> {
  const rows = await database.query<Record<string, unknown>>(query, undefined, 'json-array');
  if (!Array.isArray(rows) || rows.length !== 1) fail('Commerce evidence must resolve exactly once');
  return rows[0];
}
async function published(database: Database, revisionId: string, productId: string, retake = false, source = false) {
  const row = await one(database, `subscription_plan_publication_events?select=plan_id,revision_id,canonical_plan&revision_id=eq.${uuid(revisionId, 'revisionId')}&limit=2`);
  const canonical = record(row.canonical_plan, 'commerce.publication', ['id', 'code', 'productId', 'audiences', 'configuration']);
  if (row.revision_id !== revisionId || canonical.id !== row.plan_id || canonical.productId !== productId) fail('Commerce publication product differs');
  const configuration = canonical.configuration;
  if (!configuration || typeof configuration !== 'object' || Array.isArray(configuration)) fail('Commerce publication configuration unavailable');
  const config = configuration as Record<string, unknown>;
  const policy = validateCommercePolicy(config.subscription_commerce);
  const draft = await one(database, `subscription_plan_drafts?select=snapshot&id=eq.${revisionId}&limit=2`);
  const snapshot = record(draft.snapshot, 'commerce.draft', ['schemaVersion', 'id', 'plan', 'revisionNumber', 'name', 'audiences', 'purchaseMode', 'prices', 'features']);
  const plan = record(snapshot.plan, 'commerce.plan', ['id', 'code', 'productId']);
  if (snapshot.id !== revisionId || plan.id !== canonical.id || plan.productId !== productId
    || (snapshot.purchaseMode !== 'self_service' && !(source && snapshot.purchaseMode === 'free') && !(retake && snapshot.purchaseMode === 'contact_sales'))) fail('Commerce requires published paid terms; negotiated subscription prices retain their contract owner');
  return { planId: uuid(canonical.id, 'commerce.planId'), purchaseMode: snapshot.purchaseMode, policy, configuration: config, features: snapshot.features, prices: array(snapshot.prices, 'commerce.prices'), audiences: array(canonical.audiences, 'commerce.audiences') };
}
function paidLifecyclePolicy(configuration: Record<string, unknown>, productId: string) {
  const policy = validateSubscriptionLifecyclePolicy(configuration.subscription_lifecycle);
  if (policy.productId !== productId || policy.billing === 'not_applicable') fail('Published paid lifecycle policy required for this product');
  return policy;
}
async function paidTransition(database: Database, stored: Awaited<ReturnType<typeof readSubscriptionLifecycle>>, target: Awaited<ReturnType<typeof published>>, revisionId: string, purpose: 'upgrade' | 'renew') {
  // Only an upgrade is checked against approvals; a renewal keeps its revision.
  const [source, lineage, sourceLineage] = await Promise.all([
    published(database, stored.state.revisionId, stored.state.productId, false, true),
    purpose === 'upgrade' ? readRevisionLineage(database, target.planId, revisionId) : Promise.resolve(undefined),
    purpose === 'upgrade' ? readRevisionLineage(database, stored.state.planId, stored.state.revisionId) : Promise.resolve(undefined),
  ]);
  const policy = paidLifecyclePolicy(target.configuration, stored.state.productId);
  if (source.purchaseMode === 'free' && stored.policy.billing !== 'not_applicable') fail('Free source requires explicit non-billing lifecycle terms');
  const startsPaidPeriod = purpose === 'upgrade' && source.purchaseMode === 'free' && stored.policy.billing === 'not_applicable';
  if (!startsPaidPeriod && !same(policy, stored.policy)) fail('Target lifecycle policy is incompatible with the retained subscription');
  const changes = publishedRevisionChanges(source.configuration, target.configuration);
  // No published approval for this move: a deterministic rejection the buyer can act on, not an outage.
  if (purpose === 'upgrade' && !approvedRevisionChange(changes, stored.state.revisionId, revisionId, 'upgrade', lineage, sourceLineage)) {
    throw new CommerceRejection('upgrade_unavailable', 'Approved upgrade transition unavailable');
  }
  return { policy, changes, lineage, sourceLineage, sourcePurchaseMode: source.purchaseMode === 'free' ? 'free' as const : 'self_service' as const };
}
function price(value: unknown): PriceOption {
  const p = record(value, 'commerce.price', ['id', 'currency', 'minorUnit', 'amountMinor', 'intervalUnit', 'intervalCount', 'quantityBasis', 'audiences']);
  return {
    id: uuid(p.id, 'commerce.price.id'), currency: text(p.currency, 'commerce.price.currency'), minorUnit: integer(p.minorUnit, 'commerce.price.minorUnit'), amountMinor: integer(p.amountMinor, 'commerce.price.amountMinor', 1),
    intervalUnit: choice(p.intervalUnit, 'commerce.price.intervalUnit', ['month', 'year']), intervalCount: integer(p.intervalCount, 'commerce.price.intervalCount', 1), quantityBasis: choice(p.quantityBasis, 'commerce.price.quantityBasis', ['subscription', 'seat']), audiences: array(p.audiences, 'commerce.price.audiences').map(v => text(v, 'commerce.price.audience'))
  };
}
function scopedQuote(value: unknown, actor: CommerceActor, subscriptionId: string, productId: string): CommerceQuote {
  // Retained rows are protected by SQL and originate only in createCommerceQuote.
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail('Commerce quote unavailable');
  const q = value as CommerceQuote;
  if (q.actorId !== actor.actorId || q.subscriptionId !== subscriptionId || q.productId !== productId || q.audience !== actor.audience || !same(q.subject, actor.subject)) fail('Commerce quote owner differs');
  uuid(q.id, 'quote.id'); integer(q.amountMinor, 'quote.amountMinor', 1); integer(q.validUntil, 'quote.validUntil');
  return q;
}
async function retainedCaptures(database: Database, quote: CommerceQuote): Promise<(CommerceCapture & { eventId: string })[]> {
  const rows = await evidenceRows(database, 'subscription_commerce_captures', `command->>quote_id=eq.${quote.id}&limit=10`);
  return rows.map(row => {
    if (row.quote_id !== quote.id) fail('Retained capture quote differs');
    return {
      eventId: text(row.event_id, 'capture.eventId'), quoteId: quote.id, paymentId: text(row.provider_payment_id, 'capture.paymentId'), orderId: text(row.provider_order_id, 'capture.orderId'),
      capturedAt: integer(Number(row.captured_at_ms), 'capture.at', 1), paymentCreatedAt: integer(Number(row.payment_created_at_ms), 'capture.createdAt', 1),
      amountMinor: integer(Number(row.amount_minor), 'capture.amountMinor', 1), currency: text(row.currency, 'capture.currency')
    };
  });
}
/** Exactly the signed capture for the payment being settled; a second capture on the
 * same quote (double payment) must never block or impersonate the first. */
function retainedCaptureForPayment(captures: (CommerceCapture & { eventId: string })[], paymentId: string) {
  return captures.find(capture => capture.paymentId === paymentId);
}
export async function readSettledRetake(database: Database, settlementId: string, subscriptionId: string, productId: string, subject: CommerceSubject, referenceId: string): Promise<CommerceSettlement> {
  const rows = await evidenceRows(database, 'subscription_commerce_settlements', `command->>id=eq.${uuid(settlementId, 'settlementId')}&limit=2`);
  if (rows.length !== 1) fail('Commerce evidence must resolve exactly once');
  const row = rows[0];
  const s = row.evidence as CommerceSettlement;
  if (!s || s.id !== settlementId || s.purpose !== 'retake' || s.subscriptionId !== uuid(subscriptionId, 'subscriptionId') || s.productId !== uuid(productId, 'productId') || !same(s.subject, subject) || s.referenceId !== uuid(referenceId, 'referenceId')) fail('Retake payment owner differs');
  integer(s.amountMinor, 'retake.amountMinor', 1);
  return s;
}
export async function readRefundCancellation(database: Database, subscriptionId: string, productId: string, subject: CommerceSubject): Promise<boolean> {
  return refundCancellationFrom(await readRefundCancellationRows(database, subscriptionId), subscriptionId, productId, subject);
}
/** Fetch only; validate with `refundCancellationFrom`. */
export function readRefundCancellationRows(database: Database, subscriptionId: string) {
  return evidenceRows(database, 'subscription_commerce_refunds', `command->>subscription_id=eq.${uuid(subscriptionId, 'subscriptionId')}&command->>status=eq.processed&limit=1000`);
}
export function refundCancellationFrom(rows: Record<string, unknown>[], subscriptionId: string, productId: string, subject: CommerceSubject): boolean {
  return rows.some(row => {
    if (row.subscription_id !== subscriptionId || row.product_id !== productId || !same(row.subject, subject) || row.status !== 'processed') fail('Refund cancellation scope differs');
    return integer(Number(row.amount_minor), 'refund.amountMinor', 1) > 0;
  });
}

/** Billing reservations fence new usage before an external refund can become uncertain. */
export async function readSubscriptionCommerceFreeze(database: Database, subscriptionId: string, productId: string, subject: CommerceSubject): Promise<boolean> {
  return commerceFreezeFrom(await readCommerceFreezeRows(database, subscriptionId), subscriptionId, productId, subject);
}
/** Fetch only; validate with `commerceFreezeFrom`. */
export function readCommerceFreezeRows(database: Database, subscriptionId: string) {
  return evidenceRows(database, 'subscription_commerce_refund_freezes', `command->>subscription_id=eq.${uuid(subscriptionId, 'subscriptionId')}&limit=2`);
}
export function commerceFreezeFrom(rows: Record<string, unknown>[], subscriptionId: string, productId: string, subject: CommerceSubject): boolean {
  if (rows.length > 2) fail('Refund usage freeze unavailable');
  for (const row of rows) if (row.subscription_id !== subscriptionId || row.product_id !== productId || !same(row.subject, subject)) fail('Refund usage freeze scope differs');
  return rows.length > 0;
}

/** Trusted payment queue consumer only, never an end-user evidence API. The
 * payment owner has authenticated the exact body before producing this envelope. */
export async function recordSubscriptionCommerceCapture(database: Database, input: unknown) {
  const event = record(input, 'commerce.captureEvent', ['event_id', 'event_type', 'payload', 'verification', 'capture']);
  const verification = record(event.verification, 'commerce.captureVerification', ['kind', 'bodySha256', 'receivedAt']);
  if (event.event_type !== 'payment.captured' || verification.kind !== 'razorpay_hmac_sha256'
    || typeof event.event_id !== 'string' || !/^[a-f0-9]{64}$/.test(event.event_id) || verification.bodySha256 !== event.event_id) fail('Trusted signed capture envelope required');
  const receivedAt = integer(verification.receivedAt, 'commerce.captureReceivedAt');
  const capture = record(event.capture, 'commerce.capture', ['paymentId', 'orderId', 'amountMinor', 'currency', 'capturedAt', 'paymentCreatedAt']);
  const capturedAt = integer(capture.capturedAt, 'commerce.capturedAt', 1);
  const createdAt = integer(capture.paymentCreatedAt, 'commerce.paymentCreatedAt', 1);
  if (createdAt > capturedAt || capturedAt > receivedAt || receivedAt > Date.now()
    || typeof capture.paymentId !== 'string' || !/^pay_[A-Za-z0-9]+$/.test(capture.paymentId)
    || typeof capture.orderId !== 'string' || !/^order_[A-Za-z0-9]+$/.test(capture.orderId)
    || typeof capture.currency !== 'string' || !/^[A-Z]{3}$/.test(capture.currency)) fail('Capture identity or event time differs');
  integer(capture.amountMinor, 'commerce.captureAmount', 1);
  const result = record(await database.rpc('record_subscription_commerce_capture', { p_event: event }), 'commerce.captureReceipt',
    ['eventId', 'quoteId', 'paymentId', 'productId', 'subscriptionId', 'capturedAt']);
  if (result.eventId !== event.event_id || result.paymentId !== capture.paymentId || result.capturedAt !== capturedAt) fail('Capture owner acknowledgement differs');
  uuid(result.quoteId, 'commerce.captureQuote'); uuid(result.productId, 'commerce.captureProduct'); uuid(result.subscriptionId, 'commerce.captureSubscription');
  return result;
}

/** Internal admin owner only. Authorization is resolved by the signed RPC layer. */
export async function recordSubscriptionCommerceEntryContract(database: Database, actorId: string, productId: string, input: unknown): Promise<string> {
  const c = record(input, 'commerce.entryContract', ['schemaVersion', 'id', 'productId', 'revisionId', 'subject', 'audience', 'startsAt', 'endsAt', 'includedLearnerCapacity', 'sourceSubscriptionId', 'sourceEvidence']);
  if (c.schemaVersion !== 1 || uuid(c.productId, 'commerce.entryContract.productId') !== uuid(productId, 'productId')) fail('Entry contract product differs');
  uuid(c.id, 'commerce.entryContract.id'); uuid(c.revisionId, 'commerce.entryContract.revisionId');
  const subject = record(c.subject, 'commerce.entryContract.subject', ['kind', 'id']);
  choice(subject.kind, 'commerce.entryContract.subject.kind', ['user', 'organization']); uuid(subject.id, 'commerce.entryContract.subject.id');
  text(c.audience, 'commerce.entryContract.audience');
  const startsAt = integer(c.startsAt, 'commerce.entryContract.startsAt'); integer(c.endsAt, 'commerce.entryContract.endsAt', startsAt + 1);
  if (subject.kind === 'organization') integer(c.includedLearnerCapacity, 'commerce.entryContract.includedLearnerCapacity', 1);
  else if (c.includedLearnerCapacity !== null) fail('Individual entry has no institution capacity');
  if (c.sourceSubscriptionId !== null) uuid(c.sourceSubscriptionId, 'commerce.entryContract.sourceSubscriptionId');
  if (!c.sourceEvidence || typeof c.sourceEvidence !== 'object' || Array.isArray(c.sourceEvidence) || !Object.keys(c.sourceEvidence).length) fail('Explicit owner contract evidence required');
  const result = await database.rpc('record_subscription_commerce_entry_contract', { p_contract: c, p_actor_id: uuid(actorId, 'actorId') });
  const contractId = uuid(result, 'commerce.entryContract.receipt');
  if (contractId !== c.id) fail('Entry contract acknowledgement differs');
  return contractId;
}

/** User-approved recovery for an order reservation whose provider result was never recorded.
 * The provider is read by receipt and never asked to create anything. Exactly one verified order
 * is recorded under the original identity and inspected as usual. No order with an expired quote
 * is durably voided as not issued; no order with a still-valid quote stays pending because the
 * original request may still be running. A provider failure propagates and never voids. */
async function recoverUnrecordedOrder(database: Database, provider: CommerceProvider, identity: Record<string, unknown>,
  quote: CommerceQuote, row: Record<string, unknown>, operationId: string) {
  if (row.order_operation_id !== operationId || row.provider_order_id !== null) reject('order_unavailable', 'Retained order scope differs');
  const found = await provider.getOrdersByReceipt(quote.id);
  if (!found || !Array.isArray(found.items)) fail('Provider order lookup returned an invalid response');
  if (found.items.length > 1) reject('reconciliation_required', 'Multiple provider orders match this checkout');
  if (found.items.length === 1) {
    let order: CommerceOrder;
    try { order = verifyCommerceOrder(quote, found.items[0]); }
    catch { return reject('reconciliation_required', 'Provider order differs from the issued quote'); }
    const now = Date.now();
    if (now >= quote.validUntil) {
      // The owner cannot bind an order to an expired quote. An unpaid expired order is reported
      // as expired without a write; any payment evidence needs explicit reconciliation.
      const status = inspectCommerceCheckout(quote, order, await provider.getOrderPayments(order.id), now);
      if (status !== 'expired') reject('reconciliation_required', 'Unrecorded provider order has payment evidence');
      return { kind: 'checkout', status, issued: { kind: 'order', operationId, quoteId: quote.id, order } };
    }
    const issued = record(await database.rpc('complete_subscription_commerce_order', { p_identity: identity, p_order: order }),
      'commerce.issued', ['kind', 'operationId', 'quoteId', 'order']);
    if (issued.kind !== 'order' || issued.operationId !== operationId || issued.quoteId !== quote.id) fail('Recovered order acknowledgement differs');
    const status = inspectCommerceCheckout(quote, order, await provider.getOrderPayments(order.id), Date.now());
    return { kind: 'checkout', status, issued: { ...issued, order } };
  }
  if (Date.now() < quote.validUntil) return { kind: 'checkout', status: 'order_pending', operationId, quoteId: quote.id };
  const voided = record(await database.rpc('void_unissued_subscription_commerce_order', { p_identity: identity }),
    'commerce.voided', ['kind', 'operationId', 'quoteId', 'voidedAt']);
  if (voided.kind !== 'not_issued' || voided.operationId !== operationId || voided.quoteId !== quote.id) fail('Void acknowledgement differs');
  return { kind: 'checkout', status: 'not_issued', operationId, quoteId: quote.id };
}

/** Shared settlement tail for the user settle path and operator capture recovery:
 * upgrade/renew prepare the atomic lifecycle decision, everything else settles
 * the verified payment directly. Evidence identity is caller-built. */
async function settleVerifiedCommercePayment(
  database: Database, identity: Record<string, unknown>, actor: CommerceActor, productId: string,
  quote: CommerceQuote, order: CommerceOrder, payment: CommercePayment, settlement: CommerceSettlement,
  capture: (CommerceCapture & { eventId: string }) | undefined,
  transition: Awaited<ReturnType<typeof paidTransition>> | undefined,
  stored: Awaited<ReturnType<typeof readSubscriptionLifecycle>> | null,
) {
  const operationId = text(identity.operationId, 'commerce.identity.operationId');
  if (transition && stored && (quote.purpose === 'upgrade' || quote.purpose === 'renew')) {
    const lifecycleQuote: LifecycleQuote = {
      id: quote.id, planId: quote.planId, revisionId: quote.revisionId, productId, subscriptionId: quote.subscriptionId,
      subject: quote.subject, stateVersion: quote.stateVersion, operation: quote.purpose, amountMinor: quote.amountMinor, currency: quote.currency,
      periodStartsAt: quote.periodStartsAt, periodEndsAt: quote.periodEndsAt, validUntil: quote.validUntil
    };
    const lifecycleSettlement: LifecycleSettlement = {
      id: settlement.id, quoteId: quote.id, subscriptionId: quote.subscriptionId, subject: quote.subject,
      stateVersion: quote.stateVersion, revisionId: quote.revisionId, amountMinor: quote.amountMinor, currency: quote.currency, operation: quote.purpose,
      kind: 'verified_payment', recordedAt: settlement.settledAt, validUntil: null
    };
    const captures = new Map<string, LifecycleCapture>();
    if (capture) captures.set(settlement.id, {
      eventId: capture.eventId, actorId: actor.actorId, quoteId: quote.id, settlementId: settlement.id, productId,
      subscriptionId: quote.subscriptionId, subject: quote.subject, stateVersion: quote.stateVersion, revisionId: quote.revisionId, amountMinor: quote.amountMinor,
      currency: quote.currency, providerPaymentId: capture.paymentId, providerOrderId: capture.orderId, capturedAt: capture.capturedAt,
      paymentCreatedAt: capture.paymentCreatedAt, quoteCreatedAt: quote.createdAt
    });
    const prepared = prepareLifecycleCommit(operationId, stored.state, {
      operation: quote.purpose, subscriptionId: quote.subscriptionId, subject: quote.subject,
      expectedVersion: quote.stateVersion, expectedRevisionId: quote.expectedRevisionId, reason: quote.purpose === 'renew' ? 'Paid subscription renewal' : 'Paid subscription upgrade', quoteId: quote.id, settlementId: settlement.id
    }, stored.policy,
      {
        now: Date.now(), actorId: actor.actorId, subject: actor.subject, allowedOperations: new Set([quote.purpose]), quotes: new Map([[quote.id, lifecycleQuote]]), settlements: new Map([[settlement.id, lifecycleSettlement]]),
        captures, approvals: new Map(), publishedRevisions: new Map([
          [stored.state.revisionId, { planId: stored.state.planId, revisionId: stored.state.revisionId, productId }],
          [quote.revisionId, { planId: quote.planId, revisionId: quote.revisionId, productId }]]),
        targetPolicies: new Map([[quote.revisionId, transition.policy]]), revisionChanges: transition.changes,
        revisionLineage: new Map(transition.lineage && transition.sourceLineage
          ? [[quote.revisionId, transition.lineage], [stored.state.revisionId, transition.sourceLineage]] : [])
      });
    return database.rpc('settle_subscription_commerce_payment', {
      p_identity: identity, p_settlement: settlement, p_order: order, p_payment: payment,
      p_lifecycle_identity: prepared.identity, p_lifecycle_decision: prepared.decision
    });
  }
  return database.rpc('settle_subscription_commerce_payment', { p_identity: identity, p_settlement: settlement, p_order: order, p_payment: payment });
}

/** Fence concurrent checkouts per subscription: a second order cannot be issued
 * while another quote for the same subject+product has a live issued order that
 * has not settled. This prevents the stranded second capture at the source;
 * already-stranded captures are handled by the operator recovery paths below. */
async function assertNoOpenCheckout(database: Database, quote: CommerceQuote, productId: string, now: number) {
  // Keyed by buyer subject + product, not subscriptionId: every purchase attempt
  // carries a fresh subscription id, so siblings never match on that field (QA-proven).
  const siblings = await evidenceRows(database, 'subscription_commerce_quotes',
    `command->quote->>productId=eq.${productId}&command->quote->subject->>id=eq.${quote.subject.id}&command->quote->subject->>kind=eq.${quote.subject.kind}&limit=20`);
  for (const sibling of siblings) {
    if (sibling.id === quote.id || !sibling.provider_order_id) continue;
    const other = sibling.quote as CommerceQuote | undefined;
    if (!other || typeof other !== 'object' || other.productId !== productId
      || !same(other.subject, quote.subject) || integer(other.validUntil, 'commerce.sibling.validUntil') <= now) continue;
    const settled = await evidenceRows(database, 'subscription_commerce_settlements', `command->>quote_id=eq.${sibling.id}&limit=1`);
    if (settled.length) continue;
    reject('operation_pending', 'Another checkout is already in progress for this subscription');
  }
}

/** Internal owner API: actor is supplied by signed/live membership authorization, never HTTP JSON.
 * Reserve precedes external mutation. An uncertain mutation remains pending and requires explicit
 * reconciliation; retrying the same operation cannot create a second order/refund.
 */
export async function executeSubscriptionCommerce(database: Database, provider: CommerceProvider | undefined, actor: CommerceActor, productIdValue: string, operationIdValue: string, input: unknown) {
  const productId = uuid(productIdValue, 'commerce.productId'), operationId = uuid(operationIdValue, 'commerce.operationId'), request = parseCommerceRequest(input);
  if (!same(request.subject, actor.subject)) fail('Commerce subject differs');
  uuid(actor.actorId, 'commerce.actorId');
  const identity = { operationId, actorId: actor.actorId, subject: actor.subject, audience: actor.audience, productId, request };
  const prior = await evidenceRows(database, 'subscription_commerce_operations', `operation_id=eq.${operationId}&limit=2`);
  if (prior.length > 1) fail('Commerce operation unavailable');
  if (request.kind === 'checkout') {
    // Reuse the original order identity and permission. This branch never creates an order;
    // its only write is recording the outcome of a reservation that never reached the provider.
    const original = { ...identity, request: { ...request, kind: 'order' } };
    if (prior.length !== 1 || !same(prior[0].identity, original)) reject('order_unavailable', 'Retained order unavailable');
    if (!provider) throw new CatalogPersistenceError('Subscription payment owner unavailable');
    const quoteId = uuid(request.quoteId, 'commerce.quoteId');
    const quoteRows = await evidenceRows(database, 'subscription_commerce_quotes', `command->>id=eq.${quoteId}&limit=2`);
    if (quoteRows.length !== 1) fail('Commerce evidence must resolve exactly once');
    const row = quoteRows[0];
    const quote = scopedQuote(row.quote, actor, request.subscriptionId, productId);
    if (quote.stateVersion !== request.expectedVersion || quote.expectedRevisionId !== request.expectedRevisionId) reject('state_changed', 'Checkout quote state differs');
    if (prior[0].receipt === null) return recoverUnrecordedOrder(database, provider, original, quote, row, operationId);
    const voided = prior[0].receipt as { kind?: unknown; operationId?: unknown; quoteId?: unknown };
    if (voided.kind === 'not_issued' || voided.kind === 'voided_unpaid') {
      if (voided.operationId !== operationId || voided.quoteId !== quoteId) reject('order_unavailable', 'Retained order scope differs');
      return { kind: 'checkout', status: 'not_issued', operationId, quoteId };
    }
    const issued = record(prior[0].receipt, 'commerce.issued', ['kind', 'operationId', 'quoteId', 'order']);
    if (issued.kind !== 'order' || issued.operationId !== operationId || issued.quoteId !== quoteId) reject('order_unavailable', 'Retained order scope differs');
    const retained = issued.order as { id?: unknown };
    const orderId = text(row.provider_order_id, 'commerce.orderId');
    if (retained.id !== orderId) reject('order_unavailable', 'Retained provider order differs');
    if (request.expectedVersion !== 0) {
      const { state } = await readSubscriptionLifecycle(database, request.subscriptionId, productId, actor.subject);
      if (state.version !== request.expectedVersion || state.revisionId !== request.expectedRevisionId) reject('state_changed', 'Checkout subscription state changed');
    }
    const order = verifyCommerceOrder(quote, await provider.getOrder(orderId));
    if (order.id !== orderId) reject('order_unavailable', 'Provider returned a different order');
    const status = inspectCommerceCheckout(quote, order, await provider.getOrderPayments(orderId), Date.now());
    return { kind: 'checkout', status, issued: { ...issued, order } };
  }
  if (request.kind === 'void_order') {
    // Abandon an issued but unpaid order so a fresh checkout can proceed
    // before quote expiry. Only the retained order reservation identity may
    // void, and only with zero captured payments and no settlement/capture
    // evidence (rechecked under lock by the DB function).
    if (!provider) throw new CatalogPersistenceError('Subscription payment owner unavailable');
    const quoteId = uuid(request.quoteId, 'commerce.quoteId');
    const quoteRows = await evidenceRows(database, 'subscription_commerce_quotes', `command->>id=eq.${quoteId}&limit=2`);
    if (quoteRows.length !== 1) fail('Commerce evidence must resolve exactly once');
    const row = quoteRows[0];
    const quote = scopedQuote(row.quote, actor, request.subscriptionId, productId);
    if (quote.stateVersion !== request.expectedVersion || quote.expectedRevisionId !== request.expectedRevisionId) reject('state_changed', 'Commerce quote state differs');
    const priorByOperation = await evidenceRows(database, 'subscription_commerce_operations', `operation_id=eq.${operationId}&limit=2`);
    if (priorByOperation.length === 1 && (priorByOperation[0].receipt as { kind?: unknown } | null)?.kind === 'voided_unpaid') {
      return priorByOperation[0].receipt;
    }
    const orderOperationId = typeof row.order_operation_id === 'string' ? row.order_operation_id : null;
    if (!orderOperationId || operationId !== orderOperationId) reject('order_unavailable', 'Retained order unavailable');
    const priorOrder = await evidenceRows(database, 'subscription_commerce_operations', `operation_id=eq.${orderOperationId}&limit=2`);
    if (priorOrder.length !== 1) fail('Retained order reservation unavailable');
    const originalIdentity = priorOrder[0].identity as Record<string, unknown> | undefined;
    if (!originalIdentity || (originalIdentity.request as Record<string, unknown> | undefined)?.kind !== 'order') reject('order_unavailable', 'Retained order scope differs');
    if (priorOrder[0].receipt === null) {
      const recovered = await recoverUnrecordedOrder(database, provider, originalIdentity!, quote, row, operationId) as unknown as { kind: string; status?: string };
      if (recovered.kind === 'checkout' && recovered.status === 'not_issued') {
        return { kind: 'voided_unpaid', operationId, quoteId, voidedAt: Date.now() };
      }
      if (!(recovered.kind === 'checkout' && recovered.status === 'expired')) return recovered as never;
      const refreshed = await evidenceRows(database, 'subscription_commerce_quotes', `command->>id=eq.${quoteId}&limit=2`);
      if (refreshed.length !== 1) fail('Commerce evidence must resolve exactly once');
      Object.assign(row, refreshed[0]);
    } else {
      const receipt = priorOrder[0].receipt as { kind?: unknown };
      if (receipt.kind === 'voided_unpaid') return priorOrder[0].receipt;
      if (receipt.kind === 'not_issued') return { kind: 'voided_unpaid', operationId, quoteId, voidedAt: Date.now() };
      if (receipt.kind !== 'order') reject('order_unavailable', 'Retained order reservation differs');
    }
    if (row.provider_order_id === null) reject('operation_pending', 'Commerce operation is pending; reconcile provider evidence before another mutation');
    const orderId = text(row.provider_order_id, 'commerce.orderId');
    const payments = await provider.getOrderPayments(orderId) as { items?: unknown };
    const captured = Array.isArray(payments.items) && payments.items.some(item => {
      const p = item as { status?: string; captured?: boolean };
      return p.status === 'captured' || p.captured === true;
    });
    if (captured) reject('state_changed', 'Payment already captured; settle or refund instead');
    if ((await retainedCaptures(database, quote)).length) reject('state_changed', 'Payment already captured; settle or refund instead');
    const settled = await evidenceRows(database, 'subscription_commerce_settlements', `command->>quote_id=eq.${quoteId}&limit=1`);
    if (settled.length) reject('state_changed', 'Quote already settled');
    const result = record(await database.rpc('void_issued_unpaid_subscription_commerce_order', { p_identity: originalIdentity! }),
      'commerce.voided', ['kind', 'operationId', 'quoteId', 'voidedAt']);
    if (result.kind !== 'voided_unpaid' || result.operationId !== operationId || result.quoteId !== quoteId) fail('Void acknowledgement differs');
    return result;
  }
  if (prior.length) {
    if (!same(prior[0].identity, identity)) reject('operation_conflict', 'Commerce operation replay conflicts');
    if (prior[0].receipt !== null) {
      const receipt = prior[0].receipt as { kind?: unknown; settlement?: { purpose?: string } };
      if (receipt.kind === 'not_issued' || receipt.kind === 'voided_unpaid') reject('checkout_released', 'This checkout was closed without a payment order');
      if (request.kind === 'settle' && ['upgrade', 'renew'].includes(receipt.settlement?.purpose ?? '')) {
        const rows = await evidenceRows(database, 'subscription_lifecycle_operations', `operation_id=eq.${operationId}&limit=2`);
        if (rows.length !== 1 || rows[0].operation_id !== operationId || rows[0].transaction_id !== operationId) fail('Payment activation is incomplete; retain payment references for recovery');
      }
      return prior[0].receipt;
    }
    if (request.kind !== 'settle') reject('operation_pending', 'Commerce operation is pending; reconcile provider evidence before another mutation');
  }
  if (request.kind === 'activate') return database.rpc('activate_subscription_commerce_contract', { p_identity: identity, p_contract_id: uuid(request.contractId, 'commerce.contractId') });
  if (!provider) throw new CatalogPersistenceError('Subscription payment owner unavailable');
  const now = Date.now();
  const stored = request.expectedVersion === 0 ? null : await readSubscriptionLifecycle(database, request.subscriptionId, productId, actor.subject);
  const state = stored?.state ?? null;
  if (state && (state.version !== request.expectedVersion || state.revisionId !== request.expectedRevisionId)) reject('state_changed', 'Commerce state compare-and-set differs');
  if (request.kind === 'quote') {
    const purpose = choice(request.purpose, 'commerce.purpose', ['purchase', 'renew', 'upgrade', 'retake']), revisionId = uuid(request.revisionId, 'commerce.revisionId');
    if (purpose === 'purchase') await assertInitialPurchaseAvailable(database, actor, productId);
    const retained = await published(database, revisionId, productId, purpose === 'retake');
    if (purpose === 'purchase') paidLifecyclePolicy(retained.configuration, productId);
    if (!retained.audiences.includes(actor.audience)) reject('state_changed', 'Commerce audience unavailable');
    if (actor.subject.kind === 'organization' && purpose !== 'retake') includedLearnerCapacity(retained.features);
    const transition = stored && (purpose === 'upgrade' || purpose === 'renew') ? await paidTransition(database, stored, retained, revisionId, purpose) : undefined;
    if (stored && !transition && !same(retained.configuration.subscription_lifecycle, stored.policy)) reject('state_changed', 'Target lifecycle policy is incompatible with the retained subscription');
    if (purpose === 'retake' && retained.purchaseMode === 'contact_sales') {
      const purchased = await one(database, `subscriptions?select=id,product_id,plan_id,plan_amount&id=eq.${request.subscriptionId}&limit=2`);
      if (purchased.id !== request.subscriptionId || purchased.product_id !== productId || purchased.plan_id !== retained.planId
        || !Number.isFinite(Number(purchased.plan_amount)) || Number(purchased.plan_amount) <= 0) reject('state_changed', 'Retakes require an actual paid negotiated subscription');
    }
    if (purpose === 'retake' && retained.purchaseMode === 'self_service' && !retained.prices.some(value => {
      const p = record(value, 'commerce.price', ['id', 'currency', 'minorUnit', 'amountMinor', 'intervalUnit', 'intervalCount', 'quantityBasis', 'audiences']);
      return integer(p.amountMinor, 'commerce.price.amountMinor') > 0 && array(p.audiences, 'commerce.price.audiences').includes(actor.audience);
    })) reject('state_changed', 'Retakes require a paid plan; free plan assessment access is excluded');
    const selected = purpose === 'retake' ? null : retained.prices.filter(value => {
      const p = record(value, 'commerce.price', ['id', 'currency', 'minorUnit', 'amountMinor', 'intervalUnit', 'intervalCount', 'quantityBasis', 'audiences']);
      return p.id === uuid(request.priceId, 'commerce.priceId');
    }).map(price);
    if (selected !== null && selected.length !== 1) fail('Commerce price must resolve exactly once');
    if (!state && (purpose !== 'purchase' || request.expectedRevisionId !== revisionId)) reject('state_changed', 'Initial purchase revision differs');
    // SkillPassport is the sole authority on whether a promo applies and by how much (see
    // promo_codes/promo_redemptions in SkillPassport's own database — this worker never reads
    // that data). This worker only ever adjusts the independently-derived published price above
    // (including a reduction for a fixed promotional price), by a
    // bounded amount, and never accepts an adjustment that leaves a non-positive final price.
    // An absent adjustment changes nothing (ordinary checkout is untouched).
    let effectivePrice = selected === null ? null : selected[0];
    let promoAdjustmentMinor = 0;
    if (effectivePrice && request.priceAdjustmentMinor !== undefined) {
      const adjustment = integer(request.priceAdjustmentMinor, 'commerce.priceAdjustmentMinor', -Number.MAX_SAFE_INTEGER);
      promoAdjustmentMinor = adjustment;
      if (adjustment > MAX_PROMO_ADJUSTMENT_MINOR) reject('state_changed', 'Commerce price adjustment exceeds the fixed limit');
      const adjustedAmountMinor = effectivePrice.amountMinor + adjustment;
      if (adjustedAmountMinor < 1) reject('state_changed', 'Commerce price adjustment would not leave a positive price');
      effectivePrice = { ...effectivePrice, amountMinor: adjustedAmountMinor };
    }
    if (effectivePrice && purpose === 'upgrade' && stored && transition && transition.sourcePurchaseMode !== 'free') {
      // Mid-period upgrade: credit the remaining value of the previous
      // revision's paid period against the new price (before GST gross-up
      // inside createCommerceQuote). Same-interval previous price preferred.
      const sourceRetained = await published(database, stored.state.revisionId, productId, false, true);
      const previousPrices = sourceRetained.prices.map(price).filter(p => p.audiences.includes(actor.audience) && p.quantityBasis === 'subscription');
      const targetPrice = effectivePrice;
      const previousPrice = previousPrices.find(p => p.intervalUnit === targetPrice.intervalUnit && p.intervalCount === targetPrice.intervalCount) ?? previousPrices[0];
      if (previousPrice) {
        const credit = proratedUpgradeCreditMinor(previousPrice.amountMinor, stored.state.periodStartsAt, stored.state.periodEndsAt, now);
        effectivePrice = { ...targetPrice, amountMinor: Math.max(1, targetPrice.amountMinor - credit) };
      }
    }
    const quote = createCommerceQuote({
      id: operationId, actor, subscriptionId: request.subscriptionId, productId, audience: actor.audience, purpose, state,
      planId: retained.planId, revisionId, sourcePurchaseMode: transition?.sourcePurchaseMode, price: effectivePrice, referenceId: request.referenceId === undefined ? null : uuid(request.referenceId, 'commerce.referenceId'), policy: retained.policy, now
    });
    // The DB derives the expected amount from the immutable published price plus the
    // promo adjustment; the remaining delta (GST gross-up minus any upgrade credit) is
    // passed explicitly so the owner validates quote == published + promo + adjustment.
    const publishedBaseMinor = purpose === 'retake' ? retained.policy.retake.amountMinor : selected![0].amountMinor;
    const quoteAdjustmentMinor = quote.amountMinor - publishedBaseMinor - promoAdjustmentMinor;
    return database.rpc(purpose === 'retake' ? 'issue_subscription_commerce_retake_quote' : 'issue_subscription_commerce_quote', { p_identity: identity, p_quote: quote, p_quote_adjustment: quoteAdjustmentMinor });
  }
  if (request.kind === 'order' || request.kind === 'settle') {
    const quoteId = uuid(request.quoteId, 'commerce.quoteId');
    const quoteRows = await evidenceRows(database, 'subscription_commerce_quotes', `command->>id=eq.${quoteId}&limit=2`);
    if (quoteRows.length !== 1) fail('Commerce evidence must resolve exactly once');
    const row = quoteRows[0];
    const quote = scopedQuote(row.quote, actor, request.subscriptionId, productId);
    const target = quote.purpose !== 'retake' ? await published(database, quote.revisionId, productId) : undefined;
    if (quote.purpose === 'purchase' && target) paidLifecyclePolicy(target.configuration, productId);
    const transition = target && stored && (quote.purpose === 'upgrade' || quote.purpose === 'renew') ? await paidTransition(database, stored, target, quote.revisionId, quote.purpose) : undefined;
    if ((quote.purpose === 'upgrade' || quote.purpose === 'renew') && !transition) reject('state_changed', 'Initialized subscription transition required before payment');
    if (quote.stateVersion !== request.expectedVersion || quote.expectedRevisionId !== request.expectedRevisionId) reject('state_changed', 'Commerce quote state differs');
    if (request.kind === 'order' && now >= quote.validUntil) reject('quote_expired', 'Commerce quote expired');
    if (request.kind === 'order' && quote.purpose === 'purchase') await assertInitialPurchaseAvailable(database, actor, productId);
    const captures = request.kind === 'settle' ? await retainedCaptures(database, quote) : [];
    if (request.kind === 'settle' && now >= quote.validUntil && !captures.length) reject('quote_expired', 'Expired quote requires retained timely signed capture');
    if (!prior.length) await database.rpc('reserve_subscription_commerce_operation', { p_identity: identity, p_evidence: { quoteId } }, 'void');
    if (request.kind === 'order') {
      if (row.provider_order_id !== null) reject('operation_pending', 'Quote already has an order; inspect checkout before another mutation');
      await assertNoOpenCheckout(database, quote, productId, now);
      const order = verifyCommerceOrder(quote, await provider.createOrder({ amount: quote.amountMinor, currency: quote.currency, receipt: quote.id, notes: { subscription_quote_id: quote.id, subscription_id: quote.subscriptionId } }));
      return database.rpc('complete_subscription_commerce_order', { p_identity: identity, p_order: order });
    }
    const orderId = text(row.provider_order_id, 'commerce.orderId');
    const order = await provider.getOrder(orderId);
    if (order.id !== orderId) reject('order_unavailable', 'Provider returned a different retained order');
    const payment = request.reconcile === true
      ? reconcileCommercePayment(quote, order, await provider.getOrderPayments(orderId))
      : await provider.getPayment(text(request.paymentId, 'commerce.paymentId'));
    if (request.reconcile !== true && payment.id !== request.paymentId) reject('order_unavailable', 'Provider returned a different payment');
    const capture = retainedCaptureForPayment(captures, payment.id);
    if (now >= quote.validUntil && !capture) reject('quote_expired', 'Expired quote requires retained timely signed capture');
    const settlement = verifyCommercePayment(quote, order, payment, operationId, now, capture);
    return settleVerifiedCommercePayment(database, identity, actor, productId, quote, order, payment, settlement, capture, transition, stored);
  }
  const settlementId = uuid(request.settlementId, 'commerce.settlementId');
  const savedRows = await evidenceRows(database, 'subscription_commerce_settlements', `command->>id=eq.${settlementId}&limit=2`);
  if (savedRows.length !== 1) fail('Commerce evidence must resolve exactly once');
  const saved = savedRows[0];
  const settlement = saved.evidence as CommerceSettlement;
  if (!settlement || settlement.subscriptionId !== request.subscriptionId || settlement.productId !== productId || !same(settlement.subject, actor.subject) || settlement.purpose === 'retake') reject('state_changed', 'Refund purchase owner differs');
  const quoteRows = await evidenceRows(database, 'subscription_commerce_quotes', `command->>id=eq.${uuid(saved.quote_id, 'quoteId')}&limit=2`);
  if (quoteRows.length !== 1) fail('Commerce evidence must resolve exactly once');
  const quoteRow = quoteRows[0];
  const quote = scopedQuote(quoteRow.quote, actor, request.subscriptionId, productId), retained = await published(database, quote.revisionId, productId);
  if (request.kind === 'refund_confirm') {
    const refundId = text(request.refundId, 'commerce.refundId');
    const refund = await provider.getRefund(settlement.providerPaymentId, refundId);
    return database.rpc('confirm_subscription_commerce_refund', { p_identity: identity, p_settlement_id: settlementId, p_refund: refund });
  }
  validateCommerceUsagePolicy(retained.configuration.subscription_commerce_usage);
  // Valuation, usage fence and the existing refund operation reservation share one
  // owner transaction. A failed or uncertain provider mutation never repeats it.
  const frozen = record(await database.rpc('freeze_subscription_commerce_refund', { p_identity: identity }), 'commerce.refundFreeze', ['amountMinor', 'usage', 'requestedAt']);
  const requestedAt = integer(frozen.requestedAt, 'commerce.refundFreeze.requestedAt');
  const usage = record(frozen.usage, 'commerce.refundFreeze.usage', ['settlement_id', 'subscription_id', 'product_id', 'subject', 'currency', 'amount_minor', 'complete', 'through_at']);
  const throughAt = Date.parse(String(usage.through_at));
  if (usage.settlement_id !== settlementId || usage.subscription_id !== request.subscriptionId || usage.product_id !== productId || !same(usage.subject, actor.subject) || usage.currency !== settlement.currency || usage.complete !== true || !Number.isFinite(throughAt) || throughAt !== requestedAt || requestedAt > Date.now()) fail('Complete current purchase-attributed usage valuation required');
  const refunds = await evidenceRows(database, 'subscription_commerce_refunds', `command->>settlement_id=eq.${settlementId}`);
  if (refunds.some(r => r.status !== 'processed')) fail('Prior refund result is uncertain');
  const refundedMinor = refunds.reduce((sum, r) => integer(sum + integer(Number(r.amount_minor), 'refund.amountMinor'), 'refund.total'), 0);
  const amount = calculateCommerceRefund({ paidMinor: settlement.amountMinor, usageMinor: integer(Number(usage.amount_minor), 'usage.amountMinor'), refundedMinor, settledAt: settlement.settledAt, requestedAt, usageComplete: true }, retained.policy);
  if (amount === 0 || integer(frozen.amountMinor, 'commerce.refundFreeze.amountMinor', 1) !== amount) reject('state_changed', 'Frozen refundable amount differs');
  const refund = await provider.createRefund(settlement.providerPaymentId, { amount, receipt: operationId, notes: { subscription_refund_operation_id: operationId, subscription_settlement_id: settlementId } });
  if (refund.payment_id !== settlement.providerPaymentId || refund.currency !== settlement.currency || refund.amount !== amount || refund.notes.subscription_refund_operation_id !== operationId) fail('Provider refund identity differs');
  return database.rpc('confirm_subscription_commerce_refund', { p_identity: identity, p_settlement_id: settlementId, p_refund: refund });
}

/** Operator capture recovery (WS2-2). Authorization (super_admin) is resolved by the
 * signed entrypoint layer; these functions only ever act on provider-verified
 * captured payments bound to an issued quote, and every action is recorded. */
function parseRecoveryInput(input: unknown) {
  const r = record(input, 'commerce.recovery', ['paymentId', 'reason']);
  const paymentId = text(r.paymentId, 'commerce.recovery.paymentId');
  if (!/^pay_[A-Za-z0-9]+$/.test(paymentId)) fail('Recovery payment identity is invalid');
  const reason = text(r.reason, 'commerce.recovery.reason').trim();
  if (!reason || reason.length > 500) fail('Recovery reason is required');
  return { paymentId, reason };
}

async function deterministicRecoveryOperationId(domain: string, paymentId: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`commerce-recovery:${domain}:${paymentId}`));
  const hex = [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

async function resolveRecoveryPayment(database: Database, provider: CommerceProvider, productId: string, paymentId: string) {
  const payment = await provider.getPayment(paymentId);
  if (payment.id !== paymentId || payment.status !== 'captured' || payment.captured !== true
    || !Number.isInteger(payment.amount) || payment.amount < 1
    || typeof payment.currency !== 'string' || !/^[A-Z]{3}$/.test(payment.currency)
    || !Number.isInteger(payment.created_at) || payment.created_at < 1
    || (payment.amount_refunded !== undefined && (!Number.isInteger(payment.amount_refunded) || payment.amount_refunded < 0 || payment.amount_refunded > payment.amount))) {
    reject('state_changed', 'Provider payment is not a captured payment eligible for recovery');
  }
  const order = await provider.getOrder(payment.order_id);
  const receiptQuoteId = typeof order.receipt === 'string' ? order.receipt : '';
  const notes = (order.notes ?? {}) as Record<string, unknown>;
  let quoteId: string;
  try { quoteId = uuid(receiptQuoteId, 'commerce.recovery.quoteId'); }
  catch { return reject('state_changed', 'Provider order is not a subscription checkout'); }
  if (notes.subscription_quote_id !== quoteId) reject('state_changed', 'Provider order is not a subscription checkout');
  const quoteRows = await evidenceRows(database, 'subscription_commerce_quotes', `command->>id=eq.${quoteId}&limit=2`);
  if (quoteRows.length !== 1) reject('state_changed', 'No issued quote matches this payment');
  const row = quoteRows[0];
  const rawQuote = row.quote as Record<string, unknown> | undefined;
  if (!rawQuote || typeof rawQuote !== 'object' || Array.isArray(rawQuote)) reject('state_changed', 'No issued quote matches this payment');
  const rawSubject = rawQuote!.subject as Record<string, unknown> | undefined;
  if (!rawSubject || typeof rawSubject !== 'object') reject('state_changed', 'Issued quote differs from its retained owner scope');
  const quoteActor: CommerceActor = {
    actorId: uuid(rawQuote!.actorId, 'commerce.recovery.quoteActor'),
    subject: { kind: choice(rawSubject!.kind, 'commerce.recovery.subject.kind', ['user', 'organization']), id: uuid(rawSubject!.id, 'commerce.recovery.subject.id') },
    audience: text(rawQuote!.audience, 'commerce.recovery.audience'),
  };
  const subscriptionId = uuid(rawQuote!.subscriptionId, 'commerce.recovery.subscriptionId');
  if (uuid(rawQuote!.productId, 'commerce.recovery.productId') !== productId) reject('state_changed', 'Quote product differs from recovery product');
  let quote: CommerceQuote;
  try { quote = scopedQuote(row.quote, quoteActor, subscriptionId, productId); }
  catch { return reject('state_changed', 'Issued quote differs from its retained owner scope'); }
  try { verifyCommerceOrder(quote, order); }
  catch { return reject('state_changed', 'Provider order differs from the issued quote'); }
  return { payment, order, quote, quoteRow: row, actor: quoteActor };
}

/** Settle a captured payment whose purchase never completed (expired quote and/or
 * unrecorded order). Timeliness is judged from the provider payment itself
 * (created inside the quote window); upgrade/renew additionally require the
 * signed capture row, mirroring the user settle path. Idempotent per payment. */
export async function recoverCapturedCommercePayment(database: Database, provider: CommerceProvider | undefined, operatorActorId: string, productIdValue: string, input: unknown) {
  const operatorId = uuid(operatorActorId, 'commerce.recovery.operator');
  const productId = uuid(productIdValue, 'commerce.recovery.productId');
  const { paymentId, reason } = parseRecoveryInput(input);
  if (!provider) throw new CatalogPersistenceError('Subscription payment owner unavailable');
  const { payment, order, quote, quoteRow, actor } = await resolveRecoveryPayment(database, provider, productId, paymentId);
  if ((payment.amount_refunded ?? 0) !== 0) reject('state_changed', 'Payment has already been refunded');
  const paymentCreatedMs = integer(payment.created_at * 1000, 'commerce.recovery.paymentCreatedAt', 1);
  if (paymentCreatedMs < quote.createdAt || paymentCreatedMs + 999 >= quote.validUntil) reject('state_changed', 'Payment was not captured within the quote window');
  if (payment.amount !== quote.amountMinor || payment.currency !== quote.currency) reject('state_changed', 'Payment amount differs from the issued quote');
  const already = await evidenceRows(database, 'subscription_commerce_settlements', `command->>provider_payment_id=eq.${paymentId}&limit=2`);
  if (already.length > 1) fail('Commerce settlement evidence must resolve exactly once');
  if (already.length === 1) return { kind: 'already_settled' as const, settlementId: text(already[0].id, 'commerce.recovery.settlement'), quoteId: quote.id, subscriptionId: quote.subscriptionId, paymentId };
  const settledForQuote = await evidenceRows(database, 'subscription_commerce_settlements', `command->>quote_id=eq.${quote.id}&limit=1`);
  if (settledForQuote.length) reject('state_changed', 'Quote was already settled by another payment; refund this capture instead');
  let recoveredOrder = false;
  if (quoteRow.provider_order_id === null) {
    const orderOperationId = typeof quoteRow.order_operation_id === 'string' ? quoteRow.order_operation_id : null;
    if (!orderOperationId) reject('state_changed', 'No retained order reservation exists for this quote');
    const prior = await evidenceRows(database, 'subscription_commerce_operations', `operation_id=eq.${orderOperationId}&limit=2`);
    if (prior.length !== 1) fail('Retained order reservation unavailable');
    const originalIdentity = prior[0].identity as Record<string, unknown> | undefined;
    if (!originalIdentity || (originalIdentity.request as Record<string, unknown> | undefined)?.kind !== 'order') reject('state_changed', 'Retained order reservation differs');
    const issued = record(await database.rpc('complete_subscription_commerce_order', { p_identity: originalIdentity, p_order: order }),
      'commerce.recovery.issued', ['kind', 'operationId', 'quoteId', 'order']);
    if (issued.kind !== 'order' || issued.operationId !== orderOperationId || issued.quoteId !== quote.id) fail('Recovered order acknowledgement differs');
    recoveredOrder = true;
  } else if (quoteRow.provider_order_id !== order.id) {
    reject('state_changed', 'Retained order differs from the provider order for this payment');
  }
  const captures = await retainedCaptures(database, quote);
  const capture = retainedCaptureForPayment(captures, payment.id);
  if ((quote.purpose === 'upgrade' || quote.purpose === 'renew') && !capture) {
    reject('state_changed', 'Upgrade or renewal recovery requires the signed capture; refund the payment instead');
  }
  const target = quote.purpose !== 'retake' ? await published(database, quote.revisionId, productId) : undefined;
  const stored = quote.stateVersion === 0 ? null : await readSubscriptionLifecycle(database, quote.subscriptionId, productId, quote.subject);
  if (stored && (stored.state.version !== quote.stateVersion || stored.state.revisionId !== quote.expectedRevisionId)) reject('state_changed', 'Subscription state changed since the quote was issued');
  const transition = target && stored && (quote.purpose === 'upgrade' || quote.purpose === 'renew') ? await paidTransition(database, stored, target, quote.revisionId, quote.purpose) : undefined;
  if ((quote.purpose === 'upgrade' || quote.purpose === 'renew') && !transition) reject('state_changed', 'Initialized subscription transition required before payment');
  const operationId = await deterministicRecoveryOperationId('settle', paymentId);
  const identity = {
    operationId, actorId: actor.actorId, subject: actor.subject, audience: actor.audience, productId,
    request: { kind: 'settle', subscriptionId: quote.subscriptionId, subject: quote.subject, expectedVersion: quote.stateVersion, expectedRevisionId: quote.expectedRevisionId, quoteId: quote.id, reconcile: true },
  };
  const priorSettle = await evidenceRows(database, 'subscription_commerce_operations', `operation_id=eq.${operationId}&limit=2`);
  if (priorSettle.length === 1 && priorSettle[0].receipt !== null && priorSettle[0].receipt !== undefined) {
    return { kind: 'settled' as const, operationId, settlementId: operationId, quoteId: quote.id, subscriptionId: quote.subscriptionId, paymentId, purpose: quote.purpose, recoveredOrder, replayed: true };
  }
  if (!priorSettle.length) {
    await database.rpc('reserve_subscription_commerce_operation', {
      p_identity: identity,
      p_evidence: { quoteId: quote.id, recovery: { operatorId, reason, paymentId } },
    }, 'void');
  }
  const settlement = verifyCommercePayment(quote, order, payment, operationId, capture ? Date.now() : paymentCreatedMs, capture);
  await settleVerifiedCommercePayment(database, identity, actor, productId, quote, order, payment, settlement, capture, transition, stored);
  return { kind: 'settled' as const, operationId, settlementId: operationId, quoteId: quote.id, subscriptionId: quote.subscriptionId, paymentId, purpose: quote.purpose, recoveredOrder };
}

/** Refund a captured payment that was never settled (stranded second capture or
 * expired-quote payment the operator chooses not to settle). Full remaining
 * captured amount; idempotent per payment; recorded as its own evidence kind so
 * settled-refund readers are unaffected. */
export async function refundCapturedCommercePayment(database: Database, provider: CommerceProvider | undefined, operatorActorId: string, productIdValue: string, input: unknown) {
  const operatorId = uuid(operatorActorId, 'commerce.recovery.operator');
  const productId = uuid(productIdValue, 'commerce.recovery.productId');
  const { paymentId, reason } = parseRecoveryInput(input);
  if (!provider) throw new CatalogPersistenceError('Subscription payment owner unavailable');
  const { payment, quote } = await resolveRecoveryPayment(database, provider, productId, paymentId);
  const refundable = payment.amount - (payment.amount_refunded ?? 0);
  if (refundable < 1) reject('state_changed', 'Payment has already been refunded');
  const settled = await evidenceRows(database, 'subscription_commerce_settlements', `command->>provider_payment_id=eq.${paymentId}&limit=1`);
  if (settled.length) reject('state_changed', 'Payment already settled; use the normal refund path');
  const existing = await evidenceRows(database, 'subscription_commerce_capture_refunds', `command->>provider_payment_id=eq.${paymentId}&limit=1`);
  if (existing.length === 1) {
    const row = existing[0];
    return { kind: 'refunded' as const, operationId: text(row.operation_id, 'commerce.recovery.refundOperation'), refundId: text(row.refund_id, 'commerce.recovery.refundId'), paymentId, amountMinor: integer(Number(row.amount_minor), 'commerce.recovery.refundAmount', 1), currency: text(row.currency, 'commerce.recovery.refundCurrency'), replayed: true };
  }
  const operationId = await deterministicRecoveryOperationId('refund-without-settlement', paymentId);
  const refund = await provider.createRefund(paymentId, {
    amount: refundable, receipt: operationId,
    notes: { subscription_recovery_refund_operation_id: operationId, subscription_quote_id: quote.id },
  });
  if (refund.payment_id !== paymentId || refund.currency !== payment.currency || refund.amount !== refundable
    || refund.notes.subscription_recovery_refund_operation_id !== operationId || refund.notes.subscription_quote_id !== quote.id) {
    fail('Provider refund identity differs');
  }
  const receipt = record(await database.rpc('record_subscription_commerce_refund_without_settlement', {
    p_identity: { operationId, actorId: operatorId },
    p_refund: { quote_id: quote.id, subscription_id: quote.subscriptionId, subject: quote.subject, product_id: productId, provider_payment_id: paymentId, provider_order_id: payment.order_id, refund_id: refund.id, amount_minor: refundable, currency: payment.currency, reason },
  }), 'commerce.recoveryRefund', ['kind', 'operationId', 'refundId', 'providerPaymentId', 'amountMinor', 'currency']);
  if (receipt.kind !== 'refund_without_settlement' || receipt.operationId !== operationId || receipt.refundId !== refund.id
    || receipt.providerPaymentId !== paymentId || Number(receipt.amountMinor) !== refundable || receipt.currency !== payment.currency) {
    fail('Recovery refund acknowledgement differs');
  }
  return { kind: 'refunded' as const, operationId, refundId: refund.id, paymentId, amountMinor: refundable, currency: payment.currency };
}
