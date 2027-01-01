import { describe, expect, it } from 'vitest';
import {
  CommerceRejection, reconcileCommercePayment, verifyCommerceOrder,
  type CommerceOrder, type CommercePayment, type CommerceQuote,
} from '../lib/subscriptions/commerce';
import { CatalogPersistenceError } from '../lib/subscriptions/repository';
import { CatalogValidationError } from '../lib/subscriptions/validation';

const quote: CommerceQuote = {
  id: 'a0000000-0000-4000-8000-000000000001', actorId: 'a0000000-0000-4000-8000-000000000002',
  subscriptionId: 'b0000000-0000-4000-8000-000000000001', productId: 'c0000000-0000-4000-8000-000000000001',
  subject: { kind: 'user', id: 'a0000000-0000-4000-8000-000000000002' }, audience: 'school',
  stateVersion: 1, expectedRevisionId: 'd0000000-0000-4000-8000-000000000001',
  planId: 'e0000000-0000-4000-8000-000000000001', revisionId: 'd0000000-0000-4000-8000-000000000001',
  purpose: 'purchase', referenceId: null, priceId: 'f0000000-0000-4000-8000-000000000001',
  amountMinor: 499900, currency: 'INR', minorUnit: 2,
  periodStartsAt: 1800000000000, periodEndsAt: 1800001000000, createdAt: 1800000000000, validUntil: 1800003600000,
};

const order = (overrides: Partial<CommerceOrder> = {}): CommerceOrder => ({
  id: 'order_123', amount: 499900, currency: 'INR', receipt: quote.id, status: 'paid',
  notes: { subscription_quote_id: quote.id, subscription_id: quote.subscriptionId },
  ...overrides,
});

const payment = (overrides: Partial<CommercePayment> = {}): CommercePayment => ({
  id: 'pay_123', order_id: 'order_123', amount: 499900, currency: 'INR', status: 'captured',
  captured: true, amount_refunded: 0, created_at: 1800000000,
  ...overrides,
});

function captureError(run: () => unknown): unknown {
  try { run(); } catch (error) { return error; }
  throw new Error('Expected the call to throw');
}

describe('deterministic commerce rejections', () => {
  it('verifyCommerceOrder rejects a mismatched provider order with a coded rejection', () => {
    const caught = captureError(() => verifyCommerceOrder(quote, order({ amount: 100 })));
    expect(caught).toBeInstanceOf(CommerceRejection);
    expect(caught).toBeInstanceOf(CatalogPersistenceError);
    expect(caught).toMatchObject({ code: 'order_unavailable' });
  });

  it('verifyCommerceOrder accepts the exact issued order', () => {
    const issued = order();
    expect(verifyCommerceOrder(quote, issued)).toBe(issued);
  });

  it('reconcileCommercePayment requires reconciliation for pending or refunded evidence', () => {
    expect(captureError(() => reconcileCommercePayment(quote, order(), { items: [payment({ status: 'authorized', captured: false })] })))
      .toMatchObject({ code: 'reconciliation_required' });
    expect(captureError(() => reconcileCommercePayment(quote, order(), { items: [payment({ amount_refunded: 100 })] })))
      .toMatchObject({ code: 'reconciliation_required' });
  });

  it('reconcileCommercePayment requires reconciliation for multiple captures', () => {
    const second = payment({ id: 'pay_999' });
    expect(captureError(() => reconcileCommercePayment(quote, order(), { items: [payment(), second] })))
      .toMatchObject({ code: 'reconciliation_required' });
  });

  it('reconcileCommercePayment keeps zero captures retryable (validation error, not a rejection)', () => {
    let caught: unknown;
    try {
      reconcileCommercePayment(quote, order(), { items: [payment({ status: 'failed', captured: false })] });
    } catch (error) { caught = error; }
    expect(caught).toBeInstanceOf(CatalogValidationError);
    expect(caught).not.toBeInstanceOf(CommerceRejection);
  });

  it('reconcileCommercePayment returns the single captured payment', () => {
    expect(reconcileCommercePayment(quote, order(), { items: [payment()] }).id).toBe('pay_123');
  });
});
