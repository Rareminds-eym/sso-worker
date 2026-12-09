import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Env, QueueMessage } from '../../types';

const mocks = vi.hoisted(() => ({ query: vi.fn(), queryOne: vi.fn(), mutate: vi.fn(), update: vi.fn(), capture: vi.fn() }));
vi.mock('../../lib/db', () => ({ db: () => mocks }));
vi.mock('../../lib/subscriptions/commerce-persistence', () => ({ recordSubscriptionCommerceCapture: mocks.capture }));
vi.mock('../bulk-import-adapters', () => ({
  BULK_CREATE_MESSAGE_TYPES: {}, BULK_PARSE_MESSAGE_TYPES: [],
  learnerBulkImport: { parseMessageType: 'test.parse', createMessageType: 'test.create', itemKey: 'items' },
  handleCreateFacultyBatch: vi.fn(), handleCreateLearnerBatch: vi.fn(),
  handleParseCsvQueue: vi.fn(), handleParseFacultyCsvQueue: vi.fn(),
  handleCreateTeacherBatch: vi.fn(), handleParseTeacherCsvQueue: vi.fn(),
}));
import { routeQueueMessage } from '../queue-router';

const orderId = 'order_Synthetic1';
const envelope = () => ({ event_id: 'a'.repeat(64), event_type: 'payment.captured',
  payload: { payment: { entity: { order_id: orderId } } },
  verification: { kind: 'razorpay_hmac_sha256', bodySha256: 'a'.repeat(64), receivedAt: 1000 },
  capture: { orderId, paymentId: 'pay_Synthetic1', capturedAt: 900, paymentCreatedAt: 800,
    amountMinor: 9900, currency: 'INR' } });
const message = () => ({ ack: vi.fn(), retry: vi.fn() }) as unknown as QueueMessage<ReturnType<typeof envelope>>;

describe('canonical subscription capture queue ownership', () => {
  beforeEach(() => {
    vi.resetAllMocks();
    mocks.query.mockResolvedValue([{ command: { provider_order_id: orderId } }]);
    mocks.capture.mockResolvedValue({ eventId: 'a'.repeat(64) });
    mocks.queryOne.mockResolvedValue(null);
  });
  it('persists the full verified envelope before acknowledgement and avoids legacy fulfillment', async () => {
    const body = envelope(), msg = message();
    mocks.capture.mockImplementation(async () => { expect(msg.ack).not.toHaveBeenCalled(); });
    await routeQueueMessage({} as Env, msg, body);
    expect(mocks.capture).toHaveBeenCalledWith(mocks, body);
    expect(msg.ack).toHaveBeenCalledOnce();
    expect(mocks.mutate).not.toHaveBeenCalled();
    expect(mocks.queryOne).not.toHaveBeenCalled();
  });
  it('replays through the immutable capture owner even if a legacy event exists', async () => {
    mocks.queryOne.mockResolvedValue({ status: 'completed' });
    await routeQueueMessage({} as Env, message(), envelope());
    expect(mocks.capture).toHaveBeenCalledOnce();
    expect(mocks.queryOne).not.toHaveBeenCalled();
  });
  it('never forwards canonical order.paid to legacy fulfillment or invents capture evidence', async () => {
    const msg = message();
    await routeQueueMessage({} as Env, msg, { event_id: 'b'.repeat(64), event_type: 'order.paid',
      payload: { order: { entity: { id: orderId } } } });
    expect(msg.ack).toHaveBeenCalledOnce();
    expect(mocks.capture).not.toHaveBeenCalled();
    expect(mocks.mutate).not.toHaveBeenCalled();
  });
  it('does not acknowledge failed or conflicting capture persistence', async () => {
    mocks.capture.mockRejectedValue(new Error('conflicting capture'));
    const msg = message();
    await expect(routeQueueMessage({} as Env, msg, envelope())).rejects.toThrow('conflicting capture');
    expect(msg.ack).not.toHaveBeenCalled();
    expect(mocks.mutate).not.toHaveBeenCalled();
  });
  it.each([undefined, 'bad/order'])('rejects malformed order identity %s', async order => {
    const body = envelope();
    body.payload.payment.entity.order_id = order as string;
    const msg = message();
    await expect(routeQueueMessage({} as Env, msg, body)).rejects.toThrow('order identity');
    expect(msg.ack).not.toHaveBeenCalled();
    expect(mocks.capture).not.toHaveBeenCalled();
  });
  it.each([[{ command: { provider_order_id: orderId } }, { command: { provider_order_id: orderId } }],
    [{ command: { provider_order_id: 'order_Foreign' } }], null])('rejects ambiguous owner lookup', async rows => {
    mocks.query.mockResolvedValue(rows);
    const msg = message();
    await expect(routeQueueMessage({} as Env, msg, envelope())).rejects.toThrow(/quote identity|evidence unavailable/);
    expect(msg.ack).not.toHaveBeenCalled();
  });
  it('surfaces lookup failure without substituting legacy handling', async () => {
    mocks.query.mockRejectedValue(new Error('owner unavailable'));
    const msg = message();
    await expect(routeQueueMessage({} as Env, msg, envelope())).rejects.toThrow('owner unavailable');
    expect(mocks.mutate).not.toHaveBeenCalled();
    expect(msg.ack).not.toHaveBeenCalled();
  });
  it('dispatches legacy orders directly only after the provider confirms noncanonical ownership', async () => {
    mocks.query.mockResolvedValue([]);
    const body = envelope(), msg = message();
    const getOrder = vi.fn().mockResolvedValue({ id: orderId, notes: { type: 'subscription' } });
    const dispatch = vi.fn().mockResolvedValue(new Response('ok', { status: 200 }));
    vi.stubGlobal('fetch', dispatch);
    const env = { PAYMENT_WORKER: { getOrder }, SKILLPASSPORT_URL: 'https://sp.example', INTERNAL_WEBHOOK_SECRET: 'secret' } as unknown as Env;
    await routeQueueMessage(env, msg, body);
    expect(getOrder).toHaveBeenCalledWith(orderId);
    expect(mocks.capture).not.toHaveBeenCalled();
    expect(mocks.mutate).toHaveBeenCalledWith('events', expect.objectContaining({ payload: body.payload, status: 'processing' }));
    expect(dispatch).toHaveBeenCalledWith('https://sp.example/api/internal/webhooks/payment', expect.objectContaining({
      method: 'POST',
      headers: expect.objectContaining({ Authorization: 'Bearer secret', 'X-Webhook-Event': 'payment.captured' }),
      body: JSON.stringify(body.payload),
    }));
    expect(mocks.update).toHaveBeenCalledWith('events', expect.objectContaining({ event_id: `eq.${'a'.repeat(64)}` }), expect.objectContaining({ status: 'completed' }));
    expect(msg.ack).toHaveBeenCalledOnce();
    vi.unstubAllGlobals();
  });
  it('does not acknowledge when legacy dispatch fails, so the queue can redeliver', async () => {
    mocks.query.mockResolvedValue([]);
    const body = envelope(), msg = message();
    const getOrder = vi.fn().mockResolvedValue({ id: orderId, notes: { type: 'subscription' } });
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('upstream down', { status: 502 })));
    const env = { PAYMENT_WORKER: { getOrder }, SKILLPASSPORT_URL: 'https://sp.example', INTERNAL_WEBHOOK_SECRET: 'secret' } as unknown as Env;
    await expect(routeQueueMessage(env, msg, body)).rejects.toThrow('Fulfillment failed with status 502');
    expect(msg.ack).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });
  it('never redispatches a completed legacy event on redelivery', async () => {
    mocks.query.mockResolvedValue([]);
    mocks.queryOne.mockResolvedValue({ status: 'completed' });
    const msg = message();
    const getOrder = vi.fn().mockResolvedValue({ id: orderId, notes: { type: 'subscription' } });
    const dispatch = vi.fn().mockResolvedValue(new Response('ok', { status: 200 }));
    vi.stubGlobal('fetch', dispatch);
    const env = { PAYMENT_WORKER: { getOrder }, SKILLPASSPORT_URL: 'https://sp.example', INTERNAL_WEBHOOK_SECRET: 'secret' } as unknown as Env;
    await routeQueueMessage(env, msg, envelope());
    expect(dispatch).not.toHaveBeenCalled();
    expect(mocks.mutate).not.toHaveBeenCalled();
    expect(msg.ack).toHaveBeenCalledOnce();
    vi.unstubAllGlobals();
  });
  it('holds a capture that races the canonical create-order acknowledgement', async () => {
    mocks.query.mockResolvedValue([]);
    const getOrder = vi.fn().mockResolvedValue({ id: orderId, notes: { subscription_quote_id: 'synthetic-quote' } });
    const msg = message();
    await expect(routeQueueMessage({ PAYMENT_WORKER: { getOrder } } as unknown as Env, msg, envelope()))
      .rejects.toThrow('awaiting retained quote');
    expect(msg.ack).not.toHaveBeenCalled();
    expect(mocks.mutate).not.toHaveBeenCalled();
  });
  it('does not substitute legacy processing when the payment owner is missing', async () => {
    mocks.query.mockResolvedValue([]);
    const msg = message();
    await expect(routeQueueMessage({} as Env, msg, envelope())).rejects.toThrow('order owner unavailable');
    expect(msg.ack).not.toHaveBeenCalled();
    expect(mocks.mutate).not.toHaveBeenCalled();
  });
  it.each([{ id: 'order_Foreign', notes: {} }, { id: orderId, notes: null }])('rejects invalid provider classification', async order => {
    mocks.query.mockResolvedValue([]);
    const getOrder = vi.fn().mockResolvedValue(order), msg = message();
    await expect(routeQueueMessage({ PAYMENT_WORKER: { getOrder } } as unknown as Env, msg, envelope()))
      .rejects.toThrow('classification unavailable');
    expect(msg.ack).not.toHaveBeenCalled();
    expect(mocks.mutate).not.toHaveBeenCalled();
  });
});
