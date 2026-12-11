import { db } from '@/lib/db';
import type { Env } from '@/types';

/** Decimal strings cross the RPC boundary; PostgreSQL owns arithmetic. */
export interface AiWalletAccount {
  account_id: string;
  scope: string;
  granted_credits: string;
  spent_credits: string;
  reserved_credits: string;
  available_credits: string;
  revision: number;
}
export interface AiWalletResult {
  ok: boolean;
  error?: string;
  duplicate?: boolean;
  product_id?: string;
  accounts?: AiWalletAccount[];
  operation_record_id?: string;
  state?: string;
  credits_used?: string;
  reserved_credits?: string;
  required_credits?: string;
  available_credits?: string;
}
export interface AiWalletOperationResult extends AiWalletResult {
  execution_id?: string;
  feature_key?: string;
  payload_hash?: string;
  funding_policy_id?: string;
  allocations?: Array<{ account_id: string; priority: number; reserved_credits: string; spent_credits: string | null }>;
  invocations?: Array<{ invocation_id: string; model: string; state: string; log_id: string | null; cost_usd: string | null }>;
}
export interface ReserveAiCreditsInput {
  userId: string;
  productId: string;
  featureKey: string;
  operationId: string;
  executionId: string;
  payloadHash: string;
  maxCredits: string;
}
export type BeginAiCreditExecutionInput = Omit<ReserveAiCreditsInput, 'maxCredits'>;
export interface RecordAiCreditInvocationInput {
  operationRecordId: string;
  invocationId: string;
  model: string;
  transition: 'prepared' | 'dispatched' | 'resolved' | 'not_dispatched';
  logId?: string;
  costUsd?: string;
}

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function uuid(value: unknown, label: string): asserts value is string {
  if (typeof value !== 'string' || !uuidPattern.test(value)) throw new Error(`${label} must be a UUID`);
}
function text(value: unknown, label: string, max: number): asserts value is string {
  if (typeof value !== 'string' || !value.trim() || value.length > max) throw new Error(`${label} is invalid`);
}
function decimal(value: unknown, label: string, positive = false): asserts value is string {
  if (typeof value !== 'string' || !/^(?:0|[1-9]\d{0,11})(?:\.\d{1,12})?$/.test(value)
    || (positive && !/[1-9]/.test(value))) throw new Error(`${label} must be a bounded decimal string`);
}

/** Trusted service-binding API only. Callers derive identity and authorize the
 * registered feature before admission; they verify Gateway cost evidence before
 * recording resolution. There is deliberately no browser/HTTP mutation route. */
export function aiCreditWallet(env: Env) {
  return {
    begin(input: BeginAiCreditExecutionInput): Promise<AiWalletResult> {
      uuid(input.userId, 'userId'); uuid(input.productId, 'productId');
      if (typeof input.featureKey !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,95}$/.test(input.featureKey)) throw new Error('featureKey is invalid');
      text(input.operationId, 'operationId', 128); text(input.executionId, 'executionId', 128); text(input.payloadHash, 'payloadHash', 256);
      return db(env).rpc('begin_ai_wallet_execution', { p_user_id: input.userId, p_product_id: input.productId, p_feature_key: input.featureKey,
        p_operation_id: input.operationId, p_execution_id: input.executionId, p_payload_hash: input.payloadHash });
    },
    balance(userId: string, productId: string): Promise<AiWalletResult> {
      uuid(userId, 'userId'); uuid(productId, 'productId');
      return db(env).rpc('get_ai_wallet_balance', { p_user_id: userId, p_product_id: productId });
    },
    get(userId: string, productId: string): Promise<AiWalletResult> {
      uuid(userId, 'userId'); uuid(productId, 'productId');
      return db(env).rpc('get_ai_wallet', { p_user_id: userId, p_product_id: productId });
    },
    operation(userId: string, productId: string, operationId: string): Promise<AiWalletOperationResult> {
      uuid(userId, 'userId'); uuid(productId, 'productId'); text(operationId, 'operationId', 128);
      return db(env).rpc('get_ai_wallet_operation', { p_user_id: userId, p_product_id: productId, p_operation_id: operationId });
    },
    reserve(input: ReserveAiCreditsInput): Promise<AiWalletResult> {
      uuid(input.userId, 'userId'); uuid(input.productId, 'productId');
      if (typeof input.featureKey !== 'string' || !/^[a-z0-9][a-z0-9._-]{0,95}$/.test(input.featureKey)) throw new Error('featureKey is invalid');
      text(input.operationId, 'operationId', 128); text(input.executionId, 'executionId', 128);
      text(input.payloadHash, 'payloadHash', 256); decimal(input.maxCredits, 'maxCredits', true);
      return db(env).rpc('reserve_ai_wallet_operation', {
        p_user_id: input.userId, p_product_id: input.productId, p_feature_key: input.featureKey,
        p_operation_id: input.operationId, p_execution_id: input.executionId,
        p_payload_hash: input.payloadHash, p_max_credits: input.maxCredits,
      });
    },
    record(input: RecordAiCreditInvocationInput): Promise<AiWalletResult> {
      uuid(input.operationRecordId, 'operationRecordId'); uuid(input.invocationId, 'invocationId');
      text(input.model, 'model', 256);
      if (!['prepared', 'dispatched', 'resolved', 'not_dispatched'].includes(input.transition)) throw new Error('transition is invalid');
      if (input.transition === 'resolved') {
        text(input.logId, 'logId', 256); decimal(input.costUsd, 'costUsd');
      } else if (input.logId !== undefined || input.costUsd !== undefined) throw new Error('Cost evidence is only valid for resolution');
      return db(env).rpc('record_ai_wallet_invocation', {
        p_operation_id: input.operationRecordId, p_invocation_id: input.invocationId,
        p_model: input.model, p_transition: input.transition,
        p_log_id: input.logId ?? null, p_cost_usd: input.costUsd ?? null,
      });
    },
    finalize(operationRecordId: string, noDispatch = false): Promise<AiWalletResult> {
      uuid(operationRecordId, 'operationRecordId');
      if (typeof noDispatch !== 'boolean') throw new Error('noDispatch must be boolean');
      return db(env).rpc('finalize_ai_wallet_operation', { p_operation_id: operationRecordId, p_no_dispatch: noDispatch });
    },
  };
}
