import { describe, it, expect, vi, beforeEach } from "vitest";
import { SsoWorker } from "../index";
import type { Env } from "../types";

vi.mock("../lib/db", () => ({
  db: vi.fn(),
}));

import { db } from "../lib/db";

const mockCtx = { waitUntil: vi.fn(), passThroughOnException: vi.fn(), props: undefined } as unknown as ExecutionContext;
const mockEnv = {
  SUPABASE_URL: "https://test.supabase.co",
  SUPABASE_SERVICE_ROLE_KEY: "test-key",
} as Env;

function workerWithRpc(rpcImpl: (fn: string, args?: Record<string, unknown>) => Promise<unknown>) {
  vi.mocked(db).mockReturnValue({ rpc: rpcImpl } as never);
  return new SsoWorker(mockCtx, mockEnv);
}

describe("Career AI credit RPCs", () => {
  it("does not dispatch retired credit balance snapshots", async () => {
    const queries: string[] = [];
    vi.mocked(db).mockReturnValue({ rpc: async () => 0, query: async (path: string) => { queries.push(path); return []; },
      update: async () => undefined } as never);
    const worker = new SsoWorker(mockCtx, mockEnv);
    await worker.scheduled({} as ScheduledEvent);
    expect(queries.some(path => path.includes('ai_credit_sync_outbox'))).toBe(false);
  });

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("getCareerCredits delegates to the grant-once SQL function", async () => {
    const balance = { ok: true, account_id: "acct-1", product_id: "912d5049-e195-46e9-a319-49e3502bf7e7", granted_credits: "30", spent_credits: "0", remaining_credits: "30", revision: 1 };
    const worker = workerWithRpc(async (fn, args) => {
      expect(fn).toBe("get_career_credits");
      expect(args).toEqual({ p_user_id: "u-1" });
      return balance;
    });
    expect(await worker.getCareerCredits("u-1")).toEqual(balance);
  });

  it("does not expose the retired legacy admission RPC", () => {
    const worker = workerWithRpc(async () => { throw new Error('Must not call legacy admission'); });
    expect('beginCareerOperation' in worker).toBe(false);
  });

  it("settleCareerInvocation defaults cost_state to resolved and validates input", async () => {
    const settled = { ok: true, duplicate: false, credits_used: "1.2" };
    const worker = workerWithRpc(async (fn, args) => {
      expect(fn).toBe("settle_career_invocation");
      expect(args).toMatchObject({ p_invocation_id: "inv-1", p_cost_state: "resolved" });
      return settled;
    });
    const res = await worker.settleCareerInvocation({
      invocationId: "inv-1", logId: "log-1", costUsd: "0.001",
      inputTokens: 10, outputTokens: 5, invocationStatus: "succeeded", durationMs: 100,
    });
    expect(res).toEqual(settled);
    await expect(worker.settleCareerInvocation({
      invocationId: "", logId: null, costUsd: null,
      inputTokens: null, outputTokens: null, invocationStatus: "succeeded", durationMs: null,
    })).rejects.toThrowError(/required/);
  });

  it("finish and waive delegate with strict args", async () => {
    const worker = workerWithRpc(async (fn, args) => {
      if (fn === "finish_career_operation") {
        expect(args).toEqual({ p_operation_record_id: "op-1", p_state: "completed" });
        return { ok: true, state: "completed" };
      }
      expect(fn).toBe("waive_career_invocation");
      expect(args).toEqual({ p_invocation_id: "inv-1", p_operator: "ops", p_reason: "lost log" });
      return { ok: true, cost_state: "waived" };
    });
    expect(await worker.finishCareerOperation({ operationRecordId: "op-1", state: "completed" }))
      .toEqual({ ok: true, state: "completed" });
    expect(await worker.waiveCareerInvocation({ invocationId: "inv-1", operator: "ops", reason: "lost log" }))
      .toEqual({ ok: true, cost_state: "waived" });
    await expect(worker.waiveCareerInvocation({ invocationId: "i", operator: "", reason: "r" }))
      .rejects.toThrowError(/required/);
  });
});
