import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../types";

vi.mock("../lib/audit", () => ({ audit: vi.fn() }));
vi.mock("../lib/rate-limit", () => ({ endpointRateLimit: vi.fn().mockResolvedValue(false) }));
vi.mock("../lib/hash", () => ({
  hashPassword: vi.fn().mockResolvedValue("pw-hash"),
  hashToken: vi.fn(), verifyPassword: vi.fn(),
}));

const ORG = "org-school-1";
let activeMembers: string[];
const update = vi.fn().mockResolvedValue(undefined);
vi.mock("../lib/db", () => ({
  db: () => ({
    query: vi.fn(async (path: string) => {
      if (path.startsWith("users?")) return [{ id: "teacher" }];
      if (path.startsWith("memberships?") && path.includes(`org_id=eq.${ORG}`)) return activeMembers.map((user_id) => ({ user_id }));
      return [];
    }),
    update,
  }),
}));

const { performAdminResetPassword } = await import("../routes/change-password");
const reset = (overrides: Partial<Parameters<typeof performAdminResetPassword>[2]> = {}) =>
  performAdminResetPassword({} as Env, { waitUntil: vi.fn() } as unknown as ExecutionContext, {
    admin_user_id: "admin", admin_roles: ["school_admin"], admin_org_id: ORG,
    target_user_id: "teacher", new_password: "Valid-Password-123!", ...overrides,
  });

beforeEach(() => {
  activeMembers = ["admin", "teacher"];
  update.mockClear();
});

describe("performAdminResetPassword organization scope", () => {
  it("resets a member of the admin's organization", async () => {
    expect(await reset()).toMatchObject({ success: true });
    expect(update).toHaveBeenCalled();
  });

  it("refuses a target outside the admin's organization", async () => {
    activeMembers = ["admin"];
    expect(await reset()).toMatchObject({ status: 403 });
    expect(update).not.toHaveBeenCalled();
  });

  it("refuses an admin who is not an active member of the organization", async () => {
    activeMembers = ["teacher"];
    expect(await reset()).toMatchObject({ status: 403 });
    expect(update).not.toHaveBeenCalled();
  });

  it("requires the admin organization", async () => {
    expect(await reset({ admin_org_id: undefined })).toMatchObject({ status: 400 });
    expect(update).not.toHaveBeenCalled();
  });
});
