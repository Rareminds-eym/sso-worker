import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../types";

vi.mock("../lib/audit", () => ({ audit: vi.fn() }));
vi.mock("../lib/rate-limit", () => ({ endpointRateLimit: vi.fn().mockResolvedValue(false) }));
vi.mock("../lib/hash", () => ({
  hashPassword: vi.fn().mockResolvedValue("pw-hash"),
  hashToken: vi.fn(), verifyPassword: vi.fn(),
}));

const ORG = "org-school-1";
type Membership = { user_id: string; org_id: string; status: string; roles: string[] };
let memberships: Membership[];
const queries: string[] = [];
const update = vi.fn().mockResolvedValue(undefined);
vi.mock("../lib/db", () => ({
  db: () => ({
    query: vi.fn(async (path: string) => {
      queries.push(path);
      if (!path.startsWith("memberships?")) return [];
      return memberships.map(({ roles, ...row }) => ({
        ...row, membership_roles: roles.map((name) => ({ roles: { name } })),
      }));
    }),
    update,
  }),
}));

const { performAdminResetPassword } = await import("../routes/change-password");
const reset = (overrides: Partial<Parameters<typeof performAdminResetPassword>[2]> = {}) =>
  performAdminResetPassword({} as Env, { waitUntil: vi.fn() } as unknown as ExecutionContext, {
    admin_user_id: "admin", admin_org_id: ORG,
    target_user_id: "teacher", new_password: "Valid-Password-123!", ...overrides,
  });
const member = (user_id: string, roles: string[], org_id = ORG, status = "active"): Membership => ({ user_id, org_id, status, roles });

beforeEach(() => {
  memberships = [member("admin", ["school_admin"]), member("teacher", ["school_educator"])];
  queries.length = 0;
  update.mockClear();
});

describe("performAdminResetPassword authorization", () => {
  it("lets an org admin reset a single-org member", async () => {
    expect(await reset()).toMatchObject({ success: true });
    expect(update).toHaveBeenCalled();
  });

  it("requires the admin organization", async () => {
    expect(await reset({ admin_org_id: undefined })).toMatchObject({ status: 400 });
    expect(update).not.toHaveBeenCalled();
  });

  it("answers an unknown target with the same 403 and never looks the user up directly", async () => {
    memberships = [member("admin", ["school_admin"])];
    expect(await reset({ target_user_id: "missing" })).toMatchObject({ status: 403 });
    expect(queries.some((path) => path.startsWith("users?"))).toBe(false);
    expect(update).not.toHaveBeenCalled();
  });

  it.each([
    ["the caller has no admin role in the organization", [member("admin", ["school_educator"]), member("teacher", ["school_educator"])]],
    ["the caller's admin membership is not active", [member("admin", ["school_admin"], ORG, "suspended"), member("teacher", ["school_educator"])]],
    ["the caller is an admin of another organization only", [member("admin", ["school_admin"], "other-org"), member("teacher", ["school_educator"])]],
    ["the target is not in the organization", [member("admin", ["school_admin"]), member("teacher", ["school_educator"], "other-org")]],
    ["the target's membership is not active", [member("admin", ["school_admin"]), member("teacher", ["school_educator"], ORG, "inactive")]],
    ["the target also belongs to another organization", [member("admin", ["school_admin"]), member("teacher", ["school_educator"]), member("teacher", ["learner"], "other-org")]],
    ["the target has a suspended membership elsewhere", [member("admin", ["school_admin"]), member("teacher", ["school_educator"]), member("teacher", ["learner"], "other-org", "suspended")]],
    ["the target is platform staff", [member("admin", ["owner"]), member("teacher", ["rm_manager"])]],
    ["a non-owner admin targets the owner", [member("admin", ["school_admin"]), member("teacher", ["owner"])]],
    ["a non-owner admin targets another admin", [member("admin", ["school_admin"]), member("teacher", ["school_admin"])]],
  ])("refuses when %s", async (_case, rows) => {
    memberships = rows;
    expect(await reset()).toMatchObject({ status: 403 });
    expect(update).not.toHaveBeenCalled();
  });

  it("lets the owner reset another administrator", async () => {
    memberships = [member("admin", ["owner", "school_admin"]), member("teacher", ["school_admin"])];
    expect(await reset()).toMatchObject({ success: true });
    expect(update).toHaveBeenCalled();
  });
});
