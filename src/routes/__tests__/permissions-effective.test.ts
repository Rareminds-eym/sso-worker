/**
 * Member-permission views read the token's permission set from the database
 * function effective_permissions (single source with get_jwt_claims), so the
 * panel can never show org-scoped-out keys (e.g. recruitment.* in a school).
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

const SCHOOL = "00000000-0000-4000-8000-0000000000b1";
const CALLER = "caller-user";
const TARGET = "target-user";
const RECRUITMENT = ["recruitment.candidates_view", "recruitment.job_create"];
const MEMBER = ["access.manage", "member.invite", "member.remove", "member.role_assign"];

const fake = vi.hoisted(() => ({
  effective: new Map<string, string[]>(),
  roles: new Map<string, { id: string; name: string }[]>(),
  defaults: new Map<string, string[]>(),
  grants: new Map<string, { permission_key: string; granted_by: string | null; created_at: string }[]>(),
  memberships: [] as { id: string; user_id: string; org_id: string; status: string }[],
  rpcCalls: [] as { fn: string; args: Record<string, unknown> }[],
}));

function param(path: string, name: string): string | null {
  const match = new RegExp(`${name}=(?:eq\\.|in\\.\\()?([^&)]+)`).exec(path);
  return match ? decodeURIComponent(match[1]) : null;
}

const database = {
  async queryOne<T>(path: string): Promise<T | null> {
    if (path.startsWith("memberships?id=")) {
      return (fake.memberships.find((m) => m.id === param(path, "id")) ?? null) as T | null;
    }
    if (path.startsWith("memberships?user_id=")) {
      const row = fake.memberships.find((m) => m.user_id === param(path, "user_id") && m.org_id === param(path, "org_id"));
      return (row ? { id: row.id } : null) as T | null;
    }
    if (path.startsWith("organizations?")) return { metadata: { organization_type: "school" } } as T;
    return null;
  },
  async query<T>(path: string): Promise<T[]> {
    if (path.startsWith("membership_roles?")) {
      return (fake.roles.get(param(path, "membership_id")!) ?? []).map((role) => ({ role_id: role })) as T[];
    }
    if (path.startsWith("role_permissions?")) {
      const ids = /role_id=in\.\(([^)]*)\)/.exec(path)![1].split(",").map(decodeURIComponent);
      return ids.flatMap((id) => (fake.defaults.get(id) ?? []).map((permission_key) => ({ permission_key }))) as T[];
    }
    if (path.startsWith("membership_permission_grants?")) return (fake.grants.get(param(path, "membership_id")!) ?? []) as T[];
    if (path.startsWith("memberships?org_id=")) return fake.memberships.filter((m) => m.org_id === param(path, "org_id")) as T[];
    if (path.startsWith("users?")) return [] as T[];
    return [];
  },
  async rpc<T>(fn: string, args: Record<string, unknown>): Promise<T> {
    fake.rpcCalls.push({ fn, args });
    if (fn !== "effective_permissions") throw new Error(`unexpected rpc ${fn}`);
    return (fake.effective.get(`${args.p_user_id}:${args.p_org_id}`) ?? []) as T;
  },
};

vi.mock("../../lib/db", () => ({ db: () => database }));
vi.mock("../../lib/jwt", () => ({ verifyAccessToken: async () => ({ sub: CALLER, org_id: SCHOOL }) }));

const { performGetMemberPermissions, performListOrgMembersWithPermissions, performListPermissionCatalog } =
  await import("../permissions");

beforeEach(() => {
  fake.effective.clear(); fake.roles.clear(); fake.defaults.clear(); fake.grants.clear(); fake.rpcCalls.length = 0;
  fake.memberships = [
    { id: "m-caller", user_id: CALLER, org_id: SCHOOL, status: "active" },
    { id: "m-target", user_id: TARGET, org_id: SCHOOL, status: "active" },
  ];
  // Raw role defaults still contain recruitment.* (owner / company_admin seeds)...
  fake.roles.set("m-caller", [{ id: "r-owner", name: "owner" }, { id: "r-school", name: "school_admin" }]);
  fake.roles.set("m-target", [{ id: "r-company", name: "company_admin" }]);
  fake.defaults.set("r-owner", [...MEMBER, ...RECRUITMENT]);
  fake.defaults.set("r-school", MEMBER);
  fake.defaults.set("r-company", [...MEMBER, ...RECRUITMENT]);
  // ...but the database scopes them out of a school org's effective set.
  fake.effective.set(`${CALLER}:${SCHOOL}`, MEMBER);
  fake.effective.set(`${TARGET}:${SCHOOL}`, MEMBER);
});

describe("member permission views use effective_permissions", () => {
  it("a member's defaults and permissions exclude keys the organization's audience scopes out", async () => {
    const view = await performGetMemberPermissions({} as never, "token", "m-target");
    expect(view.permissions).toEqual([...MEMBER].sort());
    expect(view.defaults).toEqual([...MEMBER].sort());
    expect(view.permissions.some((key) => key.startsWith("recruitment."))).toBe(false);
    expect(fake.rpcCalls).toContainEqual({ fn: "effective_permissions", args: { p_user_id: TARGET, p_org_id: SCHOOL } });
  });

  it("the member list reports the same permission set the token carries", async () => {
    const { members } = await performListOrgMembersWithPermissions({} as never, "token", SCHOOL);
    expect(members.map((m) => [m.userId, m.permissions])).toEqual([[CALLER, MEMBER], [TARGET, MEMBER]]);
  });

  it("the caller's authority comes from effective_permissions, not raw role defaults", async () => {
    fake.effective.set(`${CALLER}:${SCHOOL}`, []);
    await expect(performListPermissionCatalog({} as never, "token")).rejects.toThrow("caller_lacks_access_manage");
  });

  it("a malformed effective_permissions result grants nothing", async () => {
    fake.effective.set(`${CALLER}:${SCHOOL}`, "access.manage" as never);
    await expect(performListPermissionCatalog({} as never, "token")).rejects.toThrow("caller_lacks_access_manage");
  });
});
