import { describe, expect, it } from "vitest";
import { evaluateGrant, evaluateRevoke, type GrantEvaluationInput } from "../permissions";

function base(overrides: Partial<GrantEvaluationInput> = {}): GrantEvaluationInput {
  return {
    callerUserId: "admin-1",
    callerOrgId: "org-1",
    callerMembershipId: "m-admin",
    callerRoles: ["admin"],
    callerPermissions: ["access.manage", "member.invite"],
    targetMembershipId: "m-member",
    targetOrgId: "org-1",
    targetRoles: ["school_educator"],
    permission: { key: "member.invite", delegable: true, isActive: true },
    ...overrides,
  };
}

describe("evaluateGrant", () => {
  it("allows a same-org delegable grant the caller holds", () => {
    expect(evaluateGrant(base())).toEqual({ allowed: true });
  });

  it("denies cross-org targets", () => {
    expect(evaluateGrant(base({ targetOrgId: "org-2" }))).toEqual({ allowed: false, reason: "different_organization" });
    expect(evaluateGrant(base({ targetOrgId: null }))).toEqual({ allowed: false, reason: "different_organization" });
  });

  it("denies self-grants before any other permission checks", () => {
    expect(evaluateGrant(base({ targetMembershipId: "m-admin" }))).toEqual({ allowed: false, reason: "self_grant" });
  });

  it("denies unknown, inactive, and non-delegable permissions", () => {
    expect(evaluateGrant(base({ permission: null }))).toEqual({ allowed: false, reason: "permission_not_found" });
    expect(
      evaluateGrant(base({ permission: { key: "member.invite", delegable: true, isActive: false } })),
    ).toEqual({ allowed: false, reason: "permission_inactive" });
    expect(
      evaluateGrant(base({ permission: { key: "access.manage", delegable: false, isActive: true }, callerPermissions: ["access.manage"] })),
    ).toEqual({ allowed: false, reason: "permission_not_delegable" });
  });

  it("requires access.manage and holding the permission yourself (no escalation)", () => {
    expect(evaluateGrant(base({ callerPermissions: ["member.invite"] }))).toEqual({
      allowed: false, reason: "caller_lacks_access_manage",
    });
    expect(evaluateGrant(base({ callerPermissions: ["access.manage"] }))).toEqual({
      allowed: false, reason: "caller_lacks_permission",
    });
  });

  it("denies member.* grants to learner-tier targets (target-role restriction)", () => {
    expect(evaluateGrant(base({ targetRoles: ["learner"] }))).toEqual({ allowed: false, reason: "target_role_not_eligible" });
    expect(evaluateGrant(base({ targetRoles: ["member"] }))).toEqual({ allowed: false, reason: "target_role_not_eligible" });
  });

  it("allows member.* grants to educator-tier targets", () => {
    expect(evaluateGrant(base({ targetRoles: ["school_educator"] }))).toEqual({ allowed: true });
    expect(evaluateGrant(base({ targetRoles: ["college_educator"] }))).toEqual({ allowed: true });
  });

  it("denies recruitment.* grants to educator/school targets, allows recruiter targets", () => {
    const recruitment = { key: "recruitment.job_create", delegable: true, isActive: true };
    const callerWithRecruitment = { callerPermissions: ["access.manage", "recruitment.job_create"], callerOrganizationType: "company" };
    expect(evaluateGrant(base({ ...callerWithRecruitment, permission: recruitment, targetRoles: ["school_educator"] })))
      .toEqual({ allowed: false, reason: "target_role_not_eligible" });
    expect(evaluateGrant(base({ ...callerWithRecruitment, permission: recruitment, targetRoles: ["recruiter"] })))
      .toEqual({ allowed: true });
  });

  it("never allows modifying the org owner", () => {
    expect(evaluateGrant(base({ targetRoles: ["owner"] }))).toEqual({ allowed: false, reason: "target_is_owner" });
    expect(
      evaluateGrant(base({ callerRoles: ["owner"], targetRoles: ["owner", "admin"] })),
    ).toEqual({ allowed: false, reason: "target_is_owner" });
  });

  it("requires owner to modify another admin, allows owner to do so", () => {
    expect(evaluateGrant(base({ targetRoles: ["admin"] }))).toEqual({
      allowed: false, reason: "target_is_admin_requires_owner",
    });
    expect(evaluateGrant(base({ callerRoles: ["owner"], targetRoles: ["admin"] }))).toEqual({ allowed: true });
  });
});

describe("evaluateRevoke", () => {
  it("allows the granter to revoke their own grant", () => {
    expect(evaluateRevoke({ callerUserId: "admin-1", callerIsOwner: false, grantedBy: "admin-1", grantExists: true }))
      .toEqual({ allowed: true });
  });

  it("denies revoking someone else's grant for a non-owner admin", () => {
    expect(evaluateRevoke({ callerUserId: "admin-2", callerIsOwner: false, grantedBy: "admin-1", grantExists: true }))
      .toEqual({ allowed: false, reason: "not_granter" });
  });

  it("allows the org owner to revoke any grant", () => {
    expect(evaluateRevoke({ callerUserId: "owner-1", callerIsOwner: true, grantedBy: "admin-1", grantExists: true }))
      .toEqual({ allowed: true });
  });

  it("denies when no grant exists", () => {
    expect(evaluateRevoke({ callerUserId: "admin-1", callerIsOwner: true, grantedBy: null, grantExists: false }))
      .toEqual({ allowed: false, reason: "grant_not_found" });
  });
});
