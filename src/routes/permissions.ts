import { db } from "../lib/db";
import { verifyAccessToken } from "../lib/jwt";
import { PLATFORM_ORG_ID } from "../lib/constants";
import type { Env } from "../types";

/**
 * Per-member permission grants (permission-based access plan, Phase C).
 *
 * Authorization is resolved fresh from the DB on every call — the caller's
 * token proves identity + org, never permission state. Rules (plan §3.3):
 * grant requires `access.manage`, the permission must be delegable, and the
 * caller must hold the permission themselves. Revoke is granter-only, or by
 * the org owner. Grants are additive only; there is no deny or expiry.
 */

// Roles whose holders count as org admins for target protection. Mirrors the
// admin category in skillpassport roleCategories (kept in sync manually —
// cross-worker imports are not possible from here).
export const ADMIN_ROLE_NAMES = ["owner", "admin", "company_admin", "school_admin", "college_admin", "university_admin"] as const;
/** Rareminds platform staff roles; never managed by an organization admin. */
export const PLATFORM_ROLE_NAMES = ["super_admin", "rm_admin", "rm_manager"] as const;

export type GrantDenialReason =
  | "target_role_not_eligible"
  | "permission_not_available_for_org"
  | "different_organization"
  | "permission_not_found"
  | "permission_inactive"
  | "permission_not_delegable"
  | "caller_lacks_access_manage"
  | "caller_lacks_permission"
  | "self_grant"
  | "target_is_owner"
  | "target_is_admin_requires_owner";

export type GrantDecision = { allowed: true } | { allowed: false; reason: GrantDenialReason };

export interface GrantEvaluationInput {
  callerUserId: string;
  callerOrgId: string;
  callerMembershipId: string;
  callerRoles: readonly string[];
  callerPermissions: readonly string[];
  targetMembershipId: string;
  targetOrgId: string | null;
  targetRoles: readonly string[];
  /** Org audience facts for availability filtering (optional for pure-policy tests). */
  callerOrganizationType?: string | null;
  callerIsPlatformOrg?: boolean;
  permission: { key: string; delegable: boolean; isActive: boolean } | null;
}

/** Pure grant policy — unit-tested without a DB. Order is deliberate: cheapest/most structural checks first. */
export function evaluateGrant(input: GrantEvaluationInput): GrantDecision {
  if (!input.targetOrgId || input.targetOrgId !== input.callerOrgId) {
    return { allowed: false, reason: "different_organization" };
  }
  if (input.targetMembershipId === input.callerMembershipId) {
    return { allowed: false, reason: "self_grant" };
  }
  if (!input.permission) return { allowed: false, reason: "permission_not_found" };
  if (!input.permission.isActive) return { allowed: false, reason: "permission_inactive" };
  if (!input.permission.delegable) return { allowed: false, reason: "permission_not_delegable" };
  if (!permissionAvailableForOrg(input.permission.key, input.callerOrganizationType, input.callerIsPlatformOrg)) {
    return { allowed: false, reason: "permission_not_available_for_org" };
  }
  if (!permissionAvailableForTarget(input.permission.key, input.targetRoles)) {
    return { allowed: false, reason: "target_role_not_eligible" };
  }
  if (!input.callerPermissions.includes("access.manage")) {
    return { allowed: false, reason: "caller_lacks_access_manage" };
  }
  if (!input.callerPermissions.includes(input.permission.key)) {
    return { allowed: false, reason: "caller_lacks_permission" };
  }
  if (input.targetRoles.includes("owner")) {
    return { allowed: false, reason: "target_is_owner" };
  }
  const callerIsOwner = input.callerRoles.includes("owner");
  const targetIsAdmin = input.targetRoles.some((role) => (ADMIN_ROLE_NAMES as readonly string[]).includes(role));
  if (!callerIsOwner && targetIsAdmin) {
    return { allowed: false, reason: "target_is_admin_requires_owner" };
  }
  return { allowed: true };
}

/** Audience scoping: catalog.* is platform-admin only; recruitment.* needs a company/platform org. */
export function permissionAvailableForOrg(
  key: string,
  organizationType: string | null | undefined,
  isPlatformOrg: boolean | undefined,
): boolean {
  if (isPlatformOrg) return true;
  if (key.startsWith("catalog.")) return false;
  if (key.startsWith("recruitment.") && organizationType !== "company") return false;
  return true;
}

const EDUCATOR_OR_ADMIN_ROLES = ["educator", "school_educator", "college_educator", ...ADMIN_ROLE_NAMES, ...PLATFORM_ROLE_NAMES] as const;
const RECRUITER_OR_ADMIN_ROLES = ["recruiter", "hr", "company_admin", "admin", "owner", ...PLATFORM_ROLE_NAMES] as const;

/**
 * Target-role eligibility (product decision 2026-12-09): member-management
 * permissions are only grantable to educator-tier-or-above members;
 * recruitment permissions only to recruiter/admin-tier members. Other
 * delegable keys have no target restriction.
 */
export function permissionAvailableForTarget(key: string, targetRoles: readonly string[]): boolean {
  const has = (allowed: readonly string[]) => targetRoles.some((r) => allowed.includes(r));
  if (key.startsWith("member.")) return has(EDUCATOR_OR_ADMIN_ROLES);
  if (key.startsWith("recruitment.")) return has(RECRUITER_OR_ADMIN_ROLES);
  return true;
}

export function evaluateRevoke(input: {
  callerUserId: string;
  callerIsOwner: boolean;
  grantedBy: string | null;
  grantExists: boolean;
}): { allowed: true } | { allowed: false; reason: "grant_not_found" | "not_granter" } {
  if (!input.grantExists) return { allowed: false, reason: "grant_not_found" };
  if (input.callerIsOwner || (input.grantedBy !== null && input.grantedBy === input.callerUserId)) {
    return { allowed: true };
  }
  return { allowed: false, reason: "not_granter" };
}

// ─── DB resolution helpers ────────────────────────────────────────────────────

interface CallerContext {
  userId: string;
  orgId: string;
  membershipId: string;
  roles: string[];
  permissions: string[];
  organizationType: string | null;
  isPlatformOrg: boolean;
}

async function resolveCaller(env: Env, accessToken: string): Promise<CallerContext> {
  const claims = await verifyAccessToken(accessToken, env);
  const database = db(env);
  const orgId = claims.org_id || PLATFORM_ORG_ID;
  const membership = await database.queryOne<{ id: string }>(
    `memberships?user_id=eq.${encodeURIComponent(claims.sub)}&org_id=eq.${encodeURIComponent(orgId)}&status=eq.active&select=id`,
  );
  if (!membership) throw new Error("caller_not_member");
  const { roles, permissions } = await resolveMembershipAccess(database, membership.id, claims.sub, orgId);
  const org = await database.queryOne<{ metadata: Record<string, unknown> | null }>(
    `organizations?id=eq.${encodeURIComponent(orgId)}&select=metadata`,
  );
  const metadata = (org?.metadata && typeof org.metadata === 'object' ? org.metadata : {}) as Record<string, unknown>;
  return {
    userId: claims.sub, orgId, membershipId: membership.id, roles, permissions,
    organizationType: typeof metadata.organization_type === 'string' ? metadata.organization_type : null,
    isPlatformOrg: metadata.is_platform_org === true || orgId === PLATFORM_ORG_ID,
  };
}

/**
 * The permission set a token carries for (user, org). The database function
 * effective_permissions is the single source: it unions role defaults and grants
 * and applies organization-audience scoping (catalog.* platform only,
 * recruitment.* never in institution orgs). An RPC error propagates; a
 * malformed result is treated as no permissions (fail closed, as lib/roles.ts).
 */
async function effectivePermissions(
  database: ReturnType<typeof db>,
  userId: string,
  orgId: string,
): Promise<string[]> {
  const keys = await database.rpc<unknown>("effective_permissions", { p_user_id: userId, p_org_id: orgId });
  return Array.isArray(keys) ? keys.filter((key): key is string => typeof key === "string") : [];
}

async function resolveMembershipRoles(
  database: ReturnType<typeof db>,
  membershipId: string,
): Promise<{ roles: string[]; roleIds: string[] }> {
  const roleRows = await database.query<{ role_id: { id: string; name: string } }>(
    `membership_roles?membership_id=eq.${encodeURIComponent(membershipId)}&select=role_id(id,name)`,
  );
  const roles = roleRows.map((row) => row.role_id?.name).filter(Boolean) as string[];
  const roleIds = roleRows.map((row) => row.role_id?.id).filter(Boolean) as string[];
  return { roles, roleIds };
}

async function resolveMembershipAccess(
  database: ReturnType<typeof db>,
  membershipId: string,
  userId: string,
  orgId: string,
): Promise<{ roles: string[]; roleIds: string[]; permissions: string[] }> {
  const [{ roles, roleIds }, permissions] = await Promise.all([
    resolveMembershipRoles(database, membershipId),
    effectivePermissions(database, userId, orgId),
  ]);
  return { roles, roleIds, permissions };
}

async function resolveTarget(
  database: ReturnType<typeof db>,
  membershipId: string,
): Promise<{ orgId: string | null; userId: string | null; roles: string[] }> {
  const membership = await database.queryOne<{ id: string; user_id: string; org_id: string }>(
    `memberships?id=eq.${encodeURIComponent(membershipId)}&select=id,user_id,org_id`,
  );
  if (!membership) return { orgId: null, userId: null, roles: [] };
  const { roles } = await resolveMembershipRoles(database, membership.id);
  return { orgId: membership.org_id, userId: membership.user_id, roles };
}

/** Effective permission keys of a user within one org (for stale-grant flags). */
async function resolveUserPermissionKeysInOrg(
  database: ReturnType<typeof db>,
  userId: string,
  orgId: string,
): Promise<Set<string>> {
  const membership = await database.queryOne<{ id: string }>(
    `memberships?user_id=eq.${encodeURIComponent(userId)}&org_id=eq.${encodeURIComponent(orgId)}&status=eq.active&select=id`,
  );
  if (!membership) return new Set();
  return new Set(await effectivePermissions(database, userId, orgId));
}

function requireAccessManage(caller: CallerContext): void {
  if (!caller.permissions.includes("access.manage")) throw new Error("caller_lacks_access_manage");
}

// ─── RPC implementations ──────────────────────────────────────────────────────

export async function performListPermissionCatalog(
  env: Env,
  accessToken: string,
  targetMembershipId?: string,
): Promise<{ permissions: { key: string; label: string; group_name: string }[] }> {
  const caller = await resolveCaller(env, accessToken);
  requireAccessManage(caller);
  const database = db(env);
  let targetRoles: string[] | null = null;
  if (targetMembershipId) {
    const target = await resolveTarget(database, targetMembershipId);
    if (!target.orgId || target.orgId !== caller.orgId) throw new Error("different_organization");
    targetRoles = target.roles;
  }
  const rows = await database.query<{ key: string; label: string; group_name: string; delegable: boolean }>(
    `permissions?is_active=eq.true&delegable=eq.true&select=key,label,group_name,delegable&order=group_name.asc,key.asc`,
  );
  const grantable = rows.filter((row) =>
    caller.permissions.includes(row.key) &&
    permissionAvailableForOrg(row.key, caller.organizationType, caller.isPlatformOrg) &&
    (targetRoles === null || permissionAvailableForTarget(row.key, targetRoles)));
  return { permissions: grantable.map(({ key, label, group_name }) => ({ key, label, group_name })) };
}

export interface MemberPermissionsView {
  membershipId: string;
  roles: string[];
  defaults: string[];
  grants: { permissionKey: string; grantedBy: string | null; createdAt: string; stale: boolean }[];
  permissions: string[];
}

export async function performGetMemberPermissions(
  env: Env,
  accessToken: string,
  membershipId: string,
): Promise<MemberPermissionsView> {
  const caller = await resolveCaller(env, accessToken);
  requireAccessManage(caller);
  const database = db(env);
  const target = await resolveTarget(database, membershipId);
  if (!target.orgId || !target.userId || target.orgId !== caller.orgId) throw new Error("different_organization");

  const [{ roleIds }, effectiveKeys] = await Promise.all([
    resolveMembershipRoles(database, membershipId),
    effectivePermissions(database, target.userId, target.orgId),
  ]);
  const effective = new Set(effectiveKeys);
  // Role defaults the org's audience allows: the subset the token actually carries.
  const defaults = new Set<string>();
  if (roleIds.length > 0) {
    const rows = await database.query<{ permission_key: string }>(
      `role_permissions?role_id=in.(${roleIds.map(encodeURIComponent).join(",")})&select=permission_key`,
    );
    rows.forEach((row) => { if (effective.has(row.permission_key)) defaults.add(row.permission_key); });
  }
  const grantRows = await database.query<{ permission_key: string; granted_by: string | null; created_at: string }>(
    `membership_permission_grants?membership_id=eq.${encodeURIComponent(membershipId)}&select=permission_key,granted_by,created_at&order=created_at.asc`,
  );

  const granterCache = new Map<string, Set<string>>();
  const grants = await Promise.all(grantRows.map(async (grant) => {
    let stale = false;
    if (grant.granted_by) {
      let granterKeys = granterCache.get(grant.granted_by);
      if (!granterKeys) {
        granterKeys = await resolveUserPermissionKeysInOrg(database, grant.granted_by, caller.orgId);
        granterCache.set(grant.granted_by, granterKeys);
      }
      stale = !granterKeys.has(grant.permission_key);
    }
    return { permissionKey: grant.permission_key, grantedBy: grant.granted_by, createdAt: grant.created_at, stale };
  }));

  return {
    membershipId,
    roles: target.roles,
    defaults: [...defaults].sort(),
    grants,
    permissions: [...effective].sort(),
  };
}

export async function performGrantMemberPermission(
  env: Env,
  accessToken: string,
  membershipId: string,
  permissionKey: string,
): Promise<{ success: boolean; reason?: string; permissions?: string[] }> {
  const caller = await resolveCaller(env, accessToken);
  const database = db(env);
  const target = await resolveTarget(database, membershipId);
  const permission = await database.queryOne<{ key: string; delegable: boolean; is_active: boolean }>(
    `permissions?key=eq.${encodeURIComponent(permissionKey)}&select=key,delegable,is_active`,
  );

  const decision = evaluateGrant({
    callerUserId: caller.userId,
    callerOrgId: caller.orgId,
    callerMembershipId: caller.membershipId,
    callerRoles: caller.roles,
    callerPermissions: caller.permissions,
    targetMembershipId: membershipId,
    targetOrgId: target.orgId,
    targetRoles: target.roles,
    callerOrganizationType: caller.organizationType,
    callerIsPlatformOrg: caller.isPlatformOrg,
    permission: permission ? { key: permission.key, delegable: permission.delegable, isActive: permission.is_active } : null,
  });
  if (!decision.allowed) return { success: false, reason: decision.reason };

  // Idempotent: a duplicate grant is a no-op success (no state change, no audit row).
  const existing = await database.queryOne<{ id: string }>(
    `membership_permission_grants?membership_id=eq.${encodeURIComponent(membershipId)}&permission_key=eq.${encodeURIComponent(permissionKey)}&select=id`,
  );
  if (existing) {
    const view = await performGetMemberPermissions(env, accessToken, membershipId);
    return { success: true, permissions: view.permissions };
  }
  await database.mutate("membership_permission_grants", {
    membership_id: membershipId,
    permission_key: permissionKey,
    granted_by: caller.userId,
  }, "POST");
  await database.mutate("audit_logs", {
    user_id: caller.userId,
    org_id: caller.orgId,
    action: "permission_granted",
    metadata: { target_membership_id: membershipId, permission_key: permissionKey },
  });

  const view = await performGetMemberPermissions(env, accessToken, membershipId);
  return { success: true, permissions: view.permissions };
}

export async function performRevokeMemberPermission(
  env: Env,
  accessToken: string,
  membershipId: string,
  permissionKey: string,
): Promise<{ success: boolean; reason?: string; permissions?: string[] }> {
  const caller = await resolveCaller(env, accessToken);
  if (!caller.permissions.includes("access.manage")) {
    return { success: false, reason: "caller_lacks_access_manage" };
  }
  const database = db(env);
  const target = await resolveTarget(database, membershipId);
  if (!target.orgId || target.orgId !== caller.orgId) {
    return { success: false, reason: "different_organization" };
  }

  const grant = await database.queryOne<{ id: string; granted_by: string | null }>(
    `membership_permission_grants?membership_id=eq.${encodeURIComponent(membershipId)}&permission_key=eq.${encodeURIComponent(permissionKey)}&select=id,granted_by`,
  );
  const decision = evaluateRevoke({
    callerUserId: caller.userId,
    callerIsOwner: caller.roles.includes("owner"),
    grantedBy: grant?.granted_by ?? null,
    grantExists: grant !== null,
  });
  if (!decision.allowed) return { success: false, reason: decision.reason };

  await database.remove("membership_permission_grants", {
    id: `eq.${grant!.id}`,
    membership_id: `eq.${membershipId}`,
    permission_key: `eq.${permissionKey}`,
  });
  await database.mutate("audit_logs", {
    user_id: caller.userId,
    org_id: caller.orgId,
    action: "permission_revoked",
    metadata: { target_membership_id: membershipId, permission_key: permissionKey },
  });

  const view = await performGetMemberPermissions(env, accessToken, membershipId);
  return { success: true, permissions: view.permissions };
}

export async function performListOrgMembersWithPermissions(
  env: Env,
  accessToken: string,
  orgId: string,
  cursor?: string,
): Promise<{ members: { membershipId: string; userId: string; status: string; roles: string[]; permissions: string[]; email: string | null; displayName: string | null }[]; nextCursor: string | null }> {
  const caller = await resolveCaller(env, accessToken);
  requireAccessManage(caller);
  if (orgId !== caller.orgId) throw new Error("different_organization");

  const offset = cursor ? Number.parseInt(cursor, 10) || 0 : 0;
  const limit = 50;
  const database = db(env);
  const rows = await database.query<{ id: string; user_id: string; status: string }>(
    `memberships?org_id=eq.${encodeURIComponent(orgId)}&status=eq.active&select=id,user_id,status&order=created_at.asc&limit=${limit + 1}&offset=${offset}`,
  );
  const page = rows.slice(0, limit);
  const displays = new Map<string, { email: string | null; displayName: string | null }>();
  if (page.length > 0) {
    const userRows = await database.query<{ id: string; email: string; user_metadata: Record<string, unknown> | null }>(
      `users?select=id,email,user_metadata&id=in.(${page.map((r) => r.user_id).join(",")})`,
    );
    for (const u of userRows) {
      const meta = (u.user_metadata && typeof u.user_metadata === 'object' ? u.user_metadata : {}) as Record<string, unknown>;
      const name = [meta.firstName, meta.lastName].filter((v) => typeof v === 'string' && v).join(' ').trim();
      displays.set(u.id, { email: u.email ?? null, displayName: name || null });
    }
  }
  const members = await Promise.all(page.map(async (row) => {
    const access = await resolveMembershipAccess(database, row.id, row.user_id, orgId);
    const display = displays.get(row.user_id);
    return {
      membershipId: row.id, userId: row.user_id, status: row.status,
      roles: access.roles, permissions: access.permissions,
      email: display?.email ?? null, displayName: display?.displayName ?? null,
    };
  }));
  return { members, nextCursor: rows.length > limit ? String(offset + limit) : null };
}
