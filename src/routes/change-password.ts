import type { Env } from "../types";
import { db } from "../lib/db";
import { hashPassword, hashToken, verifyPassword } from "../lib/hash";
import { validatePassword } from "../lib/validate";
import { audit } from "../lib/audit";
import { endpointRateLimit } from "../lib/rate-limit";
import { ADMIN_ROLE_NAMES, PLATFORM_ROLE_NAMES } from "./permissions";

/**
 * Pure business logic for changing password (extracted for RPC)
 */
export async function performChangePassword(
  env: Env,
  ctx: ExecutionContext,
  params: {
    user_id: string;
    current_refresh_token?: string;
    current_password: string;
    new_password: string;
    org_id?: string;
  },
  ip?: string | null,
  ua?: string | null
): Promise<{ success?: boolean; message?: string; error?: string; status?: number }> {
  const rl = await endpointRateLimit(env, `change-password:user:${params.user_id}`, 3, 300);
  if (rl) {
    return { error: "Rate limit exceeded", status: 429 };
  }

  if (!params.current_password || !params.new_password) {
    return { error: "current_password and new_password are required", status: 400 };
  }

  const passErr = validatePassword(params.new_password);
  if (passErr) {
    return { error: "Invalid password", status: 400 };
  }

  const database = db(env);

  // Get current user's password hash
  const users = await database.query<{ password_hash: string; user_metadata?: Record<string, unknown> }>(
    `users?id=eq.${encodeURIComponent(params.user_id)}&select=password_hash,user_metadata`,
  );

  if (!users.length) {
    return { error: "User not found", status: 404 };
  }

  // Verify current password
  const isValid = await verifyPassword(params.current_password, users[0].password_hash);
  if (!isValid) {
    return { error: "Current password is incorrect", status: 401 };
  }

  // Reject if new password matches the current password
  const isSamePassword = await verifyPassword(params.new_password, users[0].password_hash);
  if (isSamePassword) {
    return { error: "New password must be different from current password", status: 400 };
  }

  // Resolve the cookie credential against the JWT owner. Never trust a client
  // session ID. Preserve its rotation family so a concurrent refresh survives.
  let currentSession: { id: string; family_id: string | null; expires_at: string } | null = null;
  if (params.current_refresh_token) {
    const tokenHash = await hashToken(params.current_refresh_token);
    currentSession = await database.queryOne(
      `sessions?refresh_token_hash=eq.${encodeURIComponent(tokenHash)}&user_id=eq.${encodeURIComponent(params.user_id)}&revoked=eq.false&select=id,family_id,expires_at`,
    );
    if (!currentSession || new Date(currentSession.expires_at).getTime() <= Date.now()) {
      return { error: "Invalid or expired access token", status: 401 };
    }
  }

  // Hash and update new password
  const newHash = await hashPassword(params.new_password);
  await database.update(
    "users",
    { id: `eq.${encodeURIComponent(params.user_id)}` },
    { password_hash: newHash, updated_at: new Date().toISOString(),
      ...(users[0].user_metadata?.must_change_password === true ? {
        user_metadata: { ...users[0].user_metadata, must_change_password: false },
      } : {}),
    },
  );

  // Revoke other devices; retain this browser and any concurrent rotation.
  await database.update(
    "sessions",
    {
      user_id: `eq.${params.user_id}`,
      revoked: "eq.false",
      ...(currentSession ? {
        id: `neq.${currentSession.id}`,
        or: `(family_id.is.null,family_id.neq.${currentSession.family_id ?? currentSession.id})`,
      } : {}),
    },
    { revoked: true },
  );

  audit(ctx, env, "password_reset_completed", {
    user_id: params.user_id,
    org_id: params.org_id || null,
    ip_address: ip || null,
    user_agent: ua || null,
    metadata: { self_change: true },
  });

  return { success: true, message: currentSession ? "Password changed. Other sessions have been signed out." : "Password changed. Please log in again." };
}

/**
 * Pure business logic for admin password reset (extracted for RPC)
 */
export async function performAdminResetPassword(
  env: Env,
  ctx: ExecutionContext,
  params: {
    admin_user_id: string;
    admin_org_id?: string;
    target_user_id: string;
    new_password: string;
  },
  ip?: string | null,
  ua?: string | null
): Promise<{ success?: boolean; message?: string; error?: string; status?: number }> {
  const rl = await endpointRateLimit(env, `admin-reset-password:user:${params.admin_user_id}`, 3, 300);
  if (rl) {
    return { error: "Rate limit exceeded", status: 429 };
  }


  if (!params.target_user_id || !params.new_password) {
    return { error: "user_id and new_password are required", status: 400 };
  }

  const passErr = validatePassword(params.new_password);
  if (passErr) {
    return { error: "Invalid password", status: 400 };
  }

  if (!params.admin_org_id) {
    return { error: "admin_org_id is required", status: 400 };
  }
  const database = db(env);
  // Authorize from SSO's own memberships and roles, never caller-supplied roles. Every
  // denial is the same 403, so a caller cannot probe whether a user exists.
  const memberships = await database.query<{ user_id: string; org_id: string; status: string; membership_roles?: { roles?: { name: string } | null }[] }>(
    `memberships?user_id=in.(${encodeURIComponent(params.admin_user_id)},${encodeURIComponent(params.target_user_id)})&select=user_id,org_id,status,membership_roles(roles(name))`,
  );
  const activeOrgRoles = (userId: string) => memberships
    .filter((m) => m.user_id === userId && m.org_id === params.admin_org_id && m.status === "active")
    .flatMap((m) => (m.membership_roles ?? []).flatMap((entry) => (entry.roles?.name ? [entry.roles.name] : [])));
  const holdsAny = (roles: string[], names: readonly string[]) => roles.some((role) => names.includes(role));
  const adminRoles = activeOrgRoles(params.admin_user_id);
  const targetRoles = activeOrgRoles(params.target_user_id);
  const target = memberships.filter((m) => m.user_id === params.target_user_id);
  if (!holdsAny(adminRoles, ADMIN_ROLE_NAMES)) {
    return { error: "Forbidden: admin role required", status: 403 };
  }
  if (!target.some((m) => m.org_id === params.admin_org_id && m.status === "active")) {
    return { error: "Forbidden: user is not in your organization", status: 403 };
  }
  // The password is global: an org admin may only reset users who belong to that org
  // alone, including inactive or suspended memberships elsewhere that could be resumed.
  if (target.some((m) => m.org_id !== params.admin_org_id)) {
    return { error: "Forbidden: user also belongs to another organization", status: 403 };
  }
  if (holdsAny(targetRoles, PLATFORM_ROLE_NAMES)) {
    return { error: "Forbidden: platform staff passwords cannot be reset here", status: 403 };
  }
  if (holdsAny(targetRoles, ADMIN_ROLE_NAMES) && !adminRoles.includes("owner")) {
    return { error: "Forbidden: only the owner can reset an administrator's password", status: 403 };
  }
  // Hash and update password
  const newHash = await hashPassword(params.new_password);
  await database.update(
    "users",
    { id: `eq.${encodeURIComponent(params.target_user_id)}` },
    { password_hash: newHash, updated_at: new Date().toISOString() },
  );

  // Revoke all sessions for the target user
  await database.update(
    "sessions",
    { user_id: `eq.${encodeURIComponent(params.target_user_id)}`, revoked: "eq.false" },
    { revoked: true },
  );

  audit(ctx, env, "password_reset_completed", {
    user_id: params.target_user_id,
    org_id: params.admin_org_id || null,
    ip_address: ip || null,
    user_agent: ua || null,
    metadata: { admin_reset: true, reset_by: params.admin_user_id },
  });

  return { success: true, message: "Password reset. User must log in again." };
}


