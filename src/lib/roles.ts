/**
 * Resolves the roles and permissions carried by a freshly issued access token
 * from the authoritative `get_jwt_claims` result.
 *
 * Fail-closed (permission-based access plan, decision: fallback removal):
 * when claims are absent or malformed the result is an empty list. Roles are
 * never inferred from user metadata or a caller-supplied default — if the
 * claims RPC failed, the token simply carries no roles/permissions and every
 * downstream guard denies.
 */
export function resolveEffectiveRoles(params: {
  claims?: { roles?: string[] } | null;
}): string[] {
  const roles = params.claims?.roles;
  if (!Array.isArray(roles)) return [];
  return roles.filter((role): role is string => typeof role === "string");
}

export function resolveEffectivePermissions(params: {
  claims?: { permissions?: string[] } | null;
}): string[] {
  const permissions = params.claims?.permissions;
  if (!Array.isArray(permissions)) return [];
  return permissions.filter((key): key is string => typeof key === "string");
}
