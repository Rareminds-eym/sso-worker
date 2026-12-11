/**
 * Builds the `operationRoles` map from `plan_role_permissions` rows
 * (permission-based access plan, Phase D).
 *
 * Row shape mirrors the PostgREST embed used by the caller:
 * `{ permission_key: 'subscription.renew', role_id: { name: 'owner' } }`.
 * Keys are returned without the `subscription.` prefix so existing consumers
 * (`credit-execution`, `consumers`) keep working unchanged. Non-subscription
 * keys and malformed rows are ignored (fail-closed: absent = not granted).
 */
export function buildOperationRoles(
  rows: readonly { permission_key?: unknown; role_id?: { name?: unknown } | string | null }[] | null | undefined,
): Record<string, string[]> {
  const byOperation = new Map<string, string[]>();
  if (!Array.isArray(rows)) return {};
  for (const row of rows) {
    const key = row?.permission_key;
    const roleName = typeof row?.role_id === "string" ? row.role_id : row?.role_id?.name;
    if (typeof key !== "string" || !key.startsWith("subscription.")) continue;
    if (typeof roleName !== "string" || roleName.length === 0) continue;
    const operation = key.slice("subscription.".length);
    const roles = byOperation.get(operation) ?? [];
    if (!roles.includes(roleName)) roles.push(roleName);
    byOperation.set(operation, roles);
  }
  return Object.fromEntries(byOperation);
}
