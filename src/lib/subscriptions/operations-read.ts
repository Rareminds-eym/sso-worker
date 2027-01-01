import type { DbClient } from '../db';
import { CatalogPersistenceError } from './repository';

type Database = Pick<DbClient, 'query'>;

/**
 * Read commerce/lifecycle evidence from the unified operations table.
 * `kind` is the legacy evidence table name; the filter addresses fields inside
 * the mirrored row payload (e.g. `command->>quote_id=eq.<id>`). Returns the
 * legacy row payloads, so callers keep their existing validation logic.
 */
export async function evidenceRows(database: Database, kind: string, filter: string): Promise<Record<string, unknown>[]> {
  const rows = await database.query<Record<string, unknown>>(
    `subscription_operations?select=command&kind=eq.${kind}&${filter}`, undefined, 'json-array');
  if (!Array.isArray(rows)) throw new CatalogPersistenceError('Subscription evidence unavailable');
  return rows.map(row => {
    const command = row.command;
    if (!command || typeof command !== 'object' || Array.isArray(command)) {
      throw new CatalogPersistenceError('Subscription evidence payload unavailable');
    }
    return command as Record<string, unknown>;
  });
}
