import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';

// Local Docker only. Never accepts a database URL or remote connection string.
const userId = process.argv[2];
if (!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(userId ?? '')) {
  throw new Error('Usage: node scripts/seed-local-ai-credits.mjs <local-user-uuid>');
}
function sql(statement) {
  const result = spawnSync('docker', ['exec', '-i', 'supabase_db_sso-auth', 'psql', '-U', 'postgres', '-d', 'postgres', '-v', 'ON_ERROR_STOP=1', '-Atq'],
    { input: statement, encoding: 'utf8', timeout: 30000 });
  if (result.error || result.status !== 0) throw new Error(result.error?.message ?? result.stderr);
  return result.stdout.trim();
}
if (sql(`SELECT EXISTS(SELECT 1 FROM public.users WHERE id='${userId}');`) !== 't') throw new Error('Local user not found');
const productId = sql("SELECT id FROM public.products WHERE code='skillpassport';");
if (!/^[a-f0-9-]{36}$/i.test(productId)) throw new Error('Local SkillPassport product missing');
for (const name of ['20270418000009_generic_ai_wallet.sql', '20270418000010_generic_ai_wallet_functions.sql', '20270418000011_generic_ai_wallet_legacy_transfer.sql', '20270418000012_ai_wallet_balance_snapshot.sql', '20270418000013_ai_wallet_execution_billing.sql', '20270418000014_skillpassport_shared_ai_funding.sql', '20270418000015_retire_ai_balance_cache_sync.sql', '20270418000016_archive_retired_credit_display.sql', '20270418000017_voice_embedding_funding.sql']) {
  const version = name.split('_')[0];
  // Renaming files must not reapply SQL already recorded under its original version.
  const previousVersion = version.replace(/^202704180000/, '202703280200');
  if (sql(`SELECT EXISTS(SELECT 1 FROM supabase_migrations.schema_migrations WHERE version IN ('${version}','${previousVersion}'));`) === 't') continue;
  const migration = readFileSync(new URL(`../supabase/migrations/${name}`, import.meta.url), 'utf8');
  sql(migration.replace(/COMMIT;\s*$/, `INSERT INTO supabase_migrations.schema_migrations(version) VALUES('${version}');\nCOMMIT;`));
  console.log(`Applied local migration ${version}`);
}
// Grants the configured starter once. Never retires existing Career accounts.
const wallet = JSON.parse(sql(`SELECT public.get_ai_wallet('${userId}','${productId}');`));
if (!wallet.ok) throw new Error(`Local wallet was not changed: ${wallet.error}`);
sql("NOTIFY pgrst, 'reload schema';");
console.log(JSON.stringify(wallet));
