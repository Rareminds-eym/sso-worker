import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawn, spawnSync } from 'node:child_process';

// Disposable synthetic database ONLY. Uses independent PostgreSQL connections
// to exercise locks; PGlite's single connection cannot prove that behavior.
const container = process.argv[2] || 'supabase_db_sso-auth';
if (!/^[a-zA-Z0-9_-]+$/.test(container)) throw new Error('Invalid container');
const database = `ai_wallet_test_${process.pid}_${Date.now()}`;
const root = new URL('../../', import.meta.url);
const product = '10000000-0000-4000-8000-000000000001';
const user = '20000000-0000-4000-8000-000000000001';
const conversion = '30000000-0000-4000-8000-000000000001';
const invocation = '40000000-0000-4000-8000-000000000001';
function docker(args, input) {
  const result = spawnSync('docker', ['exec', ...(input ? ['-i'] : []), container, ...args],
    { input, encoding: 'utf8', timeout: 30000, maxBuffer: 1000000 });
  if (result.error || result.status !== 0) throw new Error(result.error?.message || result.stderr || 'Local fixture failed');
  return result.stdout;
}
const psql = ['psql', '-U', 'postgres', '-d', database, '-v', 'ON_ERROR_STOP=1', '-Atq'];
const sql = statement => docker(psql, statement);
function parallelSql(statement) {
  return new Promise((resolve, reject) => {
    const child=spawn('docker',['exec','-i',container,...psql],{stdio:['pipe','pipe','pipe']});
    let out='',err='';
    child.stdout.on('data',chunk=>out+=chunk); child.stderr.on('data',chunk=>err+=chunk);
    child.on('error',reject); child.on('close',code=>code===0?resolve(out):reject(new Error(err)));
    child.stdin.end(statement);
  });
}
const jsonLines = output => output.split(/\r?\n/).filter(line=>line.startsWith('{')).map(line=>JSON.parse(line));
const reserve = op => `SELECT reserve_ai_wallet_operation('${user}','${product}','future.feature','${op}','exec:${op}','hash',6);`;
let created=false;
try {
  docker(['createdb','-U','postgres','--template=template0',database]); created=true;
  sql('CREATE TABLE users(id uuid PRIMARY KEY); CREATE TABLE products(id uuid PRIMARY KEY,code text UNIQUE);');
  for(const name of ['20270328020001_ai_credit_schema.sql','20270328020002_ai_credit_functions.sql',
    '20270328020003_career_balance_product_id.sql','20270328020004_credit_hardening.sql',
    '20270328020005_credit_canonical_product.sql','20270328020006_credit_pending_admission.sql',
    '20270328020007_credit_cancelled_recovery.sql','20270328020008_credit_policy_terms_immutable.sql',
    '20270328020009_generic_ai_wallet.sql','20270328020010_generic_ai_wallet_functions.sql',
    '20270328020011_generic_ai_wallet_legacy_transfer.sql','20270328020012_ai_wallet_balance_snapshot.sql','20270328020013_ai_wallet_execution_billing.sql',
    '20270328020014_skillpassport_shared_ai_funding.sql','20270328020015_retire_ai_balance_cache_sync.sql',
    '20270328020016_archive_retired_credit_display.sql']) {
    sql(readFileSync(new URL(`supabase/migrations/${name}`,root),'utf8'));
  }
  sql(`INSERT INTO users VALUES('${user}'); INSERT INTO products VALUES('${product}','synthetic-platform');
    INSERT INTO ai_credit_wallet_settings(product_id,starter_credits) VALUES('${product}',30);
    INSERT INTO ai_credit_policies(id,product_id,scope,markup_percent,usd_per_credit,active)
      VALUES('${conversion}','${product}','generic-test',0,0.01,true);
    INSERT INTO ai_credit_funding_policies(product_id,feature_key,mode,conversion_policy_id,active)
      VALUES('${product}','future.feature','shared','${conversion}',true);`);
  await Promise.all(Array.from({length:8},()=>parallelSql(`SELECT get_ai_wallet('${user}','${product}');`)));
  assert.equal(sql('SELECT count(*) FROM ai_credit_ledger WHERE kind=\'grant\';').trim(),'1');
  const results=(await Promise.all(Array.from({length:8},(_,n)=>parallelSql(`BEGIN; ${reserve(`op:${n}`)} SELECT pg_sleep(0.02); COMMIT;`)))).flatMap(jsonLines);
  assert.equal(results.filter(row=>row.ok).length,5);
  assert.equal(results.filter(row=>row.error==='EXHAUSTED').length,3);
  assert.equal(sql('SELECT reserved_credits::text FROM user_ai_credit_accounts;').trim(),'30.000000000000');

  const operation=results.find(row=>row.ok).operation_record_id;
  sql(`SELECT record_ai_wallet_invocation('${operation}','${invocation}','model','prepared');
    SELECT record_ai_wallet_invocation('${operation}','${invocation}','model','dispatched');
    SELECT record_ai_wallet_invocation('${operation}','${invocation}','model','resolved','verified-log',0.01);`);
  const finalized=(await Promise.all(Array.from({length:8},()=>parallelSql(`SELECT finalize_ai_wallet_operation('${operation}',false);`)))).flatMap(jsonLines);
  assert.ok(finalized.every(row=>row.ok));
  assert.equal(finalized.filter(row=>row.duplicate===false).length,1);
  assert.equal(sql(`SELECT count(*) FROM ai_credit_ledger WHERE wallet_operation_id='${operation}';`).trim(),'1');
  assert.equal(sql('SELECT spent_credits::text FROM user_ai_credit_accounts;').trim(),'1.000000000000');

  // A repeated operation must win one reservation even with several sessions.
  const replayed=(await Promise.all(Array.from({length:8},()=>parallelSql(reserve('same-turn'))))).flatMap(jsonLines);
  assert.ok(replayed.every(row=>row.error==='EXHAUSTED')); // 24 held + 1 spent: only five available.
  sql(`SELECT finalize_ai_wallet_operation(id,true) FROM ai_credit_wallet_operations WHERE state='reserved';`);
  const repeated=(await Promise.all(Array.from({length:8},()=>parallelSql(reserve('same-turn'))))).flatMap(jsonLines);
  assert.ok(repeated.every(row=>row.ok));
  assert.equal(new Set(repeated.map(row=>row.operation_record_id)).size,1);
  assert.equal(repeated.filter(row=>row.duplicate===false).length,1);
  // The new provisional admission remains idempotent under independent sessions.
  const sharedUser='20000000-0000-4000-8000-000000000005';
  sql(`INSERT INTO users VALUES('${sharedUser}');
    UPDATE ai_credit_funding_policies SET active=false WHERE feature_key='future.feature';
    INSERT INTO ai_credit_funding_policies(product_id,feature_key,mode,conversion_policy_id,active,reservation_credits,expand_on_settlement)
      VALUES('${product}','future.feature','shared','${conversion}',true,1,true);`);
  const beginnings=(await Promise.all(Array.from({length:8},()=>parallelSql(`SELECT begin_ai_wallet_execution('${sharedUser}','${product}','future.feature','provisional','execution-provisional','hash');`)))).flatMap(jsonLines);
  assert.equal(beginnings.filter(row=>row.duplicate===false).length,1);
  const provisional=beginnings[0].operation_record_id;
  const newInvocation='40000000-0000-4000-8000-000000000005';
  sql(`SELECT record_ai_wallet_invocation('${provisional}','${newInvocation}','model','prepared');
    SELECT record_ai_wallet_invocation('${provisional}','${newInvocation}','model','dispatched');
    SELECT record_ai_wallet_invocation('${provisional}','${newInvocation}','model','resolved','expanded-log',0.025);`);
  const expanded=(await Promise.all(Array.from({length:8},()=>parallelSql(`SELECT finalize_ai_wallet_operation('${provisional}',false);`)))).flatMap(jsonLines);
  assert.equal(expanded.filter(row=>row.duplicate===false).length,1);
  assert.equal(sql(`SELECT spent_credits::text FROM user_ai_credit_accounts WHERE user_id='${sharedUser}';`).trim(),'2.500000000000');
  assert.equal(sql(`SELECT count(*) FROM ai_credit_ledger WHERE wallet_operation_id='${provisional}';`).trim(),'1');
  const legacyUser='20000000-0000-4000-8000-000000000003';
  const raceUser='20000000-0000-4000-8000-000000000004';
  sql(`UPDATE ai_credit_wallet_settings SET legacy_scopes=ARRAY['legacy_scope'];
    INSERT INTO users VALUES('${legacyUser}'),('${raceUser}');
    INSERT INTO user_ai_credit_accounts(user_id,product_id,scope,granted_credits,spent_credits)
      VALUES('${legacyUser}','${product}','legacy_scope',30,7);`);
  const transfers=(await Promise.all(Array.from({length:8},()=>parallelSql(`SELECT migrate_ai_wallet_legacy_user('${legacyUser}','${product}');`)))).flatMap(jsonLines);
  assert.ok(transfers.every(row=>row.ok));
  assert.equal(transfers.filter(row=>row.transferred_credits==='23.000000000000').length,1);
  assert.equal(sql(`SELECT sum(granted_credits-spent_credits)::text FROM user_ai_credit_accounts WHERE user_id='${legacyUser}';`).trim(),'23.000000000000');
  const race=await Promise.allSettled([
    parallelSql(`INSERT INTO user_ai_credit_accounts(user_id,product_id,scope) VALUES('${raceUser}','${product}','legacy_scope');`),
    parallelSql(`SELECT get_ai_wallet('${raceUser}','${product}');`),
  ]);
  for(const result of race) {
    if(result.status==='rejected') assert.match(result.reason.message,/legacy starter grant is disabled/);
  }
  assert.equal(sql(`SELECT sum(granted_credits-spent_credits)::text FROM user_ai_credit_accounts WHERE user_id='${raceUser}';`).trim(),'30.000000000000');
  console.log('PostgreSQL concurrency passed: single starter grant, capped reservations, single settlement/replay, single legacy transfer and no double allowance during old/new initialization.');
} finally {
  if(created) docker(['dropdb','-U','postgres',database]);
}
