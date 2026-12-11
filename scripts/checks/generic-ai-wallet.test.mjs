import { after, before, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PGlite } from '@electric-sql/pglite';

// Real PostgreSQL SQL/PLpgSQL in a disposable in-memory database. No service
// secrets, network, production data or application database migrations.
const root = new URL('../../', import.meta.url);
const read = path => readFileSync(new URL(path, root), 'utf8');
const product = '10000000-0000-4000-8000-000000000001';
const user = '20000000-0000-4000-8000-000000000001';
const user2 = '20000000-0000-4000-8000-000000000002';
const conversion = '30000000-0000-4000-8000-000000000001';
const feature = 'future.feature';
let db;
const call = async (name, args) => (await db.query(`SELECT public.${name}(${args.map((_, i) => `$${i+1}`).join(',')}) AS result`, args)).rows[0].result;
const get = (who = user) => call('get_ai_wallet', [who, product]);
const grant = (scope, amount, key, who = user) => call('grant_ai_wallet_credits', [who, product, scope, amount, key]);
const reserve = (amount = '10', op = 'op', feat = feature, who = user) =>
  call('reserve_ai_wallet_operation', [who, product, feat, op, `execution:${op}`, 'hash', amount]);
const finalize = (op, noDispatch = false) => call('finalize_ai_wallet_operation', [op, noDispatch]);
const invocation = (op, id, state, log = null, cost = null, model = 'registry-model') =>
  call('record_ai_wallet_invocation', [op, id, model, state, log, cost]);
const id = n => `40000000-0000-4000-8000-${String(n).padStart(12,'0')}`;
async function policy(mode, feat = feature) {
  await db.query('UPDATE public.ai_credit_funding_policies SET active=false WHERE product_id=$1 AND feature_key=$2', [product, feat]);
  return (await db.query('INSERT INTO public.ai_credit_funding_policies(product_id,feature_key,mode,conversion_policy_id,active) VALUES($1,$2,$3,$4,true) RETURNING id', [product, feat, mode, conversion])).rows[0].id;
}
async function resolve(op, n, cost) {
  assert.equal((await invocation(op, id(n), 'prepared')).ok, true);
  assert.equal((await invocation(op, id(n), 'dispatched')).ok, true);
  assert.equal((await invocation(op, id(n), 'resolved', `log:${n}`, cost)).ok, true);
}
before(async () => {
  db = new PGlite();
  await db.exec(`CREATE ROLE anon; CREATE ROLE authenticated; CREATE ROLE service_role;
    CREATE TABLE public.users(id uuid PRIMARY KEY); CREATE TABLE public.products(id uuid PRIMARY KEY, code text UNIQUE);`);
  for (const file of ['20270328020001_ai_credit_schema.sql', '20270328020002_ai_credit_functions.sql',
    '20270328020003_career_balance_product_id.sql', '20270328020004_credit_hardening.sql',
    '20270328020005_credit_canonical_product.sql', '20270328020006_credit_pending_admission.sql',
    '20270328020007_credit_cancelled_recovery.sql', '20270328020008_credit_policy_terms_immutable.sql',
    '20270328020009_generic_ai_wallet.sql', '20270328020010_generic_ai_wallet_functions.sql',
    '20270328020011_generic_ai_wallet_legacy_transfer.sql', '20270328020012_ai_wallet_balance_snapshot.sql', '20270328020013_ai_wallet_execution_billing.sql', '20270328020014_skillpassport_shared_ai_funding.sql']) {
    await db.exec(read(`supabase/migrations/${file}`));
  }
});
after(async () => { await db?.close(); });
beforeEach(async () => {
  await db.exec(`TRUNCATE public.users,public.products CASCADE;`);
  await db.query('INSERT INTO public.products(id,code) VALUES($1,$2)', [product, 'synthetic-platform']);
  await db.query('INSERT INTO public.users(id) VALUES($1),($2)', [user,user2]);
  await db.query('INSERT INTO public.ai_credit_wallet_settings(product_id,starter_credits) VALUES($1,30)', [product]);
  await db.query('INSERT INTO public.ai_credit_policies(id,product_id,scope,markup_percent,usd_per_credit,active) VALUES($1,$2,$3,0,0.01,true)', [conversion,product,'generic-test']);
  await policy('shared');
});

test('balance display never grants credits and reads isolated balances without mutating revisions', async () => {
  const snapshot = async (subject=user) => (await db.query('SELECT get_ai_wallet_balance($1,$2) AS value', [subject,product])).rows[0].value;
  assert.deepEqual((await snapshot()).accounts, []);
  assert.equal((await db.query('SELECT count(*)::int AS n FROM ai_credit_ledger')).rows[0].n, 0);
  const initialized = await get();
  assert.deepEqual((await snapshot()).accounts, initialized.accounts);
  assert.deepEqual((await snapshot(user2)).accounts, []);
  assert.deepEqual((await snapshot()).accounts, initialized.accounts);
  assert.equal((await db.query('SELECT count(*)::int AS n FROM ai_credit_ledger')).rows[0].n, 1);
});

test('one 30-credit shared starter grant survives retries and a later starter amount change', async () => {
  assert.equal((await get()).accounts[0].available_credits, '30.000000000000');
  await get(); await get();
  await db.query('UPDATE public.ai_credit_wallet_settings SET starter_credits=50 WHERE product_id=$1', [product]);
  assert.equal((await get()).accounts[0].granted_credits, '30.000000000000');
  assert.equal((await get(user2)).accounts[0].granted_credits, '50.000000000000');
  assert.equal((await db.query('SELECT count(*)::int AS n FROM ai_credit_ledger WHERE account_id=$1', [(await get()).accounts[0].account_id])).rows[0].n, 1);
});

test('shared mode funds different registered features from the same balance', async () => {
  await policy('shared', 'another.feature');
  const one = await reserve('10', 'one'), two = await reserve('15', 'two', 'another.feature');
  assert.equal(one.ok, true); assert.equal(two.ok, true);
  assert.equal((await get()).accounts[0].available_credits, '5.000000000000');
  assert.equal((await reserve('6','three')).error, 'EXHAUSTED');
  assert.equal((await reserve('1','unsupported','unregistered.feature')).error, 'NO_FUNDING_POLICY');
});

test('feature-specific mode cannot spend shared funds', async () => {
  await policy('feature_specific');
  assert.equal((await reserve()).error, 'EXHAUSTED');
  await grant(`feature:${feature}`, '5', 'dedicated');
  assert.equal((await reserve('6')).error, 'EXHAUSTED');
  const op = await reserve('5'); assert.equal(op.ok,true);
  const accounts = (await get()).accounts;
  assert.equal(accounts.find(a=>a.scope==='ai_shared').reserved_credits, '0.000000000000');
  assert.equal(accounts.find(a=>a.scope===`feature:${feature}`).available_credits, '0.000000000000');
});

test('combined mode reserves dedicated first and releases unused shared credits on settlement', async () => {
  await policy('combined'); await grant(`feature:${feature}`, '4', 'dedicated');
  const op = (await reserve('10')).operation_record_id;
  const allocations = (await db.query('SELECT priority,reserved_credits::text FROM ai_credit_wallet_allocations WHERE operation_id=$1 ORDER BY priority',[op])).rows;
  assert.deepEqual(allocations, [{priority:1,reserved_credits:'4.000000000000'},{priority:2,reserved_credits:'6.000000000000'}]);
  await resolve(op,1,'0.06');
  assert.equal((await finalize(op)).credits_used,'6.000000000000');
  const accounts=(await get()).accounts;
  assert.equal(accounts.find(a=>a.scope.startsWith('feature:')).spent_credits,'4.000000000000');
  assert.equal(accounts.find(a=>a.scope==='ai_shared').spent_credits,'2.000000000000');
  assert.ok(accounts.every(a=>a.reserved_credits==='0.000000000000'));
  assert.equal((await finalize(op)).duplicate,true);
  assert.equal((await db.query('SELECT count(*)::int AS n FROM ai_credit_ledger WHERE wallet_operation_id=$1',[op])).rows[0].n,2);
});

test('identity replay preserves the hold and rejects changed inputs/execution reuse', async () => {
  const first=await reserve('12'); assert.equal((await reserve('12')).operation_record_id, first.operation_record_id);
  assert.equal((await reserve('12')).duplicate,true);
  assert.equal((await reserve('13')).error,'IDENTITY_CONFLICT');
  assert.equal((await call('reserve_ai_wallet_operation',[user,product,feature,'different','execution:op','hash','12'])).error,'IDENTITY_CONFLICT');
  assert.equal((await get()).accounts[0].reserved_credits,'12.000000000000');
});

test('uncertain dispatch keeps its reservation; evidence can settle after finalization seals admission', async () => {
  const op=(await reserve()).operation_record_id;
  await invocation(op,id(1),'prepared'); await invocation(op,id(1),'dispatched');
  assert.equal((await finalize(op)).error,'PENDING_COST');
  assert.equal((await finalize(op,true)).error,'DISPATCHED');
  assert.equal((await invocation(op,id(2),'prepared')).error,'INVALID_TRANSITION');
  assert.equal((await get()).accounts[0].reserved_credits,'10.000000000000');
  assert.equal((await invocation(op,id(1),'resolved','verified-log','0.02')).ok,true);
  assert.equal((await finalize(op)).credits_used,'2.000000000000');
});

test('proven no-dispatch releases the original wallets and forbids late dispatch', async () => {
  await policy('combined'); await grant(`feature:${feature}`,'5','dedicated');
  const op=(await reserve()).operation_record_id;
  await invocation(op,id(1),'prepared');
  assert.equal((await finalize(op,true)).state,'released');
  assert.equal((await invocation(op,id(1),'dispatched')).error,'INVALID_TRANSITION');
  assert.equal((await finalize(op,true)).duplicate,true);
  assert.ok((await get()).accounts.every(a=>a.reserved_credits==='0.000000000000' && a.spent_credits==='0.000000000000'));
});

test('late dispatch acknowledgement cannot reopen an operation sealed for finalization', async () => {
  const op=(await reserve()).operation_record_id;
  await invocation(op,id(1),'prepared');
  assert.equal((await finalize(op)).error,'PENDING_COST');
  assert.equal((await invocation(op,id(1),'dispatched')).ok,true);
  assert.equal((await invocation(op,id(2),'prepared')).error,'INVALID_TRANSITION');
  assert.equal((await invocation(op,id(1),'resolved','late-log','0.01')).ok,true);
  assert.equal((await finalize(op)).ok,true);
});

test('nonzero tiny cost rounds upward and conversion markup is applied', async () => {
  const otherPolicy=id(99);
  await db.query('INSERT INTO ai_credit_policies(id,product_id,scope,markup_percent,usd_per_credit) VALUES($1,$2,$3,0,999999999999)',[otherPolicy,product,'tiny']);
  await db.query('UPDATE ai_credit_funding_policies SET active=false');
  await db.query('INSERT INTO ai_credit_funding_policies(product_id,feature_key,mode,conversion_policy_id,active) VALUES($1,$2,$3,$4,true)',[product,feature,'shared',otherPolicy]);
  const tiny=(await reserve('0.000000000001','tiny')).operation_record_id;
  await resolve(tiny,1,'0.000000000001');
  assert.equal((await finalize(tiny)).credits_used,'0.000000000001');
  const markupPolicy=id(98);
  await db.query('INSERT INTO ai_credit_policies(id,product_id,scope,markup_percent,usd_per_credit) VALUES($1,$2,$3,25,0.01)',[markupPolicy,product,'markup']);
  await db.query('UPDATE ai_credit_funding_policies SET active=false');
  await db.query('INSERT INTO ai_credit_funding_policies(product_id,feature_key,mode,conversion_policy_id,active) VALUES($1,$2,$3,$4,true)',[product,feature,'shared',markupPolicy]);
  const marked=(await reserve('2','marked')).operation_record_id;
  await resolve(marked,2,'0.01');
  assert.equal((await finalize(marked)).credits_used,'1.250000000000');
});

test('reservation overruns stay pending rather than undercharging or overdrawing', async () => {
  const op=(await reserve('1')).operation_record_id; await resolve(op,1,'0.02');
  assert.equal((await finalize(op)).error,'RESERVATION_EXCEEDED');
  const a=(await get()).accounts[0]; assert.equal(a.reserved_credits,'1.000000000000'); assert.equal(a.spent_credits,'0.000000000000');
});

test('cost evidence cannot be reused and settlement pins the original policy', async () => {
  const op=(await reserve()).operation_record_id;
  await resolve(op,1,'0.01');
  const other=(await reserve('10','other')).operation_record_id;
  await invocation(other,id(2),'prepared'); await invocation(other,id(2),'dispatched');
  assert.equal((await invocation(other,id(2),'resolved','log:1','0.01')).error,'EVIDENCE_CONFLICT');
  await policy('feature_specific');
  assert.equal((await finalize(op)).credits_used,'1.000000000000');
  await assert.rejects(db.query('UPDATE ai_credit_funding_policies SET mode=$1 WHERE id=(SELECT funding_policy_id FROM ai_credit_wallet_operations WHERE id=$2)', ['combined',op]), /immutable/);
  await assert.rejects(db.query('UPDATE ai_credit_policies SET usd_per_credit=2 WHERE id=$1',[conversion]), /immutable/);
});

test('legacy balances block a duplicate starter grant and remain untouched', async () => {
  await db.query("UPDATE ai_credit_wallet_settings SET legacy_scopes=ARRAY['legacy_scope'] WHERE product_id=$1",[product]);
  await db.query("INSERT INTO user_ai_credit_accounts(user_id,product_id,scope,granted_credits,spent_credits) VALUES($1,$2,'legacy_scope',30,7)",[user,product]);
  assert.equal((await get()).error,'LEGACY_MIGRATION_REQUIRED');
  const rows=(await db.query('SELECT scope,granted_credits::text,spent_credits::text FROM user_ai_credit_accounts')).rows;
  assert.deepEqual(rows,[{scope:'legacy_scope',granted_credits:'30.000000000000',spent_credits:'7.000000000000'}]);
});

test('decimal precision, malformed amounts and cross-user grant identity are enforced in SQL', async () => {
  assert.equal((await reserve('NaN')).error,'INVALID_INPUT');
  assert.equal((await reserve('0.0000000000001')).error,'INVALID_INPUT');
  assert.equal((await grant('ai_shared','NaN','bad')).error,'INVALID_INPUT');
  assert.equal((await grant('ai_shared','1','event')).ok,true);
  assert.equal((await grant('ai_shared','1','event',user2)).error,'IDENTITY_CONFLICT');
  assert.equal((await grant('ai_shared','2','event')).error,'IDENTITY_CONFLICT');
});

test('legacy transfer preserves the remainder exactly once and consumes starter eligibility', async () => {
  await db.query("UPDATE ai_credit_wallet_settings SET legacy_scopes=ARRAY['legacy_scope'] WHERE product_id=$1",[product]);
  await db.query("INSERT INTO user_ai_credit_accounts(user_id,product_id,scope,granted_credits,spent_credits) VALUES($1,$2,'legacy_scope',30,7)",[user,product]);
  assert.equal((await call('migrate_ai_wallet_legacy_user',[user,product])).transferred_credits,'23.000000000000');
  assert.equal((await get()).accounts[0].granted_credits,'23.000000000000');
  assert.equal((await call('migrate_ai_wallet_legacy_user',[user,product])).transferred_credits,'0.000000000000');
  assert.equal((await get()).accounts[0].granted_credits,'23.000000000000');
  const source=(await db.query("SELECT granted_credits::text,spent_credits::text FROM user_ai_credit_accounts WHERE scope='legacy_scope'")).rows[0];
  assert.equal(source.granted_credits,'7.000000000000'); assert.equal(source.spent_credits,'7.000000000000');
  await assert.rejects(db.query("UPDATE user_ai_credit_accounts SET granted_credits=30 WHERE scope='legacy_scope'"),/retained/);
});

test('pending legacy operations block transfer, including when the guard is populated', async () => {
  await db.query("UPDATE ai_credit_wallet_settings SET legacy_scopes=ARRAY['legacy_scope'] WHERE product_id=$1",[product]);
  await db.query("INSERT INTO user_ai_credit_accounts(user_id,product_id,scope,granted_credits,spent_credits,active_operation_id) VALUES($1,$2,'legacy_scope',30,0,'pending')",[user,product]);
  assert.equal((await call('migrate_ai_wallet_legacy_user',[user,product])).error,'LEGACY_PENDING_COST');
  assert.equal((await db.query("SELECT count(*)::int AS n FROM user_ai_credit_accounts WHERE scope='ai_shared'")).rows[0].n,0);
});

test('old initialization cannot create a second allowance after shared initialization', async () => {
  await db.query("UPDATE ai_credit_wallet_settings SET legacy_scopes=ARRAY['legacy_scope'] WHERE product_id=$1",[product]);
  await get();
  await assert.rejects(db.query("INSERT INTO user_ai_credit_accounts(user_id,product_id,scope) VALUES($1,$2,'legacy_scope')",[user,product]),/legacy starter grant is disabled/);
});

test('completed legacy requests with unresolved usage still block transfer', async () => {
  await db.query("UPDATE ai_credit_wallet_settings SET legacy_scopes=ARRAY['legacy_scope'] WHERE product_id=$1",[product]);
  const account=(await db.query("INSERT INTO user_ai_credit_accounts(user_id,product_id,scope,granted_credits,spent_credits) VALUES($1,$2,'legacy_scope',30,7) RETURNING id",[user,product])).rows[0].id;
  const op=(await db.query("INSERT INTO ai_credit_operations(account_id,operation_id,execution_id,session_id,action,payload_hash,policy_id,state) VALUES($1,'old','old-exec',$2,'old.action','hash',$3,'completed') RETURNING id",[account,id(97),conversion])).rows[0].id;
  await db.query("INSERT INTO user_ai_usage(operation_record_id,model,cost_state) VALUES($1,'old-model','unresolved')",[op]);
  assert.equal((await call('migrate_ai_wallet_legacy_user',[user,product])).error,'LEGACY_PENDING_COST');
  assert.equal((await db.query("SELECT count(*)::int AS n FROM user_ai_credit_accounts WHERE scope='ai_shared'")).rows[0].n,0);
});

test('fully spent legacy allowance transfers zero and never resets to 30', async () => {
  await db.query("UPDATE ai_credit_wallet_settings SET legacy_scopes=ARRAY['legacy_scope'] WHERE product_id=$1",[product]);
  await db.query("INSERT INTO user_ai_credit_accounts(user_id,product_id,scope,granted_credits,spent_credits) VALUES($1,$2,'legacy_scope',30,30)",[user,product]);
  assert.equal((await call('migrate_ai_wallet_legacy_user',[user,product])).transferred_credits,'0.000000000000');
  const balance=(await get()).accounts[0];
  assert.equal(balance.available_credits,'0.000000000000');
  assert.equal(balance.granted_credits,'0.000000000000');
});

test('browser roles cannot execute wallet functions or read new accounting tables', async () => {
  for(const role of ['anon','authenticated']) {
    await db.exec(`SET ROLE ${role}`);
    await assert.rejects(call('get_ai_wallet',[user,product]), /permission denied/);
    await assert.rejects(call('get_ai_wallet_balance',[user,product]), /permission denied/);
    await assert.rejects(db.query('SELECT * FROM ai_credit_wallet_operations'), /permission denied/);
    await db.exec('RESET ROLE');
  }
});

test('serialized concurrent admissions cannot reserve more than available funds', async () => {
  const results=await Promise.all(Array.from({length:8},(_,n)=>reserve('6',`burst:${n}`)));
  assert.equal(results.filter(r=>r.ok).length,5);
  assert.equal((await get()).accounts[0].reserved_credits,'30.000000000000');
});

test('recovery snapshots expose pending invocation identity only for the matching user/product', async () => {
  const op=(await reserve()).operation_record_id;
  await invocation(op,id(1),'prepared'); await invocation(op,id(1),'dispatched');
  const snapshot=await call('get_ai_wallet_operation',[user,product,'op']);
  assert.equal(snapshot.operation_record_id,op);
  assert.equal(snapshot.invocations[0].invocation_id,id(1));
  assert.equal(snapshot.invocations[0].state,'dispatched');
  assert.equal((await call('get_ai_wallet_operation',[user2,product,'op'])).error,'NO_OPERATION');
  assert.equal((await call('get_ai_wallet_operation',[user,id(98),'op'])).error,'NO_OPERATION');
});

const beginExecution = (op='runtime',who=user,feat=feature) => call('begin_ai_wallet_execution',[who,product,feat,op,`execution:${op}`,'hash']);
async function expandable(mode='shared') {
 await db.query('UPDATE ai_credit_funding_policies SET active=false WHERE product_id=$1 AND feature_key=$2',[product,feature]);
 await db.query("INSERT INTO ai_credit_funding_policies(product_id,feature_key,mode,conversion_policy_id,active,reservation_credits,expand_on_settlement) VALUES($1,$2,$3,$4,true,1,true)",[product,feature,mode,conversion]);
}
test('execution admission pins a provisional hold and is idempotent across policy rotation',async()=>{
 await expandable();const first=await beginExecution();assert.equal(first.ok,true);
 assert.equal((await get()).accounts[0].reserved_credits,'1.000000000000');
 await policy('shared');const repeat=await beginExecution();assert.equal(repeat.duplicate,true);assert.equal(repeat.operation_record_id,first.operation_record_id);
 assert.equal((await call('begin_ai_wallet_execution',[user,product,feature,'runtime','other-execution','hash'])).error,'IDENTITY_CONFLICT');
});
test('settlement expands a provisional hold atomically and charges verified cost once',async()=>{
 await expandable();const op=(await beginExecution()).operation_record_id;await resolve(op,61,'0.025');
 assert.equal((await finalize(op)).credits_used,'2.500000000000');assert.equal((await finalize(op)).duplicate,true);
 const a=(await get()).accounts[0];assert.equal(a.spent_credits,'2.500000000000');assert.equal(a.reserved_credits,'0.000000000000');
 assert.equal(a.available_credits,'27.500000000000');
});
test('unfunded expansion stays pending without overdrawing and can recover after other holds release',async()=>{
 await expandable();const op=(await beginExecution()).operation_record_id;const other=(await reserve('29','other')).operation_record_id;
 await resolve(op,62,'0.02');assert.equal((await finalize(op)).error,'RESERVATION_EXCEEDED');
 assert.equal((await get()).accounts[0].spent_credits,'0.000000000000');assert.equal((await get()).accounts[0].reserved_credits,'30.000000000000');
 await finalize(other,true);assert.equal((await finalize(op)).credits_used,'2.000000000000');
});
test('combined expansion preserves dedicated-first charging and feature-only never borrows shared',async()=>{
 await expandable('combined');await grant(`feature:${feature}`,'1.5','feature-grant');
 const op=(await beginExecution()).operation_record_id;await resolve(op,63,'0.03');await finalize(op);
 const accounts=(await get()).accounts;assert.equal(accounts.find(a=>a.scope===`feature:${feature}`).spent_credits,'1.500000000000');
 assert.equal(accounts.find(a=>a.scope==='ai_shared').spent_credits,'1.500000000000');
 await expandable('feature_specific');assert.equal((await beginExecution('dedicated-empty')).error,'EXHAUSTED');
});
test('admission accepts a fractional remainder and denies exhausted or unsupported features',async()=>{
 await expandable();await reserve('29.75','occupied');const admitted=await beginExecution();assert.equal(admitted.ok,true);
 assert.equal((await get()).accounts[0].available_credits,'0.000000000000');assert.equal((await beginExecution('exhausted')).error,'EXHAUSTED');
 assert.equal((await beginExecution('unsupported',user,'unregistered')).error,'NO_FUNDING_POLICY');
});
test('new execution migrates only the remaining legacy balance and Career projection uses shared reservations',async()=>{
 await db.query("UPDATE products SET code='skillpassport' WHERE id=$1",[product]);
 await db.query("UPDATE ai_credit_wallet_settings SET legacy_scopes=ARRAY['career_ai'] WHERE product_id=$1",[product]);
 await db.query("INSERT INTO user_ai_credit_accounts(user_id,product_id,scope,granted_credits,spent_credits) VALUES($1,$2,'career_ai',30,7)",[user,product]);
 const op=await beginExecution();assert.equal(op.ok,true);
 const balance=await call('get_career_credits',[user]);assert.equal(balance.scope,'ai_shared');assert.equal(balance.granted_credits,'23.000000000000');
 assert.equal(balance.remaining_credits,'22.000000000000');assert.equal(balance.reserved_credits,'1.000000000000');
 await beginExecution();assert.equal((await call('get_career_credits',[user])).granted_credits,'23.000000000000');
});
test('the new execution API remains inaccessible to browser database roles',async()=>{
 for(const role of ['anon','authenticated']){await db.exec(`SET ROLE ${role}`);await assert.rejects(beginExecution(),/permission denied/);await db.exec('RESET ROLE');}
});


test('retiring display sync preserves history and prevents new projection rows without changing wallet settlement', async () => {
  await get();
  const original = (await db.query('SELECT count(*)::int AS n FROM ai_credit_sync_outbox')).rows[0].n;
  assert.ok(original > 0);
  const balanceBefore = (await get()).accounts[0];
  await db.exec(read('supabase/migrations/20270328020015_retire_ai_balance_cache_sync.sql'));
  assert.equal((await db.query("SELECT count(*)::int AS n FROM ai_credit_sync_outbox WHERE status='retired'")).rows[0].n, original);
  assert.deepEqual((await get()).accounts[0], balanceBefore);
  const operation = await reserve('2', 'post-retirement');
  await resolve(operation.operation_record_id, 100, '0.01');
  assert.equal((await finalize(operation.operation_record_id)).credits_used, '1.000000000000');
  assert.equal((await get()).accounts[0].available_credits, '29.000000000000');
  assert.equal((await db.query('SELECT count(*)::int AS n FROM ai_credit_sync_outbox')).rows[0].n, original);
});

test('archive removes display dependencies, preserves history and settles without the old public table', async () => {
  const migration = read('supabase/migrations/20270328020016_archive_retired_credit_display.sql');
  const history = (await db.query('SELECT * FROM public.ai_credit_sync_outbox ORDER BY id')).rows;
  const before = (await get()).accounts;
  const aclBefore = (await db.query("SELECT oid::regprocedure::text AS name, proacl::text AS acl FROM pg_proc WHERE pronamespace='public'::regnamespace AND proname IN ('grant_ai_wallet_credits','finalize_ai_wallet_operation','settle_career_invocation') ORDER BY name")).rows;
  await db.exec(migration);
  assert.equal((await db.query("SELECT to_regclass('public.ai_credit_sync_outbox') IS NULL AS absent")).rows[0].absent,true);
  assert.deepEqual((await db.query('SELECT * FROM ai_credit_archive.ai_credit_sync_outbox ORDER BY id')).rows,history);
  assert.deepEqual((await get()).accounts,before);
  assert.deepEqual((await db.query("SELECT oid::regprocedure::text AS name, proacl::text AS acl FROM pg_proc WHERE pronamespace='public'::regnamespace AND proname IN ('grant_ai_wallet_credits','finalize_ai_wallet_operation','settle_career_invocation') ORDER BY name")).rows,aclBefore);
  assert.equal((await db.query("SELECT count(*)::int AS n FROM pg_proc p WHERE p.pronamespace='public'::regnamespace AND p.prokind='f' AND p.prosrc LIKE '%public.ai_credit_sync_outbox%'")).rows[0].n,0);
  const op = await reserve('2','after-archive');
  await resolve(op.operation_record_id,101,'0.01');
  assert.equal((await finalize(op.operation_record_id)).credits_used,'1.000000000000');
  assert.equal((await get()).accounts[0].available_credits,'29.000000000000');
  for (const role of ['anon','authenticated','service_role']) {
    await db.exec(`SET ROLE ${role}`);
    await assert.rejects(db.query('SELECT * FROM ai_credit_archive.ai_credit_sync_outbox'),/permission denied/);
    await db.exec('RESET ROLE');
  }
});

test('SkillPassport cache archive preserves snapshots and removes its unused guard',async()=>{
  const app = new PGlite();
  try {
    await app.exec('CREATE ROLE anon; CREATE ROLE authenticated; CREATE ROLE service_role; CREATE TABLE public.users(id uuid PRIMARY KEY);');
    for(const file of ['20270411000006_credit_accounts_cache.sql','20270411000007_credit_cache_monotonic.sql']) {
      await app.exec(readFileSync(new URL(`../../../skillpassport/supabase/migrations/${file}`,import.meta.url),'utf8'));
    }
    await app.query('INSERT INTO users(id) VALUES($1)',[user]);
    await app.query("INSERT INTO user_ai_credit_accounts_cache(id,user_id,product_id,granted_credits,spent_credits) VALUES($1,$2,$3,30,7)",[id(900),user,product]);
    const snapshot=(await app.query('SELECT * FROM user_ai_credit_accounts_cache')).rows;
    await app.exec(readFileSync(new URL('../../../skillpassport/supabase/migrations/20270411000009_archive_retired_credit_cache.sql',import.meta.url),'utf8'));
    assert.deepEqual((await app.query('SELECT * FROM ai_credit_archive.user_ai_credit_accounts_cache')).rows,snapshot);
    assert.equal((await app.query("SELECT to_regclass('public.user_ai_credit_accounts_cache') IS NULL AS absent")).rows[0].absent,true);
    assert.equal((await app.query("SELECT to_regprocedure('public.guard_credit_cache_revision()') IS NULL AS absent")).rows[0].absent,true);
    for(const role of ['anon','authenticated','service_role']) {
      await app.exec(`SET ROLE ${role}`);
      await assert.rejects(app.query('SELECT * FROM ai_credit_archive.user_ai_credit_accounts_cache'),/permission denied/);
      await app.exec('RESET ROLE');
    }
  } finally { await app.close(); }
});

test('voice embedding funding reuses the voice wallet policy and verified zero cost releases its hold',async()=>{
  await db.query("UPDATE products SET code='skillpassport' WHERE id=$1",[product]);
  await policy('shared','facilitator.voice_chat');
  const before=(await get()).accounts;
  const migration=read('supabase/migrations/20270328020017_voice_embedding_funding.sql');
  await db.exec(migration);await db.exec(migration);
  assert.deepEqual((await get()).accounts,before);
  assert.equal((await db.query("SELECT count(*)::int AS n FROM ai_credit_funding_policies WHERE feature_key='facilitator.voice_embedding' AND active")).rows[0].n,1);
  const operation=await call('begin_ai_wallet_execution',[user,product,'facilitator.voice_embedding','voice-embedding','voice-embedding-execution','hash']);
  assert.equal(operation.ok,true);
  assert.equal((await get()).accounts[0].reserved_credits,'1.000000000000');
  assert.equal((await invocation(operation.operation_record_id,id(102),'prepared')).ok,true);
  assert.equal((await invocation(operation.operation_record_id,id(102),'dispatched')).ok,true);
  assert.equal((await finalize(operation.operation_record_id)).error,'PENDING_COST');
  assert.equal((await invocation(operation.operation_record_id,id(102),'resolved','openrouter:gen-zero','0')).ok,true);
  assert.equal((await finalize(operation.operation_record_id)).credits_used,'0.000000000000');
  assert.equal((await get()).accounts[0].available_credits,'30.000000000000');
  assert.equal((await get()).accounts[0].reserved_credits,'0.000000000000');
  const paid=await call('begin_ai_wallet_execution',[user,product,'facilitator.voice_embedding','paid-voice-embedding','paid-voice-embedding-execution','hash']);
  await resolve(paid.operation_record_id,103,'0.002');
  assert.equal((await finalize(paid.operation_record_id)).credits_used,'0.200000000000');
  assert.equal((await get()).accounts[0].available_credits,'29.800000000000');
});
