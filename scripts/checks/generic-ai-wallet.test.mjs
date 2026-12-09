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
  for (const file of ['20270328020001_ai_credit_schema.sql', '20270328020008_credit_policy_terms_immutable.sql',
    '20270328020009_generic_ai_wallet.sql', '20270328020010_generic_ai_wallet_functions.sql',
    '20270328020011_generic_ai_wallet_legacy_transfer.sql']) {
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
