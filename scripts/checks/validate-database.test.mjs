import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {mkdirSync,mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {annotate,cliTimestampProblem,migrationDataCommands,validateDatabase} from './validate-database.mjs';
test('allows catalog-driven permission and index DDL in executed blocks',()=>{
 for(const sql of [
  `DO $$ BEGIN EXECUTE format('REVOKE ALL ON TABLE %I.%I FROM anon',object.nspname,object.relname); END $$;`,
  `DO $$ BEGIN EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO service_role',capability.identity); END $$;`,
  `DO $$ BEGIN SELECT n.nspname INTO STRICT extension_schema FROM pg_extension e JOIN pg_namespace n ON n.oid=e.extnamespace WHERE e.extname='pg_trgm'; EXECUTE format('CREATE INDEX test ON public.records USING gin (name %I.gin_trgm_ops)',extension_schema); END $$;`,
 ])assert.deepEqual(migrationDataCommands(sql),[]);
});
test('still rejects real data writes, opaque calls and dynamic SQL',()=>{
 for(const sql of [
  'UPDATE public.records SET name=1;',
  'WITH rows AS (SELECT 1) INSERT INTO public.records SELECT * FROM rows;',
  `DO $$ BEGIN EXECUTE 'DELETE FROM public.records'; END $$;`,
  `DO $$ BEGIN EXECUTE format('%s',command); END $$;`,
  `DO $$ BEGIN EXECUTE format('CREATE INDEX x ON public.records(name); DELETE FROM public.records'); END $$;`,
  `DO $$ BEGIN EXECUTE 'REVOKE ALL ON TABLE public.records FROM anon' || unsafe; END $$;`,
  `DO $$ BEGIN PERFORM public.mutate_data(); END $$;`,
  `DO $$ BEGIN SELECT * INTO snapshot FROM public.records; END $$;`,
 ])assert.ok(migrationDataCommands(sql).length>0,sql);
});
test('accepts a CLI timestamp made before the file was added',()=>{
 assert.equal(cliTimestampProblem('20261222090606',Date.UTC(2026,11,22,9,30)),null);
 assert.equal(cliTimestampProblem('20261222090606',Date.UTC(2026,11,22,9,4)),null);
});
test('rejects hand-picked migration timestamps',()=>{
 assert.match(cliTimestampProblem('20270421000000',Date.UTC(2026,11,22)),/later than/);
 assert.match(cliTimestampProblem('20261222091512',Date.UTC(2026,11,22,9)),/later than/);
 assert.match(cliTimestampProblem('20261221120000',Date.UTC(2026,11,22)),/round time/);
 assert.match(cliTimestampProblem('20261221000002',Date.UTC(2026,11,22)),/round time/);
 assert.equal(cliTimestampProblem('20261221000012',Date.UTC(2026,11,22)),null);
});
// End-to-end: real temporary repositories, so history lookups behave as they do in CI.
const at=iso=>({GIT_AUTHOR_DATE:iso,GIT_COMMITTER_DATE:iso});
function repo(t){
 const root=mkdtempSync(join(tmpdir(),'migration-lint-'));t.after(()=>rmSync(root,{recursive:true,force:true}));
 const git=(args,env={})=>execFileSync('git',args,{cwd:root,encoding:'utf8',env:{...process.env,...env,GIT_CONFIG_GLOBAL:'/dev/null',GIT_CONFIG_NOSYSTEM:'1'}}).trim();
 git(['init','-q','-b','main']);git(['config','user.email','ci@example.invalid']);git(['config','user.name','CI']);
 mkdirSync(join(root,'supabase/migrations'),{recursive:true});
 const add=(name,iso)=>{writeFileSync(join(root,'supabase/migrations',name),'');git(['add','.']);if(iso)git(['commit','-qm',name],at(iso));};
 add('20200101101112_initial.sql','2020-01-01T10:12:00Z');git(['tag','base']);
 return {root,git,add,lint:()=>validateDatabase({root,base:'base',exactBase:true}).errors};
}
test('accepts a CLI-named migration committed after it was created',t=>{
 const r=repo(t);r.add('20261222090606_add_table.sql','2026-12-22T09:30:00Z');
 assert.deepEqual(r.lint(),[]);
});
test('rejects a future-dated migration and a round-time migration from history',t=>{
 const r=repo(t);r.add('20270421000000_future.sql','2026-12-22T09:30:00Z');r.add('20261222120000_round.sql','2026-12-23T09:30:00Z');
 const errors=r.lint();
 assert.equal(errors.length,2);
 assert.match(errors.find(e=>e.includes('future'))??'',/later than when the file was added/);
 assert.match(errors.find(e=>e.includes('round'))??'',/round time/);
});
test('dates an uncommitted migration by the current time',t=>{
 const r=repo(t);const now=new Date();
 const stamp=now.toISOString().replace(/\D/g,'').slice(0,14);
 r.add(`${stamp}_local_change.sql`);
 assert.deepEqual(r.lint().filter(e=>!e.includes('round time')),[]);
 const future=new Date(now.getTime()+60*60*1000).toISOString().replace(/\D/g,'').slice(0,14);
 r.add(`${future}_ahead.sql`);
 assert.ok(r.lint().some(e=>e.includes('ahead')&&e.includes('later than')));
});
test('fails closed on a shallow clone instead of guessing dates',t=>{
 const r=repo(t);r.add('20261222090606_add_table.sql','2026-12-22T09:30:00Z');
 const shallow=mkdtempSync(join(tmpdir(),'migration-lint-shallow-'));t.after(()=>rmSync(shallow,{recursive:true,force:true}));
 execFileSync('git',['clone','-q','--depth','1',`file://${r.root}`,shallow]);
 assert.throws(()=>validateDatabase({root:shallow,base:'HEAD',exactBase:true}),/Shallow clone/);
});
test('reports files as GitHub annotations only inside Actions',()=>{
 assert.equal(annotate('supabase/migrations/a,b.sql: bad\nline',{GITHUB_ACTIONS:'true'}),'::error file=supabase/migrations/a%2Cb.sql::bad%0Aline');
 assert.equal(annotate('Database validation failed: x',{GITHUB_ACTIONS:'true'}),'::error::Database validation failed: x');
 assert.equal(annotate('supabase/migrations/a.sql: bad',{}),'ERROR: supabase/migrations/a.sql: bad');
});
