#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export function sqlFiles(root, relative) {
  let entries;
  try { entries = readdirSync(join(root, relative), { withFileTypes: true }); }
  catch (error) { if (error.code === 'ENOENT') return []; throw error; }
  return entries.flatMap(entry => {
    const path = `${relative}/${entry.name}`;
    return entry.isDirectory() ? sqlFiles(root, path) : entry.name.endsWith('.sql') ? [path] : [];
  }).sort();
}

export function validTimestamp(timestamp) {
  const parts = [timestamp.slice(0, 4), timestamp.slice(4, 6), timestamp.slice(6, 8),
    timestamp.slice(8, 10), timestamp.slice(10, 12), timestamp.slice(12, 14)].map(Number);
  const date = new Date(Date.UTC(parts[0], parts[1] - 1, ...parts.slice(2)));
  return date.getUTCFullYear() === parts[0] && date.getUTCMonth() + 1 === parts[1]
    && date.getUTCDate() === parts[2] && date.getUTCHours() === parts[3]
    && date.getUTCMinutes() === parts[4] && date.getUTCSeconds() === parts[5];
}

// Tokenize SQL so comments, quoted identifiers and literal text are not treated as commands.
// `supabase migration new` names the file `<UTC YYYYMMDDHHMMSS>_<name>.sql` from the clock at
// creation (supabase/cli apps/cli/src/command-internal/migration-file.ts formatMigrationTimestamp).
// A filename cannot prove its origin, so this rejects the two signs of a hand-written one:
//  - a timestamp later than the commit that added the file (the file cannot predate itself);
//  - a round time (HH:MM:00, or 00:00:0N numbering), which the CLI produces for about 1 in
//    3,600 files; if a real CLI file hits one, run `migration new` again.
// The skew allows a commit made on a machine whose clock is slightly behind the creator's.
export const CLI_CLOCK_SKEW_MS = 5 * 60 * 1000;
export function cliTimestampProblem(timestamp, addedAtMs) {
  const created = Date.UTC(+timestamp.slice(0, 4), +timestamp.slice(4, 6) - 1, +timestamp.slice(6, 8),
    +timestamp.slice(8, 10), +timestamp.slice(10, 12), +timestamp.slice(12, 14));
  if (created > addedAtMs + CLI_CLOCK_SKEW_MS) return 'timestamp is later than when the file was added';
  // HH:MM:00, or 00:00:0N sequence numbering.
  if (timestamp.slice(10) === '0000' || /^00000\d$/.test(timestamp.slice(8))) return 'timestamp is a round time';
  return null;
}
function sqlTokens(sql) {
  const tokens = [];
  for (let i = 0; i < sql.length;) {
    if (/\s/.test(sql[i])) { i++; continue; }
    if (sql.startsWith('--', i)) { const end = sql.indexOf('\n', i); i = end < 0 ? sql.length : end; continue; }
    if (sql.startsWith('/*', i)) {
      let depth = 1; i += 2;
      while (i < sql.length && depth) {
        if (sql.startsWith('/*', i)) { depth++; i += 2; }
        else if (sql.startsWith('*/', i)) { depth--; i += 2; }
        else i++;
      }
      continue;
    }
    const start = i;
    const tag = sql.slice(i).match(/^\$(?:[a-z_][a-z0-9_]*)?\$/i)?.[0];
    if (tag) {
      const end = sql.indexOf(tag, i + tag.length);
      tokens.push({ kind: 'body', text: sql.slice(i + tag.length, end < 0 ? sql.length : end) });
      i = end < 0 ? sql.length : end + tag.length; continue;
    }
    if (sql[i] === "'" || sql[i] === '"') {
      const quote = sql[i++]; let text = '';
      const escaped = quote === "'" && /(?:^|[^a-z0-9_])e$/i.test(sql.slice(0, start));
      while (i < sql.length) {
        if (sql[i] === quote) {
          if (sql[i + 1] === quote) { text += quote; i += 2; continue; }
          i++; break;
        }
        if (escaped && sql[i] === '\\') { text += sql[i + 1] ?? ''; i += 2; }
        else text += sql[i++];
      }
      tokens.push({ kind: quote === "'" ? 'literal' : 'identifier', text }); continue;
    }
    const word = sql.slice(i).match(/^[a-z_][a-z0-9_$]*/i)?.[0];
    if (word) { tokens.push({ kind: 'word', text: word.toUpperCase() }); i += word.length; }
    else { tokens.push({ kind: 'symbol', text: sql[i++] }); }
  }
  return tokens;
}

export function migrationDataCommands(sql) {
  const violations = new Set();
  const inspect = (tokens, block = false) => {
    const terms = tokens.filter(t => t.kind !== 'symbol');
    const words = terms.map(t => t.kind === 'word' ? t.text : '<QUOTED>');
    const first = words[0];
    // Defining runtime functions/procedures/triggers/rules is schema work, not executing their DML.
    if (!block && first === 'CREATE') {
      const offset = words[1] === 'OR' && words[2] === 'REPLACE' ? 3 : 1;
      if (['FUNCTION', 'PROCEDURE', 'TRIGGER', 'RULE'].includes(words[offset]) || words[offset] === 'CONSTRAINT' && words[offset + 1] === 'TRIGGER') return;
      if ((words.includes('TABLE') || words.includes('MATERIALIZED')) && words.includes('AS') && words.includes('SELECT') && !words.join(' ').includes('WITH NO DATA')) violations.add('CREATE AS SELECT');
      return;
    }
    if (!block && first === 'DO') {
      for (const token of tokens.filter(t => ['body', 'literal'].includes(t.kind))) inspect(sqlTokens(token.text), true);
      return;
    }
    if (!block && !['INSERT', 'UPDATE', 'DELETE', 'MERGE', 'TRUNCATE', 'COPY', 'WITH', 'SELECT', 'CALL', 'REFRESH'].includes(first)) return;
    for (let i = 0; i < words.length; i++) {
      const word = words[i]; const next = words[i + 1];
      if (word === 'INSERT' && next === 'INTO' || word === 'DELETE' && next === 'FROM' || word === 'MERGE' && next === 'INTO') violations.add(word);
      if (word === 'UPDATE' && words[i - 1] !== 'FOR' && !['SET', 'WHERE', 'RETURNING', 'SKIP', 'NOWAIT', 'OF'].includes(next) && next) violations.add(word);
      if (word === 'TRUNCATE' || word === 'CALL' || word === 'REFRESH' && next === 'MATERIALIZED') violations.add(word);
      if (word === 'COPY') {
        let depth = 0;
        for (const token of tokens.slice(tokens.findIndex(t => t.kind === 'word' && t.text === 'COPY') + 1)) {
          if (token.kind === 'symbol' && token.text === '(') depth++;
          if (token.kind === 'symbol' && token.text === ')') depth--;
          if (!depth && token.kind === 'word' && ['FROM', 'TO'].includes(token.text)) {
            if (token.text === 'FROM') violations.add('COPY FROM');
            break;
          }
        }
      }
      if (word === 'SELECT' && words.slice(i + 1).includes('INTO')) {
        // PL/pgSQL SELECT ... INTO a variable from extension catalogs installs
        // schema objects; SELECT INTO a table from application data is still DML.
        const statement = terms.slice(i, terms.findIndex((t,j) => j > i && t.kind === 'word' && t.text === 'EXECUTE') < 0 ? undefined
          : terms.findIndex((t,j) => j > i && t.kind === 'word' && t.text === 'EXECUTE'));
        const from = statement.findIndex(t => t.kind === 'word' && t.text === 'FROM');
        const catalogRead = block && from >= 0 && statement[from + 1]?.text === 'PG_EXTENSION'
          && statement.some(t => t.kind === 'word' && t.text === 'PG_NAMESPACE');
        if (!catalogRead) violations.add('SELECT INTO');
      }
      if (['SETVAL', 'NEXTVAL'].includes(word)) violations.add(word);
      if (block && word === 'EXECUTE') {
        const command = terms[i + 1]?.kind === 'literal' ? terms[i + 1].text
          : words[i + 1] === 'FORMAT' && terms[i + 2]?.kind === 'literal' ? terms[i + 2].text : null;
        const executeIndex = tokens.indexOf(terms[i]);
        const end = tokens.findIndex((t,j) => j > executeIndex && t.kind === 'symbol' && t.text === ';');
        const expression = tokens.slice(executeIndex + 1, end < 0 ? undefined : end);
        const schemaOnly = command && /^(?:GRANT|REVOKE|CREATE\s+(?:UNIQUE\s+)?INDEX)\s/i.test(command.trim())
          && !command.includes(';') && !expression.some(t => t.kind === 'symbol' && t.text === '|');
        if (!schemaOnly) violations.add('DO EXECUTE');
      }
      if (block && word === 'PERFORM') violations.add('DO PERFORM');
    }
  };
  let statement = [];
  for (const token of sqlTokens(sql)) {
    if (token.kind === 'symbol' && token.text === ';') {
      const words = statement.filter(t => t.kind === 'word').map(t => t.text);
      // SQL-standard routine bodies can use BEGIN ATOMIC without dollar quoting.
      const routine = /^CREATE (?:OR REPLACE )?(?:FUNCTION|PROCEDURE)\b/.test(words.join(' '));
      const atomic = words.some((word, i) => word === 'BEGIN' && words[i + 1] === 'ATOMIC');
      const depth = words.reduce((n, word) => n + (['BEGIN', 'CASE'].includes(word) ? 1 : word === 'END' ? -1 : 0), 0);
      if (routine && atomic && depth > 0) { statement.push(token); continue; }
      inspect(statement); statement = [];
    }
    else statement.push(token);
  }
  inspect(statement);
  return [...violations];
}

/**
 * When a new migration entered the repository: the committer time of the commit that added it,
 * or now for a file not committed yet (a local pre-commit run). Fails closed when history is
 * missing, because a shallow clone would otherwise make every file look uncommitted.
 */
export function fileAddedAt(git, path) {
  const committed = git(['log', '--diff-filter=A', '--format=%ct', '-1', '--', path]);
  if (committed) return Number(committed) * 1000;
  if (git(['status', '--porcelain', '--untracked-files=all', '--', path])) return Date.now();
  throw new Error(`${path}: cannot find the commit that added this migration. Fetch full history (actions/checkout fetch-depth: 0).`);
}
export function validateDatabase({ root = process.cwd(), base = 'origin/dev', exactBase = false } = {}) {
  const git = args => execFileSync('git', args, { cwd: root, encoding: 'utf8', maxBuffer: 20 * 1024 * 1024 }).trim();
  if (git(['rev-parse', '--is-shallow-repository']) === 'true') {
    throw new Error('Shallow clone: migration history checks need full history (actions/checkout fetch-depth: 0).');
  }
  // Missing references fail closed; never silently skip history protection.
  const reference = git(['rev-parse', '--verify', `${base}^{commit}`]);
  const ancestor = exactBase ? reference : git(['merge-base', reference, 'HEAD']);
  const baseline = new Set(git(['ls-tree', '-r', '--name-only', ancestor, '--', 'supabase/migrations', 'supabase/seed']).split('\n'));
  const errors = [];
  // Disable rename detection: a rename is a deletion + addition and cannot bypass protection.
  const changes = git(['diff', '--name-status', '--no-renames', ancestor, '--', 'supabase/migrations']).split('\n');
  for (const change of changes) {
    if (!change) continue;
    const [status, path] = change.split('\t');
    if (baseline.has(path) && status !== 'A') errors.push(`${path}: existing migration ${status === 'D' ? 'deleted or renamed' : 'modified'}. Add a new migration instead.`);
  }
  const files = [...sqlFiles(root, 'supabase/migrations'), ...sqlFiles(root, 'supabase/seed/dev'), ...sqlFiles(root, 'supabase/seed/production')];
  const timestamps = new Map();
  const legacy = [];
  const baseMigrationTimes = [...baseline].filter(p => p.startsWith('supabase/migrations/')).map(p => basename(p).match(/^(\d{14})_/)?.[1]).filter(Boolean).sort();
  const latest = baseMigrationTimes.at(-1);
  for (const path of files) {
    const migration = path.startsWith('supabase/migrations/');
    if (migration && !baseline.has(path)) {
      const commands = migrationDataCommands(readFileSync(join(root, path), 'utf8'));
      if (commands.length) errors.push(`${path}: data manipulation (${commands.join(', ')}) belongs in seed files, not migrations. Keep migrations schema-only.`);
    }
    const pattern = migration ? /^(\d{14})_[a-z0-9]+(?:_[a-z0-9]+)*\.sql$/ : /^(\d{14})_seed_[a-z0-9]+(?:_[a-z0-9]+)*\.sql$/;
    const match = basename(path).match(pattern);
    if (!match || !validTimestamp(match[1])) {
      if (baseline.has(path)) { legacy.push(path); continue; }
      errors.push(`${path}: expected a valid YYYYMMDDHHMMSS_${migration ? '' : 'seed_'}description.sql filename (lowercase snake_case).`);
      continue;
    }
    const scope = migration ? 'migrations' : dirname(path);
    const key = `${scope}/${match[1]}`;
    if (timestamps.has(key)) errors.push(`${path}: timestamp duplicates ${timestamps.get(key)} in the same sequence.`);
    timestamps.set(key, path);
    if (migration && !baseline.has(path) && latest && match[1] <= latest) errors.push(`${path}: new migration must sort after baseline migration timestamp ${latest}.`);
    if (migration && !baseline.has(path)) {
      const problem = cliTimestampProblem(match[1], fileAddedAt(git, path));
      if (problem) errors.push(`${path}: ${problem}. Create migrations with \`npx supabase migration new <name>\` and keep the generated filename.`);
    }
  }
  return { errors, legacy, ancestor, checked: files.length };
}

/** GitHub Actions shows `::error file=…::` lines on the PR diff; elsewhere print plain text. */
export function annotate(error, env = process.env) {
  if (env.GITHUB_ACTIONS !== 'true') return `ERROR: ${error}`;
  const escape = value => value.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
  const file = error.match(/^(supabase\/[^:]+\.sql): /)?.[1];
  return file ? `::error file=${escape(file).replace(/,/g, '%2C')}::${escape(error.slice(file.length + 2))}` : `::error::${escape(error)}`;
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const args = process.argv.slice(2);
    const baseIndex = args.indexOf('--base');
    if (baseIndex !== -1 && !args[baseIndex + 1]) throw new Error('--base requires a Git reference');
    const result = validateDatabase({ base: baseIndex === -1 ? process.env.DB_BASE_REF || 'origin/dev' : args[baseIndex + 1], exactBase: args.includes('--exact-base') });
    for (const error of result.errors) console.error(annotate(error));
    if (result.legacy.length) console.log(`Grandfathered ${result.legacy.length} existing SQL filenames; new filenames must follow the timestamp convention.`);
    console.log(`Checked ${result.checked} SQL filenames and migration history against ${result.ancestor}.`);
    process.exitCode = result.errors.length ? 1 : 0;
  } catch (error) { console.error(annotate(`Database validation failed: ${error.message}`)); process.exitCode = 1; }
}
