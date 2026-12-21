# Environment seed configuration

Environment seeds belong in `seed/dev` and `seed/production`. Each reset loads SQL files directly inside its selected folder in filename order. Archived and nested files are excluded.

From `sso-worker`:

```sh
npm run db:reset:dev
npm run db:reset:prod
```

Both commands reset the local database. The prod command selects production seed files for the local database. Neither command targets a remote database. Automatic seeding is disabled; plain `supabase db reset` applies migrations only.

## Subscription catalog reset baseline

Both environment folders include [20270326000000_seed_subscription_catalog.sql](seed/dev/20270326000000_seed_subscription_catalog.sql), after the initial data and older recruiter seeds. It restores all 21 BRD plans plus the retained Hybrid offer, including canonical plan configuration, 44 immutable draft/credit bundles, new current publication receipts and pointers created through the normal publication RPC with every policy trigger enabled and the original subscriber-free Hybrid adoption evidence required by the capacity guard. Explicitly replaced legacy offers become inactive; their identities, subscribers and purchased terms remain intact. The original product and publication actors must already exist in the environment's initial seed; missing prerequisites abort the transaction.

The source is [the catalog reset snapshot](../config/subscriptions/reset-catalog.json), captured through read-only local owner queries. It contains catalog definitions and publication evidence, with no subscribers, payments, credentials or user profiles. It incorporates existing owner-approved policy, including paid assessment retakes and negotiated sales-only Enterprise/Hybrid terms. Resetting the catalog does not activate subscribers or allocate credits. Historical publication events in the snapshot remain archival evidence: the reset does not replay them or rewrite their original terms. Current publications start with no previous revision and receive new IDs and timestamps. All 44 immutable draft/credit bundles and application projections remain available as revision dependencies; historical subscribers are not imported. Restoring historical subscriber/audit state would require a separately reviewed, versioned import contract.

The [offline generator](../scripts/generate-subscription-seeds.mjs) writes matching SQL to both SSO and SkillPassport environment folders. From `sso-worker`, with the sibling SkillPassport checkout available:

```sh
npm run db:seed:generate
npm run db:seed:check
npm run test:subscription-seeds
```

The tests execute SQL with existing table/RPC migrations in an in-process PostgreSQL engine and synthetic bootstrap data. They check replay, conflicting immutable evidence, feature UUID preservation, matching application projections, current flat grants, the real Hybrid and free-publication lifecycle guards, invalid-policy rejection, and reset seed discovery. A Vitest regression also calls the actual quota reader against seed-created PostgreSQL state with a missing-grant control. They do not reset a running database or exercise the complete migration chain.

The commerce activation migration now uses [20270324000000_subscription_commerce_activation.sql](migrations/20270324000000_subscription_commerce_activation.sql), with unchanged SQL, to remove its version collision with verified free entry. Fresh resets apply each migration once and preserve the original commerce-before-free-entry ordering. For an existing database where commerce activation already ran under the former duplicate version, inspect the installed function definitions and migration history before any migration command. Reconcile that target’s history only after confirming the entire migration is installed and obtaining explicit approval for the specific repair. Do not blindly rerun it: its function rename is not replayable. Historical audit evidence retains the filename that existed when it was recorded.

Executing either reset or applying a seed to any target requires explicit approval for that target and action. Preparing these files does not authorize execution.

## Subscription plan role permissions (required before deploying the reader)

> **Deployment gate.** Every database used by an `sso-api` deployment that includes commit `46d09a3` or later must have rows in `plan_role_permissions` for **every** published plan revision. Check this before deploying, and apply the seed below if it doesn't pass. Without these rows, every learner and organization with a subscription gets an error: the dashboard shows "Unable to verify your subscription" and the plans page has no Pay buttons.

### What it is

Since `46d09a3`, `readSubscriptionExecutionForOwner` (`src/lib/subscriptions/credit-execution.ts`) reads which roles may perform each `subscription.*` operation from `public.plan_role_permissions`. Before that, it read them from the published plan's `operationRoles`. The table has one row per plan, revision, permission key and role.

- **New revisions** published through the worker write their own rows (`src/lib/subscriptions/publication.ts`).
- **Revisions that already existed**, and revisions created by `20270326000000_seed_subscription_catalog.sql` through the SQL publish function, get **no rows** unless [20270401000000_seed_plan_role_permissions.sql](seed/production/20270401000000_seed_plan_role_permissions.sql) is applied. The same file is in both `seed/dev` and `seed/production`; keep them identical.

If a published revision has zero rows, the worker logs `[SUBSCRIPTION] plan_role_permissions missing for plan <id> revision <id>` and the request fails with `Plan role permissions missing for published revision`.

### Why it is a seed, not a migration

Migrations run before seeds, and this repo keeps migrations schema-only (`scripts/checks/validate-database.mjs`). The older `20261209111612_backfill_plan_role_permissions.sql` migration sorts before the permission-key migration `20261210082941_seed_permission_catalog.sql`. Where both were applied together, the backfill ran while `permissions` was still empty and inserted nothing, without any error. That is what happened on QA (`iwnmssuhlifpufttyjbj`) on 10 Dec 2026. Both migrations stay in place, because existing migrations can't be deleted, but they are no-ops from here on. The seed is the supported way to fill the table.

### What the seed does

- For each published revision that has **no** rows yet, it copies `canonical_plan.configuration.subscription_execution.operationRoles` into rows. It also adds `subscription.reactivate` with the same roles as `cancel` when a revision doesn't define `reactivate`.
- It runs as one transaction and stops with an error that names the problem if:
  - `operationRoles` is missing, empty, not an object of arrays, or grants no role;
  - a `subscription.*` permission key is missing (apply `20261209090000_seed_permission_catalog.sql` first);
  - a role name doesn't exist in `public.roles`;
  - any published revision is still without rows afterwards.

  When it stops, nothing is inserted.
- It never changes or deletes existing rows, and never touches a revision that already has rows. It is safe to re-run.
- To revoke a role on a revision, delete that revision's specific `(permission_key, role)` rows. Don't empty a revision entirely: the worker treats zero rows as missing data, and the seed refills it.

On a local reset (`npm run db:reset:dev` / `db:reset:prod`), it runs automatically after the catalog seeds.

### Production deployment checklist

Run these against the **production** database before deploying `sso-api` (production) with commit `46d09a3` or later. Repeat for any other database an `sso-api` deployment uses.

0. **Schema migrations applied.** The permission catalog tables come from `20261209110305_create_permission_catalog.sql` and `20261209110938_add_permission_claims.sql`. Their timestamps sort before migrations that are already applied (up to `20270412000000`), so a plain `supabase db push` refuses them. List them first with `npx supabase migration list --remote=<production-ref>`. Then apply the missing ones with `supabase db push --include-all --remote=<production-ref>`, after a `--dry-run` and with explicit approval.
1. **Permission keys exist.** Expect `15`. If it's lower, apply `seed/production/20261209090000_seed_permission_catalog.sql` first.
   ```sql
   select count(*) from public.permissions where key like 'subscription.%';
   ```
2. **Check for revisions without rows.** If this returns `0`, skip to step 5.
   ```sql
   select count(*) from public.subscription_plan_publication_events e
   where not exists (select 1 from public.plan_role_permissions p
                     where p.plan_id = e.plan_id and p.revision_id = e.revision_id);
   ```
3. **Optional: preview what will be added (read-only).** Learner plans should show `learner` with `subscription.read`.
   ```sql
   select e.plan_id, e.revision_id, 'subscription.' || op.key as permission_key, r.name as role
   from public.subscription_plan_publication_events e
   join lateral jsonb_each(e.canonical_plan -> 'configuration' -> 'subscription_execution' -> 'operationRoles') op on true
   join lateral jsonb_array_elements_text(op.value) as role_name on true
   join public.roles r on r.name = role_name
   where not exists (select 1 from public.plan_role_permissions x
                     where x.plan_id = e.plan_id and x.revision_id = e.revision_id)
   order by 1, 2, 3, 4;
   ```
4. **Apply the seed.** This needs explicit approval for the production database. Use either the CLI:
   ```sh
   npx supabase db query --remote=<production-ref> -f supabase/seed/production/20270401000000_seed_plan_role_permissions.sql
   ```
   or paste the whole file into the Supabase SQL editor for that project and run it once. Success returns no rows and no error.
5. **Verify.** Re-run step 2; it must return `0`. Then deploy `sso-api`. The worker reads the table on each request, so no redeploy is needed after seeding.

### Applied environments

| Environment | Database | Applied | Result |
|---|---|---|---|
| QA (`sso-api-qa`, shared with dev) | `iwnmssuhlifpufttyjbj` | 10 Dec 2026, SQL editor | step 2 returned `0`; learner discovery and Pay buttons confirmed on QA |
| Production (`sso-api`) | production project | **not yet** | run the checklist before the production deploy |

Update this table whenever the seed is applied to another database.
