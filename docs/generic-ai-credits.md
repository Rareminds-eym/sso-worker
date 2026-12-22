# Generic AI credit wallet

## Current status

Implemented locally: SSO schema, accounting functions and trusted service-binding API. Default product starter configuration is one shared 30-credit allowance, issued once when initialized. The engine accepts registered feature keys rather than named AI features. Dedicated and combined funding are supported but not activated by any seed.

Migration filenames were subsequently reordered; see the [timestamp mapping](ai-migration-timestamp-update.md). Historical applied versions below remain unchanged.

Local-only activation: migrations 20270328020009–20270328020012 were applied to the local SSO Docker database, and the current educator's configured starter was initialized once. Repeating initialization retained 30 available, zero spent and zero reserved. SkillPassport now reads the authenticated user's shared balance through SSO and displays it in the Facilitator panel.

Local shared billing is now connected through the AI Worker for new Career requests and registered Facilitator actions, independent of authenticated role. SSO migrations `20270328020013` and `20270328020014` are applied locally. Remote migrations, production deployment and live provider-backed deduction validation are not completed. See [implementation and release limits](../../ai-worker/docs/facilitator-shared-credit-implementation.md).

## Local starter and display

Run `node scripts/seed-local-ai-credits.mjs <local-user-uuid>` from this repository. The script targets only `supabase_db_sso-auth`, checks the user/product, applies missing generic-wallet migrations 09 through 14 with migration records, and invokes the idempotent starter initializer. It never accepts a remote database URL or retires Career balances. Existing legacy accounts return `LEGACY_MIGRATION_REQUIRED` rather than receiving another starter.

SkillPassport exposes authenticated `GET /api/ai-tutor/credits` via SSO `getAiCreditBalance` and SQL `get_ai_wallet_balance`. This read-only path never creates accounts, grants credits or transfers Career funds. The server fixes subject and product; the response is private/no-store and exposes only display balances. The panel separates available and reserved funds, refreshes after generation or on request, and treats unallocated, unavailable and exhausted wallets as distinct states. Local application credits do not fund OpenRouter or Cloudflare provider accounts.

## Accounting

Funding policy selects `shared`, `feature_specific` or `combined`. Combined reservations allocate dedicated funds first and shared funds second. Settlement consumes the original allocations in that order and releases the unused reservation to the same accounts. Different features share `ai_shared`; dedicated scope is `feature:<featureKey>`, not a named branch in code.

All amounts use PostgreSQL numeric arithmetic and cross RPC as decimal strings. The configured immutable conversion policy is pinned at reservation. Actual credits are the total verified invocation USD cost plus markup, converted and rounded upward to 12 decimal places. Missing cost evidence retains the hold. Policies can permit atomic reservation expansion from eligible available funds at settlement. Otherwise, or when funds are insufficient, overruns return `RESERVATION_EXCEEDED` and remain pending; they are never clipped or automatically refunded. The initial hold is provisional, not a guaranteed maximum provider charge.

Every invocation is prepared before dispatch and durably marked dispatched before paid inference. A duplicate dispatch acknowledgement is a recovery signal, not permission to call a provider again. Verified Gateway evidence resolves an invocation; log IDs cannot be reused. Finalization seals the operation against additional invocations, even if a late dispatch acknowledgement arrives. Proven no-dispatch can release; cancellation or elapsed time alone is not proof.

## Legacy preservation

Product settings explicitly identify legacy scopes. Shared initialization returns `LEGACY_MIGRATION_REQUIRED` while an unmigrated source account exists. The service-only SQL function `migrate_ai_wallet_legacy_user(user_id,product_id)` refuses active guards and pending/unresolved usage, transfers only the remaining balance, appends source/target corrections, retires the source and consumes starter eligibility without granting again.

Example: 30 granted and 7 spent becomes 23 available in the shared account. Fully spent 30 becomes zero, not another 30. Retired source rows and their historical ledger remain. Concurrent old/new initialization cannot issue two allowances.

This primitive has only been exercised on synthetic data. Apply it during coordinated Worker/platform cutover after all legacy pending usage is reconciled. Existing Career APIs cannot continue serving requests from a migrated source account; switch their adapter and UI at the same cutover.

## Trusted binding API

- `getAiCreditBalance(userId,productId)` returns a read-only scoped snapshot; it never initializes an allowance or migrates legacy funds.
- `getAiCredits(userId,productId)` initializes once and returns scoped wallet snapshots including available and reserved funds.
- `beginAiCreditExecution({userId,productId,featureKey,operationId,executionId,payloadHash})` selects the trusted active funding policy and provisional hold; eligible legacy balances migrate once.
- `reserveAiCredits({userId,productId,featureKey,operationId,executionId,payloadHash,maxCredits})` reserves the trusted server policy ceiling. Replays must match all identity and amount fields.
- `getAiCreditOperation(userId,productId,operationId)` returns scoped recovery identity, allocations and invocation states.
- `recordAiCreditInvocation({operationRecordId,invocationId,model,transition,logId?,costUsd?})` records lifecycle and externally verified cost evidence.
- `finalizeAiCredits({operationRecordId,noDispatch?})` settles verified usage or releases proven no-dispatch funds once.

There are no new browser/HTTP wallet mutation routes. Calling services authenticate users, authorize resource/feature access, derive product identity and verify Gateway log ownership/model/cost before invoking these methods. SQL does not independently authenticate with Cloudflare. No feature is entitled merely because a balance exists.

## Plans and add-ons later

`grant_ai_wallet_credits(...)` is the service-only internal grant primitive. Starter initialization calls it using a unique product/user starter key. Later, trusted subscription and add-on fulfillment can supply purchased terms and durable source-event identities to this same routine. Do not expose amounts/source keys to browser-controlled grants. Existing starter amounts are preserved when product settings change; no repeated starter allowance is issued.

## Files

| File | Purpose |
| --- | --- |
| [Wallet schema](../supabase/migrations/20270417000009_generic_ai_wallet.sql) | Reserved balances, product settings, funding policies, operations, allocations and invocation evidence |
| [Wallet functions](../supabase/migrations/20270417000010_generic_ai_wallet_functions.sql) | Grant, snapshot, reservation, lifecycle, recovery and settlement |
| [Legacy transfer](../supabase/migrations/20270417000011_generic_ai_wallet_legacy_transfer.sql) | Audited transfer and duplicate-allowance protection |
| [Balance snapshot](../supabase/migrations/20270417000012_ai_wallet_balance_snapshot.sql) | Service-only display reads without starter grants or legacy mutation |
| [Local seed](../scripts/seed-local-ai-credits.mjs) | Local Docker migration and one-time starter initialization |
| [RPC validation](../src/lib/ai-credits.ts) | Generic inputs, decimal validation and typed responses |
| [Worker entrypoint](../src/index.ts) | Five service-binding methods |
| [Boundary tests](../src/__tests__/ai-credits.test.ts) | Identity/decimal/evidence validation and denials |
| [SQL scenarios](../scripts/checks/generic-ai-wallet.test.mjs) | Disposable PostgreSQL behavior checks |
| [Concurrency checks](../scripts/checks/test-generic-ai-wallet-concurrency.mjs) | Independent local PostgreSQL sessions and cleanup |
| [Package scripts](../package.json) | SQL and concurrency commands |
| [TypeScript config](../tsconfig.json) | Shared `@/` source alias |
| [Vitest config](../vitest.config.ts) | Matching test alias |

## Validation

- 29 SQL scenarios passed in disposable PGlite PostgreSQL.
- 24 Vitest checks passed: 17 generic boundary checks and 7 existing Career checks.
- Independent PostgreSQL-session tests passed for simultaneous starter grants, reservations, settlement, replay, legacy transfers and old/new initialization races. The runner creates and drops its own synthetic database; it does not migrate the application database.
- Wrangler local dry-run bundle passed; no deployment.
- Full SSO TypeScript checking is not green: 46 diagnostics, zero in changed credit files. Diagnostics outside the changed credit sources include missing subscription audit JSON, payment-worker type differences and subscription repository calls. Do not claim a clean repository-wide typecheck.

## Remaining activation gates

Complete staging app/Worker/SSO acceptance and an explicitly authorized provider-backed deduction check before production rollout. Verify browser balance refresh, delayed costs, cancellation and operational reconciliation. Deploy schema/API and callers together. No paid test or production deployment was performed. Provisional holds cannot guarantee full prepayment of an unknown provider bill. Subscription/add-on grants remain deferred.


## Display-cache retirement

Follow-up on 11 December: migration `20270328020016` removes the suppressed display INSERT statements from existing routines, removes the suppression trigger/function and archives the outbox outside public. SkillPassport migration `20270411000009` similarly archives the unused local snapshot table and removes its guard. Both applied locally with all 100 outbox rows and one cache row preserved; credit accounts unchanged. See [cleanup evidence](../../docs/plans/credit-legacy-cleanup-2026-12-11.md). The paragraph below describes the earlier retirement stage, not the final table location.

Migration `20270328020015` retires the previous push-cache outbox, retaining its history and suppressing new display intents. SSO no longer sends balance snapshots; SkillPassport reads SSO directly through its common display reader. The local migration retired 100 queued display records with every credit account unchanged. Legacy financial tables remain available for history/transfer/settlement, while new Career admission uses the generic wallet exclusively. The legacy admission RPC and Worker adapter have been removed. See the [cleanup implementation record](../../ai-worker/docs/facilitator-shared-credit-implementation.md#redundancy-cleanup--10-december-2026). No production database or deployment changed.
