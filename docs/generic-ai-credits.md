# Generic AI credit wallet

## Current status

Implemented locally: SSO schema, accounting functions and trusted service-binding API. Default product starter configuration is one shared 30-credit allowance, issued once when initialized. The engine accepts registered feature keys rather than named AI features. Dedicated and combined funding are supported but not activated by any seed.

Not activated: application database migrations, real account transfers, AI Worker billing adapter, feature funding registrations, generic balance UI/cache and provider-cost reconciliation integration. Existing application billing remains unchanged. No deployment or paid model request was performed.

## Accounting

Funding policy selects `shared`, `feature_specific` or `combined`. Combined reservations allocate dedicated funds first and shared funds second. Settlement consumes the original allocations in that order and releases the unused reservation to the same accounts. Different features share `ai_shared`; dedicated scope is `feature:<featureKey>`, not a named branch in code.

All amounts use PostgreSQL numeric arithmetic and cross RPC as decimal strings. The configured immutable conversion policy is pinned at reservation. Actual credits are the total verified invocation USD cost plus markup, converted and rounded upward to 12 decimal places. Missing cost evidence retains the hold. Cost overruns return `RESERVATION_EXCEEDED` and remain pending; they must be reconciled explicitly, never clipped or automatically refunded.

Every invocation is prepared before dispatch and durably marked dispatched before paid inference. A duplicate dispatch acknowledgement is a recovery signal, not permission to call a provider again. Verified Gateway evidence resolves an invocation; log IDs cannot be reused. Finalization seals the operation against additional invocations, even if a late dispatch acknowledgement arrives. Proven no-dispatch can release; cancellation or elapsed time alone is not proof.

## Legacy preservation

Product settings explicitly identify legacy scopes. Shared initialization returns `LEGACY_MIGRATION_REQUIRED` while an unmigrated source account exists. The service-only SQL function `migrate_ai_wallet_legacy_user(user_id,product_id)` refuses active guards and pending/unresolved usage, transfers only the remaining balance, appends source/target corrections, retires the source and consumes starter eligibility without granting again.

Example: 30 granted and 7 spent becomes 23 available in the shared account. Fully spent 30 becomes zero, not another 30. Retired source rows and their historical ledger remain. Concurrent old/new initialization cannot issue two allowances.

This primitive has only been exercised on synthetic data. Apply it during coordinated Worker/platform cutover after all legacy pending usage is reconciled. Existing Career APIs cannot continue serving requests from a migrated source account; switch their adapter and UI at the same cutover.

## Trusted binding API

- `getAiCredits(userId,productId)` initializes once and returns scoped wallet snapshots including available and reserved funds.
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
| [Wallet schema](../supabase/migrations/20270328020009_generic_ai_wallet.sql) | Reserved balances, product settings, funding policies, operations, allocations and invocation evidence |
| [Wallet functions](../supabase/migrations/20270328020010_generic_ai_wallet_functions.sql) | Grant, snapshot, reservation, lifecycle, recovery and settlement |
| [Legacy transfer](../supabase/migrations/20270328020011_generic_ai_wallet_legacy_transfer.sql) | Audited transfer and duplicate-allowance protection |
| [RPC validation](../src/lib/ai-credits.ts) | Generic inputs, decimal validation and typed responses |
| [Worker entrypoint](../src/index.ts) | Five service-binding methods |
| [Boundary tests](../src/__tests__/ai-credits.test.ts) | Identity/decimal/evidence validation and denials |
| [SQL scenarios](../scripts/checks/generic-ai-wallet.test.mjs) | Disposable PostgreSQL behavior checks |
| [Concurrency checks](../scripts/checks/test-generic-ai-wallet-concurrency.mjs) | Independent local PostgreSQL sessions and cleanup |
| [Package scripts](../package.json) | SQL and concurrency commands |
| [TypeScript config](../tsconfig.json) | Shared `@/` source alias |
| [Vitest config](../vitest.config.ts) | Matching test alias |

## Validation

- 21 SQL scenarios passed in disposable PGlite PostgreSQL.
- 22 Vitest checks passed: 15 generic boundary checks and 7 existing Career checks.
- Independent PostgreSQL-session tests passed for simultaneous starter grants, reservations, settlement, replay, legacy transfers and old/new initialization races. The runner creates and drops its own synthetic database; it does not migrate the application database.
- Wrangler local dry-run bundle passed; no deployment.
- Full SSO TypeScript checking is not green: 46 diagnostics, zero in changed credit files. Diagnostics outside the changed credit sources include missing subscription audit JSON, payment-worker type differences and subscription repository calls. Do not claim a clean repository-wide typecheck.

## Remaining activation gates

Register approved shared feature policies and conversion terms. Implement the AI Worker adapter, stable root operation persistence, Gateway evidence verification/aggregation, pending reconciliation/alerts, cancellation recovery and reservation ceilings. Integrate generic balances with UI/cache and preserve entitlement checks. Coordinate legacy transfer and route cutover. Test the complete app/Worker/SSO path before enabling billing. Do not activate the engine by changing a profile string alone.
