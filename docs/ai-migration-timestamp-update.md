# AI migration timestamp update

The 17 branch-specific AI migrations were regenerated with the installed Supabase CLI on 2026-12-26. Their CLI-generated UTC timestamps run from 20261226053507 through 20261226053702, after the tracked origin/qa-environment migration 20261221064501_zoho_candidate_published_discover.sql. SQL contents and relative order are unchanged; seed scripts, tests and documentation references were updated. The local qa-environment ref still contains the older future-dated pre-baseline migration chain, so origin/qa-environment is the comparison baseline for the current consolidated chain.

This is a filename update only. Existing database migration histories may still contain the original versions below. Do not apply renamed files to an already-migrated database without reconciling its migration history first; no history repair, reset or deployment was performed by this change. Historical audit records retain the versions that were actually applied.

| Previous filename | Current filename |
| --- | --- |
| `20270328020001_ai_credit_schema.sql` | `20261226053507_ai_credit_schema.sql` |
| `20270328020002_ai_credit_functions.sql` | `20261226053526_ai_credit_functions.sql` |
| `20270328020003_career_balance_product_id.sql` | `20261226053532_career_balance_product_id.sql` |
| `20270328020004_credit_hardening.sql` | `20261226053540_credit_hardening.sql` |
| `20270328020005_credit_canonical_product.sql` | `20261226053547_credit_canonical_product.sql` |
| `20270328020006_credit_pending_admission.sql` | `20261226053553_credit_pending_admission.sql` |
| `20270328020007_credit_cancelled_recovery.sql` | `20261226053559_credit_cancelled_recovery.sql` |
| `20270328020008_credit_policy_terms_immutable.sql` | `20261226053605_credit_policy_terms_immutable.sql` |
| `20270328020009_generic_ai_wallet.sql` | `20261226053611_generic_ai_wallet.sql` |
| `20270328020010_generic_ai_wallet_functions.sql` | `20261226053617_generic_ai_wallet_functions.sql` |
| `20270328020011_generic_ai_wallet_legacy_transfer.sql` | `20261226053623_generic_ai_wallet_legacy_transfer.sql` |
| `20270328020012_ai_wallet_balance_snapshot.sql` | `20261226053629_ai_wallet_balance_snapshot.sql` |
| `20270328020013_ai_wallet_execution_billing.sql` | `20261226053636_ai_wallet_execution_billing.sql` |
| `20270328020014_skillpassport_shared_ai_funding.sql` | `20261226053642_skillpassport_shared_ai_funding.sql` |
| `20270328020015_retire_ai_balance_cache_sync.sql` | `20261226053648_retire_ai_balance_cache_sync.sql` |
| `20270328020016_archive_retired_credit_display.sql` | `20261226053655_archive_retired_credit_display.sql` |
| `20270328020017_voice_embedding_funding.sql` | `20261226053702_voice_embedding_funding.sql` |

## Validation (2026-12-26)

- All 17 regenerated migration SQL blobs match their previous HEAD contents exactly; dependency order is preserved.
- No stale references to the previous 17 filenames remain in docs or scripts. Git diff whitespace check passes.
- Database validator against origin/qa-environment reports no timestamp/history errors, but five existing schema-only policy violations remain (wallet schema, shared funding, retired sync, display archive and voice funding contain data statements).
- Wallet SQL tests: 32 passed, 1 failed because the checked-out SkillPassport QA branch lacks the migration 20270422000003_credit_accounts_cache.sql required by a cross-repository test.
- No database migration was applied, migration history repaired, database reset, commit or deployment performed.
