# AI migration timestamp update

Branch AI migrations now use 20270418 so they sort after the latest existing SSO migration, `20270417000000_zoho_candidate_published_discover.sql`. SQL contents and relative order are unchanged.

This is a filename update only. Existing database migration histories may still contain the original versions below. Do not apply renamed files to an already-migrated database without reconciling its migration history first; no history repair, reset or deployment was performed by this change. Historical audit records retain the versions that were actually applied.

| Previous filename | Current filename |
| --- | --- |
| `20270328020001_ai_credit_schema.sql` | `20270418000001_ai_credit_schema.sql` |
| `20270328020002_ai_credit_functions.sql` | `20270418000002_ai_credit_functions.sql` |
| `20270328020003_career_balance_product_id.sql` | `20270418000003_career_balance_product_id.sql` |
| `20270328020004_credit_hardening.sql` | `20270418000004_credit_hardening.sql` |
| `20270328020005_credit_canonical_product.sql` | `20270418000005_credit_canonical_product.sql` |
| `20270328020006_credit_pending_admission.sql` | `20270418000006_credit_pending_admission.sql` |
| `20270328020007_credit_cancelled_recovery.sql` | `20270418000007_credit_cancelled_recovery.sql` |
| `20270328020008_credit_policy_terms_immutable.sql` | `20270418000008_credit_policy_terms_immutable.sql` |
| `20270328020009_generic_ai_wallet.sql` | `20270418000009_generic_ai_wallet.sql` |
| `20270328020010_generic_ai_wallet_functions.sql` | `20270418000010_generic_ai_wallet_functions.sql` |
| `20270328020011_generic_ai_wallet_legacy_transfer.sql` | `20270418000011_generic_ai_wallet_legacy_transfer.sql` |
| `20270328020012_ai_wallet_balance_snapshot.sql` | `20270418000012_ai_wallet_balance_snapshot.sql` |
| `20270328020013_ai_wallet_execution_billing.sql` | `20270418000013_ai_wallet_execution_billing.sql` |
| `20270328020014_skillpassport_shared_ai_funding.sql` | `20270418000014_skillpassport_shared_ai_funding.sql` |
| `20270328020015_retire_ai_balance_cache_sync.sql` | `20270418000015_retire_ai_balance_cache_sync.sql` |
| `20270328020016_archive_retired_credit_display.sql` | `20270418000016_archive_retired_credit_display.sql` |
| `20270328020017_voice_embedding_funding.sql` | `20270418000017_voice_embedding_funding.sql` |
