-- Migration: Create the canonical permission catalog for organization-member
-- permission grants.
-- Plan: .kiro/plans/2026-12-09_permission-based-access_plan.md (Phase A)
--
-- What/Why:
--   Today authorization is role-name based, repeated per app. This migration
--   adds the single catalog that member permission grants, role defaults, and
--   (Phase D) subscription plan operation rules resolve against:
--     permissions                    -- catalog of grantable action keys
--     role_permissions               -- role -> default permission set
--     plan_role_permissions          -- plan -> permission -> allowed roles
--     membership_permission_grants   -- per-member grants on top of role defaults
--
--   Grants are additive only (no deny, no expiry) per product decision:
--   an org admin grants selected permissions to members; a grant lasts until
--   revoked. Revocation rights are enforced in the sso-worker RPC layer
--   (granter-only, or org owner), not by schema.
--
-- DDL ONLY: no DML / seed data here. Catalog + role mappings are seeded in
--   supabase/seed/{dev,production}/20261209090000_seed_permission_catalog.sql.
--
-- Compatibility: Expand step. Adds new tables only; no existing table,
--   column, or policy is changed. Safe to apply before any code deploy.
--
-- APPROVAL-GATED: This file is written to disk only. Applying it
--   (npx supabase migration up) requires explicit approval for the target
--   environment per workspace policy.

-- 1) Permission catalog -------------------------------------------------------
CREATE TABLE public.permissions (
  key        TEXT PRIMARY KEY,               -- 'member.invite', 'subscription.renew', ...
  label      TEXT NOT NULL,
  group_name TEXT NOT NULL,                  -- UI grouping only ('Access', 'Members', ...)
  delegable  BOOLEAN NOT NULL DEFAULT false, -- may an org admin grant this to a member?
  is_active  BOOLEAN NOT NULL DEFAULT true,  -- soft-disable without deleting history
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE public.permissions IS
  'Canonical catalog of action permission keys. Source of truth for role defaults, member grants, and subscription plan operation rules. Seeded by seed_permission_catalog.';

-- 2) Role default permission sets ---------------------------------------------
CREATE TABLE public.role_permissions (
  role_id        UUID NOT NULL REFERENCES public.roles(id) ON DELETE CASCADE,
  permission_key TEXT NOT NULL REFERENCES public.permissions(key) ON DELETE CASCADE,
  PRIMARY KEY (role_id, permission_key)
);

COMMENT ON TABLE public.role_permissions IS
  'Default permission set per SSO role. A membership effective set = role defaults union member grants.';

-- 3) Subscription plan operation rules (Phase D) -------------------------------
-- Keyed by (plan, revision): published plan revisions are immutable snapshots
-- and subscriptions bind to a specific revision, so rules must not collapse
-- across revisions. revision_id is intentionally a plain uuid with no FK in
-- this migration: subscription_plan_drafts is created later in the chain
-- (20270317...), after this file's timestamp. The Phase D backfill populates
-- rows from subscription_plan_publication_events, which FK-validates both ids.
CREATE TABLE public.plan_role_permissions (
  plan_id        UUID NOT NULL REFERENCES public.plans(id) ON DELETE CASCADE,
  revision_id    UUID NOT NULL,
  permission_key TEXT NOT NULL REFERENCES public.permissions(key) ON DELETE CASCADE,
  role_id        UUID NOT NULL REFERENCES public.roles(id) ON DELETE CASCADE,
  PRIMARY KEY (plan_id, revision_id, permission_key, role_id)
);

COMMENT ON TABLE public.plan_role_permissions IS
  'Per-plan, per-revision allowed roles for subscription operation permissions (subscription.*). Backfilled from publication-event canonical_plan operationRoles (Phase D); replaces that embedded config as the enforcement source.';

CREATE INDEX plan_role_permissions_lookup_idx
  ON public.plan_role_permissions (plan_id, revision_id, permission_key);

-- 4) Per-member permission grants ---------------------------------------------
CREATE TABLE public.membership_permission_grants (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  membership_id  UUID NOT NULL REFERENCES public.memberships(id) ON DELETE CASCADE,
  permission_key TEXT NOT NULL REFERENCES public.permissions(key) ON DELETE CASCADE,
  granted_by     UUID REFERENCES public.users(id) ON DELETE SET NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (membership_id, permission_key)
);

COMMENT ON TABLE public.membership_permission_grants IS
  'Additive per-member permission grants. Revocation = delete. granted_by is the granting user (revoke rights enforced in RPC: granter only, or org owner).';
