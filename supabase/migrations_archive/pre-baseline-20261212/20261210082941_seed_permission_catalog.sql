-- Migration: seed canonical permission catalog + baseline role mappings.
-- Source of truth duplicated from supabase/seed/dev/20261209090000_seed_permission_catalog.sql
-- (identical in seed/production) so remote environments receive the catalog
-- via `migration up --linked` (seeds do not apply to linked remote projects).
-- Idempotent: ON CONFLICT DO NOTHING throughout. Requires the catalog tables
-- from 20261209110305_create_permission_catalog.sql and seeded public.roles.

-- Seed: canonical permission catalog + baseline role mappings.
-- Plan: .kiro/plans/2026-12-09_permission-based-access_plan.md (Phase A2/A3)
--
-- Baseline (A3): role mappings below reproduce today's effective behavior for
-- the surfaces this catalog covers:
--   * owner/admin-category roles could invite members, remove members, and
--     change roles (organization handler isAdmin + recruitment member endpoints)
--     -> access.manage + member.* for owner, admin, company_admin,
--        school_admin, college_admin, university_admin. access.manage is NOT
--        delegable, so it can never be granted onward to a member.
--   * Recruitment permission vocabulary mirrors PERMISSIONS in
--     skillpassport/functions/lib/permissions.ts (manage_team, create_jobs,
--     edit_jobs, delete_jobs, view_candidates, manage_candidates,
--     view_analytics). company_admin/owner held all seven; recruiter held all
--     except team management/deletion; hr held view+analytics
--     (get_user_recruitment_roles RPC shape).
--   * subscription.* keys enumerate plan operationRoles operations
--     (read/audit/renew/cancel/consume/upgrade/downgrade/reactivate +
--     commerce_*). They carry NO role_permissions rows in v1: allowed roles
--     are per-plan and live in plan_role_permissions (Phase D backfill).
--     Exception: super_admin holds every key incl. subscription.* (below).
--   * catalog.* mirrors today's LTE adminEndpoint role gates
--     (publish/lifecycle super_admin+platform_admin only; read/write also
--     admin — catalog.read/write seeded to admin below). platform_admin
--     is not a canonical SSO role and is retired;
--     super_admin holds all catalog keys.
--   * educator/school_educator/college_educator/learner/member intentionally
--     have no rows: the v1 catalog covers member/recruitment/subscription/
--     catalog administration, not teaching/learning surfaces.
--
-- Idempotent: ON CONFLICT DO NOTHING. Requires public.roles to be seeded.

INSERT INTO public.permissions (key, label, group_name, delegable) VALUES
  ('access.manage', 'Manage member permissions', 'Access', false),
  ('member.invite', 'Invite members', 'Members', true),
  ('member.remove', 'Remove members', 'Members', true),
  ('member.role_assign', 'Assign member roles', 'Members', true),
  ('recruitment.team_manage', 'Manage recruitment team', 'Recruitment', true),
  ('recruitment.job_create', 'Create jobs', 'Recruitment', true),
  ('recruitment.job_edit', 'Edit jobs', 'Recruitment', true),
  ('recruitment.job_delete', 'Delete jobs', 'Recruitment', true),
  ('recruitment.candidates_view', 'View candidates', 'Recruitment', true),
  ('recruitment.candidates_manage', 'Manage candidates', 'Recruitment', true),
  ('recruitment.analytics_view', 'View recruitment analytics', 'Recruitment', true),
  ('catalog.read', 'Read LTE catalog', 'Catalog', false),
  ('catalog.write', 'Write LTE catalog drafts', 'Catalog', false),
  ('catalog.publish', 'Publish LTE catalog', 'Catalog', false),
  ('catalog.lifecycle', 'Retire/restore catalog items', 'Catalog', false),
  ('platform.admin', 'Platform administration', 'Platform', false),
  ('subscription.read', 'Subscription read', 'Subscription', false),
  ('subscription.audit', 'Subscription audit', 'Subscription', false),
  ('subscription.renew', 'Subscription renew', 'Subscription', false),
  ('subscription.cancel', 'Subscription cancel', 'Subscription', false),
  ('subscription.consume', 'Subscription consume', 'Subscription', false),
  ('subscription.upgrade', 'Subscription upgrade', 'Subscription', false),
  ('subscription.downgrade', 'Subscription downgrade', 'Subscription', false),
  ('subscription.reactivate', 'Subscription reactivate', 'Subscription', false),
  ('subscription.commerce_order', 'Subscription commerce order', 'Subscription', false),
  ('subscription.commerce_quote', 'Subscription commerce quote', 'Subscription', false),
  ('subscription.commerce_refund', 'Subscription commerce refund', 'Subscription', false),
  ('subscription.commerce_retake', 'Subscription commerce retake', 'Subscription', false),
  ('subscription.commerce_settle', 'Subscription commerce settle', 'Subscription', false),
  ('subscription.commerce_activate', 'Subscription commerce activate', 'Subscription', false),
  ('subscription.commerce_refund_confirm', 'Subscription commerce refund confirm', 'Subscription', false)
ON CONFLICT (key) DO NOTHING;

INSERT INTO public.role_permissions (role_id, permission_key)
SELECT r.id, m.permission_key
FROM public.roles r
JOIN (VALUES
  ('owner', 'access.manage'),
  ('owner', 'member.invite'),
  ('owner', 'member.remove'),
  ('owner', 'member.role_assign'),
  ('owner', 'recruitment.team_manage'),
  ('owner', 'recruitment.job_create'),
  ('owner', 'recruitment.job_edit'),
  ('owner', 'recruitment.job_delete'),
  ('owner', 'recruitment.candidates_view'),
  ('owner', 'recruitment.candidates_manage'),
  ('owner', 'recruitment.analytics_view'),
  ('admin', 'access.manage'),
  ('admin', 'member.invite'),
  ('admin', 'member.remove'),
  ('admin', 'member.role_assign'),
  ('admin', 'catalog.read'),
  ('admin', 'catalog.write'),
  ('company_admin', 'access.manage'),
  ('company_admin', 'member.invite'),
  ('company_admin', 'member.remove'),
  ('company_admin', 'member.role_assign'),
  ('company_admin', 'recruitment.team_manage'),
  ('company_admin', 'recruitment.job_create'),
  ('company_admin', 'recruitment.job_edit'),
  ('company_admin', 'recruitment.job_delete'),
  ('company_admin', 'recruitment.candidates_view'),
  ('company_admin', 'recruitment.candidates_manage'),
  ('company_admin', 'recruitment.analytics_view'),
  ('school_admin', 'access.manage'),
  ('school_admin', 'member.invite'),
  ('school_admin', 'member.remove'),
  ('school_admin', 'member.role_assign'),
  ('college_admin', 'access.manage'),
  ('college_admin', 'member.invite'),
  ('college_admin', 'member.remove'),
  ('college_admin', 'member.role_assign'),
  ('university_admin', 'access.manage'),
  ('university_admin', 'member.invite'),
  ('university_admin', 'member.remove'),
  ('university_admin', 'member.role_assign'),
  ('recruiter', 'recruitment.job_create'),
  ('recruiter', 'recruitment.job_edit'),
  ('recruiter', 'recruitment.candidates_view'),
  ('recruiter', 'recruitment.candidates_manage'),
  ('recruiter', 'recruitment.analytics_view'),
  ('hr', 'recruitment.candidates_view'),
  ('hr', 'recruitment.analytics_view'),
  ('rm_admin', 'platform.admin'),
  ('rm_admin', 'catalog.read'),
  ('rm_admin', 'catalog.write'),
  ('rm_manager', 'platform.admin'),
  ('rm_manager', 'catalog.read'),
  ('rm_manager', 'catalog.write'),
  ('super_admin', 'access.manage'),
  ('super_admin', 'member.invite'),
  ('super_admin', 'member.remove'),
  ('super_admin', 'member.role_assign'),
  ('super_admin', 'recruitment.team_manage'),
  ('super_admin', 'recruitment.job_create'),
  ('super_admin', 'recruitment.job_edit'),
  ('super_admin', 'recruitment.job_delete'),
  ('super_admin', 'recruitment.candidates_view'),
  ('super_admin', 'recruitment.candidates_manage'),
  ('super_admin', 'recruitment.analytics_view'),
  ('super_admin', 'catalog.read'),
  ('super_admin', 'catalog.write'),
  ('super_admin', 'catalog.publish'),
  ('super_admin', 'catalog.lifecycle'),
  ('super_admin', 'platform.admin'),
  ('super_admin', 'subscription.read'),
  ('super_admin', 'subscription.audit'),
  ('super_admin', 'subscription.renew'),
  ('super_admin', 'subscription.cancel'),
  ('super_admin', 'subscription.consume'),
  ('super_admin', 'subscription.upgrade'),
  ('super_admin', 'subscription.downgrade'),
  ('super_admin', 'subscription.reactivate'),
  ('super_admin', 'subscription.commerce_order'),
  ('super_admin', 'subscription.commerce_quote'),
  ('super_admin', 'subscription.commerce_refund'),
  ('super_admin', 'subscription.commerce_retake'),
  ('super_admin', 'subscription.commerce_settle'),
  ('super_admin', 'subscription.commerce_activate'),
  ('super_admin', 'subscription.commerce_refund_confirm')
) AS m(role_name, permission_key) ON m.role_name = r.name
ON CONFLICT DO NOTHING;
