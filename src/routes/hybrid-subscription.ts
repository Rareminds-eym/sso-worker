import { addMonths, parseDurationMonths } from "../lib/date";
import { db, type DbClient } from "../lib/db";
import { hashPassword } from "../lib/hash";
import { publishSyncEvent } from "../lib/sync-queue";
import { validatePassword } from "../lib/validate";
import type { Env } from "../types";
import { executeSubscriptionCommerce, recordSubscriptionCommerceEntryContract } from "../lib/subscriptions/commerce-persistence";
import { commitSubscriptionLifecycle, readSubscriptionLifecycle } from "../lib/subscriptions/lifecycle-persistence";

/**
 * The retained Hybrid plan is the one recorded by the signed catalog adoption (owner decision 1a); its canonical
 * code is opaque, so Hybrid is identified by plan id only. No adoption means Hybrid is unavailable (fail closed).
 */
export async function readAdoptedHybridPlan(database: DbClient) {
	const adoptions = await database.query<{ receipt: { plan?: { id?: unknown } } }>(
		"subscription_hybrid_offer_adoptions?select=receipt&limit=2", undefined, "json-array");
	const planId = adoptions.length === 1 ? adoptions[0].receipt?.plan?.id : undefined;
	if (typeof planId !== "string" || !/^[0-9a-f-]{36}$/i.test(planId)) return null;
	return database.queryOne<{ id: string; plan_code: string; name: string; product_id: string }>(
		`plans?select=id,plan_code,name,product_id&id=eq.${encodeURIComponent(planId)}&is_active=eq.true`);
}
const VALID_HYBRID_ORG_TYPES = ["school", "college", "university"] as const;
type HybridOrgType = (typeof VALID_HYBRID_ORG_TYPES)[number];
/** products.code for the admin-dashboard nav features this grants access to. */
const HYBRID_FEATURE_PRODUCT_CODE = "skillpassport";

/**
 * Grantable admin-dashboard feature keys live in `public.feature_keys`
 * (see supabase/migrations/*_feature_keys.sql) — NOT hardcoded here. That
 * table is the single canonical catalog across all products/roles; admins
 * can only grant keys that actually exist there. skillpassport reads the
 * same catalog via a synced `feature_keys_cache` (mirrors the plans_cache
 * pattern) rather than duplicating this list in source.
 *
 * Sanitizes `terms.features` against the live DB catalog for the given
 * product AND role — some keys (e.g. `courses`, `basic_analytics`) exist
 * under multiple roles with different meanings/nav paths, so scoping by role
 * too prevents e.g. granting a school_admin-only key to a college org.
 * Drops anything that doesn't exist there (typos, stale keys, wrong
 * product/role). Fails closed: a DB error means zero features get granted
 * rather than trusting unsanitized input.
 */
async function sanitizeHybridFeatures(
	database: DbClient,
	productCode: string,
	role: string,
	features?: unknown[],
): Promise<string[]> {
	if (!Array.isArray(features) || features.length === 0) return [];
	const candidates = Array.from(new Set(features.filter((f): f is string => typeof f === "string")));
	if (candidates.length === 0) return [];

	const product = await database.queryOne<{ id: string }>(`products?code=eq.${encodeURIComponent(productCode)}`);
	if (!product) return [];

	const inList = candidates.map((k) => `"${k}"`).join(",");
	const validRows = await database.query<{ key: string }>(
		`feature_keys?product_id=eq.${product.id}&role=eq.${encodeURIComponent(role)}&is_active=eq.true&key=in.(${inList})`,
	);
	const validKeys = new Set(validRows.map((r) => r.key));
	return candidates.filter((k) => validKeys.has(k));
}

// skillpassport's frontend routes users by role STRING, not organization_type
// (see src/shared/model/authStore.ts's pickPrimaryRole, and
// src/features/auth/ui/VerifyEmail.tsx's isInstitutionAdmin/isRecruitmentUser
// checks). "owner" alone is bucketed as a recruiter there. Real institution
// signup (UnifiedSignup.tsx) always passes the specific admin role below —
// match that here so the owner lands on their institution dashboard instead
// of /subscription/plans?type=recruiter.
const ORG_TYPE_TO_ADMIN_ROLE: Record<HybridOrgType, string> = {
	school: "school_admin",
	college: "college_admin",
	university: "university_admin",
};

interface HybridTerms {
	plan_amount: number;
	seat_count: number;
	billing_cycle?: string;
	/** Sanitized against HYBRID_FEATURE_KEYS before persisting — unknown keys are dropped, see sanitizeHybridFeatures. */
	features?: unknown[];
	notes?: string;
}

/**
 * Same password rule as regular signup (10-72 chars, 3-of-4 character
 * classes) — see lib/validate.ts's validatePassword for the source of
 * truth. Returns the error message string, or null if valid.
 */
async function passwordValidationMessage(password: string): Promise<string | null> {
	const response = validatePassword(password);
	if (!response) return null;
	const body = (await response.json()) as { error: string };
	return body.error;
}

function validateHybridTerms(data: HybridTerms): void {
	if (typeof data.plan_amount !== "number" || !Number.isFinite(data.plan_amount) || data.plan_amount < 0) {
		throw new Error("plan_amount must be a non-negative number");
	}
	if (!Number.isInteger(data.seat_count) || data.seat_count < 1) {
		throw new Error("seat_count must be a positive integer");
	}
}

/**
 * Core Hybrid activation, shared by `performCreateHybridSubscription`
 * (existing org) and `performCreateHybridOrganization` (new org). Assumes
 * the organization row already exists and terms have been validated.
 */
async function activateHybridContract(
	env: Env,
	ctx: ExecutionContext,
	database: DbClient,
	organization: { id: string; name: string; metadata?: Record<string, unknown> },
	terms: HybridTerms & { features: string[] },
	adminUserId: string,
	startsAt: number,
	endsAt: number,
	sourceSubscriptionId: string | null,
): Promise<{ subscriptionId: string; subscription: Record<string, unknown> }> {
	const hybridPlan = await readAdoptedHybridPlan(database);
	if (!hybridPlan) {
		throw new Error("Hybrid plan is unavailable: no active adopted Hybrid catalog offer.");
	}
	const organizationType = (organization.metadata?.organization_type as string) || null;
	if (!organizationType || !(organizationType in ORG_TYPE_TO_ADMIN_ROLE)) {
		throw new Error("organization_type is required for Gen2 Hybrid activation");
	}
	const publication = await database.queryOne<{ revision_id: string }>(
		`subscription_plan_publications?select=revision_id&plan_id=eq.${hybridPlan.id}`,
	);
	if (!publication?.revision_id) {
		throw new Error("Hybrid plan has no published revision");
	}
	const contractId = crypto.randomUUID();
	const subscriptionId = crypto.randomUUID();
	const operationId = crypto.randomUUID();
	await recordSubscriptionCommerceEntryContract(database, adminUserId, hybridPlan.product_id, {
		schemaVersion: 1,
		id: contractId,
		productId: hybridPlan.product_id,
		revisionId: publication.revision_id,
		subject: { kind: "organization", id: organization.id },
		audience: organizationType,
		startsAt,
		endsAt,
		includedLearnerCapacity: terms.seat_count,
		sourceSubscriptionId,
		sourceEvidence: {
			activation_source: "admin_grant",
			negotiatedAmount: terms.plan_amount,
			billingCycle: terms.billing_cycle || "annual",
			notes: terms.notes || null,
			features: terms.features,
			activatedBy: adminUserId,
		},
	});
	const actor = {
		actorId: adminUserId,
		subject: { kind: "organization" as const, id: organization.id },
		audience: organizationType,
	};
	await executeSubscriptionCommerce(database, undefined, actor, hybridPlan.product_id, operationId, {
		kind: "activate",
		subscriptionId,
		subject: { kind: "organization", id: organization.id },
		expectedVersion: 0,
		expectedRevisionId: publication.revision_id,
		contractId,
	});
	const subscription = (await database.queryOne<Record<string, unknown>>(
		`subscriptions?id=eq.${encodeURIComponent(subscriptionId)}`,
	)) ?? { id: subscriptionId };
	return { subscriptionId, subscription };
}

async function activateHybridForOrganization(
	env: Env,
	ctx: ExecutionContext,
	database: DbClient,
	organization: { id: string; name: string; metadata?: Record<string, unknown> },
	terms: HybridTerms,
	subscriptionUserId: string,
	adminUserId: string,
	contactEmail = "",
): Promise<Record<string, unknown>> {
	const hybridPlan = await readAdoptedHybridPlan(database);
	if (!hybridPlan) {
		throw new Error("Hybrid plan is unavailable: no active adopted Hybrid catalog offer.");
	}

	// One org can hold only one active/pending Hybrid subscription at a time.
	const existing = await database.queryOne(
		`subscriptions?organization_id=eq.${encodeURIComponent(organization.id)}&plan_id=eq.${hybridPlan.id}&status=in.(active,pending)`,
	);
	if (existing) {
		throw new Error("This organization already has an active or pending Hybrid subscription");
	}

	const billingCycle = terms.billing_cycle || "annual";
	const now = new Date();
	const organizationType = (organization.metadata?.organization_type as string) || null;
	const adminRoleForFeatures = organizationType && organizationType in ORG_TYPE_TO_ADMIN_ROLE
		? ORG_TYPE_TO_ADMIN_ROLE[organizationType as HybridOrgType]
		: null;
	const features = adminRoleForFeatures
		? await sanitizeHybridFeatures(database, HYBRID_FEATURE_PRODUCT_CODE, adminRoleForFeatures, terms.features)
		: [];
	const endsAt = billingCycle === "lifetime"
		? now.getTime() + 100 * 365 * 86400000
		: addMonths(now, parseDurationMonths(billingCycle)).getTime();

	const { subscriptionId, subscription } = await activateHybridContract(
		env, ctx, database, organization,
		{ ...terms, features }, adminUserId, now.getTime(), endsAt, null,
	);

	publishSyncEvent(env.SYNC_QUEUE, ctx, "subscription.created", {
		id: subscriptionId,
		user_id: subscriptionUserId,
		organization_id: organization.id,
		organization_type: organizationType,
		plan_id: hybridPlan.id,
		plan_code: hybridPlan.plan_code,
		plan_type: hybridPlan.name,
		plan_amount: terms.plan_amount,
		billing_cycle: billingCycle,
		features,
		status: "active",
		subscription_start_date: now.toISOString(),
		subscription_end_date: billingCycle === "lifetime" ? null : new Date(endsAt).toISOString(),
		is_organization_subscription: true,
		seat_count: terms.seat_count,
		assigned_seats: 0,
		product_id: hybridPlan.product_id ?? null,
		updated_at: now.toISOString(),
	});

	return subscription;
}

/**
 * Admin-provisioned Hybrid subscription activation for an EXISTING org.
 *
 * Hybrid is a "contact sales" catalog plan — self-serve checkout always
 * rejects it (see skillpassport's `requireSelfServePlan`/`isSalesOnlyPlan`).
 * This RPC is the one deliberate bypass: an internal admin who has already
 * negotiated terms out-of-band calls it to create the `subscriptions` row
 * directly. It is only reachable via the SSO_SERVICE binding — the caller
 * (sp-dash's admin API route) is responsible for verifying the requester
 * holds an admin role before invoking this method.
 */
export async function performCreateHybridSubscription(
	env: Env,
	ctx: ExecutionContext,
	data: HybridTerms & {
		organization_id: string;
		admin_user_id: string;
	},
): Promise<Record<string, unknown>> {
	if (!data.organization_id) {
		throw new Error("organization_id is required");
	}
	if (!data.admin_user_id) {
		throw new Error("admin_user_id is required");
	}
	validateHybridTerms(data);

	const database = db(env);

	const organization = await database.queryOne<{
		id: string;
		name: string;
		metadata?: Record<string, unknown>;
		created_by?: string;
	}>(`organizations?id=eq.${encodeURIComponent(data.organization_id)}`);
	if (!organization) {
		throw new Error(`Organization ${data.organization_id} not found`);
	}

	if (!organization.created_by) {
		throw new Error(
			`Organization ${data.organization_id} has no recorded owner (created_by is empty) — ` +
			`cannot activate Hybrid without a real user to attach the subscription to.`,
		);
	}

	// The subscription's user_id must be the org's owner (subscription_cache
	// requires a users_shadow row, which only exists for real customer
	// accounts) — never the sp-dash admin activating this.
	let contactEmail = "";
	try {
		const creator = await database.queryOne<{ email: string }>(
			`users?id=eq.${encodeURIComponent(organization.created_by)}`,
		);
		contactEmail = creator?.email || "";
	} catch {
		// non-fatal — leave blank
	}

	return activateHybridForOrganization(
		env, ctx, database, organization, data, organization.created_by, data.admin_user_id, contactEmail,
	);
}

/**
 * Admin-provisioned update of an EXISTING active/pending Hybrid subscription's
 * commercial terms. Unlike `performCreateHybridSubscription` which creates a
 * new row, this patches the existing one in place — used when the admin edits
 * negotiated terms (price, seats, billing cycle, features, notes) for an org
 * that is already on the Hybrid plan.
 *
 * Only the mutable commercial fields are updated; structural fields like
 * user_id, organization_id, plan_id, and plan_code are never changed.
 */
export async function performUpdateHybridSubscription(
	env: Env,
	ctx: ExecutionContext,
	data: HybridTerms & {
		organization_id: string;
		admin_user_id: string;
	},
): Promise<Record<string, unknown>> {
	if (!data.organization_id) {
		throw new Error("organization_id is required");
	}
	if (!data.admin_user_id) {
		throw new Error("admin_user_id is required");
	}
	validateHybridTerms(data);

	const database = db(env);

	const organization = await database.queryOne<{
		id: string;
		name: string;
		metadata?: Record<string, unknown>;
	}>(`organizations?id=eq.${encodeURIComponent(data.organization_id)}`);
	if (!organization) {
		throw new Error(`Organization ${data.organization_id} not found`);
	}

	const hybridPlan = await readAdoptedHybridPlan(database);
	if (!hybridPlan) throw new Error("Hybrid plan is unavailable: no active adopted Hybrid catalog offer.");
	const existing = await database.queryOne<{
		id: string;
		user_id: string;
		plan_id: string;
		plan_code: string;
		plan_type: string;
		status: string;
		seat_count: number;
		subscription_end_date: string | null;
		lifecycle_version: number | null;
		metadata?: Record<string, unknown>;
	}>(
		`subscriptions?organization_id=eq.${encodeURIComponent(organization.id)}&plan_id=eq.${hybridPlan.id}&status=in.(active,pending)`,
	);
	if (!existing) {
		throw new Error(
			"No active or pending Hybrid subscription found for this organization. Use createHybridSubscription instead.",
		);
	}
	if (existing.lifecycle_version === null || existing.lifecycle_version === undefined) {
		throw new Error(
			"Legacy Hybrid subscription cannot be renegotiated in place; migrate it to a Gen2 contract first.",
		);
	}

	if (!Number.isInteger(existing.seat_count) || data.seat_count < existing.seat_count) {
		throw new Error("Seat reductions require a coordinated contract change; terms edits can only keep or increase seats.");
	}

	const billingCycle = data.billing_cycle || "annual";
	const now = new Date();
	const organizationType = (organization.metadata?.organization_type as string) || null;
	const adminRoleForFeatures =
		organizationType && organizationType in ORG_TYPE_TO_ADMIN_ROLE
			? ORG_TYPE_TO_ADMIN_ROLE[organizationType as HybridOrgType]
			: null;
	const features = adminRoleForFeatures
		? await sanitizeHybridFeatures(database, HYBRID_FEATURE_PRODUCT_CODE, adminRoleForFeatures, data.features)
		: [];

	// Gen2 renegotiation: cancel the current subscription, then activate a replacement
	// contract preserving the original entitlement window. Negotiated features are recorded
	// as contract evidence; plan grants come from the published Hybrid revision.
	const subject = { kind: "organization" as const, id: organization.id };
	const { state, policy } = await readSubscriptionLifecycle(database, existing.id, hybridPlan.product_id, subject);
	await commitSubscriptionLifecycle(
		database,
		crypto.randomUUID(),
		state,
		{
			operation: "cancel",
			subscriptionId: existing.id,
			subject,
			expectedVersion: state.version,
			expectedRevisionId: state.revisionId,
			reason: "Hybrid terms renegotiation",
		},
		policy,
		{
			now: Date.now(),
			actorId: data.admin_user_id,
			subject,
			allowedOperations: new Set(["cancel"]),
			quotes: new Map(),
			settlements: new Map(),
			approvals: new Map(),
			publishedRevisions: new Map([
				[state.revisionId, { planId: state.planId, revisionId: state.revisionId, productId: state.productId }],
			]),
			revisionChanges: [],
		},
	);
	const endsAt = state.periodEndsAt ?? state.periodStartsAt + 100 * 365 * 86400000;
	const { subscriptionId } = await activateHybridContract(
		env, ctx, database, organization,
		{ ...data, billing_cycle: billingCycle, features },
		data.admin_user_id, state.periodStartsAt, endsAt, existing.id,
	);

	publishSyncEvent(env.SYNC_QUEUE, ctx, "subscription.updated", {
		id: subscriptionId,
		user_id: existing.user_id,
		organization_id: organization.id,
		organization_type: organizationType,
		plan_id: hybridPlan.id,
		plan_code: hybridPlan.plan_code,
		plan_type: hybridPlan.name,
		plan_amount: data.plan_amount,
		billing_cycle: billingCycle,
		features,
		status: "active",
		subscription_end_date: existing.subscription_end_date,
		auto_renew: billingCycle !== "lifetime",
		is_organization_subscription: true,
		seat_count: data.seat_count,
		updated_at: now.toISOString(),
	});

	return { id: subscriptionId, plan_amount: data.plan_amount, seat_count: data.seat_count, billing_cycle: billingCycle, features, subscription_end_date: existing.subscription_end_date };
}

/**
 * Admin-provisioned creation of a brand-new organization, owner user, and
 * Hybrid subscription in one flow — for the "New Hybrid Organization" modal
 * in sp-dash, where sales has signed a new customer who doesn't have an
 * account yet.
 *
 * Creates the user + org atomically via the `signup_user` Postgres function
 * (same primitive normal signup uses), tags the org's `metadata.organization_type`,
 * auto-verifies the owner's email (admin-created accounts are trusted, same
 * convention as `performCreateMember`), then activates Hybrid on the new org.
 *
 * If subscription activation fails after the org/user were created, the org
 * and user are NOT rolled back — losing a newly-created org/user is worse
 * than leaving one temporarily without a subscription, since an admin can
 * retry activation via `createHybridSubscription` afterward. The error is
 * surfaced with the created org/user ids so the caller can show a clear
 * partial-success message and let the admin retry just the subscription step.
 */
export async function performCreateHybridOrganization(
	env: Env,
	ctx: ExecutionContext,
	data: HybridTerms & {
		org_name: string;
		org_type: HybridOrgType;
		owner_email: string;
		owner_password: string;
		owner_name?: string;
		owner_phone?: string;
		admin_user_id: string;
	},
): Promise<Record<string, unknown>> {
	if (!data.org_name?.trim()) {
		throw new Error("org_name is required");
	}
	if (!VALID_HYBRID_ORG_TYPES.includes(data.org_type)) {
		throw new Error(`org_type must be one of: ${VALID_HYBRID_ORG_TYPES.join(", ")}`);
	}
	if (!data.owner_email) {
		throw new Error("owner_email is required");
	}
	const passwordError = await passwordValidationMessage(data.owner_password);
	if (passwordError) {
		throw new Error(passwordError);
	}
	if (!data.admin_user_id) {
		throw new Error("admin_user_id is required");
	}
	validateHybridTerms(data);

	const database = db(env);
	const email = data.owner_email.toLowerCase().trim();

	const existingUser = await database.queryOne(`users?email=eq.${encodeURIComponent(email)}`);
	if (existingUser) {
		throw new Error(`A user with email ${email} already exists`);
	}

	const orgName = data.org_name.trim();
	const slug = `${orgName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}-${crypto.randomUUID().split("-")[0]}`;
	const password_hash = await hashPassword(data.owner_password);

	// skillpassport's primary user.created sync consumer only reads
	// firstName/lastName (see functions/lib/sync-service.ts syncUser) — it
	// does not split full_name the way the cache-miss self-heal path does.
	// Split here so the owner's name reaches skillpassport on first sync.
	const ownerNameParts = (data.owner_name || "").trim().split(/\s+/).filter(Boolean);
	const ownerFirstName = ownerNameParts[0] || "";
	const ownerLastName = ownerNameParts.slice(1).join(" ") || "";

	// signup_user always assigns "owner" too (unconditionally, inside the SQL
	// function) — passing the specific admin role here just adds the SECOND,
	// more specific role on top, exactly like real institution signup does.
	const adminRole = ORG_TYPE_TO_ADMIN_ROLE[data.org_type];

	let signupResult: { user_id: string; org_id: string; slug: string };
	try {
		signupResult = await database.rpc<{ user_id: string; org_id: string; slug: string }>("signup_user", {
			p_email: email,
			p_password_hash: password_hash,
			p_org_name: orgName,
			p_org_slug: slug,
			p_role: adminRole,
			p_user_metadata: { firstName: ownerFirstName, lastName: ownerLastName, phone: data.owner_phone || "" },
		});
	} catch (err: unknown) {
		const message = err instanceof Error ? err.message : String(err);
		if (message.includes("duplicate") || message.includes("23505")) {
			throw new Error(`A user or organization with these details already exists`);
		}
		throw err;
	}

	// Admin-created owner is trusted — auto-verify, same as performCreateMember.
	await database.update(
		"users",
		{ id: `eq.${encodeURIComponent(signupResult.user_id)}` },
		{ is_email_verified: true },
	);

	const orgMetadata = { organization_type: data.org_type };
	await database.update(
		"organizations",
		{ id: `eq.${encodeURIComponent(signupResult.org_id)}` },
		{ metadata: orgMetadata },
	);

	if (env.SYNC_QUEUE) {
		publishSyncEvent(env.SYNC_QUEUE, ctx, "user.created", {
			id: signupResult.user_id,
			email,
			user_metadata: { firstName: ownerFirstName, lastName: ownerLastName, phone: data.owner_phone || "", role: adminRole },
		});
		publishSyncEvent(env.SYNC_QUEUE, ctx, "organization.created", {
			id: signupResult.org_id,
			name: orgName,
			slug: signupResult.slug,
			created_by: signupResult.user_id,
			metadata: orgMetadata,
		});
		// Both roles, matching what signup_user actually assigned in the DB —
		// pickPrimaryRole (skillpassport frontend) picks the admin role over
		// "owner" by priority, so listing both here keeps this in sync with
		// the DB's membership_roles rows.
		publishSyncEvent(env.SYNC_QUEUE, ctx, "membership.created", {
			user_id: signupResult.user_id,
			organization_id: signupResult.org_id,
			roles: ["owner", adminRole],
			status: "active",
		});
	} else {
		console.error("[SSO] SYNC_QUEUE not bound, org/owner created but not synced to skillpassport");
	}

	const organization = { id: signupResult.org_id, name: orgName, metadata: orgMetadata };

	try {
		const subscription = await activateHybridForOrganization(
			env, ctx, database, organization, data, signupResult.user_id, data.admin_user_id, email,
		);
		return {
			organization: { id: signupResult.org_id, name: orgName, slug: signupResult.slug, type: data.org_type },
			owner: { id: signupResult.user_id, email },
			subscription,
		};
	} catch (subscriptionError) {
		const message = subscriptionError instanceof Error ? subscriptionError.message : String(subscriptionError);
		throw new Error(
			`Organization "${orgName}" and owner account were created, but Hybrid activation failed: ${message}. ` +
			`Retry activation for organization_id=${signupResult.org_id} without re-creating the org.`,
		);
	}
}

/** Exhaust REST pages explicitly so summary totals cannot inherit a row cap. */
async function readAllOrganizationRows<T>(database: DbClient, query: string): Promise<T[]> {
	const rows: T[] = [];
	for (let offset = 0; ; offset += 500) {
		const batch = await database.query<T>(`${query}&limit=500&offset=${offset}`);
		rows.push(...batch);
		if (batch.length < 500) return rows;
	}
}

/** Bound URL size independently of the number of organizations in the result. */
async function readOrganizationRowsForIds<T>(database: DbClient, query: string, column: string, ids: string[], order: string): Promise<T[]> {
	const rows: T[] = [];
	for (let offset = 0; offset < ids.length; offset += 100) {
		const batchIds = ids.slice(offset, offset + 100).map(encodeURIComponent).join(',');
		rows.push(...await readAllOrganizationRows<T>(database, `${query}&${column}=in.(${batchIds})&order=${order}`));
	}
	return rows;
}

/** List all filtered organizations and summarize before applying UI pagination. */
export async function performListOrganizationsWithSubscriptions(
	env: Env,
	params: {
		search?: string;
		plan_code?: string;
		status?: string;
		page?: number;
		limit?: number;
	},
): Promise<{
	data: Array<{
		organization_id: string;
		organization_name: string;
		organization_type: string | null;
		admin_email: string | null;
		features: string[];
		notes: string | null;
		subscription_id: string | null;
		plan_code: string | null;
		/** Hybrid is identified by the adopted plan id; purchase codes are historical snapshots. */
		is_hybrid: boolean;
		plan_type: string | null;
		plan_amount: number | null;
		billing_cycle: string | null;
		status: string | null;
		seat_count: number | null;
		subscription_start_date: string | null;
		subscription_end_date: string | null;
	}>;
	pagination: { page: number; limit: number; total: number; totalPages: number };
	summary: { total: number; hybridCount: number; totalSeats: number; totalDealValue: number };
}> {
	const database = db(env);
	const hybridPlanId = (await readAdoptedHybridPlan(database))?.id ?? null;
	const page = Number.isInteger(params.page) && (params.page as number) > 0 ? (params.page as number) : 1;
	const limit = Number.isInteger(params.limit) && (params.limit as number) > 0 ? Math.min(params.limit as number, 100) : 20;
	const offset = (page - 1) * limit;

	// Filtering by plan_code/status happens in memory below, since that data
	// lives on a joined table (subscriptions) that PostgREST can't filter in
	// one request alongside organizations. This mirrors the same all-then-
	// filter-then-paginate pattern already used by getSalesSubscriptions.
	let orgQuery = "organizations?select=id,name,metadata,created_at,created_by&deleted_at=is.null&order=created_at.desc,id.asc";
	if (params.search) {
		orgQuery += `&name=ilike.*${encodeURIComponent(params.search)}*`;
	}

	const organizations = await readAllOrganizationRows<{
		id: string;
		name: string;
		metadata?: Record<string, unknown>;
		created_at: string;
		created_by: string | null;
	}>(database, orgQuery);

	if (organizations.length === 0) {
		return { data: [], pagination: { page, limit, total: 0, totalPages: 0 }, summary: { total: 0, hybridCount: 0, totalSeats: 0, totalDealValue: 0 } };
	}

	const ownerIds = [...new Set(organizations.map(org => org.created_by).filter((id): id is string => Boolean(id)))];
	const owners = await readOrganizationRowsForIds<{ id: string; email: string | null }>(database,
		'users?select=id,email', 'id', ownerIds, 'id.asc');
	const ownerEmails = new Map(owners.map(owner => [owner.id, owner.email]));

	const subscriptions = await readOrganizationRowsForIds<{
		id: string;
		organization_id: string;
		plan_id: string;
		plan_code: string;
		plan_type: string;
		plan_amount: number;
		billing_cycle: string;
		status: string;
		seat_count: number;
		features: string[] | null;
		metadata?: { notes?: string | null };
		subscription_start_date: string;
		subscription_end_date: string | null;
		created_at: string;
	}>(database,
		'subscriptions?is_organization_subscription=eq.true', 'organization_id', organizations.map(org => org.id), 'created_at.desc,id.asc',
	);

	// Keep only the most recent subscription per org.
	const latestByOrg = new Map<string, (typeof subscriptions)[number]>();
	for (const sub of subscriptions) {
		if (!latestByOrg.has(sub.organization_id)) {
			latestByOrg.set(sub.organization_id, sub);
		}
	}

	let rows = organizations.map((org) => {
		const sub = latestByOrg.get(org.id);
		return {
			organization_id: org.id,
			organization_name: org.name,
			admin_email: org.created_by ? ownerEmails.get(org.created_by) ?? null : null,
			features: sub?.features ?? [],
			notes: sub?.metadata?.notes ?? null,
			organization_type: (org.metadata?.organization_type as string) || null,
			subscription_id: sub?.id ?? null,
			plan_code: sub?.plan_code ?? null,
			is_hybrid: hybridPlanId !== null && sub?.plan_id === hybridPlanId,
			plan_type: sub?.plan_type ?? null,
			plan_amount: sub?.plan_amount ?? null,
			billing_cycle: sub?.billing_cycle ?? null,
			status: sub?.status ?? null,
			seat_count: sub?.seat_count ?? null,
			subscription_start_date: sub?.subscription_start_date ?? null,
			subscription_end_date: sub?.subscription_end_date ?? null,
		};
	});

	if (params.plan_code === "none") {
		rows = rows.filter((r) => !r.plan_code);
	} else if (params.plan_code) {
		rows = rows.filter((r) => r.plan_code === params.plan_code);
	}
	if (params.status) {
		rows = rows.filter((r) => r.status === params.status);
	}

	const total = rows.length;
	const paginated = rows.slice(offset, offset + limit);

	return {
		summary: {
      total,
      hybridCount: rows.filter(row => row.is_hybrid && row.status === 'active').length,
      totalSeats: rows.reduce((sum, row) => sum + (row.seat_count ?? 0), 0),
      totalDealValue: rows.reduce((sum, row) => sum + Number(row.plan_amount ?? 0), 0),
    },
		data: paginated,
		pagination: { page, limit, total, totalPages: Math.ceil(total / limit) },
	};
}
