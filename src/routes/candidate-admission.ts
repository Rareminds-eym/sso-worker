import { signupWithFreeEntry } from "../lib/subscriptions/free-entry";
import { db } from "../lib/db";
import { buildCandidateInvitationEmail } from "../lib/email-templates";
import { PLATFORM_ORG_ID } from "../lib/constants";
import { getErrorMessage } from "../lib/error-utils";
import { hashPassword } from "../lib/hash";
import {
	generateTempPassword,
	splitName,
	checkUserExists,
} from "../lib/learner-helpers";
import type { Env } from "../types";

/**
 * Create a candidate account for a career-site applicant arriving via the
 * Zoho Recruit webhook (ZOHO-WEBHOOK-01).
 *
 * Unlike performCreateLearnerUser, this has no organization_id and no seat
 * check — a career-site applicant has no school/college affiliation. It
 * mirrors performSignupMember's pattern for role "learner": calling
 * signupWithFreeEntry's 'member' path with p_org_id: null, which
 * signup_member resolves to the shared Platform org (constants.ts'
 * PLATFORM_ORG_ID), the same org every other individual learner lands in.
 * That org carries organizations.metadata.is_platform_org = true, which is
 * what resolveCatalogAudience (catalog-audience.ts) requires to grant the
 * "individual" audience and show this candidate any subscription plans at
 * all — a brand-new placeholder org (what the 'organization' kind path
 * would create here, as this used to call) never carries that flag, so a
 * candidate routed through it would see "No plans are offered for your
 * account type" no matter how long someone waits. Role "learner" is bound
 * only under memberRoles in config/subscriptions/free-signup.json, matching
 * this path exactly (see freeSignupPolicy in lib/subscriptions/free-entry.ts).
 *
 * @param env Worker environment
 * @param data Candidate email + name
 * @returns { success, user_id, temp_password }
 */
export async function performCreateCandidateUser(
	env: Env,
	data: {
		email: string;
		name: string;
	},
): Promise<{
	success: boolean;
	user_id?: string;
	temp_password?: string;
	error?: string;
	errorCode?: string;
	sync_warning?: string;
}> {
	if (!data.email || !data.email.includes("@")) {
		return { success: false, error: "Invalid email address" };
	}
	if (!data.name || data.name.trim().length < 2) {
		return { success: false, error: "Name must be at least 2 characters" };
	}

	const database = db(env);
	const email = data.email.toLowerCase().trim();
	const name = data.name.trim();

	try {
		const exists = await checkUserExists(database, email);
		if (exists) {
			return {
				success: false,
				error: `User with email ${email} already exists`,
			};
		}

		const tempPassword = generateTempPassword();
		const passwordHash = await hashPassword(tempPassword);
		const { first_name, last_name } = splitName(name);

		let result: { user_id: string; org_id: string | null; membership_id: string | null };
		try {
			result = await signupWithFreeEntry<{
				user_id: string;
				org_id: string | null;
				membership_id: string | null;
			}>(database, "member", {
				p_email: email,
				p_password_hash: passwordHash,
				p_role: "learner",
				p_org_id: null,
				p_user_metadata: { first_name, last_name, role: "learner" },
			});
		} catch (err: any) {
			if (err?.message?.includes("duplicate") || err?.message?.includes("23505")) {
				return {
					success: false,
					error: `User with email ${email} already exists`,
				};
			}
			throw err;
		}

		console.log(
			`[SSO] Created candidate user ${result.user_id} for ${email}`,
		);

		// A Zoho-sourced candidate already supplied a real email to apply on
		// the career site; trust it instead of gating the account behind the
		// normal self-signup email-verification flow (which this code never
		// triggers an email for anyway). signup_user's RPC always inserts
		// is_email_verified=false, so it must be corrected here — this is the
		// authoritative row the JWT claim (and therefore withAuth's
		// requireVerifiedEmail gate) is read from; the is_email_verified: true
		// sent in the user.created sync event below only updates
		// skillpassport's shadow copy, not this one.
		try {
			// The database client already retries a dropped connection for updates.
			await database.update(
				"users",
				{ id: `eq.${encodeURIComponent(result.user_id)}` },
				{ is_email_verified: true },
			);
		} catch (verifyError) {
			// An unverified account cannot log in and nobody holds its password.
			console.error(
				`[SSO] Could not verify candidate ${result.user_id}, rolling back:`,
				getErrorMessage(verifyError),
			);
			try {
				await database.query(
					`users?id=eq.${encodeURIComponent(result.user_id)}`,
					{ method: "DELETE" },
				);
			} catch (rollbackError) {
				console.error(
					`[SSO] Rollback failed, orphan user ${result.user_id} may exist:`,
					getErrorMessage(rollbackError),
				);
			}
			return { success: false, error: "Failed to create candidate account" };
		}

		// Sync and email are independent: a failed sync must not skip the invitation.
		const warnings: string[] = [];

		// The raw verification above skips the plan step of a normal email
		// verification, so turn on the free plan the signup already prepared.
		// This never blocks the account: without it the candidate simply picks
		// a plan after login.
		try {
			const intents = await database.query<{ id: string }>(
				`subscription_free_entry_intents?user_id=eq.${encodeURIComponent(result.user_id)}&select=id&limit=1`,
			);
			if (intents[0]?.id) {
				await database.rpc("activate_published_free_subscription", {
					p_intent_id: intents[0].id,
				});
			}
		} catch (planError) {
			console.error(
				`[SSO] Free plan not activated for candidate ${result.user_id}:`,
				getErrorMessage(planError),
			);
			warnings.push("Free plan not activated - candidate can choose a plan after login");
		}

		if (!env.SYNC_QUEUE) {
			console.error(
				`[SSO] SYNC_QUEUE not bound, candidate ${result.user_id} created but not synced`,
			);
			warnings.push("SYNC_QUEUE not bound - sync skipped, manual reconciliation needed");
		} else {
			try {
				await env.SYNC_QUEUE.send({
					type: "user.created",
					payload: {
						id: result.user_id,
						email,
						is_email_verified: true,
						user_metadata: { first_name, last_name, role: "learner" },
					},
					timestamp: new Date().toISOString(),
				});

				await env.SYNC_QUEUE.send({
					type: "membership.created",
					payload: {
						user_id: result.user_id,
						organization_id: result.org_id ?? PLATFORM_ORG_ID,
						roles: ["learner"],
						status: "active",
					},
					timestamp: new Date().toISOString(),
				});

				console.log(
					`[SSO] Published sync events for candidate ${result.user_id}`,
				);
			} catch (syncError) {
				console.error(
					`[SSO] Failed to queue sync events for candidate ${result.user_id}:`,
					getErrorMessage(syncError),
				);
				console.error(
					`[SSO] MANUAL ACTION REQUIRED: Candidate ${result.user_id} (${email}) created but not synced to Skillpassport`,
				);
				warnings.push("User created but sync to Skillpassport failed");
			}
		}

		if (!env.EMAIL_QUEUE) {
			console.error(
				`[SSO] EMAIL_QUEUE not bound, cannot send invitation for ${result.user_id}`,
			);
			warnings.push("Email queue not bound - invitation not sent. Use temp_password or forgot password flow.");
		} else {
			try {
				const loginUrl = `${env.SKILLPASSPORT_URL}/login`;
				const template = buildCandidateInvitationEmail(name, email, tempPassword, loginUrl);

				await env.EMAIL_QUEUE.send({
					type: "send-email",
					to: email,
					subject: template.subject,
					html: template.html,
					text: template.text,
				});

				console.log(
					`[SSO] Published email invitation for candidate ${result.user_id}`,
				);
			} catch (emailError) {
				console.error(
					`[SSO] Failed to queue invitation email for candidate ${result.user_id}:`,
					getErrorMessage(emailError),
				);
				warnings.push("User created but the invitation email could not be queued");
			}
		}

		return {
			success: true,
			user_id: result.user_id,
			temp_password: tempPassword,
			...(warnings.length ? { sync_warning: warnings.join("; ") } : {}),
		};
	} catch (error) {
		const errorMsg = getErrorMessage(error);
		console.error(`[SSO] Error creating candidate user for ${email}:`, errorMsg);
		return { success: false, error: errorMsg };
	}
}
