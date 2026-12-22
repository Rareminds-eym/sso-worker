/**
 * Generic queue handlers for bulk CSV imports (learner / faculty).
 *
 * Two factories:
 *  - createCsvParseHandler: parse CSV → validate → generate temp passwords →
 *    chunk into per-entity batches → enqueue create-* messages.
 *  - createBatchHandler: hash this batch's temp passwords, create users +
 *    memberships via lib/bulk-import's shared auth-db layer, then publish sync
 *    events + invitation emails.
 *
 * Hashing (bcrypt) is the CPU-heavy part, so it runs per create-* message and
 * never for the whole file: one invocation would exceed the Worker CPU limit.
 * wrangler.toml keeps max_batch_size = 1 on this queue for the same reason.
 *
 * Entity-specific behavior (validation, mapping, user_metadata shape, sync
 * events, email template) lives in a BulkImportAdapter (see bulk-import-adapters).
 * The queue wire format is unchanged: items keep the learner_data/faculty_data
 * key and the learners/faculties array key, so in-flight messages stay valid.
 */

import { getBatch, markBatchFailed, recordRowError, saveBatch, updateBatchProgress } from "../lib/batch-kv";
import { createUsersAndMemberships, type CreatedUser, type UserToCreate } from "../lib/bulk-import";
import { parseCSV, type CSVRow } from "../lib/csv-parser";
import { db } from "../lib/db";
import { getErrorMessage } from "../lib/error-utils";
import { hashPassword } from "../lib/hash";
import { generateTempPassword } from "../lib/learner-helpers";
import { ensureOrganizationExists } from "../lib/organization-sync";
import { sendBatchToQueue } from "../lib/queue-utils";
import { checkLearnerSeatAvailability } from "../lib/seat-limit";
import type { Env, QueueMessage } from "../types";

export interface CsvParseMessage {
	batch_id: string;
	csv_data: string;
	organization_id: string;
	admin_id?: string;
}

export interface BatchCreateMessage {
	batch_id: string;
	batch_index: number;
	organization_id: string;
	[key: string]: unknown;
}

/** A row inside a create-* queue message. */
export interface BulkItem {
	row_number: number;
	email: string;
	password_hash: string;
	temp_password: string;
}

/** A row as queued. Only messages queued before hashing moved to the create stage carry password_hash. */
type QueuedBulkItem = Omit<BulkItem, "password_hash"> & { password_hash?: string };

export interface SyncEventLike {
	type: string;
	payload: Record<string, unknown>;
	timestamp: string;
}

export interface EmailEventLike {
	subject: string;
	html: string;
	text: string;
}

/**
 * Per-entity configuration driving both queue handlers.
 */
export interface BulkImportAdapter<TData> {
	/** Key of the entity data object inside each item ("learner_data" | "faculty_data"). */
	itemDataKey: string;
	/** Key of the items array inside create-* messages ("learners" | "faculties"). */
	itemKey: string;
	/** Message type of the parse stage ("parse-csv" | "parse-faculty-csv"). */
	parseMessageType: string;
	/** Message type of the create stage ("create-learner-batch" | "create-faculty-batch"). */
	createMessageType: string;
	/** Prefix for job_id of enqueued create-* messages. */
	jobIdPrefix: string;
	/** Rows per create-* message. */
	batchSize?: number;
	/**
	 * Optional header normalization applied to every CSV row before
	 * validation/mapping (e.g. trim + lowercase + strip non-alphanumeric so
	 * `Email`, `Contact Number` and `contactNumber` map identically).
	 */
	normalizeRow?(row: CSVRow): CSVRow;
	/** CSV row validation for the parse stage. */
	validateRow(row: CSVRow, rowNumber: number): { valid: boolean; error?: string };
	/** CSV row → entity data mapping for the parse stage. */
	mapRow(row: CSVRow): TData;
	/** Membership role name to assign ("learner" | "college_educator"). */
	roleName: string;
	/** Enforce organization learner seat limits during CSV parse and batch creation. */
	enforceLearnerSeatLimit?: boolean;
	/** Item → SSO user payload for the bulk insert. */
	buildUser(item: BulkItem): UserToCreate;
	/** user_metadata subset published in the user.created sync event. */
	buildSyncUserMetadata(data: TData): Record<string, unknown>;
	/**
	 * Optional learner profile keyed by SkillPassport `learners` column names,
	 * published inside the membership.created sync event so the shadow
	 * `learners` row carries every displayed field (Settings reference).
	 */
	buildLearnerProfile?(data: TData): Record<string, unknown>;
	/** Extra sync events beyond user.created + membership.created (e.g. faculty.created). */
	buildExtraSyncEvents?(item: BulkItem, user: CreatedUser, organizationId: string): SyncEventLike[];
	/** Invitation email template, or null to skip. */
	buildEmail(item: BulkItem, user: CreatedUser, loginUrl: string): EmailEventLike | null;
}

/**
 * Factory for the parse-CSV queue handler.
 * Replaces the duplicated learner/faculty CSV parser handlers.
 */
export function createCsvParseHandler<TData>(adapter: BulkImportAdapter<TData>) {
	return async function handleParseCsvQueue(
		env: Env,
		body: CsvParseMessage,
		message: QueueMessage<CsvParseMessage>,
	): Promise<void> {
		const { batch_id, csv_data, organization_id } = body;

		try {
			const { rows, errors: parseErrors } = parseCSV(csv_data);

			if (parseErrors.length > 0) {
				console.error(`[SSO] CSV parsing errors for batch ${batch_id}:`, parseErrors);
				await markBatchFailed(env, batch_id, `CSV parsing failed: ${parseErrors.join(", ")}`);
				message.ack();
				return;
			}

			console.log(`[SSO] Parsed ${rows.length} rows from CSV batch ${batch_id}`);

			const existing = await getBatch(env, batch_id);
			if (existing) {
				existing.total_rows = rows.length;
				existing.status = "processing";
				await saveBatch(env, existing);
				console.log(`[batch-kv] Updated batch ${batch_id} total_rows to ${rows.length}`);
			}

			let validCount = 0;
			let invalidCount = 0;
			const errorRecords: Array<{ rowNumber: number; email: string; error: string }> = [];

			type RowResult =
				| { rowNumber: number; error: string; email: string }
				| { rowNumber: number; email: string; tempPassword: string; data: TData };

		const results = rows.map((rawRow, i): RowResult => {
			const rowNumber = i + 1;
			const row = adapter.normalizeRow ? adapter.normalizeRow(rawRow) : rawRow;
			const validation = adapter.validateRow(row, rowNumber);
			if (!validation.valid) {
				return { rowNumber, error: validation.error || "Validation failed", email: row.email || "" };
			}
			const email = row.email.toLowerCase().trim();
			const tempPassword = generateTempPassword();
			return { rowNumber, email, tempPassword, data: adapter.mapRow(row) };
		});

			const batchSize = adapter.batchSize ?? 20;
			const itemBatches: Array<Record<string, unknown>[]> = [];
			let currentBatch: Record<string, unknown>[] = [];

			for (const result of results) {
				if ("error" in result) {
					errorRecords.push({ rowNumber: result.rowNumber, email: result.email || "", error: result.error });
					invalidCount++;
				} else {
					currentBatch.push({
						row_number: result.rowNumber,
						email: result.email,
						temp_password: result.tempPassword,
						[adapter.itemDataKey]: result.data,
					});
					if (currentBatch.length >= batchSize) {
						itemBatches.push([...currentBatch]);
						currentBatch = [];
					}
					validCount++;
				}
			}

			if (currentBatch.length > 0) {
				itemBatches.push(currentBatch);
			}

			if (adapter.enforceLearnerSeatLimit && validCount > 0) {
				const seatCheck = await checkLearnerSeatAvailability(db(env), organization_id, validCount);
				if (!seatCheck.allowed) {
					await markBatchFailed(env, batch_id, seatCheck.message!);
					message.ack();
					return;
				}
			}

			for (const record of errorRecords) {
				await recordRowError(env, batch_id, record.rowNumber, record.email, record.error);
			}

			for (let batchIndex = 0; batchIndex < itemBatches.length; batchIndex++) {
				await env.LEARNER_ADMISSION_QUEUE.send({
					type: adapter.createMessageType,
					job_id: `${adapter.jobIdPrefix}${batch_id}-${batchIndex}`,
					batch_id,
					batch_index: batchIndex,
					[adapter.itemKey]: itemBatches[batchIndex],
					organization_id,
				});
			}

			console.log(
				`[SSO] Batch ${batch_id}: Enqueued ${itemBatches.length} batches (${validCount} valid), ${invalidCount} invalid rows`,
			);
			message.ack();
		} catch (error) {
			const errorMsg = getErrorMessage(error);
			console.error(`[SSO] Error parsing CSV batch ${batch_id}:`, errorMsg);
			message.retry();
		}
	};
}

/**
 * Factory for the create-* queue handler.
 * Replaces the duplicated learner/faculty batch handlers.
 */
export function createBatchHandler<TData>(adapter: BulkImportAdapter<TData>) {
	return async function handleCreateBatch(
		env: Env,
		body: BatchCreateMessage,
		message: QueueMessage<BatchCreateMessage>,
	): Promise<void> {
		const { batch_id, batch_index, organization_id } = body;
		const items = (body[adapter.itemKey] as QueuedBulkItem[] | undefined) ?? [];

		try {
			console.log(`[SSO] Processing batch ${batch_index} with ${items.length} items`);

			const org = await ensureOrganizationExists(env, organization_id);
			if (!org) {
				throw new Error(`Organization ${organization_id} not found in SSO DB and could not be synced`);
			}

			let itemsToProcess = items;
			let seatRowErrors: Array<{ rowNumber: number; email: string; error: string }> = [];
			if (adapter.enforceLearnerSeatLimit && items.length > 0) {
				const seatCheck = await checkLearnerSeatAvailability(db(env), organization_id, items.length);
				if (!seatCheck.allowed && seatCheck.remaining !== null) {
					const allowedCount = Math.max(0, seatCheck.remaining);
					itemsToProcess = items.slice(0, allowedCount);
					seatRowErrors = items.slice(allowedCount).map(item => ({ rowNumber: item.row_number, email: item.email, error: seatCheck.message! }));
				}
			}

			// After the seat check, so rows without a seat are not hashed.
			const itemsToCreate: BulkItem[] = [];
			for (const item of itemsToProcess) {
				itemsToCreate.push({ ...item, password_hash: item.password_hash ?? (await hashPassword(item.temp_password)) });
			}

			const { createdUsers, rowErrors } =
				itemsToCreate.length > 0
					? await createUsersAndMemberships(
							env,
							{ batch_id, batch_index, organization_id },
							itemsToCreate,
							adapter.buildUser,
							adapter.roleName,
						)
					: { createdUsers: [], rowErrors: [] };

			const allRowErrors = [...rowErrors, ...seatRowErrors];
			const itemsByEmail = new Map(itemsToCreate.map((item) => [item.email, item]));
			await publishBatchSyncEvents(env, createdUsers, itemsByEmail, organization_id, batch_id, adapter);

			await updateBatchProgress(env, batch_id, {
				processed_rows_increment: createdUsers.length + allRowErrors.length,
				success_count_increment: createdUsers.length,
				failed_count_increment: allRowErrors.length,
			});

			for (const failed of allRowErrors) {
				await recordRowError(env, batch_id, failed.rowNumber, failed.email, failed.error);
			}

			console.log(
				`[SSO] Batch ${batch_index}: Created ${createdUsers.length} users, ${allRowErrors.length} failed`,
			);
			message.ack();
		} catch (error) {
			const errorMsg = getErrorMessage(error);
			console.error(`[SSO] Error processing batch ${batch_index}:`, errorMsg);
			message.retry();
		}
	};
}

/**
 * Publish user.created + membership.created (+ entity-specific events) to
 * SYNC_QUEUE and invitation emails to EMAIL_QUEUE for the created users.
 */
async function publishBatchSyncEvents<TData>(
	env: Env,
	users: CreatedUser[],
	itemsByEmail: Map<string, BulkItem>,
	organization_id: string,
	batch_id: string,
	adapter: BulkImportAdapter<TData>,
): Promise<void> {
	const syncEvents: SyncEventLike[] = [];
	const emailEvents: Array<EmailEventLike & { type: string; to: string }> = [];

	for (const user of users) {
		const item = itemsByEmail.get(user.email);
		if (!item) continue;

		const data = (item as unknown as Record<string, unknown>)[adapter.itemDataKey] as TData;
		const timestamp = new Date().toISOString();

		syncEvents.push({
			type: "user.created",
			payload: {
				id: user.id,
				email: user.email,
				is_email_verified: true,
				user_metadata: adapter.buildSyncUserMetadata(data),
			},
			timestamp,
		});
		const learnerProfile = adapter.buildLearnerProfile ? adapter.buildLearnerProfile(data) : undefined;
		syncEvents.push({
			type: "membership.created",
			payload: {
				user_id: user.id,
				organization_id,
				roles: [adapter.roleName],
				status: "active",
				...(learnerProfile && Object.keys(learnerProfile).length > 0 ? { learner_profile: learnerProfile } : {}),
			},
			timestamp,
		});
		if (adapter.buildExtraSyncEvents) {
			syncEvents.push(...adapter.buildExtraSyncEvents(item, user, organization_id));
		}

		try {
			const loginUrl = `${env.SKILLPASSPORT_URL}/login`;
			const template = adapter.buildEmail(item, user, loginUrl);
			if (template) {
				emailEvents.push({
					type: "send-email",
					to: user.email,
					subject: template.subject,
					html: template.html,
					text: template.text,
				});
			}
		} catch (err) {
			console.error(`[SSO] Failed to build template for ${user.email}:`, err);
		}
	}

	let syncFailures = 0;
	try {
		await sendBatchToQueue(env.SYNC_QUEUE, syncEvents, "sync");
	} catch (err) {
		syncFailures = syncEvents.length;
		console.error(`[SSO] Sync events lost for batch ${batch_id}:`, err);
		await recordRowError(env, batch_id, 0, "", `Sync events lost: ${getErrorMessage(err)}`);
	}

	try {
		await sendBatchToQueue(env.EMAIL_QUEUE, emailEvents, "email");
	} catch (err) {
		console.error(`[SSO] Email invitations lost for batch ${batch_id}:`, err);
		await recordRowError(env, batch_id, 0, "", `Email invitations lost: ${getErrorMessage(err)}`);
	}

	console.log(
		`[SSO] Published ${syncEvents.length - syncFailures}/${syncEvents.length} sync events and queued ${emailEvents.length} email invitations`,
	);
}
