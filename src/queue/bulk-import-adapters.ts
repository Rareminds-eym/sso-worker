import { buildLearnerProfile, type LearnerData } from '../lib/learner-profile';
export type { LearnerData } from '../lib/learner-profile';
/**
 * Bulk-import adapters: per-entity configuration for the generic bulk import
 * queue handlers (src/queue/bulk-import-handlers.ts).
 *
 * Learner and faculty only differ in: CSV validation/mapping, the user_metadata
 * shape, the membership role name, extra sync events and the invitation email.
 * Everything else (parsing pipeline, hashing, chunking, user/membership
 * creation, progress/error bookkeeping) is shared.
 */

import type { CSVRow } from "../lib/csv-parser";
import { buildFacultyInvitationEmail, buildLearnerInvitationEmail, buildTeacherInvitationEmail } from "../lib/email-templates";
import { splitName } from "../lib/learner-helpers";
import { createBatchHandler, createCsvParseHandler, type BulkImportAdapter, type BulkItem } from "./bulk-import-handlers";

// ─── Entity data shapes ────────────────────────────────────────────



/**
 * Normalize a raw CSV row the same way the college-admin preview does
 * (Papa `transformHeader`: trim, lowercase, strip non-alphanumeric), so
 * `Email`, `Contact Number`, `contactNumber` and `contact_number` all map
 * to the same key. Without this, Excel-saved files pass the frontend
 * preview but fail/mis-map in this backend parser.
 */
export function normalizeCsvHeaders(row: CSVRow): CSVRow {
	const out: CSVRow = {};
	for (const [key, value] of Object.entries(row)) {
		out[key.trim().toLowerCase().replace(/[^a-z0-9]/g, "")] = value;
	}
	return out;
}

/** First non-empty trimmed value across candidate normalized keys. */
function pick(row: CSVRow, ...keys: string[]): string | undefined {
	for (const key of keys) {
		const value = row[key]?.trim();
		if (value) return value;
	}
	return undefined;
}

/**
 * Convert DD-MM-YYYY / DD/MM/YYYY / YYYY-MM-DD to YYYY-MM-DD (the
 * `learners.dateOfBirth` column is date-typed). Mirrors the college-admin
 * modal `convertDateFormat`. Returns undefined when unparseable so the
 * column stays NULL instead of failing the insert.
 */
function toISODate(value: string | undefined): string | undefined {
	if (!value) return undefined;
	const trimmed = value.trim();
	if (!trimmed) return undefined;
	if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) return trimmed;
	const match = trimmed.match(/^(\d{1,2})[-\/](\d{1,2})[-\/](\d{4})$/);
	if (match) {
		const [, day, month, year] = match;
		const iso = `${year}-${month.padStart(2, "0")}-${day.padStart(2, "0")}`;
		const date = new Date(iso);
		if (
			date.getFullYear() === Number(year) &&
			date.getMonth() === Number(month) - 1 &&
			date.getDate() === Number(day)
		) {
			return iso;
		}
	}
	return undefined;
}

function isUUID(value: string | undefined): value is string {
	return !!value && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}

export interface FacultyData {
	email: string;
	first_name: string;
	last_name: string;
	phone?: string;
	employee_id?: string;
	department?: string;
	specialization?: string;
	qualification?: string;
	experience_years?: number;
	role?: string;
	metadata: Record<string, unknown>;
}

/** Wire items inside create-learner-batch messages. */
export interface LearnerBatchItem extends BulkItem {
	learner_data: LearnerData;
}

/** Wire items inside create-faculty-batch messages. */
export interface FacultyBatchItem extends BulkItem {
	faculty_data: FacultyData;
}

const EMAIL_REGEX = /^(?!.*\.\.)[^\s@]+@[^\s@]+\.[a-zA-Z]{2,}$/;

// ─── Learner ───────────────────────────────────────────────────────

function validateLearnerRow(row: CSVRow, rowNumber: number): { valid: boolean; error?: string } {
	const email = row.email?.trim() || "";
	const name = row.name?.trim() || "";
	if (!email || !email.includes("@")) {
		return { valid: false, error: `Row ${rowNumber}: Invalid or missing email` };
	}

	if (name.length < 2) {
		return { valid: false, error: `Row ${rowNumber}: Invalid or missing name` };
	}

	if (!EMAIL_REGEX.test(email)) {
		return { valid: false, error: `Row ${rowNumber}: Invalid email format` };
	}

	return { valid: true };
}

function mapLearnerRow(row: CSVRow): LearnerData {
	const programId = pick(row, "programid");
	return {
		email: row.email?.trim() || "",
		name: row.name?.trim() || "",
		contactNumber: pick(row, "contactnumber", "phone"),
		alternate_number: pick(row, "alternatenumber"),
		dateOfBirth: toISODate(pick(row, "dateofbirth")),
		gender: pick(row, "gender"),
		enrollmentNumber: pick(row, "enrollmentnumber"),
		registration_number: pick(row, "registrationnumber"),
		roll_number: pick(row, "rollnumber"),
		admission_number: pick(row, "admissionnumber"),
		category: pick(row, "category"),
		quota: pick(row, "quota"),
		admission_academic_year: pick(row, "academicyear"),
		bloodGroup: pick(row, "bloodgroup"),
		district_name: pick(row, "district", "districtname"),
		university: pick(row, "university"),
		profilePicture: pick(row, "profilepicture"),
		guardianName: pick(row, "guardianname"),
		guardianPhone: pick(row, "guardianphone"),
		guardianEmail: pick(row, "guardianemail"),
		guardianRelation: pick(row, "guardianrelation"),
		address: pick(row, "address"),
		city: pick(row, "city"),
		state: pick(row, "state"),
		country: pick(row, "country"),
		pincode: pick(row, "pincode"),
		program_id: isUUID(programId) ? programId : undefined,
		grade: pick(row, "grade", "class"),
		section: pick(row, "section", "division"),
	};
}

/**
 * Learner profile keyed by SkillPassport `learners` column names — the same
 * reference the Settings page reads/writes
 * (learnerSettingsService.js `fieldMapping`). Sent inside the
 * `membership.created` sync event so the shadow `learners` row is created
 * with every displayed field, not just name/email.
 */

export const learnerBulkImport: BulkImportAdapter<LearnerData> = {
	itemDataKey: "learner_data",
	itemKey: "learners",
	parseMessageType: "parse-csv",
	createMessageType: "create-learner-batch",
	jobIdPrefix: "batch-",
	enforceLearnerSeatLimit: true,
	normalizeRow: normalizeCsvHeaders,
	validateRow: validateLearnerRow,
	mapRow: mapLearnerRow,
	roleName: "learner",
	buildUser(item) {
		const data = (item as LearnerBatchItem).learner_data;
		const { first_name, last_name } = splitName(data.name);
		return {
			email: item.email,
			password_hash: item.password_hash,
			user_metadata: {
				first_name,
				last_name,
				// Snake-case aliases kept for syncUser (users.phone) compat.
				contact_number: data.contactNumber,
				enrollment_number: data.enrollmentNumber,
				program_id: data.program_id,
				role: "learner",
				// Canonical learners-column keys (Settings reference).
				...buildLearnerProfile(data),
			},
			is_email_verified: true, // Bulk imports are trusted
		};
	},
	buildSyncUserMetadata(data) {
		const { first_name, last_name } = splitName(data.name);
		return {
			first_name,
			last_name,
			contact_number: data.contactNumber,
			enrollment_number: data.enrollmentNumber,
			program_id: data.program_id,
			role: "learner",
			...buildLearnerProfile(data),
		};
	},
	buildLearnerProfile(data) {
		return buildLearnerProfile(data);
	},
	buildEmail(item, user, loginUrl) {
		return buildLearnerInvitationEmail((item as LearnerBatchItem).learner_data.name, user.email, item.temp_password, loginUrl);
	},
};

// ─── Faculty ───────────────────────────────────────────────────────

function validateFacultyRow(row: CSVRow, rowNumber: number): { valid: boolean; error?: string } {
	const email = row.email?.trim() || "";
	if (!email || !EMAIL_REGEX.test(email)) {
		return { valid: false, error: `Row ${rowNumber}: Invalid or missing email` };
	}

	const nameParts = (row.name?.trim() || "").split(" ").filter(Boolean);
	const firstName = row.firstname?.trim() || nameParts[0] || "";
	const lastName = row.lastname?.trim() || nameParts.slice(1).join(" ") || "";

	if (!firstName && !lastName) {
		return { valid: false, error: `Row ${rowNumber}: Missing name (firstName or name required)` };
	}

	if (row.experienceyears !== undefined && row.experienceyears !== "" && Number.isNaN(Number(row.experienceyears))) {
		return { valid: false, error: `Row ${rowNumber}: experienceYears must be a number` };
	}

	return { valid: true };
}

// Normalized (lowercased, non-alphanumeric stripped) header keys consumed above.
const FACULTY_METADATA_KEYS = [
	"email",
	"name",
	"firstname",
	"lastname",
	"phone",
	"contactnumber",
	"employeeid",
	"department",
	"departmentid",
	"specialization",
	"qualification",
	"experienceyears",
	"role",
];

function mapFacultyRow(row: CSVRow): FacultyData {
	const name = row.name?.trim() || "";
	const nameParts = name.split(" ").filter(Boolean);
	const firstName = row.firstname?.trim() || nameParts[0] || "";
	const lastName = row.lastname?.trim() || nameParts.slice(1).join(" ") || "";
	const experienceYears =
		row.experienceyears && row.experienceyears !== "" ? Number(row.experienceyears) : undefined;

	return {
		email: row.email?.trim()?.toLowerCase() || "",
		first_name: firstName,
		last_name: lastName,
		phone: row.phone?.trim() || row.contactnumber?.trim() || undefined,
		employee_id: row.employeeid?.trim() || undefined,
		department: row.department?.trim() || row.departmentid?.trim() || undefined,
		specialization: row.specialization?.trim() || undefined,
		qualification: row.qualification?.trim() || undefined,
		experience_years: experienceYears,
		role: row.role?.trim() || undefined,
		metadata: {
			// Store any additional columns in metadata
			...(Object.fromEntries(Object.entries(row).filter(([key]) => !FACULTY_METADATA_KEYS.includes(key)))),
		},
	};
}

export const facultyBulkImport: BulkImportAdapter<FacultyData> = {
	itemDataKey: "faculty_data",
	itemKey: "faculties",
	parseMessageType: "parse-faculty-csv",
	createMessageType: "create-faculty-batch",
	jobIdPrefix: "faculty-batch-",
	normalizeRow: normalizeCsvHeaders,
	validateRow: validateFacultyRow,
	mapRow: mapFacultyRow,
	roleName: "college_educator",
	buildUser(item) {
		const data = (item as FacultyBatchItem).faculty_data;
		return {
			email: item.email,
			password_hash: item.password_hash,
			user_metadata: {
				first_name: data.first_name,
				last_name: data.last_name,
				phone: data.phone,
				employee_id: data.employee_id,
				department: data.department,
				specialization: data.specialization,
				qualification: data.qualification,
				experience_years: data.experience_years,
				role: "college_educator",
				staff_role: data.role,
				...data.metadata,
			},
			is_email_verified: true, // Bulk imports are trusted
		};
	},
	buildSyncUserMetadata(data) {
		return {
			first_name: data.first_name,
			last_name: data.last_name,
			role: "college_educator",
			phone: data.phone,
		};
	},
	buildExtraSyncEvents(item, user, organizationId) {
		const data = (item as FacultyBatchItem).faculty_data;
		return [
			{
				type: "faculty.created",
				payload: {
					user_id: user.id,
					email: user.email,
					college_id: organizationId,
					first_name: data.first_name,
					last_name: data.last_name,
					phone: data.phone,
					employee_id: data.employee_id,
					department: data.department,
					specialization: data.specialization,
					qualification: data.qualification,
					experience_years: data.experience_years,
					role: data.role,
					temp_password: item.temp_password,
				},
				timestamp: new Date().toISOString(),
			},
		];
	},
	buildEmail(item, user, loginUrl) {
		const data = (item as FacultyBatchItem).faculty_data;
		const name = [data.first_name, data.last_name].filter(Boolean).join(" ") || user.email;
		return buildFacultyInvitationEmail(name, user.email, item.temp_password, loginUrl);
	},
};

// ─── School teacher ────────────────────────────────────────────────
// Rules mirror the School Admin manual Teacher Onboarding form and the
// SkillPassport bulk-import preview (src/features/school-admin/lib/teacherCsv.ts).
// They are re-checked here because the worker never trusts client validation.

export const TEACHER_ROLES = ["subject_teacher", "class_teacher", "it_admin", "principal", "school_admin"] as const;
export type TeacherRole = (typeof TEACHER_ROLES)[number];
const TEACHER_PROFICIENCIES = ["beginner", "intermediate", "advanced", "expert"] as const;
const TEACHER_GENDERS = ["male", "female", "other", "prefer_not_to_say"] as const;
const MAX_TEACHER_EXPERIENCE = 50;

export interface TeacherSubject {
	name: string;
	proficiency: (typeof TEACHER_PROFICIENCIES)[number];
	years_experience: number;
}

export interface TeacherData {
	email: string;
	first_name: string;
	last_name: string;
	phone: string;
	designation: string;
	department: string;
	qualification: string;
	specialization?: string;
	experience_years: number;
	employee_id?: string;
	gender?: string;
	address?: string;
	city?: string;
	state?: string;
	country?: string;
	pincode?: string;
	dob: string;
	role: TeacherRole;
	subject_expertise: TeacherSubject[];
}

/** Wire items inside create-teacher-batch messages. */
export interface TeacherBatchItem extends BulkItem {
	teacher_data: TeacherData;
}

/** "Subject Teacher" -> "subject_teacher". */
function toEnumValue(value: string): string {
	return value.trim().toLowerCase().replace(/[\s-]+/g, "_");
}

/** "Mathematics:advanced:5; Physics" -> subjects (defaults: intermediate, 0 years). */
export function parseTeacherSubjects(raw: string): { subjects: TeacherSubject[]; errors: string[] } {
	const subjects: TeacherSubject[] = [];
	const errors: string[] = [];
	for (const part of raw.split(/[;\n]/).map((p) => p.trim()).filter(Boolean)) {
		const [name = "", levelRaw = "", yearsRaw = ""] = part.split(":").map((p) => p.trim());
		const level = (levelRaw || "intermediate").toLowerCase();
		const years = yearsRaw === "" ? 0 : Number(yearsRaw);
		if (!name) errors.push(`Subject "${part}" has no name`);
		else if (!(TEACHER_PROFICIENCIES as readonly string[]).includes(level)) errors.push(`Subject "${name}": invalid level`);
		else if (!Number.isInteger(years) || years < 0 || years > MAX_TEACHER_EXPERIENCE) errors.push(`Subject "${name}": invalid years`);
		else if (subjects.some((s) => s.name.toLowerCase() === name.toLowerCase())) errors.push(`Subject "${name}" is listed twice`);
		else subjects.push({ name: name.slice(0, 100), proficiency: level as TeacherSubject["proficiency"], years_experience: years });
	}
	return { subjects, errors };
}

function ageOn(isoDate: string, today: Date): number {
	const [y, m, d] = isoDate.split("-").map(Number);
	let age = today.getUTCFullYear() - y;
	if (today.getUTCMonth() + 1 < m || (today.getUTCMonth() + 1 === m && today.getUTCDate() < d)) age -= 1;
	return age;
}

const TEACHER_TEXT_LIMITS: Array<[string, string, number]> = [
	["firstname", "First name", 100], ["lastname", "Last name", 100], ["email", "Email", 255], ["phone", "Phone", 20],
	["designation", "Designation", 100], ["department", "Department", 100], ["qualification", "Qualification", 255],
	["specialization", "Specialization", 100], ["employeeid", "Employee ID", 50], ["city", "City", 100],
	["state", "State", 100], ["country", "Country", 100],
];

/** Normalized header aliases -> canonical normalized key. */
function teacherValue(row: CSVRow, key: string): string {
	const aliases: Record<string, string[]> = {
		phone: ["phone", "phonenumber", "contactnumber", "mobile"],
		experienceyears: ["experienceyears", "experience", "totalexperience", "totalexperienceyears"],
		dateofbirth: ["dateofbirth", "dob"],
		teacherrole: ["teacherrole", "role"],
		subjects: ["subjects", "subjectexpertise"],
	};
	return pick(row, ...(aliases[key] ?? [key])) ?? "";
}

export function validateTeacherRow(row: CSVRow, rowNumber: number, today: Date = new Date()): { valid: boolean; error?: string } {
	const v = (key: string) => teacherValue(row, key);
	const errors: string[] = [];
	const required: Array<[string, string]> = [
		["firstname", "First name"], ["lastname", "Last name"], ["email", "Email"], ["phone", "Phone"],
		["designation", "Designation"], ["department", "Department"], ["qualification", "Qualification"],
		["experienceyears", "Experience years"], ["dateofbirth", "Date of birth"], ["subjects", "Subjects"],
	];
	for (const [key, label] of required) if (!v(key)) errors.push(`${label} is required`);

	if (v("email") && !EMAIL_REGEX.test(v("email"))) errors.push("Email format is invalid");

	const phone = v("phone");
	if (phone) {
		const digits = phone.replace(/\D/g, "").length;
		if (digits < 10 || digits > 15 || !/^[+]?[\d\s\-()]{10,15}$/.test(phone)) errors.push("Phone must have 10-15 digits");
	}

	let age: number | null = null;
	if (v("dateofbirth")) {
		const iso = toISODate(v("dateofbirth"));
		if (!iso) errors.push("Date of birth must be YYYY-MM-DD or DD-MM-YYYY");
		else {
			age = ageOn(iso, today);
			if (iso >= today.toISOString().slice(0, 10)) errors.push("Date of birth must be in the past");
			else if (age < 18) errors.push("Teacher must be at least 18 years old");
			else if (age > 100) errors.push("Date of birth is not valid");
		}
	}

	if (v("experienceyears")) {
		const years = Number(v("experienceyears"));
		if (!Number.isInteger(years) || years < 0 || years > MAX_TEACHER_EXPERIENCE) errors.push("Experience years must be a whole number 0-50");
		else if (age !== null && age >= 18 && years > age - 18) errors.push("Experience years cannot exceed working age (age - 18)");
	}

	if (v("pincode") && !/^\d{5,6}$/.test(v("pincode"))) errors.push("Pincode must be 5-6 digits");
	if (v("employeeid") && v("employeeid").length < 3) errors.push("Employee ID must be at least 3 characters");
	if (v("gender") && !(TEACHER_GENDERS as readonly string[]).includes(toEnumValue(v("gender")))) errors.push("Gender is invalid");
	if (v("teacherrole") && !(TEACHER_ROLES as readonly string[]).includes(toEnumValue(v("teacherrole")))) errors.push("Teacher role is invalid");

	if (v("subjects")) {
		const { subjects, errors: subjectErrors } = parseTeacherSubjects(v("subjects"));
		errors.push(...subjectErrors);
		if (subjects.length === 0 && subjectErrors.length === 0) errors.push("Subjects is required");
	}

	for (const [key, label, max] of TEACHER_TEXT_LIMITS) if (v(key).length > max) errors.push(`${label} must be at most ${max} characters`);

	return errors.length ? { valid: false, error: `Row ${rowNumber}: ${errors.join("; ")}` } : { valid: true };
}

export function mapTeacherRow(row: CSVRow): TeacherData {
	const v = (key: string) => teacherValue(row, key);
	const optional = (key: string) => v(key) || undefined;
	const gender = v("gender") ? toEnumValue(v("gender")) : "";
	const role = v("teacherrole") ? toEnumValue(v("teacherrole")) : "subject_teacher";
	return {
		email: v("email").toLowerCase(),
		first_name: v("firstname"),
		last_name: v("lastname"),
		phone: v("phone"),
		designation: v("designation"),
		department: v("department"),
		qualification: v("qualification"),
		specialization: optional("specialization"),
		experience_years: Number(v("experienceyears")),
		employee_id: optional("employeeid"),
		gender: gender || undefined,
		address: optional("address"),
		city: optional("city"),
		state: optional("state"),
		country: optional("country"),
		pincode: optional("pincode"),
		dob: toISODate(v("dateofbirth")) ?? "",
		role: (TEACHER_ROLES as readonly string[]).includes(role) ? (role as TeacherRole) : "subject_teacher",
		subject_expertise: parseTeacherSubjects(v("subjects")).subjects,
	};
}

export const teacherBulkImport: BulkImportAdapter<TeacherData> = {
	itemDataKey: "teacher_data",
	itemKey: "teachers",
	parseMessageType: "parse-teacher-csv",
	createMessageType: "create-teacher-batch",
	jobIdPrefix: "teacher-batch-",
	normalizeRow: normalizeCsvHeaders,
	validateRow: (row, rowNumber) => validateTeacherRow(row, rowNumber),
	mapRow: mapTeacherRow,
	roleName: "school_educator",
	buildUser(item) {
		const data = (item as TeacherBatchItem).teacher_data;
		return {
			email: item.email,
			password_hash: item.password_hash,
			user_metadata: {
				first_name: data.first_name,
				last_name: data.last_name,
				phone: data.phone,
				employee_id: data.employee_id,
				department: data.department,
				designation: data.designation,
				role: "school_educator",
				teacher_role: data.role,
			},
			is_email_verified: true, // Bulk imports are trusted (created by the school admin)
		};
	},
	buildSyncUserMetadata(data) {
		return { first_name: data.first_name, last_name: data.last_name, role: "school_educator", phone: data.phone };
	},
	buildExtraSyncEvents(item, user, organizationId) {
		const data = (item as TeacherBatchItem).teacher_data;
		// No temp_password here: the password only travels in the invitation email.
		return [
			{
				type: "teacher.created",
				payload: {
					user_id: user.id,
					email: user.email,
					school_id: organizationId,
					first_name: data.first_name,
					last_name: data.last_name,
					phone: data.phone,
					designation: data.designation,
					department: data.department,
					qualification: data.qualification,
					specialization: data.specialization ?? null,
					experience_years: data.experience_years,
					employee_id: data.employee_id ?? null,
					gender: data.gender ?? null,
					address: data.address ?? null,
					city: data.city ?? null,
					state: data.state ?? null,
					country: data.country ?? null,
					pincode: data.pincode ?? null,
					dob: data.dob || null,
					role: data.role,
					subject_expertise: data.subject_expertise,
				},
				timestamp: new Date().toISOString(),
			},
		];
	},
	buildEmail(item, user, loginUrl) {
		const data = (item as TeacherBatchItem).teacher_data;
		const name = [data.first_name, data.last_name].filter(Boolean).join(" ") || user.email;
		return buildTeacherInvitationEmail(name, user.email, item.temp_password, loginUrl);
	},
};

/** All create-* message types → their items array key (for the DLQ handler). */
export const BULK_CREATE_MESSAGE_TYPES: Record<string, string> = Object.fromEntries(
	[learnerBulkImport, facultyBulkImport, teacherBulkImport].map((adapter) => [adapter.createMessageType, adapter.itemKey]),
);

/** All parse-* message types handled by the bulk import pipeline. */
export const BULK_PARSE_MESSAGE_TYPES: string[] = [learnerBulkImport, facultyBulkImport, teacherBulkImport].map(
	(adapter) => adapter.parseMessageType,
);

// ─── Wired queue handlers ──────────────────────────────────────────
// Concrete handlers consumed by the queue router. Wiring lives here (not in
// bulk-import-handlers) to avoid a circular import between the factories and
// the adapters.

export const handleParseCsvQueue = createCsvParseHandler(learnerBulkImport);
export const handleCreateLearnerBatch = createBatchHandler(learnerBulkImport);
export const handleParseFacultyCsvQueue = createCsvParseHandler(facultyBulkImport);
export const handleCreateFacultyBatch = createBatchHandler(facultyBulkImport);
export const handleParseTeacherCsvQueue = createCsvParseHandler(teacherBulkImport);
export const handleCreateTeacherBatch = createBatchHandler(teacherBulkImport);
