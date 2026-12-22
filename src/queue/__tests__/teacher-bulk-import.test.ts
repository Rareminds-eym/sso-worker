import { beforeEach, describe, expect, it, vi } from 'vitest';

const kv = vi.hoisted(() => ({ getBatch: vi.fn(), saveBatch: vi.fn(), recordRowError: vi.fn(), markBatchFailed: vi.fn(), updateBatchProgress: vi.fn() }));
vi.mock('../../lib/batch-kv', () => kv);
vi.mock('../../lib/hash', () => ({ hashPassword: async () => 'fixture-hash' }));
vi.mock('../../lib/learner-helpers', async (original) => ({ ...(await original<object>()), generateTempPassword: () => 'Temp-Pass-1' }));

import { parseCSV } from '../../lib/csv-parser';
import {
  BULK_CREATE_MESSAGE_TYPES,
  BULK_PARSE_MESSAGE_TYPES,
  handleParseTeacherCsvQueue,
  mapTeacherRow,
  normalizeCsvHeaders,
  parseTeacherSubjects,
  teacherBulkImport,
  validateTeacherRow,
  type TeacherBatchItem,
} from '../bulk-import-adapters';

const TODAY = new Date('2026-12-02T00:00:00Z');
const HEADER = 'firstName,lastName,email,phone,designation,department,qualification,specialization,experienceYears,employeeId,gender,address,city,state,country,pincode,dateOfBirth,teacherRole,subjects';
const LINE = 'Asha,Rao,Asha.Rao@Example.com,+91 9876543210,Teacher,Science,B.Ed,"Physics, Optics",2,EMP001,Female,"12, MG Road",Pune,Maharashtra,India,411001,10-01-1995,Principal,Physics:advanced:2; Chemistry';

function row(line = LINE) {
  return normalizeCsvHeaders(parseCSV(`${HEADER}\n${line}`).rows[0]);
}

describe('teacher CSV validation (same rules as the manual onboarding form)', () => {
  it('accepts a complete row', () => {
    expect(validateTeacherRow(row(), 1, TODAY)).toEqual({ valid: true });
  });

  it.each([
    ['email', 'Asha,Rao,bad@,9876543210,Teacher,Science,B.Ed,,2,,,,,,,,1995-01-10,,Physics', /Email format/],
    ['phone', 'Asha,Rao,a@x.com,123,Teacher,Science,B.Ed,,2,,,,,,,,1995-01-10,,Physics', /10-15 digits/],
    ['age', 'Asha,Rao,a@x.com,9876543210,Teacher,Science,B.Ed,,0,,,,,,,,2012-01-10,,Physics', /at least 18/],
    ['experience', 'Asha,Rao,a@x.com,9876543210,Teacher,Science,B.Ed,,20,,,,,,,,2000-01-10,,Physics', /working age/],
    ['role', 'Asha,Rao,a@x.com,9876543210,Teacher,Science,B.Ed,,2,,,,,,,,1995-01-10,janitor,Physics', /Teacher role/],
    ['subjects', 'Asha,Rao,a@x.com,9876543210,Teacher,Science,B.Ed,,2,,,,,,,,1995-01-10,,Maths:guru:1', /invalid level/],
    ['required', ',Rao,a@x.com,9876543210,,Science,B.Ed,,2,,,,,,,,1995-01-10,,', /First name is required; Designation is required; Subjects is required/],
  ])('rejects bad %s', (_label, line, message) => {
    const result = validateTeacherRow(row(line), 4, TODAY);
    expect(result.valid).toBe(false);
    expect(result.error).toMatch(/^Row 4: /);
    expect(result.error).toMatch(message);
  });

  it('parses subjects with defaults', () => {
    expect(parseTeacherSubjects('Physics:advanced:2; Chemistry').subjects).toEqual([
      { name: 'Physics', proficiency: 'advanced', years_experience: 2 },
      { name: 'Chemistry', proficiency: 'intermediate', years_experience: 0 },
    ]);
  });
});

describe('teacher adapter', () => {
  it('maps and normalizes every column', () => {
    expect(mapTeacherRow(row())).toMatchObject({
      email: 'asha.rao@example.com', first_name: 'Asha', last_name: 'Rao', specialization: 'Physics, Optics', experience_years: 2,
      employee_id: 'EMP001', gender: 'female', address: '12, MG Road', dob: '1995-01-10', role: 'principal',
      subject_expertise: [{ name: 'Physics', proficiency: 'advanced', years_experience: 2 }, { name: 'Chemistry', proficiency: 'intermediate', years_experience: 0 }],
    });
    expect(mapTeacherRow(row('Asha,Rao,a@x.com,9876543210,Teacher,Science,B.Ed,,2,,,,,,,,1995-01-10,,Physics')).role).toBe('subject_teacher');
  });

  const item: TeacherBatchItem = { row_number: 1, email: 'asha.rao@example.com', password_hash: 'h', temp_password: 'Temp-Pass-1', teacher_data: mapTeacherRow(row()) };
  const user = { id: '11111111-1111-4111-8111-111111111111', email: 'asha.rao@example.com' };

  it('creates school_educator SSO users', () => {
    expect(teacherBulkImport.roleName).toBe('school_educator');
    expect(teacherBulkImport.buildUser(item)).toMatchObject({ email: item.email, password_hash: 'h', is_email_verified: true, user_metadata: { role: 'school_educator', teacher_role: 'principal' } });
  });

  it('publishes teacher.created for the school without the temporary password', () => {
    const [event] = teacherBulkImport.buildExtraSyncEvents!(item, user as never, 'school-1');
    expect(event.type).toBe('teacher.created');
    expect(event.payload).toMatchObject({ user_id: user.id, school_id: 'school-1', role: 'principal', dob: '1995-01-10', employee_id: 'EMP001' });
    expect(JSON.stringify(event.payload)).not.toContain('Temp-Pass-1');
  });

  it('emails the teacher their login, escaping names', () => {
    const htmlName: TeacherBatchItem = { ...item, teacher_data: { ...item.teacher_data, first_name: '<b>Asha</b>' } };
    const email = teacherBulkImport.buildEmail(htmlName, user as never, 'https://app.test/login')!;
    expect(email.subject).toMatch(/Teacher Account/);
    expect(email.html).toContain('Temp-Pass-1');
    expect(email.html).not.toContain('<b>Asha</b>');
  });

  it('is registered with the shared pipeline', () => {
    expect(BULK_PARSE_MESSAGE_TYPES).toContain('parse-teacher-csv');
    expect(BULK_CREATE_MESSAGE_TYPES['create-teacher-batch']).toBe('teachers');
  });
});

describe('parse-teacher-csv handler', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    kv.getBatch.mockResolvedValue({ batch_id: 'B1', total_rows: 0, status: 'pending' });
  });

  it('re-validates rows, records failures and enqueues valid teachers', async () => {
    const send = vi.fn();
    const message = { ack: vi.fn(), retry: vi.fn() };
    const csv = `${HEADER}\n${LINE}\nRavi,Kumar,not-an-email,9876543210,Teacher,Science,B.Ed,,2,,,,,,,,1995-01-10,,Physics`;
    await handleParseTeacherCsvQueue({ LEARNER_ADMISSION_QUEUE: { send } } as never, { batch_id: 'B1', csv_data: csv, organization_id: 'school-1' }, message as never);

    expect(message.ack).toHaveBeenCalled();
    expect(kv.recordRowError).toHaveBeenCalledWith(expect.anything(), 'B1', 2, 'not-an-email', expect.stringMatching(/Email format/));
    expect(send).toHaveBeenCalledTimes(1);
    const sent = send.mock.calls[0][0];
    expect(sent).toMatchObject({ type: 'create-teacher-batch', batch_id: 'B1', organization_id: 'school-1' });
    expect(sent.teachers).toHaveLength(1);
    expect(sent.teachers[0]).toMatchObject({ email: 'asha.rao@example.com', temp_password: 'Temp-Pass-1', teacher_data: { role: 'principal' } });
    expect(sent.teachers[0]).not.toHaveProperty('password_hash'); // hashed later, in the create stage
  });

  it('is reachable through the queue router', async () => {
    const { routeQueueMessage } = await import('../queue-router');
    const send = vi.fn();
    const message = { ack: vi.fn(), retry: vi.fn() };
    const body = { type: 'parse-teacher-csv', batch_id: 'B1', csv_data: `${HEADER}\n${LINE}`, organization_id: 'school-1' };
    expect(await routeQueueMessage({ LEARNER_ADMISSION_QUEUE: { send } } as never, message as never, body)).toBe(true);
    expect(send.mock.calls[0][0]).toMatchObject({ type: 'create-teacher-batch' });
  });
});
