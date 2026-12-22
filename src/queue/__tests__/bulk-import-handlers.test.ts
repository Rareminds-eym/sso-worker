import { beforeEach, describe, expect, it, vi } from 'vitest';

const f = vi.hoisted(() => ({ hash: vi.fn(), create: vi.fn(), seats: vi.fn() }));
const kv = vi.hoisted(() => ({ getBatch: vi.fn(), saveBatch: vi.fn(), recordRowError: vi.fn(), markBatchFailed: vi.fn(), updateBatchProgress: vi.fn() }));
vi.mock('../../lib/batch-kv', () => kv);
vi.mock('../../lib/db', () => ({ db: () => ({}) }));
vi.mock('../../lib/hash', () => ({ hashPassword: f.hash }));
vi.mock('../../lib/seat-limit', () => ({ checkLearnerSeatAvailability: f.seats }));
vi.mock('../../lib/organization-sync', () => ({ ensureOrganizationExists: async () => ({ id: 'org' }) }));
vi.mock('../../lib/bulk-import', () => ({ createUsersAndMemberships: f.create }));

import wranglerToml from '../../../wrangler.toml?raw';
import {
  handleCreateFacultyBatch, handleCreateLearnerBatch, handleCreateTeacherBatch,
  handleParseCsvQueue, handleParseFacultyCsvQueue, handleParseTeacherCsvQueue,
} from '../bulk-import-adapters';

const IMPORTS = [
  { type: 'learner', parse: handleParseCsvQueue, create: handleCreateLearnerBatch, itemKey: 'learners', dataKey: 'learner_data',
    header: 'name,email', row: (email: string) => `Test Learner,${email}` },
  { type: 'faculty', parse: handleParseFacultyCsvQueue, create: handleCreateFacultyBatch, itemKey: 'faculties', dataKey: 'faculty_data',
    header: 'name,email', row: (email: string) => `Test Faculty,${email}` },
  { type: 'teacher', parse: handleParseTeacherCsvQueue, create: handleCreateTeacherBatch, itemKey: 'teachers', dataKey: 'teacher_data',
    header: 'firstName,lastName,email,phone,designation,department,qualification,experienceYears,dateOfBirth,subjects',
    row: (email: string) => `Test,Teacher,${email},9876543210,Teacher,Science,B.Ed,2,1990-01-10,Physics` },
];

const send = vi.fn();
const emails = vi.fn();
const env = { LEARNER_ADMISSION_QUEUE: { send }, SYNC_QUEUE: { sendBatch: vi.fn() }, EMAIL_QUEUE: { sendBatch: emails }, SKILLPASSPORT_URL: 'https://app.test' } as never;
const newMessage = () => ({ ack: vi.fn(), retry: vi.fn() });

beforeEach(() => {
  vi.clearAllMocks();
  kv.getBatch.mockResolvedValue(null);
  f.hash.mockImplementation(async (password: string) => `hash-of-${password}`);
  f.seats.mockResolvedValue({ allowed: true, limited: false, remaining: null });
  f.create.mockImplementation(async (_env, _ctx, rows: Array<{ email: string }>) => ({
    createdUsers: rows.map(({ email }) => ({ id: `id-${email}`, email })), rowErrors: [],
  }));
});

describe.each(IMPORTS)('$type bulk import', ({ parse, create, itemKey, dataKey, header, row }) => {
  const parseCsv = async (rows: string[]) => {
    const message = newMessage();
    await parse(env, { batch_id: 'B1', csv_data: [header, ...rows].join('\n'), organization_id: 'org' }, message as never);
    return message;
  };
  const createBatch = async (items: unknown) => {
    const message = newMessage();
    await create(env, { batch_id: 'B1', batch_index: 0, organization_id: 'org', [itemKey]: items }, message as never);
    return message;
  };

  it('splits a 200-row file into batches of 20 without hashing any password', async () => {
    const message = await parseCsv([...Array.from({ length: 200 }, (_, i) => row(`user${i}@example.test`)), row('not-an-email')]);

    expect(f.hash).not.toHaveBeenCalled();
    expect(send).toHaveBeenCalledTimes(10);
    for (const [sent] of send.mock.calls) {
      expect(sent[itemKey]).toHaveLength(20);
      for (const item of sent[itemKey]) {
        expect(item).toEqual({ row_number: expect.any(Number), email: expect.any(String), temp_password: expect.any(String), [dataKey]: expect.any(Object) });
      }
    }
    expect(kv.recordRowError).toHaveBeenCalledTimes(1);
    expect(message.ack).toHaveBeenCalledOnce();
  });

  it('hashes each password of its own batch, and emails the same password', async () => {
    await parseCsv([row('a@example.test'), row('b@example.test')]);
    const items = send.mock.calls[0][0][itemKey] as Array<{ email: string; temp_password: string }>;
    const message = await createBatch(items);

    expect(f.hash.mock.calls).toEqual(items.map((item) => [item.temp_password]));
    expect(f.create.mock.calls[0][2]).toEqual(items.map((item) => ({ ...item, password_hash: `hash-of-${item.temp_password}` })));
    const emailed = emails.mock.calls[0][0] as Array<{ body: { to: string; text: string } }>;
    expect(emailed.map(({ body }) => body.to)).toEqual(items.map((item) => item.email));
    emailed.forEach(({ body }, i) => {
      expect(body.text).toContain(items[i].temp_password);
      expect(body.text).not.toContain('hash-of-');
    });
    expect(kv.updateBatchProgress).toHaveBeenCalledWith(env, 'B1', { processed_rows_increment: 2, success_count_increment: 2, failed_count_increment: 0 });
    expect(message.ack).toHaveBeenCalledOnce();
  });

  it('keeps the hash of a message queued before this change was deployed', async () => {
    await parseCsv([row('a@example.test')]);
    await createBatch([{ ...send.mock.calls[0][0][itemKey][0], password_hash: 'old-hash' }]);

    expect(f.hash).not.toHaveBeenCalled();
    expect(f.create.mock.calls[0][2][0].password_hash).toBe('old-hash');
  });

  it.each([['hashing', f.hash], ['creating the accounts', f.create]])('retries the batch when %s fails', async (_step, mock) => {
    await parseCsv([row('a@example.test')]);
    mock.mockRejectedValueOnce(new Error('failed'));
    const message = await createBatch(send.mock.calls[0][0][itemKey]);

    expect(message.retry).toHaveBeenCalledOnce();
    expect(message.ack).not.toHaveBeenCalled();
    expect(kv.updateBatchProgress).not.toHaveBeenCalled();
  });
});

it('does not hash learners who have no seat', async () => {
  f.seats.mockResolvedValue({ allowed: false, limited: true, remaining: 2, message: 'Seat limit reached' });
  const learners = Array.from({ length: 5 }, (_, i) => ({ row_number: i + 1, email: `u${i}@example.test`, temp_password: `p${i}`, learner_data: { email: `u${i}@example.test`, name: 'Test Learner' } }));
  await handleCreateLearnerBatch(env, { batch_id: 'B1', batch_index: 0, organization_id: 'org', learners }, newMessage() as never);

  expect(f.hash.mock.calls).toEqual([['p0'], ['p1']]);
  expect(kv.recordRowError).toHaveBeenCalledTimes(3);
});

// More than one message per invocation would again hash up to 200 passwords in one CPU budget.
it.each([['', ''], ['env.dev.', '-dev'], ['env.qa.', '-qa']])('%slearner-admission-queue%s hands over one message per invocation', (env, suffix) => {
  const consumer = wranglerToml.replace(/\r\n/g, '\n').split(/\n(?=\[)/)
    .find((block) => block.startsWith(`[[${env}queues.consumers]]`) && block.includes(`queue = "learner-admission-queue${suffix}"\n`));
  expect(consumer).toMatch(/^max_batch_size = 1$/m);
  expect(consumer).toMatch(/^max_retries = 3$/m);
  expect(consumer).toContain(`dead_letter_queue = "learner-admission-dlq${suffix}"`);
});
