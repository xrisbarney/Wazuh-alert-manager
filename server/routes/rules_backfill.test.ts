jest.mock('../lib/authorization', () => ({ requirePluginAdmin: jest.fn() }));
jest.mock('../lib/opensearch', () => ({ getCurrentUsername: jest.fn(async () => 'admin') }));

import { ACTIVITY_WRITE_ALIAS, API_ROOT, META_INDEX, RULES_INDEX } from '../../common';
import { ruleBackfillDocId } from '../lib/automation_backfill';
import { ruleDefinitionFingerprint } from '../lib/rule_validation';
import { defineRuleRoutes, matchSchema as exportedMatchSchema, previewApprovalId, previewToken, ruleBackfillPrecondition } from './rules';

import { TARGET_OSD_VERSION } from '../../common/build_info';

// See rules.test.ts: OSD 2.19.7's @osd/config-schema does not enforce bounds.
const testUnlessOsd2197 = TARGET_OSD_VERSION === '2.19.7' ? test.skip : test;

/* eslint-disable @typescript-eslint/no-var-requires */
const requirePluginAdmin: jest.Mock = require('../lib/authorization').requirePluginAdmin;
/* eslint-enable @typescript-eslint/no-var-requires */

const notFound = () => Object.assign(new Error('not found'), { meta: { statusCode: 404 } });
const conflict = () => Object.assign(new Error('conflict'), { meta: { statusCode: 409 } });

const rule = (overrides: any = {}) => ({
  schemaVersion: 2,
  name: 'SSH failures',
  enabled: true,
  revision: 3,
  priority: 100,
  sortOrder: 0,
  processingMode: 'continue',
  match: { ruleGroups: ['sshd'] },
  trigger: { type: 'per_alert', entityExpression: { version: 1, groups: [] } },
  actions: { setStatus: 'in_progress', createCase: false },
  preconditions: { statuses: ['open'], assignment: 'any' },
  safety: { acknowledgeMatchAll: false },
  ...overrides,
});

const approval = (ruleId: string, revision: number, source: any, overrides: any = {}) => {
  const fingerprint = ruleDefinitionFingerprint(source);
  return {
    status: 'success', rule_id: ruleId, revision, fingerprint, token: previewToken(ruleId, revision, fingerprint),
    result: { matchingAlerts: 42, lookbackHours: 24, truncated: false },
    ...overrides,
  };
};

function clientWith(seed: Record<string, any>) {
  let seq = 1;
  const docs = new Map<string, any>();
  for (const [key, source] of Object.entries(seed)) docs.set(key, { _seq_no: seq++, _primary_term: 1, _source: source });
  const client: any = {
    get: jest.fn(async ({ index, id }: any) => {
      const doc = docs.get(`${index}/${id}`);
      if (!doc) throw notFound();
      return { body: { _id: id, ...doc } };
    }),
    index: jest.fn(async ({ index, id, body, op_type, if_seq_no }: any) => {
      const key = `${index}/${id}`;
      const current = docs.get(key);
      if (op_type === 'create' && current) throw conflict();
      if (if_seq_no !== undefined && current && current._seq_no !== if_seq_no) throw conflict();
      docs.set(key, { _seq_no: seq++, _primary_term: 1, _source: body });
      return { body: { result: 'created' } };
    }),
  };
  return { client, docs };
}

function routes() {
  const router: any = { get: jest.fn(), post: jest.fn(), put: jest.fn(), delete: jest.fn() };
  defineRuleRoutes(router);
  const find = (method: 'get' | 'post') => {
    const registration = router[method].mock.calls.find(([config]: any[]) => config.path === `${API_ROOT}/rules/{id}/backfill`);
    expect(registration).toBeDefined();
    return registration as [any, any];
  };
  return { get: find('get'), post: find('post') };
}

const responses = () => ({
  ok: jest.fn((payload: any) => ({ status: 200, ...payload })),
  badRequest: jest.fn((payload: any) => ({ status: 400, ...payload })),
  forbidden: jest.fn((payload: any) => ({ status: 403, ...payload })),
  notFound: jest.fn((payload: any) => ({ status: 404, ...payload })),
  customError: jest.fn((payload: any) => ({ status: payload.statusCode, ...payload })),
});

const contextWith = (client: any) => ({ core: { opensearch: { client: { asCurrentUser: client } } } } as any);

describe('rule backfill precondition', () => {
  test('a disabled rule cannot be run', async () => {
    const { client } = clientWith({});
    const gate = await ruleBackfillPrecondition(client, 'r1', rule({ enabled: false }));
    expect(gate.precondition).toEqual({ allowed: false, reason: expect.stringMatching(/Enable the rule first/) });
    expect(client.get).not.toHaveBeenCalled();
  });

  test('accepts the preview of the current revision, or the one enabling consumed when the definition is unchanged', async () => {
    const current = rule();
    const own = clientWith({ [`${META_INDEX}/${previewApprovalId('r1', 3)}`]: approval('r1', 3, current) });
    expect(await ruleBackfillPrecondition(own.client, 'r1', current)).toEqual({
      precondition: { allowed: true, reason: null },
      previewEstimate: { matchingAlerts: 42, lookbackHours: 24, truncated: false },
    });
    // Enabling saved revision 3 from the previewed, disabled revision 2: same fingerprint.
    const previous = clientWith({ [`${META_INDEX}/${previewApprovalId('r1', 2)}`]: approval('r1', 2, rule({ enabled: false, revision: 2 })) });
    expect((await ruleBackfillPrecondition(previous.client, 'r1', current)).precondition.allowed).toBe(true);
  });

  test('refuses a rule edited after its preview, a failed preview and a forged token', async () => {
    const current = rule({ match: { ruleGroups: ['sshd', 'pam'] } });
    const stale = clientWith({ [`${META_INDEX}/${previewApprovalId('r1', 2)}`]: approval('r1', 2, rule()) });
    expect((await ruleBackfillPrecondition(stale.client, 'r1', current)).precondition).toEqual({ allowed: false, reason: 'Preview the current rule definition first.' });
    const failed = clientWith({ [`${META_INDEX}/${previewApprovalId('r1', 3)}`]: approval('r1', 3, current, { status: 'failed' }) });
    expect((await ruleBackfillPrecondition(failed.client, 'r1', current)).precondition.allowed).toBe(false);
    const forged = clientWith({ [`${META_INDEX}/${previewApprovalId('r1', 3)}`]: approval('r1', 3, current, { token: 'x' }) });
    expect((await ruleBackfillPrecondition(forged.client, 'r1', current)).precondition.allowed).toBe(false);
    const none = clientWith({});
    expect((await ruleBackfillPrecondition(none.client, 'r1', rule({ revision: 1 }))).precondition.allowed).toBe(false);
  });
});

describe('rule backfill routes', () => {
  beforeEach(() => {
    requirePluginAdmin.mockReset();
    requirePluginAdmin.mockResolvedValue({ name: 'admin' });
  });

  const seeded = (source: any = rule(), withPreview = true) =>
    clientWith({
      [`${RULES_INDEX}/r1`]: source,
      ...(withPreview ? { [`${META_INDEX}/${previewApprovalId('r1', Number(source.revision))}`]: approval('r1', Number(source.revision), source) } : {}),
    });

  testUnlessOsd2197('POST validates the window and the optional cap', () => {
    const { post } = routes();
    const body = post[0].validate.body;
    expect(body.validate({ hours: 24 })).toEqual({ hours: 24 });
    expect(body.validate({ hours: 168, maxRecords: 5000 })).toEqual({ hours: 168, maxRecords: 5000 });
    expect(() => body.validate({ hours: 0 })).toThrow();
    expect(() => body.validate({ hours: 169 })).toThrow();
    expect(() => body.validate({ hours: 24, maxRecords: 5001 })).toThrow();
    expect(() => body.validate({})).toThrow();
    expect(() => body.validate({ hours: 24, force: true })).toThrow();
  });

  test('POST is administrators only and writes nothing otherwise', async () => {
    requirePluginAdmin.mockRejectedValue(Object.assign(new Error('Administrator permission is required for this operation.'), { statusCode: 403 }));
    const { client } = seeded();
    const response = responses();
    await routes().post[1](contextWith(client), { params: { id: 'r1' }, body: { hours: 24 } }, response);
    expect(response.forbidden).toHaveBeenCalledTimes(1);
    expect(client.get).not.toHaveBeenCalled();
    expect(client.index).not.toHaveBeenCalled();
  });

  test('POST queues a run for an enabled, previewed rule and audits who asked', async () => {
    const { client, docs } = seeded();
    const response = responses();
    const result: any = await routes().post[1](contextWith(client), { params: { id: 'r1' }, body: { hours: 6 } }, response);
    expect(response.ok).toHaveBeenCalledTimes(1);
    expect(result.body.run).toEqual(expect.objectContaining({ ruleId: 'r1', ruleRevision: 3, state: 'queued', hours: 6, maxRecords: 2000, requestedBy: 'admin' }));
    expect(result.body.precondition).toEqual({ allowed: true, reason: null });
    const stored = docs.get(`${META_INDEX}/${ruleBackfillDocId('r1')}`)._source;
    expect(stored).toEqual(expect.objectContaining({ document_type: 'rule_backfill', status: 'queued', rule_id: 'r1', rule_revision: 3 }));
    // The run holds exactly this rule revision, without the forward-only bound.
    expect(stored.snapshot.rules).toHaveLength(1);
    expect(stored.snapshot.rules[0]).toEqual(expect.objectContaining({ id: 'r1', revision: 3, effective_from: null }));
    const audit = client.index.mock.calls.map(([request]: any[]) => request).filter((request: any) => request.index === ACTIVITY_WRITE_ALIAS);
    expect(audit).toHaveLength(1);
    expect(audit[0].body).toEqual(expect.objectContaining({ action: 'rule_backfill_requested', user: 'admin', target_id: 'r1' }));

    // One run per rule at a time.
    const second = responses();
    await routes().post[1](contextWith(client), { params: { id: 'r1' }, body: { hours: 6 } }, second);
    expect(second.customError).toHaveBeenCalledWith(expect.objectContaining({ statusCode: 409 }));
  });

  test('POST refuses a disabled rule, an unpreviewed rule, a pending repair, an unknown rule and internal ids', async () => {
    const post = routes().post[1];
    const disabled = seeded(rule({ enabled: false }));
    const first = responses();
    await post(contextWith(disabled.client), { params: { id: 'r1' }, body: { hours: 24 } }, first);
    expect(first.customError).toHaveBeenCalledWith({ statusCode: 409, body: { message: expect.stringMatching(/Enable the rule first/) } });

    const unpreviewed = seeded(rule(), false);
    const second = responses();
    await post(contextWith(unpreviewed.client), { params: { id: 'r1' }, body: { hours: 24 } }, second);
    expect(second.customError).toHaveBeenCalledWith({ statusCode: 409, body: { message: 'Preview the current rule definition first.' } });
    expect(unpreviewed.client.index).not.toHaveBeenCalled();

    const repairing = seeded(rule({ pending_operation: { operation_id: 'x' } }));
    const third = responses();
    await post(contextWith(repairing.client), { params: { id: 'r1' }, body: { hours: 24 } }, third);
    expect(third.customError).toHaveBeenCalledWith(expect.objectContaining({ statusCode: 503 }));

    const missing = clientWith({});
    const fourth = responses();
    await post(contextWith(missing.client), { params: { id: 'r1' }, body: { hours: 24 } }, fourth);
    expect(fourth.notFound).toHaveBeenCalledTimes(1);

    const fifth = responses();
    await post(contextWith(missing.client), { params: { id: 'rule-revision:r1:000000000001' }, body: { hours: 24 } }, fifth);
    expect(fifth.notFound).toHaveBeenCalledTimes(1);
    const sixth = responses();
    await post(contextWith(clientWith({ [`${RULES_INDEX}/r1`]: rule({ deleted_at: '2026-01-01T00:00:00.000Z' }) }).client), { params: { id: 'r1' }, body: { hours: 24 } }, sixth);
    expect(sixth.notFound).toHaveBeenCalledTimes(1);
  });

  test('GET reports no run, the gate and the preview estimate, then the last run', async () => {
    const { client } = seeded();
    const get = routes().get[1];
    const before = responses();
    const empty: any = await get(contextWith(client), { params: { id: 'r1' } }, before);
    expect(empty.body).toEqual({
      run: null,
      precondition: { allowed: true, reason: null },
      previewEstimate: { matchingAlerts: 42, lookbackHours: 24, truncated: false },
    });
    expect(requirePluginAdmin).not.toHaveBeenCalled();

    await routes().post[1](contextWith(client), { params: { id: 'r1' }, body: { hours: 1 } }, responses());
    const after: any = await get(contextWith(client), { params: { id: 'r1' } }, responses());
    expect(after.body.run).toEqual(expect.objectContaining({ state: 'queued', hours: 1, counts: expect.objectContaining({ matched: 0, acted: 0 }) }));

    const missing = responses();
    await get(contextWith(clientWith({}).client), { params: { id: 'r1' } }, missing);
    expect(missing.notFound).toHaveBeenCalledTimes(1);
  });
});

describe('enrichment verdict condition on the rule routes', () => {
  testUnlessOsd2197('the match schema accepts the verdict enum, null to clear, and nothing else', () => {
    expect(exportedMatchSchema.validate({ enrichmentVerdicts: ['malicious', 'suspicious'] }).enrichmentVerdicts).toEqual(['malicious', 'suspicious']);
    expect(exportedMatchSchema.validate({ enrichmentVerdicts: null }).enrichmentVerdicts).toBeNull();
    expect(exportedMatchSchema.validate({}).enrichmentVerdicts).toBeUndefined();
    expect(() => exportedMatchSchema.validate({ enrichmentVerdicts: ['bad'] })).toThrow();
    expect(() => exportedMatchSchema.validate({ enrichmentVerdicts: ['malicious', 'suspicious', 'clean', 'unknown', 'malicious'] })).toThrow();
  });
});
