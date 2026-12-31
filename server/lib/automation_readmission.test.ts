import {
  ALERT_STATUS_INDEX,
  AUTOMATION_EXECUTIONS_INDEX,
  AUTOMATION_QUEUE_INDEX,
  AUTOMATION_READMISSION_LEASE_ID,
  AUTOMATION_READMISSION_SLICE,
  AUTOMATION_READMISSION_STATE_DOC_ID,
  AUTOMATION_SETTINGS_DOC_ID,
  ACTIVITY_WRITE_ALIAS,
  META_INDEX,
  RULES_INDEX,
} from '../../common';
import {
  automationReadmissionEventId,
  automationReadmissionPayload,
  buildReadmissionSnapshot,
  readmitAutomationRecords,
} from './automation_queue';
import {
  advanceRuleBackfill,
  readRuleBackfill,
  requestRuleBackfill,
  ruleBackfillDocId,
  ruleBackfillIdentity,
  tickRuleBackfills,
} from './automation_backfill';
import { resetVerdictSweepMemory, tickAutomationReadmission, tickVerdictSweep } from './automation_readmission';
import { leaseDocId } from './lease';

const logger: any = { debug: jest.fn(), info: jest.fn(), warn: jest.fn(), error: jest.fn() };
const notFound = () => Object.assign(new Error('not found'), { meta: { statusCode: 404 } });
const conflict = () => Object.assign(new Error('conflict'), { meta: { statusCode: 409 } });

const NOW = new Date('2026-09-01T12:00:00.000Z');
const at = (minutesAgo: number) => new Date(NOW.getTime() - minutesAgo * 60000).toISOString();

function valueAt(source: any, path: string): any {
  return path.split('.').reduce((current: any, key: string) => {
    if (Array.isArray(current)) return current.map((item) => item?.[key]).filter((item) => item !== undefined);
    return current == null ? undefined : current[key];
  }, source);
}

/** The handful of query clauses the re-admission code sends, evaluated in memory. */
function matches(source: any, id: string, clause: any): boolean {
  if (!clause) return true;
  if (clause.bool) {
    const all = [...[].concat(clause.bool.filter || []), ...[].concat(clause.bool.must || [])];
    if (!all.every((item: any) => matches(source, id, item))) return false;
    if ([].concat(clause.bool.must_not || []).some((item: any) => matches(source, id, item))) return false;
    const should: any[] = [].concat(clause.bool.should || []);
    return !should.length || should.some((item) => matches(source, id, item));
  }
  if (clause.ids) return clause.ids.values.includes(id);
  if (clause.exists) {
    const value = valueAt(source, clause.exists.field);
    return Array.isArray(value) ? value.length > 0 : value !== undefined && value !== null;
  }
  if (clause.term || clause.terms) {
    const [field, wanted] = Object.entries(clause.term || clause.terms)[0] as [string, any];
    const actual = [].concat(valueAt(source, field) ?? []);
    return [].concat(wanted).some((value: any) => actual.map(String).includes(String(value)));
  }
  if (clause.range) {
    const [field, bounds] = Object.entries(clause.range)[0] as [string, any];
    const raw = valueAt(source, field);
    if (raw === undefined || raw === null) return false;
    const number = (value: any) => (typeof value === 'number' ? value : Number.isFinite(Number(value)) ? Number(value) : Date.parse(String(value)));
    const actual = number(raw);
    if (bounds.gte !== undefined && !(actual >= number(bounds.gte))) return false;
    if (bounds.gt !== undefined && !(actual > number(bounds.gt))) return false;
    if (bounds.lte !== undefined && !(actual <= number(bounds.lte))) return false;
    return true;
  }
  return true;
}

function sortKey(source: any, id: string, sort: any[]): any[] {
  return (sort || []).map((entry) => {
    const field = Object.keys(entry)[0];
    return field === 'alert_uid' ? id : valueAt(source, field);
  });
}

const compare = (left: any[], right: any[]) => {
  for (let i = 0; i < left.length; i += 1) {
    if (left[i] < right[i]) return -1;
    if (left[i] > right[i]) return 1;
  }
  return 0;
};

/** In-memory client: one Map of documents, the search clauses above, bulk create with 409. */
function memoryClient() {
  let seq = 1;
  const docs = new Map<string, any>();
  const put = (index: string, id: string, source: any) => docs.set(`${index}/${id}`, { _seq_no: seq++, _primary_term: 1, _source: source });
  const of = (index: string) =>
    Array.from(docs.entries())
      .filter(([key]) => key.startsWith(`${index}/`))
      .map(([key, doc]) => ({ _id: key.slice(index.length + 1), ...doc }));
  const client: any = {
    get: jest.fn(async ({ index, id }: any) => {
      const doc = docs.get(`${index}/${id}`);
      if (!doc) throw notFound();
      return { body: { _id: id, ...doc, _source: JSON.parse(JSON.stringify(doc._source)) } };
    }),
    create: jest.fn(async ({ index, id, body }: any) => {
      if (docs.has(`${index}/${id}`)) throw conflict();
      put(index, id, body);
      return { body: { result: 'created' } };
    }),
    index: jest.fn(async ({ index, id, body, op_type, if_seq_no }: any) => {
      const key = `${index}/${id ?? `auto-${seq}`}`;
      const current = docs.get(key);
      if (op_type === 'create' && current) throw conflict();
      if (if_seq_no !== undefined && current && current._seq_no !== if_seq_no) throw conflict();
      docs.set(key, { _seq_no: seq++, _primary_term: 1, _source: JSON.parse(JSON.stringify(body)) });
      return { body: { result: current ? 'updated' : 'created' } };
    }),
    update: jest.fn(async ({ index, id, body, if_seq_no }: any) => {
      const key = `${index}/${id}`;
      const current = docs.get(key);
      if (!current) throw notFound();
      if (if_seq_no !== undefined && current._seq_no !== if_seq_no) throw conflict();
      docs.set(key, { _seq_no: seq++, _primary_term: 1, _source: { ...current._source, ...body.doc } });
      return { body: { result: 'updated' } };
    }),
    search: jest.fn(async ({ index, body }: any) => {
      let hits = of(index).filter((hit) => matches(hit._source, hit._id, body.query));
      const buckets = new Map<string, number>();
      hits.forEach((hit) => buckets.set(hit._source.state, (buckets.get(hit._source.state) || 0) + 1));
      if (body.sort) {
        hits = hits
          .map((hit) => ({ ...hit, sort: sortKey(hit._source, hit._id, body.sort) }))
          .sort((left, right) => compare(left.sort, right.sort));
        if (body.search_after) hits = hits.filter((hit) => compare(hit.sort, body.search_after) > 0);
      }
      const total = hits.length;
      return {
        body: {
          hits: { total: { value: total }, hits: hits.slice(0, body.size ?? 10).map((hit) => JSON.parse(JSON.stringify(hit))) },
          aggregations: { states: { buckets: Array.from(buckets.entries()).map(([key, doc_count]) => ({ key, doc_count })) } },
        },
      };
    }),
    bulk: jest.fn(async ({ body }: any) => {
      const items: any[] = [];
      for (let offset = 0; offset < body.length; offset += 2) {
        const kind = Object.keys(body[offset])[0];
        const meta = body[offset][kind];
        const key = `${meta._index}/${meta._id}`;
        if (kind === 'create' && docs.has(key)) {
          items.push({ create: { status: 409, error: { type: 'version_conflict_engine_exception' } } });
          continue;
        }
        docs.set(key, { _seq_no: seq++, _primary_term: 1, _source: body[offset + 1] });
        items.push({ [kind]: { status: 201, result: 'created' } });
      }
      return { body: { errors: false, items } };
    }),
  };
  return { client, docs, put, of };
}

const ruleSource = (overrides: any = {}) => ({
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
  effective_from: at(30),
  ...overrides,
});

const alert = (minutesAgo: number, overrides: any = {}) => ({
  '@timestamp': at(minutesAgo),
  ingested_at: at(minutesAgo),
  status: 'open',
  rule: { id: '5710', level: 8, groups: ['sshd'] },
  agent: { name: 'web-1' },
  history: [{ action: 'comment_added' }],
  ...overrides,
});

const queued = (env: ReturnType<typeof memoryClient>) => env.of(AUTOMATION_QUEUE_INDEX);
const completeQueue = (env: ReturnType<typeof memoryClient>, acted: (source: any) => boolean = () => true) =>
  queued(env).forEach((hit) => {
    if (hit._source.state !== 'pending') return;
    env.put(AUTOMATION_QUEUE_INDEX, hit._id, { ...hit._source, state: 'completed', ...(acted(hit._source) ? { acted: true } : {}) });
  });

describe('re-admission primitive', () => {
  const hit = { _id: 'rule-1', _source: ruleSource() };

  test('the event id is deterministic per (identity, record) and never an alert id', () => {
    const first = automationReadmissionEventId('backfill|rule-1|3', 'alert-1');
    expect(first).toBe(automationReadmissionEventId('backfill|rule-1|3', 'alert-1'));
    expect(first).toMatch(/^readmit:[0-9a-f]{48}$/);
    expect(first).not.toBe(automationReadmissionEventId('backfill|rule-1|4', 'alert-1'));
    expect(first).not.toBe(automationReadmissionEventId('backfill|rule-1|3', 'alert-2'));
  });

  test('a snapshot is unique to its scope and only a backfill drops the forward-only bound', () => {
    const backfill = buildReadmissionSnapshot([hit], { kind: 'backfill', run: 'run-1' }, { ignoreEffectiveFrom: true });
    const other = buildReadmissionSnapshot([hit], { kind: 'backfill', run: 'run-2' }, { ignoreEffectiveFrom: true });
    const sweep = buildReadmissionSnapshot([hit], { kind: 'enrichment_verdict' });
    expect(new Set([backfill.id, other.id, sweep.id]).size).toBe(3);
    expect((backfill.rules[0] as any).effective_from).toBeNull();
    expect((sweep.rules[0] as any).effective_from).toBe(hit._source.effective_from);
    expect(backfill.revisions).toEqual([{ id: 'rule-1', revision: 3 }]);
    expect(buildReadmissionSnapshot([hit], { kind: 'enrichment_verdict' }).id).toBe(sweep.id);
  });

  test('the payload leaves the unbounded lists behind and keeps only the verdict of the stored enrichment', () => {
    const payload: any = automationReadmissionPayload({
      alertUid: 'alert-1',
      source: alert(5, { automation_action_markers: ['x'], ai_analysis: { text: 'y' }, enrichment: { worst_verdict: 'malicious', updated_at: at(1), items: [{ value: '1.2.3.4' }] } }),
    });
    expect(payload.alert_uid).toBe('alert-1');
    expect(payload.history).toBeUndefined();
    expect(payload.automation_action_markers).toBeUndefined();
    expect(payload.ai_analysis).toBeUndefined();
    expect(payload.enrichment).toEqual({ worst_verdict: 'malicious', updated_at: at(1) });
  });

  test('queues matching records as pending events once; a repeat under the same identity queues nothing', async () => {
    const env = memoryClient();
    const snapshot = buildReadmissionSnapshot([hit], { kind: 'backfill', run: 'run-1' }, { ignoreEffectiveFrom: true });
    const input = {
      snapshot,
      scope: { kind: 'backfill' as const, run: 'run-1' },
      records: [
        { alertUid: 'alert-1', source: alert(5) },
        { alertUid: 'alert-2', source: alert(4, { rule: { id: '1', level: 3, groups: ['web'] } }) },
      ],
      identity: () => ruleBackfillIdentity('rule-1', 3),
      admissionCutoff: NOW.toISOString(),
    };
    expect(await readmitAutomationRecords(env.client, input)).toEqual({ blocked: false, candidates: 1, enqueued: 1, duplicates: 0 });
    const events = queued(env);
    expect(events).toHaveLength(1);
    expect(events[0]._id).toBe(automationReadmissionEventId('backfill|rule-1|3', 'alert-1'));
    expect(events[0]._source).toEqual(expect.objectContaining({
      state: 'pending', alert_uid: 'alert-1', ruleset_snapshot: snapshot.id, admission_cutoff: NOW.toISOString(),
      readmission: { kind: 'backfill', run: 'run-1' }, rule_revisions: [{ id: 'rule-1', revision: 3 }],
    }));
    expect(env.docs.get(`${AUTOMATION_EXECUTIONS_INDEX}/automation-ruleset:${snapshot.id}`)._source.rules_snapshot).toEqual(snapshot.rules);

    expect(await readmitAutomationRecords(env.client, input)).toEqual({ blocked: false, candidates: 1, enqueued: 0, duplicates: 1 });
    expect(queued(env)).toHaveLength(1);
  });

  test('writes nothing while the queue is paused or has no room', async () => {
    const env = memoryClient();
    const snapshot = buildReadmissionSnapshot([hit], { kind: 'enrichment_verdict' });
    const input = {
      snapshot, scope: { kind: 'enrichment_verdict' as const }, records: [{ alertUid: 'alert-1', source: alert(5) }],
      identity: () => 'verdict|x', admissionCutoff: NOW.toISOString(),
    };
    env.put(AUTOMATION_EXECUTIONS_INDEX, AUTOMATION_SETTINGS_DOC_ID, { paused: true, max_backlog: 100, max_deferred: 100 });
    expect((await readmitAutomationRecords(env.client, input)).blocked).toBe(true);
    env.put(AUTOMATION_EXECUTIONS_INDEX, AUTOMATION_SETTINGS_DOC_ID, { paused: false, max_backlog: 1, max_deferred: 100 });
    env.put(AUTOMATION_QUEUE_INDEX, 'live-1', { state: 'pending', alert_uid: 'live-1' });
    expect((await readmitAutomationRecords(env.client, input)).blocked).toBe(true);
    expect(queued(env).map((event) => event._id)).toEqual(['live-1']);
    expect(env.client.bulk).not.toHaveBeenCalled();
  });

  test('a rule that keeps effective_from is not a candidate for a record ingested before it', async () => {
    const env = memoryClient();
    const snapshot = buildReadmissionSnapshot([hit], { kind: 'enrichment_verdict' });
    const result = await readmitAutomationRecords(env.client, {
      snapshot, scope: { kind: 'enrichment_verdict' }, records: [{ alertUid: 'old', source: alert(90) }, { alertUid: 'new', source: alert(5) }],
      identity: () => 'verdict|x', admissionCutoff: NOW.toISOString(),
    });
    expect(result).toEqual({ blocked: false, candidates: 1, enqueued: 1, duplicates: 0 });
    expect(queued(env)[0]._source.alert_uid).toBe('new');
  });
});

describe('rule backfill', () => {
  const ruleHit = (overrides: any = {}) => ({ _id: 'rule-1', _source: ruleSource(overrides) });
  const seed = (env: ReturnType<typeof memoryClient>, count: number) => {
    env.put(RULES_INDEX, 'rule-1', ruleSource());
    for (let i = 0; i < count; i += 1) env.put(ALERT_STATUS_INDEX, `alert-${String(i).padStart(3, '0')}`, alert(1000 - i));
    env.put(ALERT_STATUS_INDEX, 'other', alert(10, { rule: { id: '1', level: 3, groups: ['web'] } }));
  };
  const runDoc = (env: ReturnType<typeof memoryClient>) => env.docs.get(`${META_INDEX}/${ruleBackfillDocId('rule-1')}`)._source;
  const tick = (env: ReturnType<typeof memoryClient>) => tickRuleBackfills(env.client, logger, NOW);

  test('a request is bounded, audited, and refused while a run is active', async () => {
    const env = memoryClient();
    await expect(requestRuleBackfill(env.client, { ruleHit: ruleHit(), hours: 0, user: 'admin', now: NOW })).rejects.toMatchObject({ statusCode: 400 });
    await expect(requestRuleBackfill(env.client, { ruleHit: ruleHit(), hours: 169, user: 'admin', now: NOW })).rejects.toMatchObject({ statusCode: 400 });
    await expect(requestRuleBackfill(env.client, { ruleHit: ruleHit(), hours: 24, maxRecords: 5001, user: 'admin', now: NOW })).rejects.toMatchObject({ statusCode: 400 });
    expect(env.docs.size).toBe(0);

    const run = await requestRuleBackfill(env.client, { ruleHit: ruleHit(), hours: 6, user: 'admin', now: NOW });
    expect(run).toEqual(expect.objectContaining({
      ruleId: 'rule-1', ruleRevision: 3, state: 'queued', hours: 6, windowFrom: at(360), windowTo: NOW.toISOString(),
      maxRecords: 2000, truncated: false, requestedBy: 'admin', startedAt: null, finishedAt: null,
    }));
    expect(await readRuleBackfill(env.client, 'rule-1')).toEqual(run);
    const audit = env.of(ACTIVITY_WRITE_ALIAS);
    expect(audit).toHaveLength(1);
    expect(audit[0]._source).toEqual(expect.objectContaining({ action: 'rule_backfill_requested', user: 'admin' }));

    await expect(requestRuleBackfill(env.client, { ruleHit: ruleHit(), hours: 6, user: 'bob', now: NOW })).rejects.toMatchObject({ statusCode: 409 });
  });

  test('admits the window oldest first up to the cap, reports truncation, and finishes with per-record counts', async () => {
    const env = memoryClient();
    seed(env, 5);
    await requestRuleBackfill(env.client, { ruleHit: ruleHit(), hours: 24, maxRecords: 3, user: 'admin', now: NOW });

    await tick(env);
    expect(runDoc(env)).toEqual(expect.objectContaining({ status: 'running', matched: 3, scanned: 3, admission_complete: false }));
    expect(queued(env).map((event) => event._source.alert_uid).sort()).toEqual(['alert-000', 'alert-001', 'alert-002']);
    // The rule's effective_from is 30 minutes ago and every record is older: a run evaluates them anyway.
    expect(queued(env).every((event) => event._source.readmission.kind === 'backfill')).toBe(true);

    await tick(env);
    expect(runDoc(env)).toEqual(expect.objectContaining({ status: 'running', admission_complete: true, truncated: true }));
    await tick(env);
    expect(runDoc(env).status).toBe('running'); // three events still pending

    completeQueue(env, (source) => source.alert_uid !== 'alert-002');
    await tick(env);
    const run = await readRuleBackfill(env.client, 'rule-1');
    expect(run).toEqual(expect.objectContaining({ state: 'done', truncated: true, finishedAt: NOW.toISOString() }));
    expect(run!.counts).toEqual({ scanned: 3, matched: 3, alreadyQueued: 0, processed: 3, acted: 2, skipped: 1, failed: 0 });
    const finished = env.of(ACTIVITY_WRITE_ALIAS).filter((entry) => entry._source.action === 'rule_backfill_finished');
    expect(finished).toHaveLength(1);
    expect(finished[0]._source.user).toBe('system:automation');
    // A finished run is not advanced again.
    expect(await tick(env)).toBe(0);
  });

  test('a second run of the same revision queues nothing the first one queued', async () => {
    const env = memoryClient();
    seed(env, 4);
    await requestRuleBackfill(env.client, { ruleHit: ruleHit(), hours: 24, user: 'admin', now: NOW });
    await tick(env);
    await tick(env);
    completeQueue(env);
    await tick(env);
    expect((await readRuleBackfill(env.client, 'rule-1'))!.state).toBe('done');
    expect(queued(env)).toHaveLength(4);

    await requestRuleBackfill(env.client, { ruleHit: ruleHit(), hours: 24, user: 'admin', now: new Date(NOW.getTime() + 1000) });
    await tick(env);
    await tick(env);
    await tick(env);
    expect(queued(env)).toHaveLength(4);
    const second = await readRuleBackfill(env.client, 'rule-1');
    expect(second).toEqual(expect.objectContaining({ state: 'done' }));
    expect(second!.counts).toEqual(expect.objectContaining({ matched: 0, alreadyQueued: 4, processed: 0, acted: 0 }));
  });

  test('admits one slice at a time and waits while the run still has that many events outstanding', async () => {
    const env = memoryClient();
    seed(env, AUTOMATION_READMISSION_SLICE + 5);
    await requestRuleBackfill(env.client, { ruleHit: ruleHit(), hours: 24, user: 'admin', now: NOW });
    await tick(env);
    expect(queued(env)).toHaveLength(AUTOMATION_READMISSION_SLICE);
    await tick(env);
    expect(queued(env)).toHaveLength(AUTOMATION_READMISSION_SLICE);
    completeQueue(env);
    await tick(env);
    expect(queued(env)).toHaveLength(AUTOMATION_READMISSION_SLICE + 5);
  });

  test('keeps its place while the queue is paused and stops admitting when the rule changes', async () => {
    const env = memoryClient();
    seed(env, 3);
    env.put(AUTOMATION_EXECUTIONS_INDEX, AUTOMATION_SETTINGS_DOC_ID, { paused: true });
    await requestRuleBackfill(env.client, { ruleHit: ruleHit(), hours: 24, user: 'admin', now: NOW });
    await tick(env);
    expect(runDoc(env)).toEqual(expect.objectContaining({ status: 'running', matched: 0, cursor: null }));
    expect(runDoc(env).waiting).toMatch(/paused/);
    expect(queued(env)).toHaveLength(0);

    env.put(RULES_INDEX, 'rule-1', ruleSource({ revision: 4 }));
    await tick(env);
    await tick(env);
    const run = await readRuleBackfill(env.client, 'rule-1');
    expect(run!.state).toBe('failed');
    expect(run!.error).toMatch(/edited, disabled or deleted/);
    expect(queued(env)).toHaveLength(0);
  });

  test('a storage error leaves the run where it was', async () => {
    const env = memoryClient();
    seed(env, 2);
    await requestRuleBackfill(env.client, { ruleHit: ruleHit(), hours: 24, user: 'admin', now: NOW });
    const stored = runDoc(env);
    env.client.search.mockRejectedValueOnce(new Error('search unavailable'));
    const next = await advanceRuleBackfill(env.client, stored, logger, NOW);
    expect(next).toEqual(expect.objectContaining({ status: 'running', matched: 0, cursor: null, admission_complete: false }));
    expect(next.waiting).toMatch(/Retrying/);
  });
});

describe('verdict sweep', () => {
  const verdictRule = (overrides: any = {}) => ruleSource({ match: { enrichmentVerdicts: ['malicious'] }, ...overrides });
  const enriched = (minutesAgo: number, verdict: string | null, stampedMinutesAgo = 1, overrides: any = {}) =>
    alert(minutesAgo, { enrichment: { worst_verdict: verdict, updated_at: at(stampedMinutesAgo), items: [] }, ...overrides });

  beforeEach(() => resetVerdictSweepMemory());

  test('does nothing without an enabled per-alert rule that carries the condition', async () => {
    const env = memoryClient();
    env.put(RULES_INDEX, 'plain', ruleSource());
    env.put(RULES_INDEX, 'burst', verdictRule({ trigger: { type: 'burst', threshold: 3, windowMinutes: 10, entityExpression: { version: 1, groups: [] } } }));
    env.put(RULES_INDEX, 'off', verdictRule({ enabled: false }));
    env.put(ALERT_STATUS_INDEX, 'alert-1', enriched(5, 'malicious'));
    expect(await tickVerdictSweep(env.client, logger, NOW)).toEqual({ rules: 0, scanned: 0, enqueued: 0, duplicates: 0, blocked: false });
    expect(queued(env)).toHaveLength(0);
  });

  test('re-admits a record once its verdict is stored, for the verdict rules only, and never twice', async () => {
    const env = memoryClient();
    env.put(RULES_INDEX, 'verdict-rule', verdictRule());
    env.put(RULES_INDEX, 'plain', ruleSource());
    env.put(ALERT_STATUS_INDEX, 'hit', enriched(5, 'malicious'));
    env.put(ALERT_STATUS_INDEX, 'clean', enriched(5, 'clean'));
    env.put(ALERT_STATUS_INDEX, 'pending', alert(5));
    // Enriched now, but ingested before the rule took effect: forward-only still holds.
    env.put(ALERT_STATUS_INDEX, 'too-old', enriched(90, 'malicious'));

    const first = await tickVerdictSweep(env.client, logger, NOW);
    expect(first).toEqual(expect.objectContaining({ rules: 1, enqueued: 1, blocked: false }));
    const events = queued(env);
    expect(events).toHaveLength(1);
    expect(events[0]._source).toEqual(expect.objectContaining({
      alert_uid: 'hit', state: 'pending', readmission: { kind: 'enrichment_verdict' }, rule_revisions: [{ id: 'verdict-rule', revision: 3 }],
    }));
    expect(events[0]._source.payload.enrichment.worst_verdict).toBe('malicious');
    expect(env.docs.get(`${META_INDEX}/${AUTOMATION_READMISSION_STATE_DOC_ID}`)._source.verdict_cursor).toBe(NOW.toISOString());

    // The overlap re-reads the record on later sweeps, from this process and from another replica.
    const later = new Date(NOW.getTime() + 5000);
    expect((await tickVerdictSweep(env.client, logger, later)).enqueued).toBe(0);
    resetVerdictSweepMemory();
    expect(await tickVerdictSweep(env.client, logger, later)).toEqual(expect.objectContaining({ enqueued: 0, duplicates: 1 }));
    expect(queued(env)).toHaveLength(1);
  });

  test('a changed verdict or an edited rule is a new event; the same verdict is not', async () => {
    const env = memoryClient();
    env.put(RULES_INDEX, 'verdict-rule', verdictRule({ match: { enrichmentVerdicts: ['malicious', 'suspicious'] } }));
    env.put(ALERT_STATUS_INDEX, 'hit', enriched(5, 'suspicious'));
    await tickVerdictSweep(env.client, logger, NOW);
    env.put(ALERT_STATUS_INDEX, 'hit', enriched(5, 'malicious', 0));
    await tickVerdictSweep(env.client, logger, NOW);
    expect(queued(env)).toHaveLength(2);
    env.put(RULES_INDEX, 'verdict-rule', verdictRule({ revision: 4, match: { enrichmentVerdicts: ['malicious', 'suspicious'] } }));
    await tickVerdictSweep(env.client, logger, NOW);
    expect(queued(env)).toHaveLength(3);
    expect(new Set(queued(env).map((event) => event._id)).size).toBe(3);
  });

  test('leaves the cursor alone while the queue has no room, so nothing is lost', async () => {
    const env = memoryClient();
    env.put(RULES_INDEX, 'verdict-rule', verdictRule());
    env.put(ALERT_STATUS_INDEX, 'hit', enriched(5, 'malicious'));
    env.put(AUTOMATION_EXECUTIONS_INDEX, AUTOMATION_SETTINGS_DOC_ID, { paused: true });
    expect((await tickVerdictSweep(env.client, logger, NOW)).blocked).toBe(true);
    expect(env.docs.has(`${META_INDEX}/${AUTOMATION_READMISSION_STATE_DOC_ID}`)).toBe(false);
    env.put(AUTOMATION_EXECUTIONS_INDEX, AUTOMATION_SETTINGS_DOC_ID, { paused: false });
    expect((await tickVerdictSweep(env.client, logger, new Date(NOW.getTime() + 5000))).enqueued).toBe(1);
  });
});

describe('re-admission driver tick', () => {
  beforeEach(() => resetVerdictSweepMemory());

  test('only the lease holder sweeps and advances runs', async () => {
    const env = memoryClient();
    env.put(RULES_INDEX, 'verdict-rule', ruleSource({ match: { enrichmentVerdicts: ['malicious'] } }));
    env.put(ALERT_STATUS_INDEX, 'hit', alert(5, { enrichment: { worst_verdict: 'malicious', updated_at: at(1) } }));
    env.put(META_INDEX, leaseDocId(AUTOMATION_READMISSION_LEASE_ID), {
      document_type: 'lease', lease_id: AUTOMATION_READMISSION_LEASE_ID, holder_id: 'other',
      expires_at: new Date(NOW.getTime() + 60000).toISOString(),
    });
    expect(await tickAutomationReadmission(env.client, { holder: 'me', ttlMs: 60000, logger, now: NOW })).toEqual({ acquired: false });
    expect(queued(env)).toHaveLength(0);

    const later = new Date(NOW.getTime() + 120000);
    expect(await tickAutomationReadmission(env.client, { holder: 'me', ttlMs: 60000, logger, now: later })).toEqual({ acquired: true });
    expect(queued(env)).toHaveLength(1);
  });

  test('a failing sweep does not stop the backfill pass', async () => {
    const env = memoryClient();
    env.put(RULES_INDEX, 'rule-1', ruleSource());
    env.put(ALERT_STATUS_INDEX, 'alert-1', alert(40));
    await requestRuleBackfill(env.client, { ruleHit: { _id: 'rule-1', _source: ruleSource() }, hours: 24, user: 'admin', now: NOW });
    env.client.search.mockRejectedValueOnce(new Error('rules index unavailable'));
    await tickAutomationReadmission(env.client, { holder: 'me', ttlMs: 60000, logger, now: NOW });
    expect(logger.warn).toHaveBeenCalledWith(expect.stringContaining('verdict sweep'));
    expect(queued(env)).toHaveLength(1);
  });
});
