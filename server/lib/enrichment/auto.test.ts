import {
  ALERTS_READ_ALIAS,
  ENRICHMENT_AUTO_ACTOR,
  ENRICHMENT_AUTO_LEASE_ID,
  ENRICHMENT_AUTO_MAX_ATTEMPTS,
  ENRICHMENT_AUTO_STATUS_DOC_ID,
} from '../../../common/constants';
import type { EnrichmentAutoSettings } from '../../../common/types';
import { leaseDocId } from '../lease';
import {
  autoEnrichmentQuery,
  autoIndicatorsOf,
  getEnrichmentAutoRuntime,
  readEnrichmentAutoStatus,
  setEnrichmentAutoRuntime,
  tickEnrichmentAuto,
} from './auto';
import { defaultEnrichmentAutoSettings, normaliseEnrichmentAuto, normaliseEnrichmentSettings } from './settings';

const logger: any = { debug: jest.fn(), info: jest.fn(), warn: jest.fn(), error: jest.fn() };
const notFound = () => Object.assign(new Error('not found'), { meta: { statusCode: 404 } });
const conflict = () => Object.assign(new Error('conflict'), { meta: { statusCode: 409 } });

const NOW = new Date('2026-09-01T12:00:00.000Z');
const at = (minutesAgo: number) => new Date(NOW.getTime() - minutesAgo * 60000).toISOString();
const SETTINGS: EnrichmentAutoSettings = { enabled: true, minSeverity: 'high', indicatorTypes: ['ip', 'hash'], maxLookupsPerTick: 20, maxAgeMinutes: 60 };

function valueAt(source: any, path: string): any {
  return path.split('.').reduce((current: any, key: string) => {
    if (Array.isArray(current)) return current.map((item) => item?.[key]).filter((item) => item !== undefined);
    return current == null ? undefined : current[key];
  }, source);
}

/** The query clauses the job sends, evaluated in memory. */
function matches(source: any, id: string, clause: any): boolean {
  if (clause.bool) {
    const all: any[] = [...(clause.bool.filter || []), ...(clause.bool.must || [])];
    if (!all.every((item) => matches(source, id, item))) return false;
    if ((clause.bool.must_not || []).some((item: any) => matches(source, id, item))) return false;
    const should: any[] = clause.bool.should || [];
    return !should.length || should.some((item) => matches(source, id, item));
  }
  if (clause.ids) return clause.ids.values.includes(id);
  if (clause.exists) {
    const value = valueAt(source, clause.exists.field);
    return Array.isArray(value) ? value.length > 0 : value !== undefined && value !== null;
  }
  if (clause.terms) {
    const [field, wanted] = Object.entries(clause.terms)[0] as [string, any[]];
    return wanted.map(String).includes(String(valueAt(source, field)));
  }
  if (clause.range) {
    const [field, bounds] = Object.entries(clause.range)[0] as [string, any];
    const raw = valueAt(source, field);
    if (raw === undefined || raw === null) return false;
    const number = (value: any) => (typeof value === 'number' ? value : Date.parse(String(value)));
    const actual = number(raw);
    if (bounds.gte !== undefined && !(actual >= number(bounds.gte))) return false;
    if (bounds.gt !== undefined && !(actual > number(bounds.gt))) return false;
    if (bounds.lte !== undefined && !(actual <= number(bounds.lte))) return false;
    return true;
  }
  return true;
}

function memoryClient(alerts: Record<string, any>) {
  let seq = 1;
  const meta = new Map<string, any>();
  const client: any = {
    get: jest.fn(async ({ id }: any) => {
      const doc = meta.get(id);
      if (!doc) throw notFound();
      return { body: { ...doc, _source: JSON.parse(JSON.stringify(doc._source)) } };
    }),
    create: jest.fn(async ({ id, body }: any) => {
      if (meta.has(id)) throw conflict();
      meta.set(id, { _seq_no: seq++, _primary_term: 1, _source: body });
      return { body: { result: 'created' } };
    }),
    update: jest.fn(async ({ id, body, if_seq_no }: any) => {
      const current = meta.get(id);
      if (!current || current._seq_no !== if_seq_no) throw conflict();
      meta.set(id, { _seq_no: seq++, _primary_term: 1, _source: { ...current._source, ...body.doc } });
      return { body: { result: 'updated' } };
    }),
    index: jest.fn(async ({ id, body }: any) => {
      meta.set(id, { _seq_no: seq++, _primary_term: 1, _source: JSON.parse(JSON.stringify(body)) });
      return { body: { result: 'updated' } };
    }),
    search: jest.fn(async ({ index, body }: any) => {
      expect(index).toBe(ALERTS_READ_ALIAS);
      let hits = Object.entries(alerts)
        .filter(([id, source]) => matches(source, id, body.query))
        .map(([id, source]) => ({ _id: id, _source: source, sort: [Date.parse(source.ingested_at), id] as [number, string] }))
        .sort((left, right) => (left.sort[0] - right.sort[0]) || (left.sort[1] < right.sort[1] ? -1 : 1));
      if (body.search_after) {
        hits = hits.filter((hit) => hit.sort[0] > body.search_after[0] || (hit.sort[0] === body.search_after[0] && hit.sort[1] > body.search_after[1]));
      }
      return { body: { hits: { total: { value: hits.length }, hits: hits.slice(0, body.size) } } };
    }),
  };
  return { client, meta, state: () => meta.get(ENRICHMENT_AUTO_STATUS_DOC_ID)?._source };
}

const record = (minutesAgo: number, overrides: any = {}) => ({
  '@timestamp': at(minutesAgo),
  ingested_at: at(minutesAgo),
  rule: { id: '5710', level: 10 },
  data: { srcip: '8.8.8.8' },
  ...overrides,
});

const item = (overrides: any = {}) => ({ sourceId: 'abuse', sourceName: 'AbuseIPDB', kind: 'abuseipdb', status: 'ok', cached: false, result: { source: 'abuse', verdict: 'malicious' }, ...overrides });

/** A stored-lookup stand-in: answers per indicator value and stamps the in-memory record like the real one. */
function lookupWith(alerts: Record<string, any>, answers: Record<string, any[] | Error>) {
  return jest.fn(async (_client: any, input: any) => {
    const answer = answers[input.value] ?? [item()];
    if (answer instanceof Error) throw answer;
    const ok = answer.filter((entry) => entry.status === 'ok');
    if (ok.length) {
      alerts[input.alertId] = { ...alerts[input.alertId], enrichment: { updated_at: NOW.toISOString(), worst_verdict: ok[0].result.verdict, items: [] } };
    }
    return { type: input.type, value: input.value, results: answer, alertId: input.alertId, enrichment: alerts[input.alertId].enrichment || null };
  }) as any;
}

const tick = (client: any, lookup: any, overrides: any = {}) =>
  tickEnrichmentAuto(client, { holder: 'me', ttlMs: 120000, logger, now: NOW, settings: SETTINGS, lookup, ...overrides });

describe('automatic enrichment settings', () => {
  test('defaults are off; a stored document without the block stays without it', () => {
    expect(defaultEnrichmentAutoSettings()).toEqual({ enabled: false, minSeverity: 'high', indicatorTypes: ['ip', 'domain', 'url', 'hash'], maxLookupsPerTick: 20, maxAgeMinutes: 60 });
    expect(normaliseEnrichmentAuto(undefined)).toEqual(defaultEnrichmentAutoSettings());
    expect(normaliseEnrichmentSettings({ sources: [] })).toEqual({ sources: [] });
    expect(normaliseEnrichmentSettings({ sources: [], auto: { enabled: true } as any }).auto).toEqual({ ...defaultEnrichmentAutoSettings(), enabled: true });
  });

  test('clamps the numbers and refuses unknown bands, unknown types and an enabled job without a type', () => {
    expect(normaliseEnrichmentAuto({ enabled: true, minSeverity: 'critical', indicatorTypes: ['hash', 'ip'], maxLookupsPerTick: 99999, maxAgeMinutes: 1 })).toEqual({
      enabled: true, minSeverity: 'critical', indicatorTypes: ['ip', 'hash'], maxLookupsPerTick: 200, maxAgeMinutes: 5,
    });
    expect(() => normaliseEnrichmentAuto({ minSeverity: 'urgent' })).toThrow(/minimum severity/);
    expect(() => normaliseEnrichmentAuto({ indicatorTypes: ['email'] })).toThrow(/unsupported indicator type/);
    expect(() => normaliseEnrichmentAuto({ enabled: true, indicatorTypes: [] })).toThrow(/at least one indicator type/);
    expect(normaliseEnrichmentAuto({ enabled: false, indicatorTypes: [] }).indicatorTypes).toEqual([]);
  });
});

describe('automatic enrichment selection', () => {
  test('the query applies the age window, the settle delay, the severity floor for both families and the no-verdict rule', () => {
    const query = autoEnrichmentQuery(SETTINGS, NOW);
    expect(query.bool.filter[0]).toEqual({ range: { '@timestamp': { gte: at(60) } } });
    expect(query.bool.filter[1]).toEqual({ range: { ingested_at: { lte: new Date(NOW.getTime() - 30000).toISOString() } } });
    expect(JSON.stringify(query.bool.filter[2])).toContain('"rule.level":{"gte":7}');
    expect(JSON.stringify(query.bool.filter[2])).toContain('severity_label');
    expect(query.bool.must_not).toEqual([{ exists: { field: 'enrichment.worst_verdict' } }, { exists: { field: 'threat.matches.verdict' } }]);
    // `informational` is the "every record" floor: no severity clause at all.
    expect(autoEnrichmentQuery({ ...SETTINGS, minSeverity: 'informational' }, NOW).bool.filter).toHaveLength(2);
  });

  test('only the chosen types, never a private address, bounded per record', () => {
    const source = { data: { srcip: '10.0.0.5', dstip: '8.8.8.8', hostname: 'evil.example.org' }, syscheck: { sha256_after: 'a'.repeat(64) }, agent: { ip: '192.168.1.4' } };
    expect(autoIndicatorsOf(source, SETTINGS)).toEqual([{ type: 'ip', value: '8.8.8.8' }, { type: 'hash', value: 'a'.repeat(64) }]);
    expect(autoIndicatorsOf(source, { ...SETTINGS, indicatorTypes: ['domain'] })).toEqual([{ type: 'domain', value: 'evil.example.org' }]);
    expect(autoIndicatorsOf(source, { ...SETTINGS, maxLookupsPerTick: 1 })).toHaveLength(1);
    expect(autoIndicatorsOf({ data: { srcip: '127.0.0.1' } }, SETTINGS)).toEqual([]);
  });
});

describe('automatic enrichment tick', () => {
  test('a replica that does not hold the lease does nothing', async () => {
    const alerts = { a: record(5) };
    const { client, meta } = memoryClient(alerts);
    meta.set(leaseDocId(ENRICHMENT_AUTO_LEASE_ID), {
      _seq_no: 0, _primary_term: 1,
      _source: { document_type: 'lease', lease_id: ENRICHMENT_AUTO_LEASE_ID, holder_id: 'other', expires_at: new Date(NOW.getTime() + 60000).toISOString() },
    });
    const lookup = lookupWith(alerts, {});
    expect((await tick(client, lookup)).acquired).toBe(false);
    expect(lookup).not.toHaveBeenCalled();
    expect(client.search).not.toHaveBeenCalled();
  });

  test('stays idle while it is switched off in the settings document', async () => {
    const alerts = { a: record(5) };
    const { client } = memoryClient(alerts);
    const lookup = lookupWith(alerts, {});
    const result = await tick(client, lookup, { settings: { ...SETTINGS, enabled: false } });
    expect(result).toEqual(expect.objectContaining({ acquired: true, enabled: false, records: 0 }));
    expect(lookup).not.toHaveBeenCalled();
    expect(client.search).not.toHaveBeenCalled();
  });

  test('looks up new records at or above the floor as system:enrichment and reports what it did', async () => {
    const alerts: Record<string, any> = {
      high: record(10),
      label: record(9, { rule: { id: 'x', level: null }, severity_label: 'critical', data: { srcip: '1.1.1.1' } }),
      low: record(8, { rule: { id: '1', level: 3 } }),
      old: record(120),
      fresh: record(0),
      verdict: record(7, { enrichment: { worst_verdict: 'clean', updated_at: at(6) } }),
      native: record(7, { threat: { matches: [{ verdict: 'malicious' }] } }),
      private: record(6, { data: { srcip: '10.1.1.1' } }),
    };
    const { client, state } = memoryClient(alerts);
    const lookup = lookupWith(alerts, { '1.1.1.1': [item({ cached: true, result: { source: 'abuse', verdict: 'clean' } })] });
    const result = await tick(client, lookup);
    expect(result).toEqual({ acquired: true, enabled: true, records: 3, lookedUp: 1, cacheHits: 1, stamped: 2, failures: 0, capped: false });
    expect(lookup.mock.calls.map((call: any[]) => call[1])).toEqual([
      { alertId: 'high', type: 'ip', value: '8.8.8.8', user: ENRICHMENT_AUTO_ACTOR },
      { alertId: 'label', type: 'ip', value: '1.1.1.1', user: ENRICHMENT_AUTO_ACTOR },
    ]);
    expect(lookup.mock.calls[0][2]).toEqual(expect.objectContaining({ background: true }));
    expect(await readEnrichmentAutoStatus(client)).toEqual({
      last_tick_at: NOW.toISOString(), records: 3, looked_up: 1, cache_hits: 1, stamped: 2, errors: [], backlog: 0, capped: false,
    });
    expect(state().retries).toEqual([]);
  });

  test('attempt marking: a record the cursor passed is not attempted again, answer or not', async () => {
    const alerts: Record<string, any> = { a: record(10), b: record(9, { data: { srcip: '9.9.9.9' } }) };
    const { client } = memoryClient(alerts);
    // No enabled source supports the type: the lookup answers with no result and stores nothing.
    const lookup = lookupWith(alerts, { '8.8.8.8': [], '9.9.9.9': [] });
    expect((await tick(client, lookup)).records).toBe(2);
    expect(lookup).toHaveBeenCalledTimes(2);
    expect(alerts.a.enrichment).toBeUndefined();
    const again = await tick(client, lookup);
    expect(again).toEqual(expect.objectContaining({ records: 0, lookedUp: 0 }));
    expect(lookup).toHaveBeenCalledTimes(2);
  });

  test('stops at the lookup budget and continues from the same record on the next tick', async () => {
    const alerts: Record<string, any> = {
      a: record(12, { data: { srcip: '8.8.8.1' } }),
      b: record(11, { data: { srcip: '8.8.8.2' } }),
      c: record(10, { data: { srcip: '8.8.8.3' } }),
    };
    const { client } = memoryClient(alerts);
    const lookup = lookupWith(alerts, {});
    const settings = { ...SETTINGS, maxLookupsPerTick: 2 };
    const first = await tick(client, lookup, { settings });
    expect(first).toEqual(expect.objectContaining({ records: 2, lookedUp: 2, capped: true }));
    expect((await readEnrichmentAutoStatus(client))!.backlog).toBe(1);
    const second = await tick(client, lookup, { settings });
    expect(second).toEqual(expect.objectContaining({ records: 1, lookedUp: 1, capped: false }));
    expect(lookup.mock.calls.map((call: any[]) => call[1].alertId)).toEqual(['a', 'b', 'c']);
  });

  test('a source failure does not poison the record: it is retried, a bounded number of times', async () => {
    const alerts: Record<string, any> = { a: record(10), b: record(9, { data: { srcip: '9.9.9.9' } }) };
    const { client, state } = memoryClient(alerts);
    const failing = lookupWith(alerts, { '8.8.8.8': [item({ status: 'error', result: undefined, error: 'HTTP 503 from api.example' })] });
    const first = await tick(client, failing);
    expect(first).toEqual(expect.objectContaining({ records: 2, stamped: 1, failures: 1 }));
    expect(alerts.a.enrichment).toBeUndefined();
    expect(state().retries).toEqual([{ alert_uid: 'a', attempts: 1 }]);
    // The stored message names the source, never the provider's raw text.
    expect((await readEnrichmentAutoStatus(client))!.errors).toEqual([{ at: NOW.toISOString(), message: 'ip lookup: source "abuse" failed' }]);

    for (let attempt = 2; attempt <= ENRICHMENT_AUTO_MAX_ATTEMPTS; attempt += 1) await tick(client, failing);
    expect(failing.mock.calls.filter((call: any[]) => call[1].alertId === 'a')).toHaveLength(ENRICHMENT_AUTO_MAX_ATTEMPTS);
    expect(state().retries).toEqual([]);
    await tick(client, failing);
    expect(failing.mock.calls.filter((call: any[]) => call[1].alertId === 'a')).toHaveLength(ENRICHMENT_AUTO_MAX_ATTEMPTS);
  });

  test('a retried record that now gets an answer is finished', async () => {
    const alerts: Record<string, any> = { a: record(10) };
    const { client, state } = memoryClient(alerts);
    await tick(client, lookupWith(alerts, { '8.8.8.8': [item({ status: 'error', result: undefined })] }));
    expect(state().retries).toHaveLength(1);
    const result = await tick(client, lookupWith(alerts, {}));
    expect(result).toEqual(expect.objectContaining({ records: 1, stamped: 1 }));
    expect(state().retries).toEqual([]);
    expect(alerts.a.enrichment.worst_verdict).toBe('malicious');
  });

  test('a thrown lookup is reported in sanitised form and the other records still run', async () => {
    const alerts: Record<string, any> = { a: record(10), b: record(9, { data: { srcip: '9.9.9.9' } }), gone: record(8, { data: { srcip: '7.7.7.7' } }) };
    const { client, state } = memoryClient(alerts);
    const lookup = lookupWith(alerts, {
      '8.8.8.8': Object.assign(new Error('secret index name wazuh-alert-status-v2-000001'), { meta: { statusCode: 503 } }),
      '7.7.7.7': Object.assign(new Error('Alert not found'), { statusCode: 404 }),
    });
    const result = await tick(client, lookup);
    expect(result).toEqual(expect.objectContaining({ records: 3, stamped: 1, failures: 1 }));
    expect(state().errors).toEqual([{ at: NOW.toISOString(), message: 'ip lookup: request failed (HTTP 503)' }]);
    // A record that is gone is not retried.
    expect(state().retries).toEqual([{ alert_uid: 'a', attempts: 1 }]);
  });

  test('changing the settings resets the cursor so they apply to the records still inside the age window', async () => {
    const alerts: Record<string, any> = { a: record(10, { syscheck: { sha256_after: 'b'.repeat(64) }, data: {} }) };
    const { client } = memoryClient(alerts);
    const lookup = lookupWith(alerts, {});
    expect(await tick(client, lookup, { settings: { ...SETTINGS, indicatorTypes: ['ip'] } })).toEqual(expect.objectContaining({ records: 1, lookedUp: 0 }));
    expect(await tick(client, lookup, { settings: { ...SETTINGS, indicatorTypes: ['ip'] } })).toEqual(expect.objectContaining({ records: 0 }));
    expect(await tick(client, lookup, { settings: { ...SETTINGS, indicatorTypes: ['ip', 'hash'] } })).toEqual(expect.objectContaining({ records: 1, lookedUp: 1, stamped: 1 }));
  });
});

describe('automatic enrichment runtime', () => {
  test('reports the yml switch of this replica', () => {
    setEnrichmentAutoRuntime(null);
    expect(getEnrichmentAutoRuntime()).toEqual({ enabled: null, tickSeconds: 30 });
    setEnrichmentAutoRuntime({ enrichment: { auto: { enabled: false, tickSeconds: 45 } } });
    expect(getEnrichmentAutoRuntime()).toEqual({ enabled: false, tickSeconds: 45 });
    setEnrichmentAutoRuntime(null);
  });
});
