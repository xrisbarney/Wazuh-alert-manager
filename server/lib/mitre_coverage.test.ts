import { ALERT_STATUS_INDEX, MITRE_COVERAGE_TECHNIQUES_MAX } from '../../common/constants';
import { ATTACK_TACTICS, normalizeTactic } from '../../common/attack_story';
import { collectMitreCoverage, mitreCoverageRequest, parseMitreCoverage } from './mitre_coverage';

const range = { from: '2026-11-14T00:00:00.000Z', to: '2026-11-21T00:00:00.000Z' };

const sample = (id: unknown, technique: unknown) => ({ hits: { hits: [{ _source: { rule: { mitre: { id, technique } } } }] } });

function bucket(key: string, docCount: number, overrides: Record<string, any> = {}) {
  return {
    key,
    doc_count: docCount,
    by_status: { buckets: [] },
    outcomes: { buckets: { true_positive: { doc_count: 0 }, false_positive: { doc_count: 0 } } },
    last_seen: { value: null },
    top_rules: { buckets: [] },
    tactics: { buckets: [] },
    single: { doc_count: 0, tactics: { buckets: [] } },
    sample: { hits: { hits: [] } },
    ...overrides,
  };
}

describe('tactic normalization (common/attack_story)', () => {
  test('the 14 enterprise tactics in kill-chain order', () => {
    expect(ATTACK_TACTICS).toHaveLength(14);
    expect(ATTACK_TACTICS[0]).toBe('Reconnaissance');
    expect(ATTACK_TACTICS[2]).toBe('Initial Access');
    expect(ATTACK_TACTICS[11]).toBe('Command and Control');
    expect(ATTACK_TACTICS[13]).toBe('Impact');
  });

  test('maps case, slug, spelling and id variants to the canonical name and rejects everything else', () => {
    expect(normalizeTactic('Credential Access')).toBe('Credential Access');
    expect(normalizeTactic('Command And Control')).toBe('Command and Control');
    expect(normalizeTactic('command & control')).toBe('Command and Control');
    expect(normalizeTactic('defense-evasion')).toBe('Defense Evasion');
    expect(normalizeTactic('Defence Evasion')).toBe('Defense Evasion');
    expect(normalizeTactic('  lateral_movement ')).toBe('Lateral Movement');
    expect(normalizeTactic('ta0006')).toBe('Credential Access');
    expect(normalizeTactic('Inhibit Response Function')).toBeNull();
    expect(normalizeTactic('constructor')).toBeNull();
    expect(normalizeTactic('')).toBeNull();
    expect(normalizeTactic(null)).toBeNull();
    expect(normalizeTactic(7)).toBeNull();
  });
});

describe('mitreCoverageRequest', () => {
  test('one bounded aggregation over the metrics cohort on the read alias', () => {
    const request = mitreCoverageRequest(range);
    expect(request.index).toBe(ALERT_STATUS_INDEX);
    expect(request.index).toBe('wazuh-alert-status-v2-read');
    expect(request.ignore_unavailable).toBe(true);
    expect(request.allow_no_indices).toBe(true);
    expect(request.body.size).toBe(0);
    expect(request.body.track_total_hits).toBe(true);
    expect(request.body.query).toEqual({ range: { '@timestamp': { gte: range.from, lte: range.to } } });
    expect(request.body.aggs.with_mitre.filter).toEqual({ exists: { field: 'rule.mitre.id' } });
    expect(request.body.aggs.technique_count.cardinality).toEqual({ field: 'rule.mitre.id' });
    const techniques = request.body.aggs.techniques;
    expect(techniques.terms).toEqual({ field: 'rule.mitre.id', size: MITRE_COVERAGE_TECHNIQUES_MAX });
    expect(techniques.aggs.by_status.terms).toEqual({ field: 'status', size: 5 });
    expect(Object.keys(techniques.aggs.outcomes.filters.filters)).toEqual(['true_positive', 'false_positive']);
    expect(techniques.aggs.last_seen.max).toEqual({ field: '@timestamp' });
    expect(techniques.aggs.top_rules.terms).toEqual({ field: 'rule.id', size: 3 });
    expect(techniques.aggs.top_rules.aggs.description.terms).toEqual({ field: 'rule.description.keyword', size: 1 });
    expect(techniques.aggs.tactics.terms.field).toBe('rule.mitre.tactic');
    expect(techniques.aggs.single.filter.script.script.lang).toBe('painless');
    expect(techniques.aggs.single.aggs.tactics.terms.field).toBe('rule.mitre.tactic');
    expect(techniques.aggs.sample.top_hits).toMatchObject({ size: 1, _source: ['rule.mitre'] });
  });
});

describe('parseMitreCoverage', () => {
  test('shapes a technique: status split, outcomes, last seen, top rules, name from the sample record', () => {
    const result = {
      body: {
        hits: { total: { value: 40, relation: 'eq' } },
        aggregations: {
          with_mitre: { doc_count: 12 },
          technique_count: { value: 1 },
          techniques: {
            sum_other_doc_count: 0,
            buckets: [
              bucket('T1110', 12, {
                by_status: { buckets: [{ key: 'open', doc_count: 5 }, { key: 'closed', doc_count: 6 }, { key: 'in_progress', doc_count: 1 }, { key: 'weird', doc_count: 9 }] },
                outcomes: { buckets: { true_positive: { doc_count: 2 }, false_positive: { doc_count: 3 } } },
                last_seen: { value: Date.parse('2026-11-20T08:30:00.000Z'), value_as_string: '2026-11-20T08:30:00.000Z' },
                top_rules: { buckets: [
                  { key: '5712', doc_count: 9, description: { buckets: [{ key: 'sshd: brute force', doc_count: 9 }] } },
                  { key: 'rule-1', doc_count: 3, description: { buckets: [] } },
                ] },
                single: { doc_count: 12, tactics: { buckets: [{ key: 'Credential Access', doc_count: 12 }] } },
                sample: sample(['T1110'], ['Brute Force']),
              }),
            ],
          },
        },
      },
    };
    expect(parseMitreCoverage(result, range)).toEqual({
      from: range.from,
      to: range.to,
      techniques: [
        {
          id: 'T1110',
          name: 'Brute Force',
          tactics: ['Credential Access'],
          tacticsInferred: false,
          total: 12,
          open: 5,
          in_progress: 1,
          closed: 6,
          truePositive: 2,
          falsePositive: 3,
          lastSeen: '2026-11-20T08:30:00.000Z',
          topRules: [
            { id: '5712', description: 'sshd: brute force', count: 9 },
            { id: 'rule-1', description: null, count: 3 },
          ],
        },
      ],
      totals: { recordsWithMitre: 12, recordsTotal: 40, techniques: 1, tactics: 1 },
      truncated: false,
      limit: MITRE_COVERAGE_TECHNIQUES_MAX,
    });
  });

  test('pairs the name by position, also for a scalar source value and a 5.0 sub-technique', () => {
    const parsed = parseMitreCoverage({
      body: { aggregations: { techniques: { buckets: [
        bucket('T1078', 4, { sample: sample(['T1110', 'T1078'], ['Brute Force', 'Valid Accounts']) }),
        bucket('T1136.001', 3, { sample: sample(['T1136', 'T1136.001'], ['Create Account', 'Local Account']) }),
        bucket('T1059', 2, { sample: sample('T1059', 'Command and Scripting Interpreter') }),
        bucket('T1021', 1, { sample: sample(['T1021', 'T1570'], ['Remote Services']) }),
        bucket('T1003', 1),
      ] } } },
    }, range);
    expect(parsed.techniques.map((t) => [t.id, t.name])).toEqual([
      ['T1078', 'Valid Accounts'],
      ['T1136.001', 'Local Account'],
      ['T1059', 'Command and Scripting Interpreter'],
      // Misaligned arrays or no sample: the id stands in for the name.
      ['T1003', 'T1003'],
      ['T1021', 'T1021'],
    ]);
  });

  test('tactics: single-technique records win, normalized, de-duplicated and in kill-chain order; otherwise inferred', () => {
    const parsed = parseMitreCoverage({
      body: { aggregations: { techniques: { buckets: [
        bucket('T1078', 9, {
          tactics: { buckets: [{ key: 'Credential Access', doc_count: 4 }, { key: 'Persistence', doc_count: 9 }] },
          single: { doc_count: 5, tactics: { buckets: [
            { key: 'Privilege Escalation', doc_count: 5 },
            { key: 'persistence', doc_count: 5 },
            { key: 'Initial Access', doc_count: 5 },
            { key: 'Defence Evasion', doc_count: 2 },
            { key: 'Defense Evasion', doc_count: 3 },
          ] } },
        }),
        bucket('T1110', 4, {
          tactics: { buckets: [{ key: 'Persistence', doc_count: 4 }, { key: 'Credential Access', doc_count: 4 }] },
        }),
        bucket('T0803', 2, { tactics: { buckets: [{ key: 'Inhibit Response Function', doc_count: 2 }] } }),
      ] } } },
    }, range);
    expect(parsed.techniques[0]).toMatchObject({
      id: 'T1078',
      tactics: ['Initial Access', 'Persistence', 'Privilege Escalation', 'Defense Evasion'],
      tacticsInferred: false,
    });
    expect(parsed.techniques[1]).toMatchObject({ id: 'T1110', tactics: ['Persistence', 'Credential Access'], tacticsInferred: true });
    expect(parsed.techniques[2]).toMatchObject({ id: 'T0803', tactics: [], tacticsInferred: false });
    expect(parsed.totals.tactics).toBe(5);
  });

  test('reports truncation and the estimated technique count when the terms size cut the list', () => {
    const parsed = parseMitreCoverage({
      body: {
        hits: { total: 900 },
        aggregations: {
          with_mitre: { doc_count: 700 },
          technique_count: { value: 412 },
          techniques: { sum_other_doc_count: 37, buckets: [bucket('T1110', 5), bucket('T1078', 5), bucket('T1059', 8)] },
        },
      },
    }, range);
    expect(parsed.truncated).toBe(true);
    expect(parsed.limit).toBe(MITRE_COVERAGE_TECHNIQUES_MAX);
    expect(parsed.totals).toEqual({ recordsWithMitre: 700, recordsTotal: 900, techniques: 412, tactics: 0 });
    // Busiest first, id as the tie-break.
    expect(parsed.techniques.map((t) => t.id)).toEqual(['T1059', 'T1078', 'T1110']);
  });

  test('an empty or missing aggregation answers an empty report', () => {
    const empty = {
      from: range.from,
      to: range.to,
      techniques: [],
      totals: { recordsWithMitre: 0, recordsTotal: 0, techniques: 0, tactics: 0 },
      truncated: false,
      limit: MITRE_COVERAGE_TECHNIQUES_MAX,
    };
    expect(parseMitreCoverage({ body: {} }, range)).toEqual(empty);
    expect(parseMitreCoverage(undefined, range)).toEqual(empty);
  });
});

describe('collectMitreCoverage', () => {
  test('runs the request with the given client and parses the answer', async () => {
    const client = { search: jest.fn(async () => ({ body: { hits: { total: { value: 2 } }, aggregations: { with_mitre: { doc_count: 1 }, techniques: { buckets: [bucket('T1110', 1)] } } } })) };
    const parsed = await collectMitreCoverage(client, range);
    expect(client.search).toHaveBeenCalledTimes(1);
    expect(client.search).toHaveBeenCalledWith(mitreCoverageRequest(range));
    expect(parsed.totals).toEqual({ recordsWithMitre: 1, recordsTotal: 2, techniques: 1, tactics: 0 });
  });

  test('keeps the status code of a failed search', async () => {
    const client = { search: jest.fn(async () => { throw Object.assign(new Error('security_exception'), { meta: { statusCode: 403 } }); }) };
    await expect(collectMitreCoverage(client, range)).rejects.toMatchObject({
      message: expect.stringContaining('ATT&CK coverage aggregation failed: security_exception'),
      statusCode: 403,
    });
  });
});
