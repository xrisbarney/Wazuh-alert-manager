import { ALERT_GROUP_BYS, ALERT_GROUPS_DEFAULT_SIZE, ALERT_GROUPS_MAX_SIZE } from '../../common/constants';
import { SEVERITY_BANDS, severityBandClause } from '../../common/severity';
import {
  ALERT_GROUP_CARDINALITY_PRECISION,
  ALERT_GROUP_FIELDS,
  alertGroupFilterClause,
  alertGroupSize,
  buildAlertGroupAggs,
  shapeAlertGroups,
} from './alert_groups';
import { alertStatusMapping } from './mappings';

const mappingOf = (path: string): any =>
  path.split('.').reduce((node: any, part: string) => node?.properties?.[part], alertStatusMapping as any);

/** Sub-aggregation answers of one bucket. */
function metrics(overrides: Record<string, any> = {}) {
  return {
    statuses: { buckets: [{ key: 'open', doc_count: 3 }, { key: 'closed', doc_count: 1 }] },
    latest: { value: Date.parse('2026-12-30T10:00:00.000Z') },
    agents: { value: 2 },
    unassigned: { doc_count: 3 },
    max_level: { value: 10 },
    sev_informational: { doc_count: 0 },
    sev_low: { doc_count: 0 },
    sev_medium: { doc_count: 1 },
    sev_high: { doc_count: 3 },
    sev_critical: { doc_count: 0 },
    ...overrides,
  };
}

describe('alert group dimensions', () => {
  test('every grouped field is a keyword of the alert projection, for both source families', () => {
    expect(Object.keys(ALERT_GROUP_FIELDS).sort()).toEqual(ALERT_GROUP_BYS.filter((groupBy) => groupBy !== 'severity').slice().sort());
    for (const field of Object.values(ALERT_GROUP_FIELDS)) expect(mappingOf(field)).toEqual({ type: 'keyword' });
    // Severity groups on the two fields common/severity.ts reads.
    expect(mappingOf('rule.level').type).toBe('integer');
    expect(mappingOf('severity_label').type).toBe('keyword');
    // The sub-aggregations only touch mapped, aggregatable fields too.
    expect(mappingOf('status').type).toBe('keyword');
    expect(mappingOf('@timestamp').type).toBe('date');
  });

  test('the size is clamped to the documented bounds', () => {
    expect(alertGroupSize(undefined)).toBe(ALERT_GROUPS_DEFAULT_SIZE);
    expect(alertGroupSize(0)).toBe(1);
    expect(alertGroupSize(12.7)).toBe(12);
    expect(alertGroupSize(100000)).toBe(ALERT_GROUPS_MAX_SIZE);
  });
});

describe('buildAlertGroupAggs', () => {
  test('a keyword dimension is one bounded terms aggregation with a cardinality and a missing bucket', () => {
    const aggs = buildAlertGroupAggs('agent', 'count', 50);
    expect(aggs.groups.terms).toEqual({ field: 'agent.name', size: 50, shard_size: 210, order: [{ _count: 'desc' }, { _key: 'asc' }] });
    expect(aggs.total_groups.cardinality).toEqual({ field: 'agent.name', precision_threshold: ALERT_GROUP_CARDINALITY_PRECISION });
    expect(aggs.missing.missing).toEqual({ field: 'agent.name' });
    expect(Object.keys(aggs.groups.aggs).sort()).toEqual(Object.keys(aggs.missing.aggs).sort());
    expect(aggs.groups.aggs.statuses.terms.field).toBe('status');
    expect(aggs.groups.aggs.latest).toEqual({ max: { field: '@timestamp' } });
    expect(aggs.groups.aggs.agents.cardinality.field).toBe('agent.name');
    expect(aggs.groups.aggs.unassigned).toEqual({ missing: { field: 'assigned_to' } });
    expect(aggs.groups.aggs.max_level).toEqual({ max: { field: 'rule.level' } });
    for (const band of SEVERITY_BANDS) expect(aggs.groups.aggs[`sev_${band}`]).toEqual({ filter: severityBandClause(band) });
    expect(aggs.groups.aggs.label).toBeUndefined();
  });

  test('the shard size stays bounded at the largest request', () => {
    expect(buildAlertGroupAggs('srcip', 'count', ALERT_GROUPS_MAX_SIZE).groups.terms.shard_size).toBe(810);
    expect(buildAlertGroupAggs('srcip', 'count', 1000).groups.terms.shard_size).toBe(1000);
  });

  test('rule groups carry the newest description as their label', () => {
    const aggs = buildAlertGroupAggs('rule', 'count', 10);
    expect(aggs.groups.terms.field).toBe('rule.id');
    expect(aggs.groups.aggs.label.top_hits).toEqual({ size: 1, _source: ['rule.description'], sort: [{ '@timestamp': { order: 'desc' } }] });
  });

  test('the sort orders the buckets server-side, so the truncation is the top of that order', () => {
    expect(buildAlertGroupAggs('rule', 'latest', 10).groups.terms.order).toEqual([{ latest: 'desc' }, { _count: 'desc' }]);
    expect(buildAlertGroupAggs('rule', 'severity', 10).groups.terms.order).toEqual([
      { sev_critical: 'desc' },
      { sev_high: 'desc' },
      { sev_medium: 'desc' },
      { sev_low: 'desc' },
      { sev_informational: 'desc' },
      { _count: 'desc' },
    ]);
  });

  test('severity is a filters aggregation over the shared bands, with the rest as the other bucket', () => {
    const aggs = buildAlertGroupAggs('severity', 'count', 50);
    expect(Object.keys(aggs)).toEqual(['groups']);
    expect(Object.keys(aggs.groups.filters.filters)).toEqual([...SEVERITY_BANDS]);
    expect(aggs.groups.filters.filters.high).toEqual(severityBandClause('high'));
    expect(typeof aggs.groups.filters.other_bucket_key).toBe('string');
    expect(aggs.groups.aggs.sev_high).toBeUndefined();
  });
});

describe('alertGroupFilterClause', () => {
  test('a key is a term on the grouped field and the none group is a missing-field filter', () => {
    expect(alertGroupFilterClause('rule', '5710')).toEqual({ term: { 'rule.id': '5710' } });
    expect(alertGroupFilterClause('agent', 'web-01')).toEqual({ term: { 'agent.name': 'web-01' } });
    expect(alertGroupFilterClause('srcip', '10.0.0.9')).toEqual({ term: { 'data.srcip': '10.0.0.9' } });
    expect(alertGroupFilterClause('assignee', 'alice')).toEqual({ term: { assigned_to: 'alice' } });
    expect(alertGroupFilterClause('technique', 'T1110')).toEqual({ term: { 'rule.mitre.id': 'T1110' } });
    // A key with a comma stays one value (the csv filters would split it).
    expect(alertGroupFilterClause('agent', 'a,b')).toEqual({ term: { 'agent.name': 'a,b' } });
    expect(alertGroupFilterClause('assignee', undefined, true)).toEqual({ bool: { must_not: [{ exists: { field: 'assigned_to' } }] } });
  });

  test('severity narrows to one band for either family, to no band at all, or to nothing for an unknown band', () => {
    expect(alertGroupFilterClause('severity', 'critical')).toEqual(severityBandClause('critical'));
    expect(alertGroupFilterClause('severity', 'informational')).toEqual(severityBandClause('informational'));
    expect(alertGroupFilterClause('severity', null, true)).toEqual({ bool: { must_not: SEVERITY_BANDS.map((band) => severityBandClause(band)) } });
    expect(alertGroupFilterClause('severity', 'bogus')).toEqual({ match_none: {} });
  });
});

describe('shapeAlertGroups', () => {
  test('shapes terms buckets into groups with the totals around them', () => {
    const payload = shapeAlertGroups({
      groupBy: 'rule',
      sort: 'count',
      size: 2,
      total: { value: 120, relation: 'eq' },
      aggregations: {
        groups: {
          sum_other_doc_count: 77,
          buckets: [
            { key: '5710', doc_count: 30, ...metrics({ label: { hits: { hits: [{ _source: { rule: { description: 'sshd: non-existent user' } } }] } } }) },
            { key: '5712', doc_count: 9, ...metrics({ max_level: { value: null }, sev_high: { doc_count: 0 }, sev_medium: { doc_count: 0 }, sev_critical: { doc_count: 2 } }) },
          ],
        },
        total_groups: { value: 14 },
        missing: { doc_count: 4, ...metrics({ statuses: { buckets: [{ key: 'in_progress', doc_count: 4 }] }, unassigned: { doc_count: 0 } }) },
      },
    });

    expect(payload).toMatchObject({ groupBy: 'rule', sort: 'count', size: 2, total: 120, totalGroups: 14, totalGroupsApproximate: false, otherCount: 77, missingCount: 4, multiValued: false });
    expect(payload.groups[0]).toEqual({
      key: '5710',
      missing: false,
      label: 'sshd: non-existent user',
      count: 30,
      statusCounts: { open: 3, in_progress: 0, closed: 1 },
      maxSeverityBand: 'high',
      maxLevel: 10,
      latest: '2026-12-30T10:00:00.000Z',
      agents: 2,
      unassigned: 3,
    });
    // No description on the newest hit: the key is the label. No numeric level: a 5.0 group.
    expect(payload.groups[1]).toMatchObject({ key: '5712', label: '5712', maxSeverityBand: 'critical', maxLevel: null });
    // The none group comes last and is reachable through `missing`.
    expect(payload.groups[2]).toMatchObject({ key: '', missing: true, label: '(none)', count: 4, statusCounts: { open: 0, in_progress: 4, closed: 0 }, unassigned: 0 });
    expect(payload.groups).toHaveLength(3);
  });

  test('flags an estimated group count and never reports fewer groups than it returns', () => {
    const many = shapeAlertGroups({
      groupBy: 'srcip',
      sort: 'count',
      size: 1,
      total: 9000,
      aggregations: { groups: { sum_other_doc_count: 8990, buckets: [{ key: '10.0.0.9', doc_count: 10, ...metrics() }] }, total_groups: { value: ALERT_GROUP_CARDINALITY_PRECISION + 500 }, missing: { doc_count: 0 } },
    });
    expect(many.totalGroupsApproximate).toBe(true);
    expect(many.total).toBe(9000);
    expect(many.groups).toHaveLength(1);

    const undercounted = shapeAlertGroups({
      groupBy: 'agent',
      sort: 'count',
      size: 5,
      total: 3,
      aggregations: { groups: { sum_other_doc_count: 0, buckets: [{ key: 'a', doc_count: 2, ...metrics() }, { key: 'b', doc_count: 1, ...metrics() }] }, total_groups: { value: 1 }, missing: { doc_count: 0 } },
    });
    expect(undercounted.totalGroups).toBe(2);
    expect(undercounted.missingCount).toBe(0);
  });

  test('ignores an unknown status, an inherited key and a bucket without metrics', () => {
    const payload = shapeAlertGroups({
      groupBy: 'agent',
      sort: 'latest',
      size: 5,
      total: 1,
      aggregations: {
        groups: { buckets: [{ key: 'web-01', doc_count: 1, statuses: { buckets: [{ key: 'toString', doc_count: 1 }, { key: 'archived', doc_count: 1 }] } }] },
      },
    });
    expect(payload.groups[0]).toEqual({
      key: 'web-01', missing: false, label: 'web-01', count: 1,
      statusCounts: { open: 0, in_progress: 0, closed: 0 },
      maxSeverityBand: null, maxLevel: null, latest: null, agents: 0, unassigned: 0,
    });
    expect(payload.otherCount).toBe(0);
  });

  test('a technique group is named from the newest record, paired by position', () => {
    const payload = shapeAlertGroups({
      groupBy: 'technique',
      sort: 'count',
      size: 5,
      total: 3,
      aggregations: {
        groups: {
          buckets: [
            { key: 'T1222.002', doc_count: 2, ...metrics({ label: { hits: { hits: [{ _source: { rule: { mitre: { id: ['T1222', 'T1222.002'], technique: ['File and Directory Permissions Modification', 'Linux and Mac Permissions'] } } } }] } } }) },
            // Arrays that do not line up cannot be paired: the id stays the label.
            { key: 'T1110', doc_count: 1, ...metrics({ label: { hits: { hits: [{ _source: { rule: { mitre: { id: ['T1110', 'T1078'], technique: ['Brute Force'] } } } }] } } }) },
          ],
        },
      },
    });
    expect(payload.groups.map((group) => [group.key, group.label])).toEqual([
      ['T1222.002', 'Linux and Mac Permissions'],
      ['T1110', 'T1110'],
    ]);
  });

  test('technique groups are marked multi-valued', () => {
    expect(shapeAlertGroups({ groupBy: 'technique', sort: 'count', size: 5, total: 0, aggregations: {} })).toMatchObject({ multiValued: true, groups: [], totalGroups: 0 });
  });

  test('severity groups are the non-empty bands in the asked order, with the unbanded records as the none group', () => {
    const buckets = {
      informational: { doc_count: 0 },
      low: { doc_count: 40, ...metrics({ max_level: { value: 3 }, latest: { value: Date.parse('2026-12-30T12:00:00.000Z') } }) },
      medium: { doc_count: 0 },
      high: { doc_count: 5, ...metrics({ max_level: { value: 10 } }) },
      critical: { doc_count: 2, ...metrics({ max_level: { value: null }, latest: { value: Date.parse('2026-12-29T12:00:00.000Z') } }) },
      __none__: { doc_count: 1, ...metrics({ max_level: { value: null } }) },
    };
    const input = { groupBy: 'severity' as const, size: 50, total: 48, aggregations: { groups: { buckets } } };

    const byCount = shapeAlertGroups({ ...input, sort: 'count' });
    expect(byCount.groups.map((group) => group.key)).toEqual(['low', 'high', 'critical', '']);
    expect(byCount.groups.map((group) => group.maxSeverityBand)).toEqual(['low', 'high', 'critical', null]);
    expect(byCount.groups[3]).toMatchObject({ missing: true, label: '(none)', count: 1 });
    expect(byCount).toMatchObject({ totalGroups: 3, totalGroupsApproximate: false, otherCount: 0, missingCount: 1 });
    expect(byCount.groups[0].label).toBe('Low');

    expect(shapeAlertGroups({ ...input, sort: 'severity' }).groups.map((group) => group.key)).toEqual(['critical', 'high', 'low', '']);
    expect(shapeAlertGroups({ ...input, sort: 'latest' }).groups.map((group) => group.key)).toEqual(['low', 'high', 'critical', '']);
  });
});
