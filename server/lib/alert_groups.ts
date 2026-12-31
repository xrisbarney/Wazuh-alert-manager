import { ALERT_GROUPS_DEFAULT_SIZE, ALERT_GROUPS_MAX_SIZE } from '../../common/constants';
import { SEVERITY_BANDS, SeverityBand, severityBandClause } from '../../common/severity';
import type { AlertGroup, AlertGroupBy, AlertGroupSort, AlertGroupsResponse } from '../../common/types';

/**
 * Queue grouping (`GET /alerts/groups`): the aggregation over the alert read
 * alias and the pure shaping of its answer.
 *
 * Every dimension but `severity` is one keyword field of the operational
 * projection (server/lib/mappings.ts) that both adapters write at the same
 * path, so one terms aggregation serves 4.x alerts and 5.0 findings alike.
 * `severity` has no single field (4.x numeric `rule.level`, 5.0
 * `severity_label`), so it is a `filters` aggregation with one filter per
 * band of common/severity.ts.
 */
export const ALERT_GROUP_FIELDS: Readonly<Record<Exclude<AlertGroupBy, 'severity'>, string>> = {
  rule: 'rule.id',
  agent: 'agent.name',
  srcip: 'data.srcip',
  assignee: 'assigned_to',
  // Multi-valued: a record with two techniques is counted in both groups.
  technique: 'rule.mitre.id',
};

/** Label of the group of records that have no value for the field. */
export const ALERT_GROUP_NONE_LABEL = '(none)';

/** Bucket key of that group inside the `severity` filters aggregation. */
const SEVERITY_NONE_BUCKET = '__none__';

/** Cardinalities up to this many values are near-exact; above it they are flagged approximate. */
export const ALERT_GROUP_CARDINALITY_PRECISION = 3000;

/** Per-shard candidates of the terms aggregation, bounded like everything else here. */
const ALERT_GROUP_MAX_SHARD_SIZE = 1000;

const BANDS_HIGH_TO_LOW: SeverityBand[] = [...SEVERITY_BANDS].reverse();
const bandAgg = (band: SeverityBand) => `sev_${band}`;

/** The requested number of groups, clamped to 1..ALERT_GROUPS_MAX_SIZE. */
export function alertGroupSize(size: unknown): number {
  const n = typeof size === 'number' && Number.isFinite(size) ? Math.floor(size) : ALERT_GROUPS_DEFAULT_SIZE;
  return Math.min(ALERT_GROUPS_MAX_SIZE, Math.max(1, n));
}

/**
 * Filter narrowing the alert list to one group: the group's key, or the
 * records with no value when `missing` is set. An unknown severity band
 * matches nothing rather than everything.
 */
export function alertGroupFilterClause(groupBy: AlertGroupBy, key: string | null | undefined, missing = false): any {
  if (groupBy === 'severity') {
    if (missing) return { bool: { must_not: SEVERITY_BANDS.map((band) => severityBandClause(band)) } };
    return (SEVERITY_BANDS as readonly string[]).includes(String(key)) ? severityBandClause(key as SeverityBand) : { match_none: {} };
  }
  const field = ALERT_GROUP_FIELDS[groupBy];
  if (missing) return { bool: { must_not: [{ exists: { field } }] } };
  return { term: { [field]: String(key ?? '') } };
}

/** Sub-aggregations every group carries. */
function groupMetricAggs(withBands: boolean): Record<string, any> {
  const aggs: Record<string, any> = {
    statuses: { terms: { field: 'status', size: 10 } },
    latest: { max: { field: '@timestamp' } },
    agents: { cardinality: { field: 'agent.name', precision_threshold: ALERT_GROUP_CARDINALITY_PRECISION } },
    unassigned: { missing: { field: 'assigned_to' } },
    max_level: { max: { field: 'rule.level' } },
  };
  if (withBands) for (const band of SEVERITY_BANDS) aggs[bandAgg(band)] = { filter: severityBandClause(band) };
  return aggs;
}

/**
 * Bucket order of the terms aggregation. `severity` orders on the per-band
 * record counts, most severe band first: any group holding a critical record
 * precedes every group without one, and so on down the bands, which is the
 * highest-band order without a script.
 */
function termsOrder(sort: AlertGroupSort): any[] {
  if (sort === 'latest') return [{ latest: 'desc' }, { _count: 'desc' }];
  if (sort === 'severity') return [...BANDS_HIGH_TO_LOW.map((band) => ({ [bandAgg(band)]: 'desc' })), { _count: 'desc' }];
  return [{ _count: 'desc' }, { _key: 'asc' }];
}

/** The `aggs` block of `GET /alerts/groups` for one dimension. */
export function buildAlertGroupAggs(groupBy: AlertGroupBy, sort: AlertGroupSort, size: number): Record<string, any> {
  if (groupBy === 'severity') {
    const filters: Record<string, any> = {};
    for (const band of SEVERITY_BANDS) filters[band] = severityBandClause(band);
    return {
      groups: {
        filters: { filters, other_bucket_key: SEVERITY_NONE_BUCKET },
        aggs: groupMetricAggs(false),
      },
    };
  }
  const field = ALERT_GROUP_FIELDS[groupBy];
  const groupAggs = groupMetricAggs(true);
  if (groupBy === 'rule') {
    // The newest record's description names the rule.
    groupAggs.label = { top_hits: { size: 1, _source: ['rule.description'], sort: [{ '@timestamp': { order: 'desc' } }] } };
  }
  if (groupBy === 'technique') {
    // The newest record's id/name arrays name the technique (paired by position).
    groupAggs.label = { top_hits: { size: 1, _source: ['rule.mitre.id', 'rule.mitre.technique'], sort: [{ '@timestamp': { order: 'desc' } }] } };
  }
  return {
    groups: {
      terms: { field, size, shard_size: Math.min(ALERT_GROUP_MAX_SHARD_SIZE, size * 4 + 10), order: termsOrder(sort) },
      aggs: groupAggs,
    },
    total_groups: { cardinality: { field, precision_threshold: ALERT_GROUP_CARDINALITY_PRECISION } },
    missing: { missing: { field }, aggs: groupMetricAggs(true) },
  };
}

const count = (value: unknown): number => (typeof value === 'number' && Number.isFinite(value) ? value : 0);

function latestOf(bucket: any): string | null {
  const value = bucket?.latest?.value;
  if (typeof value !== 'number' || !Number.isFinite(value)) return null;
  return new Date(value).toISOString();
}

/**
 * Technique name for an id from one record's parallel `rule.mitre.id` /
 * `rule.mitre.technique` arrays; null when they do not line up.
 */
function techniqueName(mitre: any, id: string): string | null {
  const ids = Array.isArray(mitre?.id) ? mitre.id : mitre?.id != null ? [mitre.id] : [];
  const names = Array.isArray(mitre?.technique) ? mitre.technique : mitre?.technique != null ? [mitre.technique] : [];
  if (ids.length !== names.length) return null;
  const index = ids.findIndex((value: unknown) => String(value) === id);
  return index >= 0 && typeof names[index] === 'string' && names[index] ? names[index] : null;
}

function shapeGroup(bucket: any, fields: Pick<AlertGroup, 'key' | 'label' | 'missing'> & { band?: SeverityBand | null }): AlertGroup {
  const statusCounts = { open: 0, in_progress: 0, closed: 0 };
  for (const status of bucket?.statuses?.buckets || []) {
    if (Object.prototype.hasOwnProperty.call(statusCounts, status.key)) (statusCounts as any)[status.key] = count(status.doc_count);
  }
  const maxLevel = bucket?.max_level?.value;
  const band = fields.band !== undefined
    ? fields.band
    : BANDS_HIGH_TO_LOW.find((candidate) => count(bucket?.[bandAgg(candidate)]?.doc_count) > 0) ?? null;
  return {
    key: fields.key,
    missing: fields.missing,
    label: fields.label,
    count: count(bucket?.doc_count),
    statusCounts,
    maxSeverityBand: band,
    maxLevel: typeof maxLevel === 'number' && Number.isFinite(maxLevel) ? maxLevel : null,
    latest: latestOf(bucket),
    agents: count(bucket?.agents?.value),
    unassigned: count(bucket?.unassigned?.doc_count),
  };
}

const BAND_RANK: Record<string, number> = {};
SEVERITY_BANDS.forEach((band, index) => {
  BAND_RANK[band] = index;
});

function compareGroups(sort: AlertGroupSort): (a: AlertGroup, b: AlertGroup) => number {
  const bySeverity = (a: AlertGroup, b: AlertGroup) => (BAND_RANK[b.maxSeverityBand || ''] ?? -1) - (BAND_RANK[a.maxSeverityBand || ''] ?? -1);
  if (sort === 'severity') return bySeverity;
  if (sort === 'latest') return (a, b) => (b.latest || '').localeCompare(a.latest || '') || b.count - a.count;
  return (a, b) => b.count - a.count || bySeverity(a, b);
}

export interface ShapeAlertGroupsInput {
  groupBy: AlertGroupBy;
  sort: AlertGroupSort;
  size: number;
  /** `aggregations` of the search built with `buildAlertGroupAggs`. */
  aggregations: any;
  /** `hits.total` of the same search (a number or `{ value }`). */
  total: any;
}

/**
 * Aggregation answer -> route payload. Pure: no client, no clock. The
 * "(none)" group, when it has records, always comes last.
 */
export function shapeAlertGroups({ groupBy, sort, size, aggregations, total }: ShapeAlertGroupsInput): AlertGroupsResponse {
  const totalRecords = typeof total === 'number' ? total : count(total?.value);
  const base = { groupBy, sort, size, total: totalRecords, multiValued: groupBy === 'technique' };

  if (groupBy === 'severity') {
    const buckets = aggregations?.groups?.buckets || {};
    const groups = SEVERITY_BANDS
      .filter((band) => count(buckets[band]?.doc_count) > 0)
      .map((band) => shapeGroup(buckets[band], { key: band, label: band.charAt(0).toUpperCase() + band.slice(1), missing: false, band }))
      .sort(compareGroups(sort))
      .slice(0, size);
    const none = buckets[SEVERITY_NONE_BUCKET];
    const missingCount = count(none?.doc_count);
    if (missingCount > 0) groups.push(shapeGroup(none, { key: '', label: ALERT_GROUP_NONE_LABEL, missing: true, band: null }));
    const bandsWithRecords = SEVERITY_BANDS.filter((band) => count(buckets[band]?.doc_count) > 0).length;
    return { ...base, groups, totalGroups: bandsWithRecords, totalGroupsApproximate: false, otherCount: 0, missingCount };
  }

  const buckets: any[] = Array.isArray(aggregations?.groups?.buckets) ? aggregations.groups.buckets : [];
  const groups = buckets.slice(0, size).map((bucket) => {
    const key = String(bucket.key_as_string ?? bucket.key ?? '');
    const sample = bucket.label?.hits?.hits?.[0]?._source?.rule;
    const description = groupBy === 'rule' ? sample?.description : groupBy === 'technique' ? techniqueName(sample?.mitre, key) : null;
    return shapeGroup(bucket, { key, label: typeof description === 'string' && description ? description : key, missing: false });
  });
  const missingCount = count(aggregations?.missing?.doc_count);
  if (missingCount > 0) groups.push(shapeGroup(aggregations.missing, { key: '', label: ALERT_GROUP_NONE_LABEL, missing: true }));
  const cardinality = count(aggregations?.total_groups?.value);
  // The cardinality is an estimate; it can never be below what was returned.
  const totalGroups = Math.max(cardinality, buckets.length);
  return {
    ...base,
    groups,
    totalGroups,
    totalGroupsApproximate: totalGroups > ALERT_GROUP_CARDINALITY_PRECISION,
    otherCount: count(aggregations?.groups?.sum_other_doc_count),
    missingCount,
  };
}
