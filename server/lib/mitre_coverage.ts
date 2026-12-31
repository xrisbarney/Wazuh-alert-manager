import {
  ALERT_STATUS_INDEX,
  MITRE_COVERAGE_TECHNIQUES_MAX,
  MITRE_COVERAGE_TOP_RULES,
} from '../../common/constants';
import type { MitreCoverageResponse, MitreCoverageTechnique } from '../../common/types';
import { ATTACK_TACTICS, normalizeTactic } from '../../common/attack_story';

// ---------------------------------------------------------------------------
// ATT&CK coverage of the reporting cohort (`GET /reports/mitre`).
//
// Both source families project MITRE onto the same keyword fields of the
// operational projection: `rule.mitre.id` (technique and sub-technique ids),
// `rule.mitre.technique` (names, index-aligned with the ids in `_source`) and
// `rule.mitre.tactic` (tactic names). 4.x alerts carry that shape natively;
// the 5.0 adapter flattens `wazuh.rule.mitre.{technique,subtechnique,tactic}`
// into it. So one terms aggregation on `rule.mitre.id` covers both, with the
// same cohort as `/reports/metrics` (records whose `@timestamp` is in range).
//
// Keyword doc values are sorted and de-duplicated, so an aggregation cannot
// pair an id with its name or its tactics when a record carries several
// techniques. Two bounded sub-aggregations restore the pairing:
//   - `sample` (top_hits, 1): the newest record's `_source` keeps the array
//     order, which gives the name at the id's position;
//   - `single`: the records that carry this technique alone (a sub-technique
//     and its parent count as one), whose tactics are exactly its tactics.
//     Only when no such record exists are the tactics of all its records
//     used, flagged `tacticsInferred`.
// A record with several techniques counts once under each of them.
// ---------------------------------------------------------------------------

/** Enterprise ATT&CK has 14 tactics; the headroom keeps non-enterprise values from pushing one out. */
const TACTIC_BUCKETS_MAX = 30;

const SINGLE_TECHNIQUE_SCRIPT =
  "def seen = new HashSet(); for (def v : doc['rule.mitre.id']) { String s = v.toString(); int dot = s.indexOf('.'); seen.add(dot > 0 ? s.substring(0, dot) : s); } return seen.size() == 1;";

export function mitreCoverageRequest(range: { from: string; to: string }): any {
  const tactics = { terms: { field: 'rule.mitre.tactic', size: TACTIC_BUCKETS_MAX } };
  return {
    index: ALERT_STATUS_INDEX,
    ignore_unavailable: true,
    allow_no_indices: true,
    body: {
      size: 0,
      track_total_hits: true,
      query: { range: { '@timestamp': { gte: range.from, lte: range.to } } },
      aggs: {
        with_mitre: { filter: { exists: { field: 'rule.mitre.id' } } },
        technique_count: { cardinality: { field: 'rule.mitre.id' } },
        techniques: {
          terms: { field: 'rule.mitre.id', size: MITRE_COVERAGE_TECHNIQUES_MAX },
          aggs: {
            by_status: { terms: { field: 'status', size: 5 } },
            outcomes: {
              filters: {
                filters: {
                  true_positive: { term: { disposition: 'true_positive' } },
                  false_positive: { term: { disposition: 'false_positive' } },
                },
              },
            },
            last_seen: { max: { field: '@timestamp' } },
            top_rules: {
              terms: { field: 'rule.id', size: MITRE_COVERAGE_TOP_RULES },
              aggs: { description: { terms: { field: 'rule.description.keyword', size: 1 } } },
            },
            tactics,
            single: {
              filter: { script: { script: { lang: 'painless', source: SINGLE_TECHNIQUE_SCRIPT } } },
              aggs: { tactics },
            },
            sample: {
              top_hits: { size: 1, _source: ['rule.mitre'], sort: [{ '@timestamp': { order: 'desc' } }] },
            },
          },
        },
      },
    },
  };
}

function asArray(value: unknown): unknown[] {
  if (value == null) return [];
  return Array.isArray(value) ? value : [value];
}

/** Name stored at the id's position of the sample record, or the id when the arrays do not line up. */
function techniqueName(id: string, sampleHit: any): string {
  const mitre = sampleHit?._source?.rule?.mitre;
  const ids = asArray(mitre?.id).map(String);
  const names = asArray(mitre?.technique);
  const at = ids.indexOf(id);
  if (at === -1 || ids.length !== names.length) return id;
  const name = names[at];
  return typeof name === 'string' && name.trim() ? name.trim() : id;
}

/** Canonical tactics of a terms bucket list, de-duplicated, in kill-chain order. */
function canonicalTactics(buckets: any[] = []): string[] {
  const found = new Set<string>();
  for (const bucket of buckets) {
    const tactic = normalizeTactic(bucket?.key);
    if (tactic) found.add(tactic);
  }
  return ATTACK_TACTICS.filter((tactic) => found.has(tactic));
}

function count(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : 0;
}

export function parseMitreCoverage(result: any, range: { from: string; to: string }): MitreCoverageResponse {
  const body = result?.body || {};
  const aggs = body.aggregations || {};
  const buckets: any[] = aggs.techniques?.buckets || [];

  const techniques: MitreCoverageTechnique[] = buckets.map((bucket) => {
    const id = String(bucket.key ?? '');
    const status = { open: 0, in_progress: 0, closed: 0 };
    for (const sb of bucket.by_status?.buckets || []) {
      if (sb.key in status) (status as Record<string, number>)[sb.key] = count(sb.doc_count);
    }
    const hasSingle = count(bucket.single?.doc_count) > 0;
    const tactics = canonicalTactics(hasSingle ? bucket.single?.tactics?.buckets : bucket.tactics?.buckets);
    const lastSeenMs = bucket.last_seen?.value;
    return {
      id,
      name: techniqueName(id, bucket.sample?.hits?.hits?.[0]),
      tactics,
      tacticsInferred: !hasSingle && tactics.length > 0,
      total: count(bucket.doc_count),
      ...status,
      truePositive: count(bucket.outcomes?.buckets?.true_positive?.doc_count),
      falsePositive: count(bucket.outcomes?.buckets?.false_positive?.doc_count),
      lastSeen: typeof lastSeenMs === 'number' && Number.isFinite(lastSeenMs) ? new Date(lastSeenMs).toISOString() : null,
      topRules: (bucket.top_rules?.buckets || []).slice(0, MITRE_COVERAGE_TOP_RULES).map((rb: any) => {
        const description = rb.description?.buckets?.[0]?.key;
        return {
          id: String(rb.key ?? ''),
          description: description != null && description !== '' ? String(description) : null,
          count: count(rb.doc_count),
        };
      }),
    };
  });
  // Busiest first, id as the stable tie-break (terms order is by count only).
  techniques.sort((a, b) => b.total - a.total || a.id.localeCompare(b.id));

  // `sum_other_doc_count` counts the records of the techniques the terms
  // size cut off: anything above zero means the list is incomplete.
  const truncated = count(aggs.techniques?.sum_other_doc_count) > 0;
  const tactics = new Set<string>();
  for (const technique of techniques) technique.tactics.forEach((tactic) => tactics.add(tactic));
  const total = body.hits?.total;

  return {
    from: range.from,
    to: range.to,
    techniques,
    totals: {
      recordsWithMitre: count(aggs.with_mitre?.doc_count),
      recordsTotal: count(typeof total === 'number' ? total : total?.value),
      techniques: truncated ? Math.max(count(aggs.technique_count?.value), techniques.length) : techniques.length,
      tactics: tactics.size,
    },
    truncated,
    limit: MITRE_COVERAGE_TECHNIQUES_MAX,
  };
}

/** One bounded aggregation over the read alias with the caller's client; a missing index answers an empty report. */
export async function collectMitreCoverage(client: any, range: { from: string; to: string }): Promise<MitreCoverageResponse> {
  try {
    return parseMitreCoverage(await client.search(mitreCoverageRequest(range)), range);
  } catch (e: any) {
    throw Object.assign(new Error(`ATT&CK coverage aggregation failed: ${e.message || e}`), {
      statusCode: e?.meta?.statusCode || e?.statusCode,
    });
  }
}
