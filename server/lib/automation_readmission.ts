import { Logger } from '../../../../src/core/server';
import {
  ALERT_STATUS_INDEX,
  AUTOMATION_MAX_ENABLED_RULES,
  AUTOMATION_READMISSION_LEASE_ID,
  AUTOMATION_READMISSION_STATE_DOC_ID,
  AUTOMATION_READMISSION_TICK_SECONDS,
  AUTOMATION_VERDICT_SWEEP_OVERLAP_SECONDS,
  AUTOMATION_VERDICT_SWEEP_PAGE,
  META_INDEX,
  RULES_INDEX,
  recordEnrichmentVerdict,
} from '../../common';
import { READMISSION_SOURCE_EXCLUDES, tickRuleBackfills } from './automation_backfill';
import {
  automationReadmissionEventId,
  buildReadmissionSnapshot,
  readmitAutomationRecords,
} from './automation_queue';
import { assertManagedWriteTarget } from './index_namespace';
import { acquireOrRenewLease, holderId, releaseLease } from './lease';

/**
 * Re-admission driver (v3.1): the one background loop that puts
 * already-projected records back into the automation queue. One replica (the
 * `automation_readmission` lease holder) ticks; it never evaluates a rule
 * itself, so everything it queues is executed by the ordinary worker.
 *
 *  (a) Verdict sweep. A rule with `match.enrichmentVerdicts` cannot match a
 *      record that has no verdict yet, so it is skipped at ingestion. When a
 *      lookup (an analyst's or the automatic job's) later stamps
 *      `enrichment`, this pass finds the record by `enrichment.updated_at`
 *      and re-admits it for exactly the enabled rules that carry the
 *      condition. The enrichment path itself never touches the queue: the
 *      sweep reads what it stored, so a lookup that crashed, or ran as a user
 *      who cannot write the queue, loses nothing, and automation still never
 *      waits on a source.
 *  (b) Rule backfills (automation_backfill.ts).
 *
 * Verdict sweep semantics:
 *  - Forward-only still holds: the rules keep their `effective_from`, so a
 *    record ingested before a rule took effect is not acted on because it was
 *    enriched later. Run the rule on existing records for that.
 *  - The queue event identity is (verdict rule set, verdict, record). The
 *    same verdict under the same rules queues nothing twice; a changed
 *    verdict or an edited rule set is a new event, and the shared per-(rule,
 *    entity group, record) trigger marker keeps a rule that already evaluated
 *    the record (at ingestion, through a native verdict, or in an earlier
 *    sweep) from acting again.
 *  - Only the verdict rules are in the snapshot: priority, `stop` and
 *    conflict policy apply among them, not against the rules that ran when
 *    the record was first ingested.
 */

export const AUTOMATION_READMISSION_STATE_DOCUMENT_TYPE = 'automation_readmission_state';
const SWEEP_MAX_PAGES = 4;
const SEEN_LIMIT = 5000;
const RULE_SOURCE_FIELDS = [
  'schemaVersion', 'name', 'enabled', 'revision', 'priority', 'sortOrder', 'processingMode',
  'match', 'trigger', 'actions', 'preconditions', 'safety', 'effective_from', 'state_epoch',
  'entity', 'windowMinutes', 'threshold', 'caseSeverity',
];

// Events this process already queued (or found queued). Only an optimisation:
// the overlap re-read would otherwise repeat a bulk of 409s every tick.
const seenEvents = new Set<string>();
function remember(eventId: string) {
  seenEvents.add(eventId);
  if (seenEvents.size > SEEN_LIMIT) {
    const oldest = seenEvents.values().next().value;
    if (oldest !== undefined) seenEvents.delete(oldest);
  }
}

/** Test seam: forget what this process has queued. */
export function resetVerdictSweepMemory(): void {
  seenEvents.clear();
}

function statusOf(error: any): number | undefined {
  return error?.meta?.statusCode ?? error?.statusCode;
}

/** Enabled per-alert rules that carry an enrichment verdict condition. */
export async function loadVerdictRules(client: any): Promise<Array<{ _id: string; _source: any }>> {
  const result: any = await client.search({
    index: RULES_INDEX,
    body: { size: AUTOMATION_MAX_ENABLED_RULES + 1, _source: RULE_SOURCE_FIELDS, query: { term: { enabled: true } } },
  });
  return (result?.body?.hits?.hits || []).filter((hit: any) => {
    const source = hit?._source || {};
    return !source.document_type && Array.isArray(source.match?.enrichmentVerdicts) &&
      source.match.enrichmentVerdicts.length > 0 && source.trigger?.type !== 'burst';
  }).map((hit: any) => ({ _id: String(hit._id), _source: hit._source }));
}

async function readCursor(client: any): Promise<string | null> {
  try {
    const result: any = await client.get({ index: META_INDEX, id: AUTOMATION_READMISSION_STATE_DOC_ID });
    const value = result?.body?._source?.verdict_cursor;
    return typeof value === 'string' && Number.isFinite(Date.parse(value)) ? value : null;
  } catch (error: any) {
    if (statusOf(error) === 404) return null;
    throw error;
  }
}

async function writeCursor(client: any, cursor: string, now: string): Promise<void> {
  await client.index({
    index: assertManagedWriteTarget(META_INDEX),
    id: AUTOMATION_READMISSION_STATE_DOC_ID,
    body: { document_type: AUTOMATION_READMISSION_STATE_DOCUMENT_TYPE, verdict_cursor: cursor, updated_at: now },
  });
}

export interface VerdictSweepResult {
  rules: number;
  scanned: number;
  enqueued: number;
  duplicates: number;
  blocked: boolean;
}

/**
 * One verdict sweep. Reads the records whose stored verdict changed since
 * the cursor (minus an overlap: a lookup stamps `enrichment.updated_at` with
 * the time it started, and becomes searchable only after it finished) and
 * re-admits them. The cursor only advances past records that were queued.
 */
export async function tickVerdictSweep(client: any, logger: Logger, now: Date = new Date()): Promise<VerdictSweepResult> {
  const result: VerdictSweepResult = { rules: 0, scanned: 0, enqueued: 0, duplicates: 0, blocked: false };
  const ruleHits = await loadVerdictRules(client);
  result.rules = ruleHits.length;
  if (!ruleHits.length) return result;
  const nowIso = now.toISOString();
  const overlapMs = AUTOMATION_VERDICT_SWEEP_OVERLAP_SECONDS * 1000;
  const cursor = await readCursor(client);
  let fromMs = (cursor ? Date.parse(cursor) : now.getTime()) - overlapMs;
  // A verdict can only matter to a rule for a record ingested after the rule
  // took effect, and it is stamped after that ingestion: nothing older than
  // the earliest `effective_from` needs reading, however stale the cursor is.
  const effective = ruleHits.map((hit) => Date.parse(String(hit._source.effective_from || '')));
  if (effective.every(Number.isFinite)) fromMs = Math.max(fromMs, Math.min(...effective));
  const wanted = Array.from(new Set(ruleHits.reduce<string[]>((all, hit) => all.concat(hit._source.match.enrichmentVerdicts.map(String)), [])));
  const snapshot = buildReadmissionSnapshot(ruleHits, { kind: 'enrichment_verdict' });
  const identity = (record: { source: any }) => `verdict|${snapshot.id}|${recordEnrichmentVerdict(record.source) || 'none'}`;

  let searchAfter: any[] | undefined;
  let reached: string | null = null;
  let exhausted = false;
  for (let page = 0; page < SWEEP_MAX_PAGES; page += 1) {
    const response: any = await client.search({
      index: ALERT_STATUS_INDEX,
      body: {
        size: AUTOMATION_VERDICT_SWEEP_PAGE,
        _source: { excludes: READMISSION_SOURCE_EXCLUDES },
        sort: [{ 'enrichment.updated_at': { order: 'asc' } }, { alert_uid: { order: 'asc' } }],
        ...(searchAfter ? { search_after: searchAfter } : {}),
        query: { bool: { filter: [
          { range: { 'enrichment.updated_at': { gte: new Date(fromMs).toISOString(), lte: nowIso } } },
          { terms: { 'enrichment.worst_verdict': wanted } },
        ] } },
      },
    });
    const hits: any[] = response?.body?.hits?.hits || [];
    if (!hits.length) {
      exhausted = true;
      break;
    }
    result.scanned += hits.length;
    const records = hits
      .map((hit) => ({ alertUid: String(hit._id), source: hit._source || {} }))
      .filter((record) => !seenEvents.has(automationReadmissionEventId(identity(record), record.alertUid)));
    if (records.length) {
      const admitted = await readmitAutomationRecords(client, {
        snapshot,
        scope: { kind: 'enrichment_verdict' },
        records,
        identity,
        admissionCutoff: nowIso,
      });
      if (admitted.blocked) {
        // Nothing was written: leave the cursor so these records are read again.
        result.blocked = true;
        break;
      }
      result.enqueued += admitted.enqueued;
      result.duplicates += admitted.duplicates;
      records.forEach((record) => remember(automationReadmissionEventId(identity(record), record.alertUid)));
    }
    const last = hits[hits.length - 1];
    reached = String(last._source?.enrichment?.updated_at || reached || '');
    searchAfter = last.sort;
    if (hits.length < AUTOMATION_VERDICT_SWEEP_PAGE || !searchAfter) {
      exhausted = true;
      break;
    }
  }
  // Everything up to `now` was read: the next sweep starts there. Otherwise
  // it resumes at the last record that was queued.
  const next = result.blocked ? null : exhausted ? nowIso : reached;
  if (next && Number.isFinite(Date.parse(next)) && next !== cursor) await writeCursor(client, next, nowIso);
  if (result.enqueued) {
    logger.debug(`wazuh-alert-manager verdict sweep: re-admitted ${result.enqueued} record(s) for ${ruleHits.length} rule(s)`);
  }
  return result;
}

export interface ReadmissionTickOptions {
  holder: string;
  ttlMs: number;
  logger: Logger;
  now?: Date;
}

/** One driver tick: lease, verdict sweep, backfill runs. Each pass is isolated from the other's failure. */
export async function tickAutomationReadmission(client: any, options: ReadmissionTickOptions): Promise<{ acquired: boolean }> {
  const { holder, ttlMs, logger } = options;
  const lease = await acquireOrRenewLease(client, {
    leaseId: AUTOMATION_READMISSION_LEASE_ID, holder, ttlMs, logger,
    ...(options.now ? { now: options.now.getTime() } : {}),
  });
  if (!lease.acquired) return { acquired: false };
  try {
    await tickVerdictSweep(client, logger, options.now);
  } catch (error: any) {
    logger.warn(`wazuh-alert-manager verdict sweep: ${error?.message || error}`);
  }
  try {
    await tickRuleBackfills(client, logger, options.now);
  } catch (error: any) {
    logger.warn(`wazuh-alert-manager rule backfill: ${error?.message || error}`);
  }
  return { acquired: true };
}

/**
 * Background loop next to the automation worker. Like the worker it has no
 * yml switch: without it a verdict rule would never fire and a requested
 * backfill would never start. Returns the stop function.
 */
export function startAutomationReadmissionDriver(client: any, logger: Logger): () => void {
  const holder = holderId();
  const ttlMs = Math.max(AUTOMATION_READMISSION_TICK_SECONDS * 6, 60) * 1000;
  let stopped = false;
  let running = false;
  let timer: ReturnType<typeof setTimeout> | null = null;
  const schedule = () => {
    if (!stopped) timer = setTimeout(tick, AUTOMATION_READMISSION_TICK_SECONDS * 1000);
  };
  const tick = async () => {
    if (stopped || running) return;
    running = true;
    try {
      await tickAutomationReadmission(client, { holder, ttlMs, logger });
    } catch (error: any) {
      logger.error(`wazuh-alert-manager automation re-admission: unexpected error: ${error?.message || error}`);
    } finally {
      running = false;
      schedule();
    }
  };
  schedule();
  return () => {
    stopped = true;
    if (timer) clearTimeout(timer);
    releaseLease(client, { leaseId: AUTOMATION_READMISSION_LEASE_ID, holder, logger }).catch(() => {});
  };
}
