import { Logger } from '../../../../src/core/server';
import {
  ALERT_STATUS_INDEX,
  AUTOMATION_QUEUE_INDEX,
  AUTOMATION_READMISSION_SLICE,
  META_INDEX,
  RULES_INDEX,
  RULE_BACKFILL_ACTOR,
  RULE_BACKFILL_DEFAULT_MAX_RECORDS,
  RULE_BACKFILL_DOCUMENT_TYPE,
  RULE_BACKFILL_DOC_PREFIX,
  RULE_BACKFILL_FINISHED_ACTION,
  RULE_BACKFILL_MAX_HOURS,
  RULE_BACKFILL_MAX_RECORDS,
  RULE_BACKFILL_MIN_HOURS,
  RULE_BACKFILL_REQUESTED_ACTION,
} from '../../common';
import type { RuleBackfillCounts, RuleBackfillRun, RuleBackfillState } from '../../common';
import { appendActivity } from './activity';
import {
  AutomationRulesetSnapshot,
  buildReadmissionSnapshot,
  readmitAutomationRecords,
} from './automation_queue';
import { buildMatchFilters } from './correlation';
import { assertManagedWriteTarget } from './index_namespace';
import { canonicalizeRuleSchema } from './rule_schema_migration';

/**
 * Rule backfill ("Run on existing records", v3.1).
 *
 * A run evaluates ONE rule revision over the records sync already projected
 * inside a bounded event-time window. It does not evaluate anything itself:
 * the lease-held re-admission driver (automation_readmission.ts) reads the
 * window oldest first and re-admits the matching records into the durable
 * automation queue under a snapshot that holds only that rule revision, and
 * the ordinary worker executes them with the ordinary evaluator. Actions,
 * history rows, case routing, notifications, safety caps and the rate limit
 * are therefore exactly the live ones.
 *
 * Deliberate semantics for historical data:
 *  - Only this rule runs. Other rules' priority, `stop` and conflict policy
 *    are not replayed; they were applied when the record was first ingested.
 *  - The forward-only lower bound (`effective_from`) is dropped: evaluating
 *    records ingested before the rule took effect is the point of a run.
 *  - Burst windows, cooldown and re-arm are evaluated in EVENT time, as live
 *    (the engine already orders trigger activity by event timestamp, which is
 *    how a late record is handled), against the same per-key trigger state
 *    live processing uses. A run reads oldest first so that state sees the
 *    history in order.
 *  - The rate limit is wall-clock and shared with live processing: a record
 *    the limit refuses during the run is skipped for good, as live.
 *  - Allowed statuses / assignment preconditions see the record's CURRENT
 *    workflow state, so an analyst's later edit wins.
 *
 * Exactly-once: see `readmitAutomationRecords`. The queue event identity is
 * (rule, revision, record), so a second run of the same revision queues
 * nothing for records the first one queued, and the rule's per-(rule, entity
 * group, record) trigger marker is shared with live processing, so a record
 * the rule already evaluated live is completed without acting.
 *
 * Bounded: at most `max_records` matching records per run (oldest first,
 * `truncated` reported), admitted `AUTOMATION_READMISSION_SLICE` at a time
 * and only while fewer than that many of the run's events are outstanding,
 * never while the queue is paused or its active backlog has no room.
 */

const ACTIVE_QUEUE_STATES = ['staged', 'pending', 'claimed', 'retry', 'deferred'];
const ACTIVE_RUN_STATES: RuleBackfillState[] = ['queued', 'running'];
const MAX_ACTIVE_RUNS = 20;
/** Unbounded plugin-owned lists the queue payload never carries (see `automationReadmissionPayload`). */
export const READMISSION_SOURCE_EXCLUDES = ['history', 'ai_analysis', 'automation_action_markers'];

export const ruleBackfillDocId = (ruleId: string) => `${RULE_BACKFILL_DOC_PREFIX}${ruleId}`;

/** `backfill|<rule>|<revision>`: the identity scope of every queue event a run of this revision creates. */
export const ruleBackfillIdentity = (ruleId: string, revision: number) => `backfill|${ruleId}|${revision}`;

interface StoredRun {
  document_type: typeof RULE_BACKFILL_DOCUMENT_TYPE;
  status: RuleBackfillState;
  rule_id: string;
  rule_revision: number;
  run_id: string;
  hours: number;
  window_from: string;
  window_to: string;
  max_records: number;
  requested_by: string;
  requested_at: string;
  started_at: string | null;
  finished_at: string | null;
  updated_at: string;
  /** The immutable single-rule snapshot captured at request time (unindexed). */
  snapshot: AutomationRulesetSnapshot;
  admission_cutoff: string;
  cursor: any[] | null;
  admission_complete: boolean;
  truncated: boolean;
  scanned: number;
  matched: number;
  already_queued: number;
  counts: { processed: number; acted: number; skipped: number; failed: number };
  waiting: string | null;
  error: string | null;
}

function statusOf(error: any): number | undefined {
  return error?.meta?.statusCode ?? error?.statusCode;
}

function httpError(message: string, statusCode: number) {
  return Object.assign(new Error(message), { statusCode });
}

const count = (value: unknown) => (typeof value === 'number' && Number.isFinite(value) ? value : 0);

export function ruleBackfillRunFromSource(source: any): RuleBackfillRun | null {
  if (!source || source.document_type !== RULE_BACKFILL_DOCUMENT_TYPE) return null;
  const counts: RuleBackfillCounts = {
    scanned: count(source.scanned),
    matched: count(source.matched),
    alreadyQueued: count(source.already_queued),
    processed: count(source.counts?.processed),
    acted: count(source.counts?.acted),
    skipped: count(source.counts?.skipped),
    failed: count(source.counts?.failed),
  };
  return {
    ruleId: String(source.rule_id),
    ruleRevision: Number(source.rule_revision || 0),
    state: source.status,
    hours: Number(source.hours || 0),
    windowFrom: String(source.window_from || ''),
    windowTo: String(source.window_to || ''),
    maxRecords: Number(source.max_records || 0),
    truncated: source.truncated === true,
    counts,
    requestedBy: String(source.requested_by || ''),
    requestedAt: String(source.requested_at || ''),
    startedAt: source.started_at || null,
    finishedAt: source.finished_at || null,
    waiting: source.waiting || null,
    error: source.error || null,
  };
}

async function readRunDoc(client: any, ruleId: string): Promise<any | null> {
  try {
    const result: any = await client.get({ index: META_INDEX, id: ruleBackfillDocId(ruleId) });
    return result?.body || null;
  } catch (error: any) {
    if (statusOf(error) === 404) return null;
    throw error;
  }
}

/** The rule's last run, or null when it never ran. */
export async function readRuleBackfill(client: any, ruleId: string): Promise<RuleBackfillRun | null> {
  return ruleBackfillRunFromSource((await readRunDoc(client, ruleId))?._source);
}

export interface RuleBackfillRequestInput {
  /** The primary rule document as read by the route (`_id` + `_source`); already checked enabled and previewed. */
  ruleHit: { _id: string; _source: any };
  hours: number;
  maxRecords?: number;
  user: string;
  now?: Date;
}

/**
 * Record a run as `queued` and audit who asked for what. The driver picks it
 * up on its next tick. One run per rule at a time: a queued or running run
 * answers 409, and the write is `create` / OCC-guarded so two administrators
 * (or two replicas) cannot both start one.
 */
export async function requestRuleBackfill(client: any, input: RuleBackfillRequestInput): Promise<RuleBackfillRun> {
  const ruleId = String(input.ruleHit._id);
  const rule = input.ruleHit._source || {};
  const hours = Math.floor(Number(input.hours));
  if (!Number.isFinite(hours) || hours < RULE_BACKFILL_MIN_HOURS || hours > RULE_BACKFILL_MAX_HOURS) {
    throw httpError(`The window must be between ${RULE_BACKFILL_MIN_HOURS} and ${RULE_BACKFILL_MAX_HOURS} hours.`, 400);
  }
  const maxRecords = Math.floor(Number(input.maxRecords ?? RULE_BACKFILL_DEFAULT_MAX_RECORDS));
  if (!Number.isFinite(maxRecords) || maxRecords < 1 || maxRecords > RULE_BACKFILL_MAX_RECORDS) {
    throw httpError(`The record cap must be between 1 and ${RULE_BACKFILL_MAX_RECORDS}.`, 400);
  }
  const existing = await readRunDoc(client, ruleId);
  if (existing && ACTIVE_RUN_STATES.includes(existing._source?.status)) {
    throw httpError('A run on existing records is already in progress for this rule.', 409);
  }
  const now = input.now || new Date();
  const nowIso = now.toISOString();
  const revision = Number(rule.revision || 1);
  const runId = `${ruleId}:r${revision}:${now.getTime()}`;
  const doc: StoredRun = {
    document_type: RULE_BACKFILL_DOCUMENT_TYPE,
    status: 'queued',
    rule_id: ruleId,
    rule_revision: revision,
    run_id: runId,
    hours,
    window_from: new Date(now.getTime() - hours * 3600000).toISOString(),
    window_to: nowIso,
    max_records: maxRecords,
    requested_by: input.user,
    requested_at: nowIso,
    started_at: null,
    finished_at: null,
    updated_at: nowIso,
    snapshot: buildReadmissionSnapshot([input.ruleHit], { kind: 'backfill', run: runId }, { ignoreEffectiveFrom: true }),
    admission_cutoff: nowIso,
    cursor: null,
    admission_complete: false,
    truncated: false,
    scanned: 0,
    matched: 0,
    already_queued: 0,
    counts: { processed: 0, acted: 0, skipped: 0, failed: 0 },
    waiting: null,
    error: null,
  };
  try {
    await client.index({
      index: assertManagedWriteTarget(META_INDEX),
      id: ruleBackfillDocId(ruleId),
      refresh: 'wait_for',
      body: doc,
      ...(existing ? { if_seq_no: existing._seq_no, if_primary_term: existing._primary_term } : { op_type: 'create' }),
    });
  } catch (error: any) {
    if (statusOf(error) === 409) throw httpError('A run on existing records is already in progress for this rule.', 409);
    throw error;
  }
  try {
    await appendActivity(client, {
      targetType: 'rule',
      source: 'rules_api',
      targetId: ruleId,
      user: input.user,
      action: RULE_BACKFILL_REQUESTED_ACTION,
      to: `revision:${revision}`,
      ruleRevision: revision,
      details: { run_id: runId, hours, window_from: doc.window_from, window_to: doc.window_to, max_records: maxRecords },
    });
  } catch (error) {
    // The run document itself names who asked for which window; a failed
    // activity write does not undo a run the driver may already have claimed.
  }
  return ruleBackfillRunFromSource(doc)!;
}

async function queueStates(client: any, snapshotId: string): Promise<Record<string, number>> {
  const result: any = await client.search({
    index: AUTOMATION_QUEUE_INDEX,
    body: {
      size: 0,
      track_total_hits: true,
      query: { term: { ruleset_snapshot: snapshotId } },
      aggs: { states: { terms: { field: 'state', size: 10 } } },
    },
  });
  return Object.fromEntries(
    (result?.body?.aggregations?.states?.buckets || []).map((bucket: any) => [String(bucket.key), Number(bucket.doc_count || 0)])
  );
}

const outstandingOf = (states: Record<string, number>) =>
  ACTIVE_QUEUE_STATES.reduce((sum, state) => sum + Number(states[state] || 0), 0);

/** Final per-record result, read from the run's own queue events (bounded by `max_records`). */
async function finalCounts(client: any, run: StoredRun): Promise<StoredRun['counts']> {
  const result: any = await client.search({
    index: AUTOMATION_QUEUE_INDEX,
    body: {
      size: RULE_BACKFILL_MAX_RECORDS,
      _source: ['state', 'acted'],
      query: { term: { ruleset_snapshot: run.snapshot.id } },
    },
  });
  const counts = { processed: 0, acted: 0, skipped: 0, failed: 0 };
  for (const hit of result?.body?.hits?.hits || []) {
    const source = hit._source || {};
    if (source.state === 'dlq') counts.failed += 1;
    else if (source.state === 'completed') {
      counts.processed += 1;
      if (source.acted === true) counts.acted += 1;
      else counts.skipped += 1;
    }
  }
  return counts;
}

async function ruleStillCurrent(client: any, run: StoredRun): Promise<boolean> {
  try {
    const result: any = await client.get({ index: RULES_INDEX, id: run.rule_id });
    const source = result?.body?._source || {};
    return !source.document_type && !source.deleted_at && source.enabled === true && Number(source.revision || 1) === run.rule_revision;
  } catch (error: any) {
    if (statusOf(error) === 404) return false;
    throw error;
  }
}

async function admitSlice(client: any, run: StoredRun): Promise<void> {
  const remaining = run.max_records - (run.matched + run.already_queued);
  const rule = canonicalizeRuleSchema(run.snapshot.rules[0] || {});
  const query = {
    bool: {
      must: [
        { range: { '@timestamp': { gte: run.window_from, lte: run.window_to } } },
        { range: { ingested_at: { lte: run.admission_cutoff } } },
      ],
      filter: buildMatchFilters(rule.match || {}),
    },
  };
  const sort = [{ '@timestamp': { order: 'asc' } }, { alert_uid: { order: 'asc' } }];
  if (remaining <= 0) {
    // The cap is used up: one more hit behind the cursor means the window held more.
    const more: any = await client.search({
      index: ALERT_STATUS_INDEX,
      body: { size: 1, _source: false, sort, query, ...(run.cursor ? { search_after: run.cursor } : {}) },
    });
    run.truncated = (more?.body?.hits?.hits || []).length > 0;
    run.admission_complete = true;
    return;
  }
  const size = Math.min(AUTOMATION_READMISSION_SLICE, remaining);
  const page: any = await client.search({
    index: ALERT_STATUS_INDEX,
    body: { size, _source: { excludes: READMISSION_SOURCE_EXCLUDES }, sort, query, ...(run.cursor ? { search_after: run.cursor } : {}) },
  });
  const hits: any[] = page?.body?.hits?.hits || [];
  if (hits.length) {
    const admitted = await readmitAutomationRecords(client, {
      snapshot: run.snapshot,
      scope: { kind: 'backfill', run: run.run_id },
      records: hits.map((hit) => ({ alertUid: String(hit._id), source: hit._source || {} })),
      identity: () => ruleBackfillIdentity(run.rule_id, run.rule_revision),
      admissionCutoff: run.admission_cutoff,
    });
    if (admitted.blocked) {
      // Nothing was written; the same page is read again on a later tick.
      run.waiting = 'The automation queue is paused or at its backlog cap.';
      return;
    }
    run.scanned += hits.length;
    run.matched += admitted.enqueued;
    run.already_queued += admitted.duplicates;
    run.cursor = hits[hits.length - 1].sort || run.cursor;
  }
  run.waiting = null;
  if (hits.length < size) run.admission_complete = true;
}

/**
 * Move one run forward by at most one slice and return the document to
 * store. Takes no lease itself: the caller holds the re-admission lease.
 */
export async function advanceRuleBackfill(client: any, source: StoredRun, logger: Logger, now: Date = new Date()): Promise<StoredRun> {
  const run: StoredRun = { ...source, counts: { ...source.counts } };
  const nowIso = now.toISOString();
  if (run.status === 'queued') {
    run.status = 'running';
    run.started_at = nowIso;
  }
  try {
    const states = await queueStates(client, run.snapshot.id);
    const outstanding = outstandingOf(states);
    run.counts.processed = Number(states.completed || 0);
    run.counts.failed = Number(states.dlq || 0);
    if (!run.admission_complete) {
      if (!(await ruleStillCurrent(client, run))) {
        // Events already queued finish under the requested revision, as any
        // queued work does; nothing further is admitted for a changed rule.
        run.admission_complete = true;
        run.error = 'The rule was edited, disabled or deleted during the run. Records already queued were finished; the rest were not evaluated.';
      } else if (outstanding < AUTOMATION_READMISSION_SLICE) {
        await admitSlice(client, run);
      }
    } else if (outstanding === 0) {
      run.counts = await finalCounts(client, run);
      run.status = run.error ? 'failed' : 'done';
      run.finished_at = nowIso;
      run.waiting = null;
    }
  } catch (error: any) {
    // A transient failure leaves the run where it was; the cursor only moves
    // after a slice was durably queued, so the next tick repeats it safely.
    logger.warn(`wazuh-alert-manager rule backfill ${run.run_id}: ${error?.message || error}`);
    run.waiting = 'Retrying after a storage error.';
  }
  run.updated_at = nowIso;
  return run;
}

/** One driver pass over every queued / running run. The caller holds the re-admission lease. */
export async function tickRuleBackfills(client: any, logger: Logger, now: Date = new Date()): Promise<number> {
  const result: any = await client.search({
    index: META_INDEX,
    seq_no_primary_term: true,
    body: {
      size: MAX_ACTIVE_RUNS,
      query: { bool: { filter: [
        { term: { document_type: RULE_BACKFILL_DOCUMENT_TYPE } },
        { terms: { status: ACTIVE_RUN_STATES } },
      ] } },
    },
  });
  let advanced = 0;
  for (const hit of result?.body?.hits?.hits || []) {
    if (hit._source?.document_type !== RULE_BACKFILL_DOCUMENT_TYPE || !hit._source?.snapshot?.id) continue;
    const next = await advanceRuleBackfill(client, hit._source as StoredRun, logger, now);
    try {
      await client.index({
        index: assertManagedWriteTarget(META_INDEX),
        id: hit._id,
        if_seq_no: hit._seq_no,
        if_primary_term: hit._primary_term,
        body: next,
      });
      advanced += 1;
    } catch (error: any) {
      // Another holder advanced the run first. Its slice and ours carry the
      // same queue ids, so nothing was queued twice; only this write is dropped.
      if (statusOf(error) !== 409) throw error;
      continue;
    }
    if (next.status === 'done' || next.status === 'failed') {
      try {
        await appendActivity(client, {
          targetType: 'rule',
          source: 'automation',
          targetId: next.rule_id,
          user: RULE_BACKFILL_ACTOR,
          action: RULE_BACKFILL_FINISHED_ACTION,
          to: next.status,
          ruleRevision: next.rule_revision,
          details: {
            run_id: next.run_id, requested_by: next.requested_by, scanned: next.scanned, matched: next.matched,
            already_queued: next.already_queued, truncated: next.truncated, ...next.counts,
          },
        });
      } catch (error: any) {
        logger.warn(`wazuh-alert-manager rule backfill ${next.run_id}: completion audit not written: ${error?.message || error}`);
      }
    }
  }
  return advanced;
}
