import { Logger } from '../../../../../src/core/server';
import {
  ALERTS_READ_ALIAS,
  ENRICHMENT_AUTO_ACTOR,
  ENRICHMENT_AUTO_LEASE_ID,
  ENRICHMENT_AUTO_MAX_ATTEMPTS,
  ENRICHMENT_AUTO_MAX_INDICATORS_PER_RECORD,
  ENRICHMENT_AUTO_MAX_RETRY_RECORDS,
  ENRICHMENT_AUTO_SCAN_PAGE,
  ENRICHMENT_AUTO_SETTLE_SECONDS,
  ENRICHMENT_AUTO_STATUS_DOC_ID,
  ENRICHMENT_AUTO_STATUS_DOCUMENT_TYPE,
  ENRICHMENT_AUTO_STATUS_MAX_ERRORS,
  META_INDEX,
} from '../../../common/constants';
import type {
  AlertEnrichmentLookupResponse,
  EnrichmentAutoSettings,
  EnrichmentAutoStatus,
  EnrichmentLookupType,
} from '../../../common/types';
import { canonicalUrl, extractIndicators } from '../../../common/indicators';
import { bandLevelRange, severityRangeClause } from '../../../common/severity';
import type { AlertManagerConfigType } from '../../config';
import { assertManagedWriteTarget } from '../index_namespace';
import { acquireOrRenewLease, holderId, releaseLease } from '../lease';
import { sanitizeBackfillError } from '../sla/due_backfill';
import { lookupAndStoreAlertEnrichment } from './alert_lookup';
import { enrichmentSettings, normaliseEnrichmentAuto } from './settings';

/**
 * Automatic enrichment (v3.1).
 *
 * One replica (the `enrichment_auto` lease holder) ticks every
 * `enrichment.auto.tickSeconds`. The yml key is only the kill-switch; the job
 * does nothing until an administrator enables it under Settings > Enrichment
 * (the `auto` block of the enrichment settings document).
 *
 * A tick reads the projected records that
 *   - are at or above the severity floor (band model of common/severity.ts,
 *     so 4.x levels and 5.0 labels both work),
 *   - are younger than `maxAgeMinutes` (event time),
 *   - carry no verdict yet (no stored `enrichment.worst_verdict`, no native
 *     `threat.matches[].verdict`), and
 *   - were ingested at least ENRICHMENT_AUTO_SETTLE_SECONDS ago,
 * oldest ingestion first, behind a cursor on (`ingested_at`, `alert_uid`).
 * For each record it looks up the chosen indicator types (private / reserved
 * addresses and non-canonical URLs skipped, at most
 * ENRICHMENT_AUTO_MAX_INDICATORS_PER_RECORD per record) through
 * `lookupAndStoreAlertEnrichment`: the same cache, per-source enable flags,
 * egress policy, stored shape and `enrichment_lookup` audit row as an
 * analyst's lookup, with `system:enrichment` as the actor.
 *
 * Attempt marking: the cursor IS the attempt marker. A record is attempted
 * once, when the cursor passes it; no field is written to a record that got
 * no answer. A record whose lookups failed (every source errored, or the
 * write failed) goes to a bounded retry list in the job's state document and
 * is tried again on later ticks, ENRICHMENT_AUTO_MAX_ATTEMPTS times in all.
 * Changing the settings resets the cursor, so the new floor / types / age
 * apply to the records still inside the age window.
 *
 * Budget: at most `maxLookupsPerTick` indicator lookups that ask a source per
 * tick. Lookups answered entirely from the cache are counted separately and
 * do not use the budget; one scan page bounds them.
 *
 * The job runs on its own timer and lease and only reads the projection and
 * writes `enrichment` partial updates, so it never holds up sync.
 */

// ---------------------------------------------------------------------------
// Runtime (what the status route reports for this replica)
// ---------------------------------------------------------------------------

interface Runtime {
  /** null = the job was never started on this replica (plugin not initialised). */
  enabled: boolean | null;
  tickSeconds: number;
}

const DEFAULT_TICK_SECONDS = 30;
let runtime: Runtime = { enabled: null, tickSeconds: DEFAULT_TICK_SECONDS };

/** Record the effective yml config so `GET /enrichment/auto/status` can report it (routes have no config access). */
export function setEnrichmentAutoRuntime(config: Pick<AlertManagerConfigType, 'enrichment'> | null | undefined): void {
  if (config === null) {
    runtime = { enabled: null, tickSeconds: DEFAULT_TICK_SECONDS };
    return;
  }
  runtime = {
    enabled: config?.enrichment?.auto?.enabled !== false,
    tickSeconds: config?.enrichment?.auto?.tickSeconds ?? DEFAULT_TICK_SECONDS,
  };
}

export function getEnrichmentAutoRuntime(): Runtime {
  return { ...runtime };
}

// ---------------------------------------------------------------------------
// Selection
// ---------------------------------------------------------------------------

/** Records the job may still enrich under these settings (the cursor is applied by the caller). */
export function autoEnrichmentQuery(settings: EnrichmentAutoSettings, now: Date): any {
  const filter: any[] = [
    { range: { '@timestamp': { gte: new Date(now.getTime() - settings.maxAgeMinutes * 60000).toISOString() } } },
    { range: { ingested_at: { lte: new Date(now.getTime() - ENRICHMENT_AUTO_SETTLE_SECONDS * 1000).toISOString() } } },
  ];
  // `informational` has no numeric range: it is the "every record" floor.
  const floor = bandLevelRange(settings.minSeverity);
  const severity = floor ? severityRangeClause(floor.min) : null;
  if (severity) filter.push(severity);
  return {
    bool: {
      filter,
      must_not: [{ exists: { field: 'enrichment.worst_verdict' } }, { exists: { field: 'threat.matches.verdict' } }],
    },
  };
}

export interface AutoIndicator {
  type: EnrichmentLookupType;
  value: string;
}

/** The indicators of a record the job looks up: chosen types, public, canonical, bounded. */
export function autoIndicatorsOf(source: any, settings: EnrichmentAutoSettings): AutoIndicator[] {
  const wanted = new Set<string>(settings.indicatorTypes);
  const limit = Math.min(ENRICHMENT_AUTO_MAX_INDICATORS_PER_RECORD, settings.maxLookupsPerTick);
  const out: AutoIndicator[] = [];
  for (const indicator of extractIndicators(source)) {
    if (!wanted.has(indicator.type)) continue;
    if (indicator.tags.includes('private')) continue;
    if (indicator.type === 'url' && canonicalUrl(indicator.value) === null) continue;
    out.push({ type: indicator.type as EnrichmentLookupType, value: indicator.value });
    if (out.length >= limit) break;
  }
  return out;
}

// ---------------------------------------------------------------------------
// State + status doc
// ---------------------------------------------------------------------------

interface RetryEntry {
  alert_uid: string;
  attempts: number;
}

interface StoredState extends EnrichmentAutoStatus {
  holder: string;
  /** `search_after` values of the last record the cursor passed. */
  cursor: any[] | null;
  /** The settings the cursor belongs to; a change resets it. */
  settings_key: string;
  retries: RetryEntry[];
}

const settingsKey = (settings: EnrichmentAutoSettings) =>
  [settings.minSeverity, settings.indicatorTypes.join(','), settings.maxAgeMinutes].join('|');

const count = (value: unknown) => (typeof value === 'number' && Number.isFinite(value) ? value : 0);

function statusFromSource(source: any): EnrichmentAutoStatus | null {
  if (!source || source.document_type !== ENRICHMENT_AUTO_STATUS_DOCUMENT_TYPE) return null;
  return {
    last_tick_at: String(source.last_tick_at ?? ''),
    records: count(source.records),
    looked_up: count(source.looked_up),
    cache_hits: count(source.cache_hits),
    stamped: count(source.stamped),
    errors: Array.isArray(source.errors)
      ? source.errors
          .filter((entry: any) => entry && typeof entry.message === 'string')
          .map((entry: any) => ({ at: String(entry.at ?? ''), message: String(entry.message) }))
      : [],
    backlog: count(source.backlog),
    capped: source.capped === true,
  };
}

async function readState(client: any): Promise<any | null> {
  try {
    const res: any = await client.get({ index: META_INDEX, id: ENRICHMENT_AUTO_STATUS_DOC_ID });
    const source = res?.body?._source;
    return source && source.document_type === ENRICHMENT_AUTO_STATUS_DOCUMENT_TYPE ? source : null;
  } catch (e: any) {
    if ((e?.meta?.statusCode || e?.statusCode) === 404) return null;
    throw e;
  }
}

export async function readEnrichmentAutoStatus(client: any): Promise<EnrichmentAutoStatus | null> {
  return statusFromSource(await readState(client));
}

async function writeState(client: any, state: StoredState): Promise<void> {
  await client.index({
    index: assertManagedWriteTarget(META_INDEX),
    id: ENRICHMENT_AUTO_STATUS_DOC_ID,
    body: { document_type: ENRICHMENT_AUTO_STATUS_DOCUMENT_TYPE, ...state },
  });
}

// ---------------------------------------------------------------------------
// Tick + loop
// ---------------------------------------------------------------------------

/** The lease is renewed after this many records. */
export const ENRICHMENT_AUTO_LEASE_RENEW_EVERY = 10;
const MAX_PAGES_PER_TICK = 3;

type StoredLookup = typeof lookupAndStoreAlertEnrichment;

export interface EnrichmentAutoTickOptions {
  holder: string;
  ttlMs: number;
  now?: Date;
  logger?: Logger;
  /** Test seam: replaces the settings document read. */
  settings?: EnrichmentAutoSettings;
  /** Test seam: replaces `lookupAndStoreAlertEnrichment`. */
  lookup?: StoredLookup;
}

export interface EnrichmentAutoTickResult {
  acquired: boolean;
  /** False when the job is switched off in the settings document. */
  enabled: boolean;
  records: number;
  lookedUp: number;
  cacheHits: number;
  stamped: number;
  failures: number;
  capped: boolean;
}

type RecordOutcome = 'done' | 'retry' | 'budget';

/**
 * One job pass: lease, settings, retry list, then new records behind the
 * cursor until the page limit or the lookup budget is reached. The state
 * document (cursor, retry list, last-tick counters) is written by the lease
 * holder only.
 */
export async function tickEnrichmentAuto(client: any, options: EnrichmentAutoTickOptions): Promise<EnrichmentAutoTickResult> {
  const { holder, ttlMs, logger } = options;
  const now = options.now || new Date();
  const nowIso = now.toISOString();
  const lookup = options.lookup || lookupAndStoreAlertEnrichment;
  const result: EnrichmentAutoTickResult = {
    acquired: false, enabled: false, records: 0, lookedUp: 0, cacheHits: 0, stamped: 0, failures: 0, capped: false,
  };
  const leaseNow = () => (options.now ? now.getTime() : Date.now());
  const renewLease = async () =>
    (await acquireOrRenewLease(client, { leaseId: ENRICHMENT_AUTO_LEASE_ID, holder, ttlMs, now: leaseNow(), logger })).acquired;
  if (!(await renewLease())) return result;
  result.acquired = true;

  const settings = options.settings || normaliseEnrichmentAuto(((await enrichmentSettings.read(client)) as any).auto);
  if (!settings.enabled || settings.indicatorTypes.length === 0) return result;
  result.enabled = true;

  const previous = await readState(client);
  const key = settingsKey(settings);
  let cursor: any[] | null = previous?.settings_key === key && Array.isArray(previous?.cursor) ? previous.cursor : null;
  const pendingRetries: RetryEntry[] = (previous?.settings_key === key && Array.isArray(previous?.retries) ? previous.retries : [])
    .filter((entry: any) => entry && typeof entry.alert_uid === 'string')
    .map((entry: any) => ({ alert_uid: entry.alert_uid, attempts: count(entry.attempts) }));
  const retries: RetryEntry[] = [];
  const errors: string[] = [];
  const fail = (message: string) => {
    result.failures += 1;
    if (errors.length < ENRICHMENT_AUTO_STATUS_MAX_ERRORS) errors.push(message);
  };

  // One record: every chosen indicator, or nothing when the budget cannot
  // cover it (the record then waits for the next tick with its place kept).
  const processRecord = async (alertId: string, source: any): Promise<RecordOutcome> => {
    const indicators = autoIndicatorsOf(source, settings);
    if (!indicators.length) return 'done';
    if (settings.maxLookupsPerTick - result.lookedUp < indicators.length) return 'budget';
    let answered = false;
    let failed = false;
    let stamped = false;
    for (const indicator of indicators) {
      let response: AlertEnrichmentLookupResponse;
      try {
        response = await lookup(
          client,
          { alertId, type: indicator.type, value: indicator.value, user: ENRICHMENT_AUTO_ACTOR },
          { ...(options.now ? { now } : {}), logger, background: true }
        );
      } catch (e: any) {
        // The record is gone (retired) or is no longer the record that was read: nothing to retry.
        const status = e?.meta?.statusCode || e?.statusCode;
        if (status === 404 || status === 400) continue;
        failed = true;
        fail(`${indicator.type} lookup: ${sanitizeBackfillError(e)}`);
        continue;
      }
      const results = response.results || [];
      if (!results.length) continue; // no enabled source supports this type
      if (results.some((entry) => !entry.cached)) result.lookedUp += 1;
      else result.cacheHits += 1;
      if (results.some((entry) => entry.status === 'ok')) answered = true;
      else {
        failed = true;
        fail(`${indicator.type} lookup: source "${results[0].sourceId}" failed`);
      }
      if (response.enrichment?.worst_verdict) stamped = true;
    }
    if (stamped) result.stamped += 1;
    // An answered record is finished even when one source failed: it carries
    // a stored result now, and an analyst can still refresh it by hand.
    return failed && !answered ? 'retry' : 'done';
  };

  let sinceRenewal = 0;
  let leaseHeld = true;
  const keepLease = async (): Promise<boolean> => {
    sinceRenewal += 1;
    if (sinceRenewal < ENRICHMENT_AUTO_LEASE_RENEW_EVERY) return true;
    sinceRenewal = 0;
    try {
      leaseHeld = await renewLease();
    } catch (e: any) {
      leaseHeld = false;
    }
    return leaseHeld;
  };

  const query = autoEnrichmentQuery(settings, now);
  try {
    // (a) Records an earlier tick could not get an answer for. A record that
    //     meanwhile got a verdict or left the age window no longer matches the
    //     query and is dropped from the list.
    if (pendingRetries.length) {
      const attemptsOf = new Map(pendingRetries.map((entry) => [entry.alert_uid, entry.attempts] as [string, number]));
      const res: any = await client.search({
        index: ALERTS_READ_ALIAS,
        body: {
          size: pendingRetries.length,
          query: { bool: { filter: [query, { ids: { values: pendingRetries.map((entry) => entry.alert_uid) } }] } },
          _source: { excludes: ['history', 'ai_analysis', 'automation_action_markers'] },
        },
      });
      for (const hit of res?.body?.hits?.hits || []) {
        const attempts = attemptsOf.get(String(hit._id)) || 1;
        if (!leaseHeld || result.capped) {
          retries.push({ alert_uid: String(hit._id), attempts });
          continue;
        }
        const outcome = await processRecord(String(hit._id), hit._source || {});
        if (outcome === 'budget') {
          result.capped = true;
          retries.push({ alert_uid: String(hit._id), attempts });
          continue;
        }
        result.records += 1;
        if (outcome === 'retry' && attempts + 1 < ENRICHMENT_AUTO_MAX_ATTEMPTS) retries.push({ alert_uid: String(hit._id), attempts: attempts + 1 });
        await keepLease();
      }
    }

    // (b) New records behind the cursor, oldest ingestion first.
    for (let page = 0; page < MAX_PAGES_PER_TICK && leaseHeld && !result.capped; page += 1) {
      const res: any = await client.search({
        index: ALERTS_READ_ALIAS,
        body: {
          size: ENRICHMENT_AUTO_SCAN_PAGE,
          query,
          sort: [{ ingested_at: { order: 'asc' } }, { alert_uid: { order: 'asc' } }],
          _source: { excludes: ['history', 'ai_analysis', 'automation_action_markers'] },
          ...(cursor ? { search_after: cursor } : {}),
        },
      });
      const hits: any[] = res?.body?.hits?.hits || [];
      for (const hit of hits) {
        const outcome = await processRecord(String(hit._id), hit._source || {});
        if (outcome === 'budget') {
          result.capped = true;
          break;
        }
        result.records += 1;
        if (Array.isArray(hit.sort)) cursor = hit.sort;
        if (outcome === 'retry' && ENRICHMENT_AUTO_MAX_ATTEMPTS > 1 && retries.length < ENRICHMENT_AUTO_MAX_RETRY_RECORDS) {
          retries.push({ alert_uid: String(hit._id), attempts: 1 });
        }
        if (!(await keepLease())) break;
      }
      if (hits.length < ENRICHMENT_AUTO_SCAN_PAGE) break;
    }
  } catch (e: any) {
    fail(`scan: ${sanitizeBackfillError(e)}`);
    logger?.warn(`wazuh-alert-manager automatic enrichment: ${String(e?.message || e).slice(0, 500)}`);
  }

  // Only the holder writes the state; a replica that lost the lease leaves it
  // to the new holder (which repeats at most this tick's records, from cache).
  if (!leaseHeld) return result;
  let backlog = 0;
  try {
    // An estimate: the cursor's ingestion instant stands in for its exact
    // position (a total ignores `search_after`).
    const behind = cursor && typeof cursor[0] === 'number'
      ? [{ range: { ingested_at: { gt: cursor[0], format: 'epoch_millis' } } }]
      : [];
    const res: any = await client.search({
      index: ALERTS_READ_ALIAS,
      body: { size: 0, track_total_hits: true, query: { bool: { filter: [query, ...behind] } } },
    });
    const total = res?.body?.hits?.total;
    backlog = count(typeof total === 'number' ? total : total?.value);
  } catch (e: any) {
    logger?.debug(`wazuh-alert-manager automatic enrichment: backlog estimate unavailable: ${sanitizeBackfillError(e)}`);
  }
  try {
    const stored = [...(statusFromSource(previous)?.errors || []), ...errors.map((message) => ({ at: nowIso, message }))]
      .slice(-ENRICHMENT_AUTO_STATUS_MAX_ERRORS);
    await writeState(client, {
      last_tick_at: nowIso,
      holder,
      records: result.records,
      looked_up: result.lookedUp,
      cache_hits: result.cacheHits,
      stamped: result.stamped,
      errors: stored,
      backlog,
      capped: result.capped,
      cursor,
      settings_key: key,
      retries: retries.slice(0, ENRICHMENT_AUTO_MAX_RETRY_RECORDS),
    });
  } catch (e: any) {
    logger?.warn(`wazuh-alert-manager automatic enrichment: status write failed: ${sanitizeBackfillError(e)}`);
  }
  return result;
}

/** Lease TTL for a tick length: three ticks, at least two minutes. */
export function enrichmentAutoLeaseTtlMs(tickSeconds: number): number {
  return Math.max(tickSeconds * 3, 120) * 1000;
}

/**
 * Background loop next to the SLA scanner: one tick every
 * `enrichment.auto.tickSeconds`, overlapping ticks prevented, lease released
 * on stop. Returns the stop function.
 */
export function startEnrichmentAutoJob(client: any, config: AlertManagerConfigType, logger: Logger): () => void {
  setEnrichmentAutoRuntime(config);
  const tickSeconds = config.enrichment?.auto?.tickSeconds ?? DEFAULT_TICK_SECONDS;
  const ttlMs = enrichmentAutoLeaseTtlMs(tickSeconds);
  const holder = holderId();
  let stopped = false;
  let running = false;
  let timer: ReturnType<typeof setTimeout> | null = null;

  const schedule = () => {
    if (!stopped) timer = setTimeout(tick, tickSeconds * 1000);
  };

  const tick = async () => {
    if (stopped || running) return;
    running = true;
    try {
      const result = await tickEnrichmentAuto(client, { holder, ttlMs, logger });
      if (result.lookedUp || result.stamped) {
        logger.debug(
          `wazuh-alert-manager automatic enrichment: ${result.records} record(s), ${result.lookedUp} lookup(s), ${result.cacheHits} from cache, ${result.stamped} with a verdict`
        );
      }
    } catch (e: any) {
      logger.error(`wazuh-alert-manager automatic enrichment: unexpected error: ${sanitizeBackfillError(e)}`);
    } finally {
      running = false;
      schedule();
    }
  };

  schedule();
  return () => {
    stopped = true;
    if (timer) clearTimeout(timer);
    releaseLease(client, { leaseId: ENRICHMENT_AUTO_LEASE_ID, holder, logger }).catch(() => {});
  };
}
