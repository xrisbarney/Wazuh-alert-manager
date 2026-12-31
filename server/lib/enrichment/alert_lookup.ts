import { extractIndicators, mergeAlertEnrichment } from '../../../common';
import type { AlertEnrichment, AlertEnrichmentLookupResponse, EnrichmentLookupType } from '../../../common';
import { appendActivity } from '../activity';
import { assertManagedWriteTarget } from '../index_namespace';
import { resolveAlerts } from '../index_resolution';
import { buildSiblingVerdicts } from '../../routes/indicators';
import { canonicalLookupValue, runEnrichmentLookup } from './index';

/** Options of the stored lookup that only the automatic job sets. */
export interface AlertLookupOptions {
  now?: Date;
  logger?: { warn(message: string): void };
  /**
   * Automatic enrichment: do not hold the call until the write is searchable
   * (nobody re-reads the record right after it), and write and audit nothing
   * when every source failed, so a provider outage leaves the record as it
   * was and it can be tried again.
   */
  background?: boolean;
}

/**
 * Run a lookup for one indicator of an alert and store the bounded result on
 * the alert record (`enrichment`, plugin-owned). The value must be an
 * indicator the record (or its 4.x VirusTotal / Maltiverse siblings) carries,
 * so the stored object only ever describes the alert it hangs off. Writes go
 * through the resolved physical index behind the write alias, guarded by
 * `assertManagedWriteTarget`, as a partial update so concurrent status /
 * comment / sync writes are never clobbered, and under `if_seq_no` /
 * `if_primary_term` so concurrent lookups never drop each other's items.
 * When no enabled source supports the type nothing is written or audited.
 */
export async function lookupAndStoreAlertEnrichment(
  client: any,
  input: { alertId: string; type: EnrichmentLookupType; value: string; sourceIds?: string[]; refresh?: boolean; user: string },
  options: AlertLookupOptions = {}
): Promise<AlertEnrichmentLookupResponse> {
  const { alertId, type, value, sourceIds, refresh, user } = input;
  const locations = await resolveAlerts(client, [alertId], true, true);
  const found = locations.get(alertId);
  if (!found) throw Object.assign(new Error('Alert not found'), { statusCode: 404 });

  const canonical = canonicalLookupValue(type, value);
  let siblingMatches: any[] = [];
  if (found.source?.threat?.integration == null) {
    try {
      siblingMatches = (await buildSiblingVerdicts(client, alertId)).matches;
    } catch (e) {
      // Sibling verdicts only widen the accepted set; the record's own indicators still count.
    }
  }
  const known = extractIndicators(found.source, { siblingMatches }).some((item) => item.type === type && item.value === canonical);
  if (!known) {
    throw Object.assign(new Error(`"${canonical.slice(0, 128)}" is not a ${type} indicator of alert ${alertId}.`), { statusCode: 400 });
  }

  const now = options.now || new Date();
  const lookup = await runEnrichmentLookup(client, { type, value: canonical, sourceIds, refresh }, { now, logger: options.logger });
  if (!lookup.results.length) {
    // No enabled source supports this type (or none of the requested ids do):
    // nothing was looked up, so the record and the audit trail stay untouched.
    const existing = found.source?.enrichment;
    return { ...lookup, alertId, enrichment: existing && typeof existing === 'object' ? existing : null };
  }

  if (options.background && !lookup.results.some((entry) => entry.status === 'ok' && entry.result)) {
    const existing = found.source?.enrichment;
    return { ...lookup, alertId, enrichment: existing && typeof existing === 'object' ? existing : null };
  }

  const enrichment = await storeAlertEnrichment(client, alertId, found, lookup, now, options.background !== true);
  await appendActivity(client, {
    targetType: 'alert',
    targetId: alertId,
    user,
    action: 'enrichment_lookup',
    to: `${type}:${canonical}`,
  });
  return { ...lookup, alertId, enrichment };
}

/** Bounded retries for the optimistic-concurrency write of `enrichment`. */
export const ENRICHMENT_WRITE_ATTEMPTS = 5;

/**
 * Merge `lookup` into the alert's stored `enrichment` and write it with
 * `if_seq_no` / `if_primary_term`. Concurrent lookups on the same alert (the
 * flyout's "Lookup all", two analysts) each read the record, merge and write;
 * a 409 means another writer landed first, so the record is re-resolved and
 * the merge redone on the fresh object instead of replacing it with a stale
 * one. The lookup itself is never repeated.
 */
async function storeAlertEnrichment(
  client: any,
  alertId: string,
  initial: { index: string; source?: any; seqNo?: number; primaryTerm?: number },
  lookup: Awaited<ReturnType<typeof runEnrichmentLookup>>,
  now: Date,
  waitForRefresh = true
): Promise<AlertEnrichment> {
  let current = initial;
  for (let attempt = 1; ; attempt++) {
    const enrichment: AlertEnrichment = mergeAlertEnrichment(current.source?.enrichment, lookup, now);
    const guarded = typeof current.seqNo === 'number' && typeof current.primaryTerm === 'number';
    try {
      // wait_for: the flyout re-reads the alert (and the queue re-searches for
      // the badge / filter) right after this call; see routes/alerts.ts bulk-update.
      await client.update({
        index: assertManagedWriteTarget(current.index),
        id: alertId,
        body: { doc: { enrichment } },
        ...(waitForRefresh ? { refresh: 'wait_for' } : {}),
        ...(guarded ? { if_seq_no: current.seqNo, if_primary_term: current.primaryTerm } : {}),
      });
      return enrichment;
    } catch (e: any) {
      const status = e?.meta?.statusCode || e?.statusCode;
      if (status !== 409 || attempt >= ENRICHMENT_WRITE_ATTEMPTS) throw e;
    }
    // Re-read with a realtime GET on the concrete index, not the search-based
    // resolver: the background job writes without `refresh: wait_for`, so a
    // search right after its own previous write (the next indicator of the
    // same record) still returns the old sequence number and every retry
    // would conflict again.
    let fresh: any;
    try {
      fresh = await client.get({ index: current.index, id: alertId });
    } catch (e: any) {
      const status = e?.meta?.statusCode || e?.statusCode;
      if (status === 404) throw Object.assign(new Error('Alert not found'), { statusCode: 404 });
      throw e;
    }
    const doc = fresh?.body ?? fresh;
    if (!doc?.found && doc?._source == null) throw Object.assign(new Error('Alert not found'), { statusCode: 404 });
    current = { index: current.index, source: doc._source, seqNo: doc._seq_no, primaryTerm: doc._primary_term };
  }
}
