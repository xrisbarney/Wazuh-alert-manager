import { PLUGIN_NAME } from '../common';

// Deep link into the Workbench alert queue (`?tab=alerts&q=<lucene>` plus an
// optional `from` / `to` window). The queue reads it once on mount to seed its
// query box and time range; nothing else of the filter state lives in the URL.

export interface QueueLink {
  q?: string;
  from?: string;
  to?: string;
}

const DATE_MATH = /^now(?:[+-]\d+[smhdwMy])?(?:\/[smhdwMy])?$/;
const QUEUE_LINK_Q_MAX = 1000;

function validInstant(value: string | null): value is string {
  if (!value) return false;
  return DATE_MATH.test(value) || !Number.isNaN(Date.parse(value));
}

/** App-relative path of the alert queue with the link applied (prepend the dashboard basePath before use). */
export function queueLinkPath(link: QueueLink): string {
  const query = new URLSearchParams({ tab: 'alerts' });
  if (link.q) query.set('q', link.q);
  if (link.from && link.to) {
    query.set('from', link.from);
    query.set('to', link.to);
  }
  return `/app/${PLUGIN_NAME}?${query.toString()}`;
}

/** The link carried by a location search string; a window is taken only when both ends are valid. */
export function readQueueLink(search: string): QueueLink {
  const params = new URLSearchParams(search);
  const link: QueueLink = {};
  const q = (params.get('q') || '').trim();
  if (q && q.length <= QUEUE_LINK_Q_MAX) link.q = q;
  const from = params.get('from');
  const to = params.get('to');
  if (validInstant(from) && validInstant(to)) {
    link.from = from;
    link.to = to;
  }
  return link;
}

/** Drop the link parameters from the address bar once the queue has taken them. */
export function clearQueueLink(): void {
  try {
    const url = new URL(window.location.href);
    if (!url.searchParams.has('q') && !url.searchParams.has('from') && !url.searchParams.has('to')) return;
    url.searchParams.delete('q');
    url.searchParams.delete('from');
    url.searchParams.delete('to');
    window.history.replaceState({}, '', url.toString());
  } catch (e) {
    // The address bar is cosmetic here; the queue is already seeded.
  }
}

/** Lucene clause matching one technique id on the alert projection (keyword `rule.mitre.id`, both source families). */
export function techniqueQuery(id: string): string {
  return `rule.mitre.id:"${id.replace(/(["\\])/g, '\\$1')}"`;
}
