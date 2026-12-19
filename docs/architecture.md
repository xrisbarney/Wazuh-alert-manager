<!-- Reference page for the 3.0 line, split out of the project README so the README stays a landing page. -->

# Architecture

```
common/                 shared TypeScript types + constants (index names, statuses, API root)
server/
  config.ts             plugin config schema (sync + lifecycle + migration defaults)
  plugin.ts             provisions indices, runs legacy migration, starts sync + lifecycle jobs
  lib/
    constants.ts          (in common/) single source of truth for index/alias names
    mappings.ts           explicit v2 index mappings this plugin owns
    provision.ts          idempotent "create index + alias if missing"
    sync_job.ts           copies new native alerts/findings into the v2 alert store on a timer
    source_profile.ts     the two read-only native families: 4.x wazuh-alerts-*, 5.0 wazuh-findings-v5-*
    source_runtime.ts     per-tick source detection (build target + config) -> ready / waiting / blocked
    adapters/             wazuh4_alert_adapter (v2 behaviour), wazuh5_finding_adapter (WCS -> canonical)
    sync_lock.ts          leader-lock doc so N dashboard replicas sync safely
    lifecycle.ts          plugin-managed rollover + retention marking
    alert_retirement.ts   case-safe carry-forward retirement, guarded restore, purge
    activity_retirement.ts  append-only activity generation retire/purge
    legacy_migration.ts   v1 -> v2 migration (v1 stores are read-only inputs)
    index_namespace.ts    fail-closed write-target validation (v2 prefixes only)
    index_resolution.ts   resolve a doc's physical index behind a read alias
    operational_projection.ts  compact projection of a Wazuh alert
    authorization.ts      RBAC: all_access / index_management_full_access gates
    identity.ts           actor identity from the OpenSearch Security plugin only
    history.ts            shared painless snippet for audit-trail append
    opensearch.ts         best-effort "who is the logged in user" lookup
    ai_providers.ts       one function per AI provider's HTTP API
    egress/               boundedFetch + validateEgressUrl; AI egress allowlist projection
                          (raw _source cannot cross the AI boundary)
    native_read.ts        read-only search of native indices outside the alert family
    wazuh_api.ts          optional wazuhCore server-API client (4.x agent groups)
    lease.ts              generic leader lease for the background jobs
    plugin_settings.ts    typed settings docs in the meta index, secrets encrypted + masked
    http_download.ts      downloadResponse + CSV escaping/streaming helpers
    attack_graph.ts       entity/kill-chain/hop extraction from a case's alerts
    case_report.ts        per-case Markdown/HTML report; attack_graph_svg.ts renders it
    case_timeline.ts      merged case timeline (alerts, comments, audit, task dues)
    case_tasks.ts         pure task-list operations; task_lists.ts the reusable sets
    enrichment/           threat-intel sources, cache, providers
    assets/               asset criticality matcher; asset_context.ts the state chips
    sla/                  policy, due backfill, escalation scanner
    notifications/        settings, outbox, dispatcher, transports, emitters, rule action
    report_schedules/     metrics, Markdown/HTML/CSV/JSON render, scheduler
  routes/
    alerts.ts             search/count/bulk-update/get/related/suggested/precedent/export.csv
    comments.ts           comments + audit on an alert or a case
    cases.ts              case CRUD + linking alerts + timeline + report + export.csv
    case_tasks.ts         tasks on a case; task_lists.ts reusable task lists + apply
    attachments.ts        case attachments (links + small files)
    evidence.ts           case-alert relationships, holds
    attack_path.ts        attack graph / kill chain for a case
    indicators.ts         per-case indicator aggregation
    enrichment.ts         enrichment settings, lookup, per-source test
    assets.ts             asset context chips from native wazuh-states-*
    sla.ts                SLA policy, due backfill, escalation status
    notifications.ts      channel settings, outbox, retry, dispatcher status
    filters.ts            dropdown option aggregations
    ai.ts                 AI settings + on-demand analysis generation
    users.ts              real dashboard users, for the assignee picker
    reports.ts            SLA / MTTA / MTTR metrics, schedules, export
    rules.ts              automation (correlation) rules CRUD + preview
    system.ts             storage health, lifecycle settings, rollover, retirement, restore, purge
public/
  assets/logo.svg         side-nav icon
  services/api.ts         typed HTTP client for all of the above
  components/             one component per concern (filter bar, bulk actions,
                          alert/case flyouts, comments thread, AI panels,
                          assignee/case pickers, alert multi-picker, reports,
                          attack path view, storage/lifecycle workbench, ...)
```

## Data model

The plugin owns a set of **v2** indices, all auto-created (and aliased) on first
server start. It never writes to Wazuh's native storage — 4.x `wazuh-alerts-*`
indices and 5.0 `wazuh-events-v5-*` / `wazuh-findings-v5-*` data streams are
read-only evidence sources. A build compiled for Wazuh 4.x reads alerts; a
build compiled for Wazuh 5.0 reads findings and follows a finding's
`event.index` / `event.doc_id` to its underlying event only when an analyst
opens it. Both produce the same bounded canonical record (plus
`source_family`, and for 5.0 the verbatim `severity_label`, since 5.0 rule
levels are labels rather than the 4.x 0–16 integers).

**Alias-backed families** (read alias, write alias, numeric rollover generations
starting at `-000001`):

| Family | Purpose |
|---|---|
| `wazuh-alert-status-v2-{read,write}` | Aliases over numbered alert generations. Each document is a bounded operational projection plus workflow state (status, assignee, disposition, SLA due dates, enrichment, asset, native-case projection). |
| `wazuh-alert-manager-v2-activity-{read,write}` | Aliases over numbered comment/audit generations, keyed by `alert_id` or `case_id`. |
| `wazuh-alert-manager-v2-cases-{read,write}` | Aliases over numbered case generations. Cases keep an exact `evidence_count`, nested `tasks[]`, applied task lists and bounded alert-ID/history previews. |
| `wazuh-alert-manager-v2-evidence-{read,write}` | Aliases over the authoritative, paginated case-alert relationship family, including provenance, holds, lifecycle state, compact snapshots and trusted archive locations. |

**Fixed single indices** (one stable name, no rollover; the documents are still
mutable):

| Index | Purpose |
|---|---|
| `wazuh-alert-manager-v2-meta` | Internal state and settings documents: sync cursor(s), leases/leader lock, lifecycle settings, AI settings, enrichment sources, asset rules, SLA policy, notification channels, report schedules and their last runs, source state, retirement records. |
| `wazuh-alert-manager-v2-rules` | Automation rule definitions and revisions. |
| `wazuh-alert-manager-v2-task-lists` | Reusable case task sets ("task lists") applied to a case manually or by a rule. |
| `wazuh-alert-manager-v2-attachments` | Case attachments: links and small files (2 MiB decoded cap, allowlisted media types, base64 body stored but not indexed). |
| `wazuh-alert-manager-v2-enrichment-cache` | Cached threat-intel verdicts, keyed by `sha256(source:type:value)` with an `expires_at`. |
| `wazuh-alert-manager-v2-notifications` | Delivery outbox: one document per (event, channel) with attempts, backoff and dead-letter state. |
| `wazuh-alert-manager-v2-migration` | Legacy v1 -> v2 migration progress/checkpoint. |
| `wazuh-alert-manager-v2-sync-dlq` | Dead-letter queue for alerts that fail to sync. |
| `wazuh-alert-manager-v2-automation-{queue,executions,dlq}` | Durable ingestion-time work, idempotent execution records and recoverable failures. |

The authoritative list is `MANAGED_INDICES` in `server/lib/provision.ts`; the
names themselves live in `common/constants.ts`.

Legacy v1 indices (`wazuh-alert-status`, `wazuh-alert-manager-comments`,
`wazuh-alert-manager-cases`, `wazuh-alert-manager-meta`, `wazuh-alert-manager-rules`)
are read-only migration inputs and are retained after migration.

Write validation is fail-closed to the exact prefixes `wazuh-alert-status-v2-` and
`wazuh-alert-manager-v2-` — an over-privileged service account cannot turn a
programming mistake into a write against a native Wazuh index.

The background sync job (`server/lib/sync_job.ts`) copies new alerts using a
**scripted partial-update upsert**, not a full-document reindex — so a status
change, comment, or case link you've already recorded on an alert is never
clobbered if that alert's timestamp falls into a later sync window.

## Rollover, retention, retirement, and restore

`server/lib/lifecycle.ts` rolls over generations (plugin-managed, so a stock
Wazuh install needs no cluster-wide ISM policy privileges). Retention only marks
older generations "due" for review — it never deletes automatically. An
administrator then retires a generation, which carries forward every
`open`/`in_progress` alert. A closed alert is carried only while it belongs to an
active case or has an evidence hold; closed-case evidence otherwise remains
represented by its evidence record and archive location. Retirement atomically
swaps the read alias and retains the write-blocked source. A guarded, idempotent restore copies only IDs
missing from the live store back into the current writer — it never overwrites a
newer live record. Purge is the sole permanent deletion and always requires a
separate explicit confirmation.

## Security note on the original design

The original plugin called `/api/console/proxy` directly from the
browser with a client-controlled `path` and request body - any
authenticated dashboard user (or an XSS payload) could use that to run
arbitrary read/write queries against *any* index, not just
`wazuh-alert-status`. This version replaces every one of those calls with
a dedicated, schema-validated server route that hard-codes which index it
touches and what shape of request it accepts.

---
