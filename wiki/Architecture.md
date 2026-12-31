# Architecture

## Version 3.0.0 overview

Wazuh Alert Manager is an OpenSearch Dashboards New Platform plugin with server and browser components. One source tree serves both supported Wazuh lines: on **Wazuh 5.0** it reads the `wazuh-findings-v5-*` data streams, on **Wazuh 4.x** it reads the `wazuh-alerts-*` indices. From either source it builds a bounded operational projection and adds workflow (status, assignment, dispositions), cases with tasks, attachments and evidence relationships, automation, SLA enforcement, threat-intelligence enrichment and asset context, notifications, lifecycle controls, reporting and exports, and optional AI analysis.

The central safety boundary is strict: native Wazuh storage is read-only on both lines.

- **On Wazuh 5.0:** `wazuh-findings-v5-*` and `wazuh-events-v5-*` data streams, including their hidden `.ds-` backing indices.
- **On Wazuh 4.x:** `wazuh-alerts-*` indices.

Every plugin write is restricted to the exact `wazuh-alert-status-v2-` and `wazuh-alert-manager-v2-` prefixes, and the write guard additionally refuses every native prefix by name (`wazuh-alerts-`, `wazuh-archives-`, `wazuh-events-`, `wazuh-findings-`, `.ds-wazuh-`, `wazuh-states-`, `wazuh-monitoring-`, `wazuh-statistics-`, `wazuh-case-management-`, `wazuh-threatintel-`, `.wazuh-cti-`, `wazuh-active-responses`).

## One plugin for Wazuh 5.0 and Wazuh 4.x

The same source tree is compiled once per exact OpenSearch Dashboards version. Each build records the Wazuh release it targets (`TARGET_WAZUH_MAJOR` in `common/build_info.ts`), and that decides the only native *source family* the build may read:

| Family | Wazuh | OpenSearch Dashboards | Native source (read-only) | Physical index behind a hit | Severity model | Underlying evidence |
|---|---|---|---|---|---|---|
| `wazuh5_findings` | 5.0.0 | 3.6.0 | `wazuh-findings-v5-*` data streams | `.ds-wazuh-findings-v5-<category>-000001` | label in `wazuh.rule.level` (`informational`, `low`, `medium`, `high`, `critical`) | the finding's `event.index` / `event.doc_id` in a `wazuh-events-v5-*` stream, read on demand |
| `wazuh4_alerts` | 4.12.0–4.14.12 | 2.19.1–2.19.7 | `wazuh-alerts-*` indices | `wazuh-alerts-4.x-2026.12.19` | numeric `rule.level` 0–16 | the alert itself (`full_log`) |

The build target also sets the vocabulary of the browser app: a 5.0 build labels the first Workbench tab **Findings** and the queue **Finding queue**; a 4.x build labels them **Alerts** and **Alert queue**. Routes, field names and plugin index names are identical on both lines.

### One canonical record

A *source adapter* per family (`server/lib/adapters/wazuh5_finding_adapter.ts`, `server/lib/adapters/wazuh4_alert_adapter.ts`) builds the sync query and normalizes each hit into the same bounded canonical record. Cases, evidence, automation, SLA, reporting, lifecycle and the UI consume only that record and do not know which family produced it. Where the two lines differ, the adapters map as follows:

| Canonical field | On Wazuh 5.0 (finding) | On Wazuh 4.x (alert) |
|---|---|---|
| `rule.id` | `wazuh.rule.id` (a UUID; `wazuh.rule.sigma_id` as fallback) | numeric `rule.id`, e.g. `5710` |
| `rule.description` | `wazuh.rule.title` (then `wazuh.rule.name`) | `rule.description` |
| `rule.groups` | `wazuh.rule.tags`, e.g. `attack.t1110`, `wazuh-fim`, `wazuh-generic-1` | classic groups, e.g. `authentication_failed`, `sshd`, `syscheck` |
| `rule.level` / `severity_label` | `rule.level` is **null**; `severity_label` keeps the label verbatim | numeric `rule.level`; `severity_label` is null |
| `agent.*` | `wazuh.agent.{id,name}`, host from `wazuh.agent.host.*` | `agent.{id,name,ip}` |
| Agent groups / labels | `wazuh.agent.groups` on every finding; labels do not exist | groups through the optional `wazuhCore` API client (10-minute cache); `agent.labels` kept |
| `data.srcip`, `data.dstip`, `data.srcuser`, `data.process.name`, `data.url`, `data.hostname`, `syscheck.*_after` | remapped from ECS `source.*`, `destination.*`, `user.*`, `process.*`, `url.*`, `dns.*`, `file.hash.*` | the 4.x decoder fields as written |
| `data.audit`, `data.win` | always null | populated by the auditd / Windows decoders |
| Threat hints | `wazuh.threat.enrichments[]` from the engine (source `wazuh5_engine`) | VirusTotal / Maltiverse sibling alerts (`threat.sibling_of`) and CDB IOC rule ids |
| GeoIP hints | ECS `<entity>.geo.*` / `.as.*` | the indexer pipeline's `GeoLocation.*` |
| `source_index` / `source_id` | the `.ds-wazuh-findings-v5-<category>-NNNNNN` backing index and `_id` | the `wazuh-alerts-*` index and `_id` |
| `event_index` / `event_doc_id` | the underlying event in `wazuh-events-v5-*` | null (no second hop) |
| `native_case` | bounded copy of `wazuh.case.*` (see below) | always null |

Nothing converts a label into a number. Numeric thresholds (rule `minLevel`, the queue's Level min / max filters, SLA tiers) apply to both lines through the one band model in `common/severity.ts`: 0–3 **Low**, 4–6 **Medium**, 7–11 **High**, 12+ **Critical**. A 5.0 `informational` label has no numeric range and counts as Low for SLA purposes; `rule.level` is never synthesised for a finding. The same bands drive the severity badge on both lines (a 5.0 badge shows the band only, e.g. **High**; a 4.x badge shows band and number, e.g. **Critical 12**).

### Native case fields on Wazuh 5.0

A 5.0 finding may carry the native Case Management fields (`wazuh.case.*`). The 5.0 adapter copies a bounded allowlist of them (`id`, `status`, `severity`, `priority`, `tlp`, `title`, up to 20 `tags`, `updated_at`; every value a bounded string, unknown keys dropped) onto the canonical record as `native_case`, and the queue and flyout show it as a read-only **Native case** chip with a link to the Wazuh Cases app (`/app/case-management`, the cases list; the app has no per-case route). Wazuh 5.0 writes no `wazuh.case.id`, so the chip label is normally just **Native case**.

Because an edit in the Wazuh Cases app is a partial update that leaves the finding's `@timestamp` (and so the sync window) untouched, every completed 5.0 window also runs a bounded reconciliation pass (`server/lib/native_case_reconcile.ts`): it searches the findings family for `wazuh.case.updated_at` / `created_at` since its own watermark (meta doc `native_case_reconcile:wazuh5_findings`, 500 findings per tick with checkpoint-and-continue) and applies only `native_case` as a partial update to the already-synced record, so an edit made in Wazuh flows through within a tick or two. `native_case` is deliberately not a plugin-owned field and is **never written back**: the plugin has no write path to findings, and a native case is never a plugin case (`case_id` stays the plugin's own link). 4.x records always carry `native_case: null`, and a 4.x build renders no native-case element at all.

### Source detection every tick

Source detection runs at the start of every sync tick (`server/lib/source_runtime.ts`):

1. `sync.sourceMode` selects the family. `auto` (the default) picks the family the build is compiled for; an explicit `wazuh5_findings` or `wazuh4_alerts` must be eligible for the build, otherwise sync is `blocked`.
2. An optional `sync.sourceIndexPattern` override must stay inside that family: on 5.0 every part must start with `wazuh-findings-v5` (logical data-stream names only, never `.ds-` backing indices, never events); on 4.x every part must start with `wazuh-alerts-`.
3. A read-only probe (`_resolve/index` plus `field_caps`) confirms the pattern resolves to the expected shape with a mapped `@timestamp`. On 5.0 the pattern must resolve to data streams; plain indices are refused rather than guessed. On 4.x indices are the expected shape.

The outcome is recorded in the meta doc `source_state` and shown on **Settings > Data > Storage & lifecycle**:

| Status | On Wazuh 5.0 | On Wazuh 4.x |
|---|---|---|
| `ready` | **Reading Wazuh 5.0 findings from wazuh-findings-v5-\*** | **Reading Wazuh 4.x alerts from wazuh-alerts-\*** |
| `waiting` | the pattern matches no data stream yet; sync starts when Wazuh creates it | the pattern matches no index yet |
| `blocked` | ineligible mode, rejected pattern, plain indices instead of data streams, or no mapped `@timestamp` | ineligible mode, rejected pattern, probe error, or no mapped `@timestamp` |

The plugin never falls back to another pattern or family. Sync cursors are kept per family (meta doc `sync_state:wazuh5_findings` on 5.0, `sync_state` on 4.x), so a 4.x cursor is never replayed against 5.0 findings after a platform upgrade.

## What we reuse from Wazuh

A deliberate rule runs through the 3.0 feature set: **where Wazuh or the bundled OpenSearch plugins already ship a capability, use it rather than rebuilding it**; build only what genuinely has no native equivalent. `docs/trial-features/REUSE-STUDY.md` in the repository records the evidence per decision for both lines.

| Need | What Wazuh 5.0 ships | What Wazuh 4.x ships | What this plugin does |
|---|---|---|---|
| Delivery channels (Slack, Teams, webhook, email, SNS) | The indexer's **Notifications** plugin has channels but no "send" REST API; four disabled placeholder channels; private hosts denied by default (`host_deny_list`) | The same Notifications plugin, likewise without a send API | **Reuse the channels.** The dispatcher delivers through an inline Alerting `_execute` whose action targets the channel. The plugin's own outbox, retries and dead letters stay, because Alerting monitors cannot provide them. A direct HMAC-signed webhook is kept for signed, private-LAN or sub-minute receivers. |
| Email | Notifications `smtp_account` + email channel | The same | **Reuse.** There is no SMTP client in the plugin. |
| Threat-intel lookups | Content Manager syncs the CTI catalog into `wazuh-threatintel-enrichments*`; the engine stamps `wazuh.threat.enrichments[]` on findings; CTI Explorer reads that index locally | Nothing native (the VirusTotal/Maltiverse integrators write *sibling* alerts; CDB IOC lists change the rule id) | **Ingest** every verdict that already exists (5.0 engine enrichments, 4.x sibling alerts and CDB rule ids) and add a built-in `wazuh_cti_local` source that queries the local catalog index on 5.0. **Build** only the cached on-demand lookups (AbuseIPDB, MISP, generic HTTP) and the per-case indicator aggregation, which nothing native does. The Wazuh CTI API is never called. |
| GeoIP | Engine ECS `<entity>.geo.*` / `.as.*` | The indexer pipeline's `GeoLocation.*` (last IP wins) | **Ingest as a hint**, labelled with the database caveat. No lookup is built. |
| Asset context | `wazuh.agent.groups` on every finding; `wazuh-states-*` including SCA | `agent.{id,name,ip}` on alerts; groups only through the server API; `wazuh-states-inventory-*` and `wazuh-states-vulnerabilities-*` | **Ingest** groups (natively on 5.0, through the optional `wazuhCore` API client on 4.x) and read the state indices for the asset chips, with deep links into IT Hygiene, Vulnerability Detection and (4.x only) Configuration Assessment. **Build** only the criticality matcher. |
| CSV export / scheduled reports | OpenSearch Reporting emails a link to an unrendered instance | OpenSearch Reporting: saved-search CSV works but needs `reports_full_access`, corrupts under concurrency, and its scheduler delivers nothing | **Build** the plugin's own CSV routes and a small scheduler that delivers Markdown summaries through the channels above. Provision index patterns and saved searches so Discover and Reporting also work on the plugin's indices. |
| PDF | Module PDFs removed | Module PDFs (a private pdfmake build); Reporting dashboard PDFs rendered browser-side | **Build** printable HTML and Markdown. "PDF" is the browser's own print path; no PDF library is bundled. |
| Case management | `wazuh.case.*` on a single finding (title, tags, status, severity, priority, TLP); no id, grouping, assignee, tasks, timeline, attachments or SLA | None | **Build** the plugin's cases (they are the product). The 5.0 fields are projected **read-only** onto the record and never written back. |
| SLA breach detection | Alerting query/bucket monitors can detect, but cannot reassign or raise severity | The same | **Build** the scanner. |
| Scheduling / leader election | job-scheduler is a Java SPI; its REST lock API is undocumented for the dashboard user | The same | **Build** a small lease on the plugin's meta index. |
| Active response | The Incident Response app and `wazuh-active-responses` | Integrator scripts | **Out of scope** — see [[Security Model|Security-Model]]. |

## Plugin-owned storage

Four data families use read/write aliases and numeric rollover generations, on both lines:

| Family | Read alias | Write alias | Initial generation | Purpose |
|---|---|---|---|---|
| Operational projection | `wazuh-alert-status-v2-read` | `wazuh-alert-status-v2-write` | `wazuh-alert-status-v2-000001` | Selected operational fields of each finding (5.0) or alert (4.x) plus status, assignment, case preview, and workflow metadata. |
| Activity | `wazuh-alert-manager-v2-activity-read` | `wazuh-alert-manager-v2-activity-write` | `wazuh-alert-manager-v2-activity-000001` | Comments and audit activity for alerts and cases. |
| Cases | `wazuh-alert-manager-v2-cases-read` | `wazuh-alert-manager-v2-cases-write` | `wazuh-alert-manager-v2-cases-000001` | Case records, state, ownership, correlation identity, and bounded alert previews. |
| Evidence | `wazuh-alert-manager-v2-evidence-read` | `wazuh-alert-manager-v2-evidence-write` | `wazuh-alert-manager-v2-evidence-000001` | Authoritative case-to-alert relationships and evidence snapshots. |

The following are fixed stores. "Fixed" means that each has one stable index name rather than a rollover alias; it does not mean the documents are immutable.

| Index | Purpose |
|---|---|
| `wazuh-alert-manager-v2-meta` | Sync cursors, source state, leases, lifecycle settings, settings documents, and retirement metadata. |
| `wazuh-alert-manager-v2-rules` | Enabled and disabled automation rules, with their revision snapshots. |
| `wazuh-alert-manager-v2-migration` | Resumable legacy migration checkpoints and validation state. |
| `wazuh-alert-manager-v2-sync-dlq` | Source findings or alerts that could not be projected after retry handling. |
| `wazuh-alert-manager-v2-automation-queue` | Durable automation events and their processing state. |
| `wazuh-alert-manager-v2-automation-dlq` | Automation events that exhausted retry handling. |
| `wazuh-alert-manager-v2-automation-executions` | Idempotency records, worker-lane leases and content-addressed ruleset snapshots. |
| `wazuh-alert-manager-v2-attachments` | Case attachments: links and small files (2 MiB decoded cap, allowlisted media types, base64 body stored but not indexed). |
| `wazuh-alert-manager-v2-task-lists` | Reusable case task sets ("task lists") applied to a case manually or by an automation rule. |
| `wazuh-alert-manager-v2-enrichment-cache` | Cached threat-intelligence verdicts, one document per source, configuration fingerprint, type and value, with an `expires_at`. |
| `wazuh-alert-manager-v2-notifications` | Delivery outbox: one document per (event, channel) with attempts, backoff, claim and dead-letter state. |

The meta index also holds the plugin's settings documents, each written through `plugin_settings.ts` with its secret fields encrypted (key from the `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` environment variable) and masked on read: `ai_settings`, `enrichment_settings`, `asset_settings`, `sla_policy`, `notification_settings`, `report_schedules` (plus `report_run:<id>` for each schedule's last run), `sync_settings`, `source_state`, `saved_objects_bridge`, the per-family sync cursors (`sync_state:wazuh5_findings` on 5.0, `sync_state` on 4.x, plus `native_case_reconcile:wazuh5_findings` on 5.0) and the leases.

Mappings are bounded and versioned. Provisioning is idempotent and applies compatible mapping additions across retained generations. Legacy v1 indices are read-only migration inputs and are retained after migration.

### Provisioning differs by line

- **On Wazuh 5.0:** the cluster pins `cluster.blocks.create_index: true`, so the create-index API is refused for everyone. The plugin detects the `index_create_block_exception`, puts a temporary index template matching only that exact index name (carrying the mappings and aliases), performs one bootstrap write of the document `_wam_bootstrap` so the index auto-creates, deletes that document, and always deletes the template again. The log line reads `Created <index> through a bootstrap write (...)`. This path needs the dashboard's indexer user to hold the installer-created `wazuh_alert_manager_store` role (`indices_all` on `wazuh-alert-status-v2-*` and `wazuh-alert-manager-v2-*`, plus `manage_point_in_time` and `cluster_composite_ops`); without it **Storage & lifecycle** shows **Plugin storage is not provisioned**.
- **On Wazuh 4.x:** the normal create-index API is used. The dashboard indexer user already writes `wazuh-*` through `manage_wazuh_index`, so no store role is created.

Two further installer roles are created on both lines: `wazuh_alert_manager_native_read` (read on `wazuh-states-*` and `wazuh-threatintel-enrichments*`, for asset context chips and the 5.0 `wazuh_cti_local` source; map it to analysts too) and `wazuh_alert_manager_notify` (Alerting `monitor/execute`, Notifications `configs/get` and `feature/publish`, read on `wazuh-alert-manager-v2-notifications*`, for the notification dispatcher). See [[Installation]] and [[Lifecycle-Retention-and-RBAC]].

## Finding and alert synchronization

One dashboard replica at a time acquires a renewable sync lease. The synchronizer resolves the native source for this build (see above), then reads new native findings or alerts with a point-in-time search, a composite `@timestamp` and document-ID cursor, and an overlap window (`sync.overlapSeconds`, default 120).

- **On Wazuh 5.0:** `@timestamp` is mapped as `date_nanos`, so the sort uses `numeric_type: date` to keep the persisted cursor exact in milliseconds. A backing-index rollover of the data stream during a point-in-time window is harmless: the window keeps its frozen view and the next window (with overlap) picks up the new generation. The optional source floor is `sync.minSeverityLabel` (a label at or above which findings are read).
- **On Wazuh 4.x:** the sort is a plain `@timestamp asc, _doc asc`. The optional source floor is `sync.minRuleLevel` (a numeric `rule.level` floor).

Each floor is ignored by the other line's build. Full batches (`sync.batchSize`, default 10,000) trigger an immediate continuation rather than waiting for the next configured interval.

For each batch, the server:

1. reconciles incomplete automation admissions from an earlier interrupted run;
2. captures the applicable saved ruleset snapshot and durably stages automation events for records that are genuinely new (never for overlap replays);
3. writes projections with scripted partial upserts and refreshes them;
4. activates the staged automation events;
5. renews the sync lease; and
6. commits the cursor and watermark (and, on 5.0, runs the native-case reconciliation pass once the window is complete).

The cursor is not advanced before durable automation admission. Re-reading an overlapping source record is safe: partial upserts preserve status, assignment, comments, case links, enrichment verdicts and other analyst-owned state (`PLUGIN_OWNED_FIELDS` in `server/lib/sync_job.ts`); only the `asset` stamp is deliberately re-derived from the current asset settings on every resync. Records that cannot be synchronized enter the sync dead-letter queue instead of silently disappearing.

Only a bounded operational field set is projected. The full raw document remains in Wazuh and is loaded lazily from the trusted `source_index` and `source_id` recorded on the projection. Before any such read the stored index is re-validated against its own family's exact physical-index matcher, so a stale or tampered projection can never point the server at an arbitrary index:

- **On Wazuh 5.0:** `source_index` must match `.ds-wazuh-findings-v5-<category>-NNNNNN`. The server reads the finding and then, only if the finding's `event.index` names a `.ds-wazuh-events-v5-*` or `.ds-wazuh-events-raw-v5-*` backing index, the underlying event.
- **On Wazuh 4.x:** `source_index` must be a plain `wazuh-alerts-*` index; the alert carries its own `full_log` and there is no second hop.

When native retention has already removed the document, the flyout's **Raw JSON** section shows the projection with the callout **Original Wazuh evidence is no longer available**.

## Automation execution

Automation does not execute inline as an unrecorded side effect of cursor advancement. Admitted events contain the identity of an immutable, content-addressed ruleset snapshot. Separately leased worker lanes claim queue items, evaluate that saved snapshot, and perform idempotent actions. Retries, execution records, and the automation dead-letter queue make interruption and recovery visible.

Rules are prospective: they apply as findings or alerts are ingested after a rule is enabled and do not scan historical records retroactively. Rule match fields read the canonical record, so a **Rule IDs** condition takes UUIDs on 5.0 and numeric ids on 4.x, **Rule groups** takes tags such as `attack.t1110` on 5.0 and classic groups such as `authentication_failed` on 4.x, and **Minimum level** applies to 5.0 findings through the severity bands. See [[Automation-Rules]] for trigger, Boolean entity-group, deduplication, cap, and action semantics.

## Cases and evidence

Evidence documents are the authoritative case-to-alert relationship. The `alert_ids` stored on a case is a compatibility preview bounded to 1,000 IDs; `evidence_count` is the exact relationship count. Case detail views paginate the evidence family, so large cases do not require an ever-growing array in one case document.

Creating, correlating, adding, or removing evidence updates the relationship store and the bounded case preview. Migration from legacy releases is resumable and validates relationship counts before relying on evidence-first reads. Cases behave identically on both lines; only the vocabulary of the case flyout follows the build (**Linked findings** on 5.0, **Linked alerts** on 4.x).

## Lifecycle, retirement, restore, and purge

The plugin manages rollover without requiring cluster-wide ISM privileges. Every five minutes it checks the current writers of the four alias-backed families against the configured maximum generation age (`max_age`) and size (`max_size`); the same rollover request is issued to the 5.0 indexer (OpenSearch 3.x) and the 4.x indexer (OpenSearch 2.19).

- **Alert retirement:** the selected source generation is write-blocked and detached. Open and in-progress records are carried into a deterministic live carry generation. Closed records are also carried when an active case or explicit evidence hold requires them; other closed records become archive-only. The retired source remains retained.
- **Activity retirement:** the generation is write-blocked and detached without copying old activity into the live family.
- **Case retirement:** active cases and closed cases still inside case retention are carried. Expired closed cases become archived and can be reopened through the workbench.
- **Evidence retirement:** relationship documents are copied insert-only into the current evidence writer before the retired generation is detached, preserving authoritative case membership without overwriting newer relationships.

Restore is insert-only: an archived record is copied into the current writer only if its ID is absent from the live read alias. An archive is never attached directly to a live alias, and a newer live record is never overwritten. Purge is a separate, privileged, explicit action with reference and retention guards; retirement by itself does not physically delete data. Native storage on either line is never rolled over, retired or purged by the plugin.

See [[Lifecycle-Retention-and-RBAC]] and [[Case-Evidence-and-Case-Lifecycle]] for the operator workflow and safeguards.

## Reporting

Operational reports query the live, unarchived projection and case aliases. Resolution metrics use write-time lifecycle fields and composite pagination for exact results; nothing is estimated from a sample. Archived records do not contribute unless they are restored to the live families. The same collector feeds the Reporting page, the export routes (HTML, Markdown, CSV, JSON) and the scheduled Markdown summaries, so a page and a summary never disagree. Severity breakdowns go through the shared bands, so a 5.0 label and a 4.x level land in the same row. See [[Reporting]].

## Background jobs

Besides the sync job and the automation worker lanes, four lease-based jobs run on exactly one dashboard replica at a time (each takes its lease from `wazuh-alert-manager-v2-meta` through the generic `lease.ts`, renews it as it works, and stops the pass when a renewal is refused):

| Job | Lease | Tick | What it does |
|---|---|---|---|
| SLA breach and escalation scanner | `sla_escalation` | `sla.escalation.tickSeconds`, default 60 | Stamps a breach once per overdue record or case and applies the policy's escalation rules idempotently. |
| SLA due backfill | `sla-due-backfill` | on demand | Recomputes due timestamps as a throttled `update_by_query` task after a policy change (band derived from `severity_label` on 5.0, `rule.level` on 4.x). |
| Notification dispatcher | `notification_dispatcher` | `notifications.dispatcher.tickSeconds`, default 5 | Claims due outbox entries and delivers them through the bound channel, with backoff and dead-lettering. |
| Report scheduler | `report_scheduler` | `reports.scheduler.tickSeconds`, default 60 | Renders each schedule's UTC slot once and stores the Markdown as `report_run:<id>`. |
| Automatic enrichment | `enrichment_auto` | `enrichment.auto.tickSeconds`, default 30 | Looks up the indicators of new records without a verdict, within the budget set under Settings > Enrichment (off there by default). |
| Automation re-admission | `automation_readmission` | fixed, 5 s | Feeds the automation queue with rule runs on existing records and with records whose enrichment verdict was stored after ingestion. Always on, like the automation worker. |

Every one of them except the re-admission driver is optional (`enabled: false` under the matching `wazuh_alert_manager.*` key stops it on that replica) and none is required for the workbench to function. The lifecycle check runs on a fixed five-minute timer and the automation worker lanes lease themselves through the executions index.

## Browser applications and API

The browser provides the **Workbench** (the Findings or Alerts queue, Cases, and Settings for automation, task lists, SLA, notifications, AI analysis, enrichment, assets, reports, background sync, storage and lifecycle) plus **Reporting** for operational metrics. Browser code uses schema-validated plugin routes under `/api/wazuh_alert_manager`; it does not write indices through Console proxy endpoints.

Administrative settings and destructive lifecycle actions use the current Wazuh/OpenSearch Dashboards security context: every state-changing action needs a plugin capability that an administrator assigns to OpenSearch Security role names under **Settings > Administration > Access** (`all_access` and `wazuh_alert_manager_admin` hold all of them; see [[Building a custom role|Custom-Roles]]), and lifecycle management needs `all_access` or `index_management_full_access`. Users without a capability can still read and export the data their index permissions allow. Background ingestion runs as the dashboard service identity, so that identity's access decides what is projected:

- **On Wazuh 5.0:** the installer maps `wazuh_alert_manager_store` (plugin stores), `wazuh_alert_manager_native_read` and `wazuh_alert_manager_notify` to the dashboard user; findings are readable through the existing dashboard grants.
- **On Wazuh 4.x:** the dashboard user's `manage_wazuh_index` already covers `wazuh-alerts-*` and the plugin stores; the installer adds `wazuh_alert_manager_native_read` and `wazuh_alert_manager_notify`.

If users must see different subsets of projected records, apply document-level security separately to the plugin-owned operational indices; native-index restrictions are not automatically inherited by the copy.

## Configuration keys (opensearch_dashboards.yml)

Every key lives under the snake_case path `wazuh_alert_manager.*` in the dashboard's `opensearch_dashboards.yml` (never `wazuhAlertManager`). Nothing is required for a default install, and a yml change needs a `wazuh-dashboard` restart. Secrets are never yml: `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` and `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS` are environment variables on the dashboard service (see [[Installation#environment-variables-on-the-dashboard-service]]).

| Key | Default | Bound | Effect |
|-----|---------|-------|--------|
| `enabled` | `true` | — | `false` disables the whole plugin on this dashboard. |
| `sync.enabled` | `true` | — | Starts the background sync on this replica. The value saved from **Settings > Data > Background sync** (meta document `sync_settings`) overrides it once saved. |
| `sync.intervalSeconds` | `60` | min 15 | Sync cycle length. The saved **Background sync** value overrides it and is bounded 15-3600 by that page and `PUT /system/sync/settings`. |
| `sync.sourceMode` | `auto` | `auto` \| `wazuh4_alerts` \| `wazuh5_findings` | Names the native family to read. `auto` picks the family the build was compiled for; an explicit value must be the same family (a 5.0 build with `wazuh4_alerts`, or a 4.x build with `wazuh5_findings`, reports the source as **blocked** and sync stays stopped). |
| `sync.sourceIndexPattern` | unset | must stay inside the selected family | Optional override of the family's default pattern (`wazuh-findings-v5-*` on 5.0, `wazuh-alerts-*` on 4.x). A pattern outside the family is rejected and sync stops safely. |
| `sync.initialLookbackMinutes` | `10` | min 1 | How far back the first-ever sync window reaches; on 5.0 also where the native-case reconcile starts. |
| `sync.batchSize` | `10000` | 100-10000 | Records fetched per sync page. |
| `sync.minRuleLevel` | unset | — | **Wazuh 4.x builds only:** numeric `rule.level` floor applied at the source; ignored by 5.0 builds. |
| `sync.minSeverityLabel` | unset | `informational` \| `low` \| `medium` \| `high` \| `critical` | **Wazuh 5.0 builds only:** label floor applied at the source (`wazuh.rule.level`); findings at that band or above are projected. Ignored by 4.x builds. |
| `sync.overlapSeconds` | `120` | 0-3600 | Overlap re-read behind the watermark on every cycle, so late-indexed records are not missed. |
| `lifecycle.enabled`, `lifecycle.rolloverAge`, `lifecycle.rolloverPrimarySize`, `lifecycle.operationalRetentionDays`, `lifecycle.activityRetentionDays`, `lifecycle.caseRetentionDays`, `lifecycle.evidenceRetentionDays` | `true`, `7d`, `20gb`, `90`, `365`, `365`, `730` | retention days min 7 / 30 / 30 / 30 | Seed the stored lifecycle policy the first time the meta index is provisioned; afterwards **Storage & lifecycle** is authoritative and a yml change has no effect. See [[Lifecycle, Retention and RBAC#what-each-setting-means|Lifecycle-Retention-and-RBAC#what-each-setting-means]]. |
| `migration.enabled` | `true` | — | Runs the resumable legacy v1 -> v2 migration on start when v1 indices exist. |
| `migration.batchSize` | `1000` | 100-5000 | Documents per migration batch. |
| `migration.shadowWriteDays` | `14` | 0-90 | Accepted by the schema for compatibility; the 3.0 migration code does not read it. Leave the default. |
| `sla.escalation.enabled` | `true` | — | Starts the SLA escalation scanner on this replica (lease-based, one holder). |
| `sla.escalation.tickSeconds` | `60` | 15-3600 | Scanner tick. |
| `sla.escalation.breachNotifyGraceMinutes` | `1440` | 0-43200 | Overdue-backlog grace before `sla.breached` notifications; 0 = notify every stamp. See [[SLA#configuration-keys]]. |
| `notifications.dashboardUrl` | unset | absolute `http`/`https` URL | Makes notification deep links absolute; include `server.basePath`. |
| `notifications.dispatcher.enabled` | `true` | — | Starts the outbox dispatcher on this replica. |
| `notifications.dispatcher.tickSeconds` | `5` | 1-300 | Dispatcher tick. See [[Notifications#configuration]]. |
| `reports.scheduler.enabled` | `true` | — | Starts the scheduled-summary renderer on this replica. |
| `reports.scheduler.tickSeconds` | `60` | 15-3600 | Scheduler tick. See [[Reporting#scheduled-summaries]]. |
| `enrichment.auto.enabled` | `true` | — | Kill-switch for the automatic enrichment job on this replica; the job stays idle until it is turned on in the settings. See [[Enrichment#automatic-enrichment]]. |
| `enrichment.auto.tickSeconds` | `30` | 10-3600 | Automatic enrichment tick. |

Of the `sync.*` keys only `enabled` and `intervalSeconds` have a UI control; `sourceMode`, `sourceIndexPattern`, `initialLookbackMinutes`, `batchSize`, `minRuleLevel`, `minSeverityLabel` and `overlapSeconds` are yml-only. Automation, task lists, SLA targets, notification channels, enrichment sources, asset entries and report schedules have no yml keys at all: they are stored settings edited from the Settings pages.

## Supported builds

Plugin archives are compiled separately because the OpenSearch Dashboards version pin is exact:

| Wazuh | OpenSearch Dashboards | Build target |
|---|---|---|
| 5.0.0 | 3.6.0 | Wazuh 5.0 (`wazuh5_findings`) |
| 4.14.11–4.14.12 | 2.19.7 (see the known issue below) | Wazuh 4.x (`wazuh4_alerts`) |
| 4.14.8–4.14.10 | 2.19.6 | Wazuh 4.x |
| 4.14.5–4.14.7 | 2.19.5 | Wazuh 4.x |
| 4.14.2–4.14.4 | 2.19.4 | Wazuh 4.x |
| 4.14.0–4.14.1 | 2.19.3 | Wazuh 4.x |
| 4.13.0–4.13.1 | 2.19.2 | Wazuh 4.x |
| 4.12.0 | 2.19.1 | Wazuh 4.x |

The artifact is named `wazuhAlertManager-<OSD version>.zip`, and the one-line installer selects it from the running dashboard's exact OSD version (3.6.0 is the Wazuh 5.0 build; 2.19.1 through 2.19.7 are Wazuh 4.x builds). The **source code is identical** across builds, but every ZIP is compiled inside a matching official Wazuh Dashboard source tree and receives that target's exact version stamp and target Wazuh release rather than being relabelled after the fact. See [[Installation#supported-versions]] for the patch-level mapping.

**Known issue on Wazuh 4.14.11 and 4.14.12 (OpenSearch Dashboards 2.19.7):** the dashboard's own `@osd/config-schema` does not enforce bounded-string request checks, so a hand-crafted API request can pass an empty string or a non-string where a `string({ minLength, maxLength })` is declared. The UI never sends such a request; unknown keys, enums, number bounds and array sizes are still rejected, and authorization is unaffected. Worst case is an empty-titled record or a 500 on that one request. Platform bug, not fixed by the plugin; the matching unit assertions are skipped on that target only.

Install the matching archive on every OpenSearch Dashboards node that can serve users. Nothing is installed on Wazuh agents, and a manager-only or indexer-only node does not need the dashboard plugin. See [[Installation]].
