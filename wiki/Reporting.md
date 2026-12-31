# Reporting

![The Reporting app: cohort date picker, status tiles, charts and response outcomes](images/reporting.png)

The **Reporting** app is the second entry of the **Wazuh alert manager** navigation group (after the Workbench). It summarises the records and cases that *occurred* in a time window you choose, with their current status and outcomes, and every figure is an exact OpenSearch aggregation over the live, unarchived stores. Plugin 3.0 ships one Reporting app for both Wazuh lines:

- **On Wazuh 5.0** the records are findings read from `wazuh-findings-v5-*`; the page header reads "Operational outcomes for findings that occurred in the selected cohort." Severity comes from the finding's label (`informational` / `low` / `medium` / `high` / `critical`, kept in `severity_label`).
- **On Wazuh 4.x** the records are alerts read from `wazuh-alerts-*`; the header reads "... for alerts ...". Severity comes from the numeric `rule.level`.

Only that header line follows the build's terminology. Inside the page, in the analyst tabs, in every export and in the case report the word is always **alerts** (tiles such as **Alerts in cohort**, callout "N alerts occurred in this cohort"), whichever line you run. Read "alerts" as "findings" on 5.0.

Everything on this page is read-only and runs as the signed-in user, so a report or export never shows more than the queues would.

## Before you start

| Need | Why | Where |
|------|-----|-------|
| Any signed-in user | The Reporting app and the **Export** menu are read-only. Scheduled summaries need the **Report schedules** capability (`settings.reports`), which the `all_access` and `wazuh_alert_manager_admin` roles hold. | [[Installation#role-grants]], [[Building a custom role|Custom-Roles]] |
| Notification channels | A scheduled summary is delivered through a channel id from **Settings > Workflow > Notifications**. | [[Notifications]] |
| `wazuh_alert_manager.reports.scheduler.*` and `notifications.dashboardUrl` in `opensearch_dashboards.yml` (optional) | Turn the scheduler off or change its tick; set the dashboard URL so links in delivered summaries resolve. | [[Architecture#configuration-keys-opensearch_dashboardsyml]] |
| SLA targets (optional) | The SLA tiles and the breach figures are empty until targets are set. | [[SLA]] |

## Picking a cohort

1. Open **Reporting** from the left navigation (breadcrumb *Wazuh alert manager > Reporting*).
2. In the **Cohort** toolbar pick a window with the date picker: a quick range (the default is the last 7 days, `now-7d` to `now`) or an absolute start and end. The picker's own update button reloads; the same range can be refreshed with the refresh button.
3. Hover the **(i)** next to **Cohort** for the scope statement that applies to every figure: *"Operational metric over live, unarchived alerts and cases only. Archived alerts and cases are excluded; retired activity can make timing incomplete. This is not an immutable compliance record."*

The page loads two windows: the one you chose and the equal-length window immediately before it, so that the tiles can show a **▲/▼ %** delta "vs prior period" (the chip reads **No prior data** when the earlier window cannot be computed). Colour encodes better/worse, not direction: a rising mean time to resolve is red, a rising SLA compliance is green.

The window is applied to the record's `@timestamp` (occurrence time) for alerts/findings and to `created_at` for cases, on both lines.

## Severity on both lines

Every per-severity figure goes through the one band model of `common/severity.ts`, so a 5.0 label and a 4.x level land in the same row:

| Band | On Wazuh 5.0 (`severity_label`) | On Wazuh 4.x (`rule.level`) |
|------|-------------------------------|------------------------------|
| Critical | `critical` (alias `severe`) | 12 and above |
| High | `high` (alias `major`) | 7–11 |
| Medium | `medium` (alias `moderate`) | 4–6 |
| Low | `low` (alias `minor`) | 0–3 |
| Informational | `informational` (aliases `info`, `informative`) | no numeric range; never populated |

Consequences you will notice:

- **SLA tiers are four bands.** The SLA policy has Critical / High / Medium / Low targets only. On 5.0 an `informational` finding is treated as Low for its due date, its close-time verdict and the scanner; a label is classified by the *lowest* level of its band (low 0, medium 4, high 7, critical 12), so a label-only finding never claims a stricter tier than the equivalent 4.x alert.
- **The Targets line shows level ranges only on 4.x.** Under **SLA breakdown by severity** a 4.x build prints "Targets: Critical (level 12+) 1h · High (level 7-11) 4h · ..."; a 5.0 build prints "Targets: Critical 1h · High 4h · ..." with no ranges.
- **Exports list five bands.** The *Alert volume* table of the HTML / Markdown / CSV / JSON export and of every scheduled summary has rows `Informational`, `Low (0-3)`, `Medium (4-6)`, `High (7-11)`, `Critical (12+)` on both lines; only 5.0 findings ever count in the Informational row.
- **Rule identity differs.** "Top rules" and "False-positive rate by rule" aggregate on `rule.id`: numeric ids such as `5710` on 4.x, UUIDs on 5.0.

## Overview tab

### Cohort and status

![The Reporting overview for the selected period](images/reporting.png)

- Callout **"N alerts occurred in this cohort"**, then tiles **Alerts in cohort** (with the prior-period delta), **Currently open**, **Currently in progress**, **Currently closed**. The status counts are the records' status *now*, not their status at the time.
- **Alert cohort by day** — an area chart of records by occurrence date.
- **Current disposition by occurrence date** — a stacked daily chart of the current status (Open / In progress / Closed) of the records that occurred on each day. It is not the historical status as of that date.
- **Current cohort disposition** — a donut of the same three statuses with a centre total.

### Response outcomes

Three tiles, each with a delta chip and a population line, exact for the live cohort ("Disposition is evaluated now; reopened alerts are excluded"):

| Tile | Exact definition | Population |
|------|------------------|------------|
| **Mean time to assign** | Average of `reporting.assign_minutes`: minutes from the record's `@timestamp` to its **first explicit assignment** (`reporting.first_assigned_at`). Bulk status changes are not assignments. | "N alerts with assignment history" = cohort records that carry `reporting.first_assigned_at`. |
| **Mean time to resolve** | Average of `reporting.resolve_minutes`: minutes from `@timestamp` to the close that stamped `reporting.closed_at`. A reopened record has these fields cleared and drops out. | "N currently closed alerts with resolution history" = cohort records with `status: closed` and `reporting.resolve_minutes`. |
| **SLA compliance** | Share of that resolved population whose `reporting.sla_met` is true, i.e. `resolve_minutes` ≤ the resolve target of the record's severity band under the policy in force **at close time**. Green at 90 % or more, amber from 70 %, red below; **N/A** when nothing was resolved. | Same as mean time to resolve. |

These come from bounded write-time fields (`reporting.*` on the operational record) that every close and assignment path stamps, so nothing here depends on hit limits or sampling.

### Timing coverage notice

Records assigned or closed before the write-time reporting fields existed have nothing to average until the resumable **reporting backfill** has materialised them (it starts on every dashboard start, works through the records in pages of 500 and resumes where it left off). While any such record is in the cohort the Overview shows the warning **"Some timing is unavailable for this cohort"** with the exact counts: *"Resolution or assignment timing is unavailable for X closed and Y assigned alerts that predate the write-time reporting fields (their activity history is no longer live). Their timing and SLA figures are omitted rather than estimated."* The same two counts appear as `coverage.closedMissingReporting` / `coverage.assignedMissingReporting` on the metrics payload and as an italic note under the SLA summary of every export and scheduled summary. The notice disappears by itself once the backfill is through; a record whose activity history was retired before the backfill reached it stays uncounted.

### Dispositions

The **Dispositions** block sits between the response outcomes and the SLA breakdown; the exports and scheduled summaries carry the same figures under `## Dispositions`.

- **Alerts closed by disposition** is a donut of the records closed *in the selected period*, by the outcome recorded at close time (see [[User Guide#closing-with-a-disposition|User-Guide#closing-with-a-disposition]]). "Closed in the period" means `status: closed` with the write-time close stamp `reporting.closed_at` inside the window, so it follows the close time rather than the occurrence time, and a reopened record drops out. A record closed without a disposition (before the feature existed, or by an API client that sent none) counts as **Undetermined**.
- **False-positive rate by rule** lists, for the same closed records, the top 25 rules by closed count (columns **Rule**, **Description**, **Closed**, **False positives**, **Rate** = `false_positive / closed`). It is exact inside each listed rule; rules outside the 25 most closed are not listed. Empty text: "No alerts were closed in this period."

Payloads: `dispositions { true_positive, false_positive, benign, duplicate, undetermined }` and `falsePositiveByRule[{ rule_id, description, closed, false_positive, rate }]`. A rule whose false-positive rate stays high is the signal to tune or silence it in Wazuh; the plugin does not silence detections itself.

### SLA breakdown by severity

A table with columns **Severity**, **Resolved**, **Within SLA**, **Breached**, **Compliance**, one row per SLA tier that has resolved records (`reporting.sla_tier`, stamped at close time as Critical / High / Medium / Low). The subtitle is the **Targets:** line described above, suffixed **(default policy)**, **(policy saved by <user>)** or **(custom policy)**. Empty text: "No closed alerts with a resolution time in this period yet."

### SLA enforcement

Three tiles plus a table, fed by `GET /reports/metrics` like the rest of the page (the exports and summaries repeat them under `### SLA enforcement`):

- **Currently breached (alerts / cases)** is a live count taken when the page loads, *not* bound to the window: open or in-progress records and non-closed cases that carry the scanner's `sla.breached_at` stamp **or** whose resolve due date (`reporting.sla_due_at` for records, `sla_due_at` for cases) is already in the past, even if the scanner has not ticked yet. A case with no `sla_due_at` (created by automation, or before due dates existed) counts once `created_at` plus its band's resolve target has passed, exactly as the scanner treats it. The line underneath splits the figure by band ("By severity: Critical 2 · High 1") or says "Nothing is breached right now."
- **Breaches in period** counts the `sla_breached` activity events whose time falls in the window (one per record or case, when its due date first passed), split "N alerts, N cases".
- **Escalations in period** counts the `sla_escalated` activity events in the window, with a table **Escalation** / **Rule id** / **Applied** (the name and id as recorded on the event, so a renamed or deleted rule keeps the name it had when it fired). With no escalation rules in the policy the table is replaced by "No escalation rules are configured. Add them under Settings > SLA ..."; when rules exist but none fired, "No escalations were applied in this period."

All three are exact aggregations with explicit bounds (at most 50 escalation buckets; the policy holds 20 rules) and read the activity read alias, so they also cover records archived since. Only live activity generations are searched: events in retired activity generations are not counted, so a window reaching past `lifecycle.activityRetentionDays` undercounts. If the activity or a status alias is missing the figures read zero rather than failing the page. Payloads: `slaCurrentlyBreached { asOf, alerts, cases, byBand }`, `slaBreachesInPeriod { total, alerts, cases }`, `slaEscalationsInPeriod { total, byEscalation[{ id, name, count }] }`.

### Cases

Cases *created* in the window (`created_at`), with their current status: tiles **Cases created**, **Currently open**, **Currently in progress**, **Currently closed** and **Mean time to close** ("Based on N closed cases": the average of `closed_at − created_at`, computed in OpenSearch, over the cohort's cases that are closed now), plus a **Cases by severity** donut (Low / Medium / High / Critical; case severity is the same keyword on both lines). Empty text: "No cases created in this period." If the case aggregation fails the section shows **Case metrics could not be loaded**.

## Per-analyst tabs

All four tabs use complete composite pagination over the assignee keyword, so every analyst is listed however many there are. Assignment is `assigned_to` for the workload and `reporting.assignee_at_close` (the assignee at the moment of closing) for resolution figures.

- **Workload** — "Alerts currently assigned to each analyst in this period, by status. Exact counts." Columns **Analyst**, **Open**, **In progress**, **Closed**, **Total**. Empty prompt: "No assigned alerts in this period".
- **Performance** — **Analyst**, **Resolved**, **Mean time to resolve** for analysts with at least one resolved record; otherwise "No alerts have been resolved by an assigned analyst in this period."
- **Cases by analyst** — "Cases owned by each analyst, created in this period." Columns **Analyst**, **Open**, **In progress**, **Closed**, **Total**, **Mean time to close**. Empty: "No assigned cases in this period".
- **Leaderboard** — "Analysts ranked by alerts resolved in this period (exact)": the top 25 by resolved count with columns **#** (ranks 1–3 badged), **Analyst**, **Resolved**, **Assigned**, **Avg resolve**.

## ATT&CK coverage tab

Which MITRE ATT&CK techniques the cohort's alerts (findings on 5.0) were mapped to. It reflects **detections seen in the period, not rules installed**: a technique appears once a rule mapped to it fires, and an empty tactic column means nothing was detected there, not that nothing can be. The tab loads its own data (`GET /reports/mitre?from&to`, the same `@timestamp` cohort as the rest of the page) when you open it.

- **Tiles** — **Techniques observed**, **Tactics touched** (n of 14), **With a MITRE mapping** (share of the cohort whose rule carries at least one technique) and **Busiest technique**.
- **Matrix** — one column per enterprise tactic in kill-chain order, Reconnaissance to Impact. All 14 are always shown; a tactic with no detections is muted and reads "None observed". Each cell is a technique (id, name, count), busiest first, shaded on a single-hue log scale; the number in the cell is the exact count. A technique that belongs to several tactics appears under each. On a narrow window the matrix scrolls sideways inside its own box.
- **Technique detail** — click a cell (or focus it and press Enter) for the open / in progress / closed split, true-positive and false-positive counts, last seen, the top three rules and **Open in queue**, which opens the Workbench queue on all statuses, the same period and the query `rule.mitre.id:"<id>"`.
- **Techniques table** — the same data as a sortable list: **Technique**, **Tactics**, **Total**, **Open**, **FP rate** (false positives over the technique's closed records) and **Last seen**.

Things to know:

- A record with several techniques counts once under each, so the cells add up to more than the mapped total. Sub-techniques (`T1136.001`) are their own cells.
- Tactic names are normalized to the 14 enterprise tactics; a technique whose stored tactics are none of them (ICS or mobile, for example) is listed in the table only.
- A technique's tactics come from the records that carry it alone. When every record of a technique also carries another one, the tactics of those records are used and the detail says so.
- At most 300 techniques are returned, busiest first. Beyond that the page says so and the technique tile becomes an estimate.
- The coverage is not part of the page export or the scheduled summaries.

## Accuracy notes

- **Exact, not sampled.** Totals, status, timing, SLA, dispositions, enforcement, cases and every per-analyst table are OpenSearch aggregations (`track_total_hits`, filter buckets, composite paging) over `wazuh-alert-status-v2-read` and `wazuh-alert-manager-v2-cases-read`. The payload says so: `exact: true`, `alertBasis` / `timingBasis` / `caseBasis` = `exact_cohort`.
- **Live and unarchived only.** Archived generations are excluded. Retiring an alert generation removes its records from the cohort; restoring them brings them back, so historical windows can change after a restore. Retired activity generations stop contributing to **Breaches in period** / **Escalations in period** and to the backfill of old timing.
- **Timing is write-time.** A close stamps `closed_at`, `resolve_minutes`, `assignee_at_close`, `sla_tier` and `sla_met`; a first assignment stamps `first_assigned_at` and `assign_minutes`; a reopen clears the close fields. Records that predate these fields are covered by the backfill and flagged by the coverage notice until then.
- **Current operational view, not an audit record.** When you need a fixed snapshot, use the **Export** menu (next section): it renders exactly the cohort the page shows.
- If any aggregation fails, the whole metrics request fails with the OpenSearch status (toast **Failed to load report**) rather than returning partial figures; only the SLA enforcement and disposition requests tolerate a missing alias (they count zero).

## SLA targets

The targets are editable with the **SLA policy** capability (`settings.sla`) under **Settings > Workflow > SLA** (stored in the plugin's meta index as the `sla_policy` document; `GET /sla/policy` is readable by every signed-in user, `PUT /sla/policy` needs `settings.sla` and is audited as `sla_policy_updated`). Analysts see the targets only through Reporting's **Targets:** line. These are the built-in defaults, in effect until someone saves a policy:

| Severity band | On Wazuh 5.0 (label) | On Wazuh 4.x (level) | Assign within | Resolve within |
|---------------|----------------------|----------------------|---------------|----------------|
| Critical | `critical` | 12+ | 15 minutes | 1 hour |
| High | `high` | 7–11 | 1 hour | 4 hours |
| Medium | `medium` | 4–6 | 6 hours | 24 hours |
| Low | `low` and `informational` | 0–3 | 18 hours | 3 days |

A changed target applies to records closed from then on and to the targets the Overview cites; records closed earlier keep the SLA verdict recorded at close time. Each dashboard replica caches the policy for up to 60 seconds. There is no `informational` tier and no yml key for targets; the only yml keys are the scanner's `wazuh_alert_manager.sla.escalation.{enabled,tickSeconds,breachNotifyGraceMinutes}`.

### Due timestamps

Every record gets two due timestamps when it is first projected into the queue: `reporting.sla_due_at` (`@timestamp` plus the resolve target of its band) and `reporting.assign_due_at` (`@timestamp` plus the assign target). Both adapters stamp them through the same band model, so a 5.0 label-only finding gets the same targets as the equivalent 4.x level; a record with neither a level nor a recognised label has no due date. Cases get `sla_due_at` = `created_at` plus the resolve target of the case severity, recomputed when the severity is changed (cases created by an automation rule carry no `sla_due_at`; the enforcement figures and the scanner still treat them as due at `created_at` plus the band target). A sync replay never moves a due date.

Saving a policy whose targets changed schedules a due-date backfill (`sla_due_backfill` in the meta index) that recomputes both alert fields for every open and in-progress record as a throttled server-side task; `GET /sla/backfill` shows its progress and `POST /sla/backfill` lets a holder of `settings.sla` start it again (202 while it runs; a run that reports `partial` or `failed` can simply be started again). There is no button for it in the UI. Closed records and cases are never backfilled. The queues show a **Due** column (sortable; **Breached** and **Due soon** badges, the latter within 60 minutes of the due date) with the **Breached** and **Due within 1h** quick filters, the flyouts show the same countdown, and the CSV exports carry the raw timestamps.

### SLA escalation

A background scanner (one dashboard replica at a time, through the `sla_escalation` lease; `wazuh_alert_manager.sla.escalation.enabled`, default on, `tickSeconds`, default 60, range 15–3600, and `breachNotifyGraceMinutes`, default 1440: a record overdue for longer than that is stamped but sends no `sla.breached` notification, see [[Notifications]]) runs two passes every tick:

- **Breach.** Every open or in-progress record whose `reporting.sla_due_at` has passed, and every non-closed case whose `sla_due_at` has passed (or, without one, whose `created_at` plus its band's resolve target has passed), gets one `sla_breached` activity event and then a `sla.breached_at` stamp exactly once, with an **SLA breached** row in its history. The event is written before the stamp, so an interrupted tick can leave an event the next tick completes, never a stamped record without its event. At most 5,000 records and 5,000 cases are stamped per tick; the rest follow on the next tick. The stamp is never cleared: a reopened or reassigned record does not breach twice.
- **Escalation.** The **Escalations** editor under **Settings > SLA** holds up to 20 rules, each with a target (alerts or cases), a threshold (percentage of the band's resolve target that has elapsed), a condition and one or more actions. The threshold is evaluated against the *current* policy: a record is a candidate once its start time (`@timestamp` for records, `created_at` for cases) is older than `resolve target × threshold / 100`, so a changed target applies on the next tick, before the due-date backfill has run. Conditions: **Any**; **Unassigned**; **Untouched** (unassigned, still open, never assigned and no history entry by anyone other than the scanner itself). Actions run in this order under the actor `system:sla`: **assign to** (sets the assignee and moves an open record to in progress, recording the first assignment for the metrics above), **raise severity** (cases only; one band up, capped at critical, due date recomputed from `created_at`), **comment** (`{{id}}`, `{{severity}}`, `{{due_at}}` and `{{escalation}}` are substituted) and **notify** (the rule's `sla.escalated` notification goes to these channel ids of **Settings > Notifications** instead of the channels bound to the event; the editor's help text still says "nothing is sent yet", which is stale: delivery happens once Notifications is enabled). Each rule is applied at most once per record (`sla.escalated[]` marker, written after the `sla_escalated` activity event), the flyouts show **Escalated: <rule names>** and the history an **applied an SLA escalation** row. Every write re-checks the record at write time, so two rules in one tick or two dashboards never append duplicate rows. At most 500 records are escalated per tick; the remainder follows next tick.

5.0 label-only findings go through the same band model, so a `high` finding is escalated with the High target exactly like a 4.x level 7–11 alert. `GET /sla/escalation/status` (any signed-in user) answers the last tick of the lease holder (`last_tick_at`, `breached_alerts`, `breached_cases`, `escalated`, the last ten sanitised `errors`, `capped`) with this replica's `enabled` and `tickSeconds`; **Settings > SLA** shows the same line under the Escalations panel. The lease `holder` is returned only to holders of `settings.sla`.

## Getting data out

Four paths, all read-only and all running as the signed-in user:

| What | Where | Formats |
|---|---|---|
| The current alert/finding or case queue | **Export CSV** in the queue toolbar | CSV, streamed with `search_after`, up to 10,000 rows |
| One case in full | **Report** in the case flyout header | Markdown, self-contained HTML, Print / PDF |
| This Reporting page's window | **Export** in the Reporting header | HTML, Markdown, CSV (UTF-8 with BOM), JSON, Print / Save as PDF |
| A recurring summary | **Settings > Data > Reports** | Markdown, delivered to channels and downloadable |

No PDF is generated on the server anywhere: "PDF" is always the browser's *Save as PDF* destination from a print view, and no PDF library is bundled.

### Exporting the Reporting page

![The Export menu of the Reporting header](images/reporting-export-menu.png)

![The server-rendered HTML export of the Reporting overview, opened as a page for printing](images/reporting-export-html.png)

1. Set the cohort window you want preserved.
2. Click **Export** in the **Cohort** toolbar (disabled while the page is loading or has no data).
3. Pick **Download HTML**, **Download Markdown**, **Download CSV** or **Download JSON**. The browser saves `wam-report-<YYYY-MM-DD>-<from>_<to>.<html|md|csv|json>`, e.g. `wam-report-2026-11-21-now-7d_now.html`.
4. For a PDF pick **Print / Save as PDF**: it opens the HTML report in a new tab and calls the browser's Print dialog; choose *Save as PDF* as the destination.

All four formats are rendered by `GET /reports/export?from&to&format` from one section model over exactly the cohort the page shows, so the numbers never disagree between formats or with the page. Sections, in order: **Alert volume** (total, the five-band severity table, per-day table), **Status breakdown**, **Dispositions** (+ **False-positive rate by rule**), **SLA summary** (compliance, mean times, assigned / resolved counts, "SLA breached (resolved in range)", the Tier / Met / Breached table, the **SLA enforcement** subsection and the coverage note when timing is missing), **Top rules** (10, by `rule.id`), **Top agents** (10), **Cases** (opened in range, mean time to close, **Open cases by severity (now)**) and **Analyst workload** (top 10 by total, with mean time to resolve). The title is "SOC report"; the subtitle names the window (UTC), the generation time and, when the security plugin names you, "by <user>".

- **HTML** is self-contained (inline CSS, no script unless printing; each section starts on a new page when printed; footer "Wazuh Alert Manager <version> · window ... · generated ...") and served with `X-Content-Type-Options: nosniff` and a per-response Content Security Policy that allows only the plugin's own nonce'd print trigger.
- **Markdown** is the same document a scheduled summary stores.
- **CSV** is one file: title rows, then each section as a `# <title>` line, subheadings as `## ...`, tables as header + rows, blocks separated by an empty line.
- **JSON** is `{ generated_at, generated_by, plugin_version, window: { from, to }, metrics, extras }`.

The prior-period delta chips exist only on the page; no export carries them. Charts are on-screen only; exports contain tables.

### Exporting a queue as CSV

1. In the **Findings** (5.0) / **Alerts** (4.x) queue or the **Cases** queue, apply the filters and time range you want; the export follows the *applied filters*, never the row selection.
2. Click **Export CSV** in the queue header. The browser saves `wam-alerts-<YYYY-MM-DD>.csv` or `wam-cases-<YYYY-MM-DD>.csv`.
3. If more than 10,000 rows match, the server sets `x-wam-truncated: true` and the queue toasts **Export truncated** ("The CSV holds the first 10,000 matching rows. Narrow the filters or time range to export the rest."). Rows are streamed newest first in pages of 1,000.

Alert/finding columns, in order: `id`, `timestamp`, `status`, `assignee`, `severity`, `rule.level`, `severity_label`, `rule.id`, `rule.description`, `agent.id`, `agent.name`, `data.srcip`, `data.dstip`, `asset.criticality`, `enrichment.worst_verdict`, `reporting.sla_due_at`, `case_id`, `disposition`, `last_updated`.

- **On Wazuh 5.0** `severity` is the band, `severity_label` is the finding's label verbatim and `rule.level` is empty; `rule.id` is a UUID.
- **On Wazuh 4.x** `severity` is the band, `rule.level` is the numeric level and `severity_label` is empty; `rule.id` is numeric.

Case columns: `id`, `title`, `status`, `severity`, `assignee`, `created_by`, `created_at`, `updated_at`, `closed_at`, `alert_count`, `disposition`, `sla_due_at`.

Every non-numeric cell whose text begins with `=`, `+`, `-`, `@`, a tab or a carriage return is prefixed with a single apostrophe and then quoted, so a spreadsheet renders the exported value as text instead of executing it; numbers are trusted as-is so `-7` stays a number. Lines end in CRLF, the response is `content-disposition: attachment` with `cache-control: no-store`. (Routes: `GET /alerts/export.csv`, `GET /cases/export.csv`, with the same query parameters as the list routes.)

### The case report

1. Open the case and click **Report** in the flyout header.
2. Pick **Download Markdown** or **Download HTML** (saved as `wam-case-<id>-<YYYY-MM-DD>.md|html`; toast **Report downloaded**), or **Print / PDF** to open the HTML inline in a new tab with the Print dialog, then choose *Save as PDF*.

The report is one read-only pass (`GET /cases/{id}/report?format=markdown|html`) with the sections **Summary** (case id, status, severity, assignee, created by, updated, closed, linked-alert count with "+ (report capped at 5000)" when truncated, then **Description**), **Disposition** (only when a disposition or closure reason exists), **Tasks** (checkbox list; only when tasks exist), **Timeline** (capped at 500 entries), **Linked alerts (N)** (up to 5,000, oldest first: Time, Alert id, Rule, Description, Severity, Agent, Source IP, Status, Record = live / archived / snapshot), **Indicators**, **Enrichment verdicts**, **MITRE ATT&CK**, **Attack graph** (an inline SVG in HTML; the Markdown lists the entities instead), **Attachments** (metadata and SHA-256 only, never bytes) and **Comments** (capped at 500; 20,000 characters each).

- **On Wazuh 5.0** the Linked alerts **Severity** column shows the finding's label (`high`, `informational`, ...) because findings have no numeric level; rule ids are UUIDs.
- **On Wazuh 4.x** it shows the numeric level; rule ids are numeric.

The HTML report carries `nosniff` and a nonce CSP exactly like the Reporting export. There is no scheduled or emailed case report and no CSV/JSON/DOCX variant; for a CSV of a case's records call `GET /api/wazuh_alert_manager/alerts/export.csv?caseId=<case id>` (there is no case filter in the queue's filter panel; `caseId` is an API-only parameter of the list and export routes).

## Scheduled summaries

**Settings > Data > Reports** (page title **Scheduled summaries**) holds up to 20 schedules, each rendering the Reporting metrics for its range as a Markdown summary at a UTC slot, storing the last run and delivering it to notification channels. Opening the page and creating, editing, saving and running schedules need the **Report schedules** capability (`settings.reports`), which the `all_access` and `wazuh_alert_manager_admin` roles hold and an administrator can grant to any other role under **Settings > Administration > Access** (see [[Building a custom role|Custom-Roles]]). Other users see **Report schedules are administered by Wazuh administrators**; the last-run download routes stay open to every signed-in user.

![Settings > Data > Reports: scheduled summaries with cadence, range and delivery channel](images/settings-reports.png)

### Creating a schedule

1. Open **Settings > Data > Reports** and click **New schedule** (disabled at 20 schedules or while another editor is open). The editor opens with the defaults name **Daily summary**, id `daily-summary`, daily at 07:00 UTC, range 1 day, no channels, enabled.
2. Fill in **Name**; **Id** (lower-case letters, digits, `-` and `_`, unique; it names the stored run, so renaming an id discards its last run); **Cadence** (**Daily** or **Weekly**, which adds **Day (UTC)**); **Hour (UTC)** (0–23); **Range (days)** (1–90, ending at the slot); **Notification channels** (comma-separated ids of channels defined under **Settings > Notifications**, at most 20; unknown or disabled ids are skipped and logged); **Enabled** (On / Off).
3. Click **Apply**, then **Save** on the page (the **Unsaved changes** callout and **Discard** appear while the list is dirty; the **Next slot** column reads "save to compute" until then). Saving replaces the whole list, is audited as `report_schedules_updated` and deletes the stored run of every schedule removed or renamed.

The table shows **Name** (with the id), **Cadence**, **Range**, **Enabled** (On / Off), **Next slot** ("paused" for a disabled schedule), **Last run** (badges **Never**, **Stored**, **Stored (truncated)**, **Failed**, or **Last attempt failed** when an older stored run still exists) and **Actions**: **Run now** (play icon: "Render this schedule now for its current slot"; "Save first to run the saved schedule" while dirty), **Download** ("Download the last stored report as Markdown" / "No stored run to download"), **Edit** and **Remove**.

### How runs happen

- **Slots are UTC only.** No local time zone, no DST, no cron: a schedule at hour 6 renders at 06:00 UTC; a weekly schedule renders at that hour on its **Day (UTC)**. The range is `rangeDays` days ending at the slot.
- **One replica renders.** The scheduler (`wazuh_alert_manager.reports.scheduler.enabled`, default true; `tickSeconds`, default 60, range 15–3600) holds the `report_scheduler` lease in the meta index; only the holder renders. A slot is rendered **once** however many ticks or replicas see it: the run document `report_run:<id>` stores the slot it covers and a tick skips a schedule whose stored slot equals the due slot.
- **Missed slots.** A slot missed while the dashboard was down is rendered at the next tick; older missed slots are **not** back-filled. Only the last run per schedule is kept.
- **Failures never overwrite the last good report.** The error, failed slot and attempt count are merged into the run document, **Download** keeps serving the previous Markdown, and the slot is retried up to three times before the schedule waits for its next slot. Both outcomes are audited (`report_schedule_run`, `report_schedule_failed`). Invalid stored entries are dropped with a log warning so the other schedules still run.
- **Content.** Exactly the figures `GET /reports/metrics` serves the Overview tab plus the export extras (five-band volume, top ten rules and agents, open cases by severity now, breached count) in the same section order as the HTML/Markdown export, titled with the schedule's name and introduced as "Daily/Weekly SOC summary covering the N days from ... to ... (UTC)". Stored Markdown is cut at 256 KiB with the note "_Report truncated at the stored size cap._" (badge **Stored (truncated)**).
- **Run now** renders the due slot immediately with the signed-in user's own client, stores it (so the scheduler does not render the same slot again) and delivers it like a scheduled run.
- **Download** saves the last run as `wam-report-<id>-<slot day>.md` (`GET /reports/schedules/{id}/last-run.md`; `GET /reports/schedules/{id}/last-run` returns the metadata). A 404 says "has not run yet" or "has no stored report yet (last attempt failed: ...)".
- **Delivery.** After a successful render the run goes out as the `report.scheduled` notification event to the schedule's channel ids only, with the report name, slot, a link to the Markdown download (absolute when `wazuh_alert_manager.notifications.dashboardUrl` is set) and the Markdown itself cut at 24 KiB. The outbox id is deterministic per schedule, slot and channel, so a **Run now** of an already-delivered slot is a silent duplicate. Notifications must be enabled globally under **Settings > Notifications**; see [[Notifications]].

Scheduled summaries render Markdown only: there is no scheduled HTML / CSV / JSON / PDF, no e-mail attachment, no scheduled queue CSV and no scheduled case report.

## Discover and OpenSearch Reporting

The plugin's own CSV export, case reports, page exports and scheduled summaries do not depend on anything below. This section is for teams that also want the stock **Discover** and **Reporting** apps to work on the plugin's indices.

On every start, after provisioning its indices, the server upserts four saved objects through the dashboard's internal saved-objects repository, with fixed ids so links stay stable:

| Saved object | Id | Definition |
|--------------|----|------------|
| Index pattern | `wam-alerts` | `wazuh-alert-status-v2-read`, time field `@timestamp` |
| Index pattern | `wam-cases` | `wazuh-alert-manager-v2-cases-read`, time field `created_at` (cases have no `@timestamp`) |
| Saved search | `wam-open-alerts` | `status:open OR status:in_progress` on `wam-alerts`, newest first, columns `agent.name`, `rule.description`, `severity_label` (Wazuh 5.0 builds) or `rule.level` (4.x builds), `status`, `assigned_to` |
| Saved search | `wam-open-cases` | `status:open OR status:in_progress` on `wam-cases`, newest first, columns `title`, `status`, `severity`, `assigned_to`, `created_at` |

The **Discover and Reporting** card on **Settings > Data > Background sync** shows the bridge state (**Checking**, then the outcome badge), the buttons **Alerts in Discover** / **Cases in Discover** / **Open Reporting**, a **Refresh status** link and, on a 4.x build, links to the two saved searches and to **Saved objects**. On a 4.x build the first button reads **Alerts in Discover** whichever noun the queue uses; on a 5.0 build the same button reads **Open Discover** (next bullet).

- **On Wazuh 5.0 (OpenSearch Dashboards 3.6.0)** no Discover deep links are built: the card shows plain app links (**Open Discover**, **Open Reporting**) and the note *"Deep links are hidden because the Discover URL shape of OpenSearch Dashboards 3.6.0 is not known to this build; pick wam-alerts from the index pattern selector in Discover."* The index patterns and saved searches are still provisioned and work from inside Discover.
- **On Wazuh 4.x (OpenSearch Dashboards 2.19.x)** the card deep-links into Discover on `wam-alerts` and `wam-cases` with the saved-search columns and a 24 h / 30 d time range, and to the two saved searches (`#/view/<id>`).

Behaviour and limits on both lines:

- **Global tenant only.** The internal repository writes to the dashboard's global saved-objects index (`.kibana`). With the security plugin's multi-tenancy, a user working in a private tenant will not see these objects and has to create their own patterns there.
- **Never the default.** No default index pattern is set or changed; Wazuh's own pattern stays the default.
- **Rewritten only on upgrade.** The bridge records the version it wrote in the plugin meta index (document `saved_objects_bridge`) and leaves the four objects alone until that version changes or an object has been deleted. Edits you make to the saved searches survive restarts until a release bumps the version. If the version record cannot be read, the bridge only recreates missing objects, reports `error`, and retries on the next start instead of overwriting edited objects.
- **Status visibility.** `GET /system/version` returns `savedObjectsBridge` (`indexPatterns: ok | skipped | error`, `message`); the per-object detail and error text are shown only with the **System maintenance** capability (`system.maintain`).
- **Never fatal.** Failures (no write access to the saved-objects index, missing `.kibana`, tenancy errors) are logged at `warn` and the plugin starts anyway; the card then shows **Index patterns could not be provisioned** / **Index patterns were not provisioned** with the message.
- **Roles.** Analysts need `kibana_user` to read saved objects, plus read access to `wazuh-alert-status-v2-*` and `wazuh-alert-manager-v2-*`. OpenSearch Reporting's saved-search CSV and dashboard PDF additionally require `reports_full_access`. OpenSearch Reporting's own scheduled reports deliver nothing on 4.x, so use the plugin's scheduled summaries and CSV export for delivery.
- **Field list.** The patterns are created with an empty `fields` attribute, which is what Reporting requires to exist; Discover refreshes the field list itself when the pattern is first opened. Reporting's CSV buffers the whole result; prefer the plugin's streaming `GET /alerts/export.csv` for large exports.

## Known issue on Wazuh 4.14.11 and 4.14.12

The report-schedule routes declare bounded strings (schedule id and name, channel ids). On Wazuh 4.14.11 and 4.14.12 (OpenSearch Dashboards 2.19.7) the dashboard's own `@osd/config-schema` does not enforce bounded-string request checks, so a hand-crafted API request can pass an empty string or a non-string where a `string({ minLength, maxLength })` is declared. The UI never sends such a request; unknown keys, enums, number bounds and array sizes are still rejected, and authorization is unaffected. Worst case is an empty-titled record or a 500 on that one request. Platform bug, not fixed by the plugin; the matching unit assertions are skipped on that target only. The plugin's own semantic validation of schedule ids and names still runs on every target.
