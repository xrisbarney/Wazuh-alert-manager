<!-- Reference page for the 3.0 line, split out of the project README so the README stays a landing page. -->

# What 3.0 and 2.0 added

## Coming in v3.1

**Queue grouping.** The work queue has a **Group by** control: None, Rule,
Agent, Source IP, Severity, Assignee or Technique. Grouped, the queue shows one
row per group with its record count, status split, highest severity, latest
record, distinct agents and unassigned count, under the same filters and time
range as the flat list. Expanding a group loads its records into the normal
grid; **Select all** takes up to 1,000 records of a group for a bulk action,
and the filter icon turns a group into a normal filter. Backed by
`GET /api/wazuh_alert_manager/alerts/groups`, which returns at most 200 groups
and reports the rest as counts. No mapping change.

**Run a rule on existing records.** An enabled, previewed automation rule has a
**Run on existing records** action: pick the last hour, 6 hours, 24 hours or
7 days and the rule is evaluated over the records already in the queue through
the same executor and safety caps as live records. A record the rule has
already evaluated is never acted on twice, a run takes at most 2,000 matching
records (it says when it was cut short) and feeds the queue in small slices so
live automation is not held up. Only that rule runs; bursts follow event time.

**Automatic enrichment and verdict rules.** Enrichment can now run in the
background (off by default; Settings > Enrichment): new records at or above a
severity floor get their indicators looked up through the configured sources
and cache, within a per-run budget, audited as `system:enrichment`. Automation
rules gain an **Enrichment verdict** match condition (every-matching-alert
triggers): a record is evaluated when it arrives with a verdict, or once when
a lookup stores one later.

## What's new in v3.0

**One plugin for Wazuh 4.x and Wazuh 5.0.** The same source tree, plugin id and
`*-v2-*` storage serve both lines. Each artifact is compiled for one exact
OpenSearch Dashboards version and knows which Wazuh line it targets, so a 4.x
build reads `wazuh-alerts-*` and a 5.0 build reads the `wazuh-findings-v5-*`
data streams. Source detection runs every sync tick and its outcome
(`ready` / `waiting` / `blocked`, with the reason) is shown in Storage Health.
5.0 severity labels are kept verbatim in `severity_label`; nothing invents a
numeric level.

On top of that, 3.0 adds:

- **Threat-intelligence enrichment and asset context.** Indicators (IPs,
  domains, URLs, hashes, users, processes, hosts) are extracted from every
  record, aggregated per case, and can be looked up against AbuseIPDB, MISP, a
  generic HTTP source, or — on Wazuh 5.0 — the local CTI catalog
  (`wazuh_cti_local`, reading `wazuh-threatintel-enrichments*`). Verdicts are
  cached, badged in the queue and stored on the alert. Asset criticality rules
  (name / glob / group / 4.x label) stamp `asset.criticality` at sync time, and
  the flyouts show OS, addresses, open ports, vulnerability and SCA chips read
  from `wazuh-states-*` with deep links to IT Hygiene, Vulnerability Detection
  and (4.x) Configuration Assessment.
- **Case structure.** Tasks on a case, reusable **task lists** applied manually
  or by an automation rule, a merged **timeline** (alerts, comments, audit
  events, task due dates), **attachments** (links and small files, 2 MiB cap,
  allowlisted media types) and **dispositions** (true positive / false positive
  / benign / duplicate / undetermined) with a closure reason, propagated from a
  case close onto the alerts it closes. On Wazuh 5.0 a finding's native
  `wazuh.case.*` fields are projected read-only as a "Native case" chip; the
  plugin never writes them back.
- **SLA enforcement.** Per-band assign/resolve targets editable under
  **Settings > SLA**, due timestamps on every alert and case, Due columns with
  Breached / Due-soon badges and quick filters, a background scanner that
  stamps breaches and applies escalation rules (assign, raise severity,
  comment, notify), and "currently breached" / "escalations in period" figures
  in Reporting.
- **Output.** Streaming `GET /alerts/export.csv` and `/cases/export.csv`,
  a per-case report (Markdown or self-contained HTML with a print stylesheet —
  the Print / Save as PDF path), a Reporting export menu (HTML, Markdown, CSV,
  JSON, Print / Save as PDF), scheduled Markdown summaries delivered through
  the notification channels, and optional Discover / OpenSearch Reporting
  index patterns and saved searches.
- **Notifications.** Deliver through the indexer's existing **Notifications**
  channels (Slack, Teams, chime, email, SNS, webhook) via an inline Alerting
  `_execute`, or through a direct HMAC-signed webhook from the dashboard
  server. A durable outbox with backoff, dead letters and an administrator
  retry sits in front of both. Events: `case.created`, `case.assigned`,
  `case.severity_raised`, `case.closed`, `sla.breached`, `sla.escalated`,
  `rule.action`, `report.scheduled`. Automation rules gained a **notify**
  action.
- **UI.** Both flyouts and Settings sit on a collapsible section rail with
  grouped navigation; the case flyout has its own **Assets** section with one
  collapsible row per agent; the Overviews are grouped metadata grids; the
  queues fit a 1280px viewport without horizontal scrolling.

---

## What's new in v2.0

The original plugin (comment tracking, index rollover, audit trail,
dropdown filters, better Lucene handling) is now implemented, plus a fair
bit more:

- **No more manual Dev Tools / cron setup.** The plugin provisions its own
  indices and syncs alerts from `wazuh-alerts-*` on a background timer
  inside the dashboard server process - no ingest pipeline, no external
  cron job, no credentials in a shell script. (The old approach is still
  documented in [deployment](./deployment.md#legacy-external-cron-sync-optional) as a legacy/optional alternative.)
- **Comments** on both alerts and cases.
- **Full audit history** per alert/case: who changed what, and when -
  status changes, assignment changes, case links, comments, AI analysis
  runs, all as one timeline.
- **Dropdown filtering** by status, rule level range, rule ID, agent,
  alert type (`rule.groups`), and assignee - the free-text Lucene box is
  now an optional "advanced" fallback, not the primary way to filter.
- **Multi-select bulk actions**: select alerts in the table to bulk-close,
  bulk-set status, bulk-assign, or create a case from the selection in
  one action.
- **Assignment**: assign an alert or a case to a person, singly or in
  bulk. The picker prefers real dashboard users (via the OpenSearch
  Security plugin's internal users API) but always allows free text, for
  clusters without that API or assignees who aren't dashboard logins.
- **Case management**: a case links any number of alerts together, has
  its own status/severity/assignee/comments/history, and alerts show a
  link back to the case they belong to. Alerts can be added to an
  existing case from either direction: from an alert (a case picker in
  its Overview tab, searchable by title or a pasted case ID) or from a
  case (a search-and-select picker in its "Linked Alerts" tab, by rule
  description, agent, rule ID, or a pasted alert ID) - not just at case
  creation time. Cases also have their own **AI analysis** (summarizes the
  whole case - title, all linked alerts, all comments - not just one
  alert) and a **time-window filter** ("created in the last 24h/7d/...")
  alongside status/assignee/search in the Cases tab.
- **Cross-alert linking**: relate alerts to each other directly (not just
  through a case) from the alert flyout's "Related alerts" section.
- **Full-screen flyouts**: the alert and case detail panels have an
  expand toggle in the header (top-right) to go full width when you need
  the room - e.g. reading the raw JSON or a long AI analysis.
- **Reporting**: a "Reports" tab computes mean time to assign, mean time
  to resolve, and SLA compliance (by a severity-based target) for a
  selected time period, with a per-severity breakdown table - plus a
  cases section (created/open/closed counts, severity breakdown, mean
  time to close) for the same period. See [Reporting and SLA metrics](./reporting.md) for the methodology.
- **AI-assisted analysis**: configure an API key for OpenAI, DeepSeek,
  Gemini, or Anthropic Claude under the "AI Settings" tab, then generate
  a summary/severity assessment/next-steps writeup from an alert's
  "AI Analysis" tab. The key is encrypted at rest (AES-256-GCM) with a
  key you supply via an environment variable, and is never sent to the
  browser - see [AI analysis integration](./ai-analysis.md) before using this.
- **A nav icon**: the plugin has its own logo in the side navigation
  instead of the default generic icon (`public/assets/logo.svg`).
- **Attack Path (first pass)**: a case's "Attack Path" tab extracts the
  hosts/accounts/MITRE ATT&CK techniques involved across its linked
  alerts, groups them into kill-chain phases, and lays them out as a
  chronological timeline - turning a pile of individually-unremarkable
  alerts into a readable incident narrative. See [attack path analysis](./reporting.md#attack-path-analysis) for how it works and **Coming soon** for where this is headed
  (interactive graph view, cross-case path-finding).
- Real server-side routes with request validation, replacing the
  original's direct browser -> `/api/console/proxy` calls (see
  [the security note](./architecture.md#security-note-on-the-original-design)).

---
