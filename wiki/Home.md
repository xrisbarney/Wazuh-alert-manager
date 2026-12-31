# Wazuh Alert Manager

> **Using the 2.0 line?** This wiki documents the 3.0 release. The 2.0 line (last release 2.0.4, the version cited in the published evaluation) keeps its own documentation on the [`2.0` branch](https://github.com/xrisbarney/Wazuh-alert-manager/tree/2.0) and at the [`v2.0.4` tag](https://github.com/xrisbarney/Wazuh-alert-manager/tree/v2.0.4); its notes are at [[Release Notes 2.0|Release-Notes-2.0]].

## Install

On the Wazuh Dashboard host, then restart the dashboard:

```bash
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash
```

It picks the artifact for your exact dashboard version (Wazuh 4.12–4.14.12 or 5.0.0), verifies its SHA-256, backs up the current plugin and rolls back on failure. Container? Use the prebuilt image (`ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:<wazuh version>`). Details, pinning and manual steps: [[Installation]].

**One plugin for Wazuh 4.12–4.14 and Wazuh 5.0.** Wazuh Alert Manager is an (unofficial) OpenSearch Dashboards plugin that turns Wazuh alerts (4.x) or findings (5.0) into a working SOC workbench: triage with a real lifecycle, group records into investigative cases, automate the routine handling, enforce SLAs, enrich indicators, notify your channels, and report on what the team is doing.

This wiki documents the **3.0 line** (current release **v3.0.1**; see [[Release Notes 3.0|Release-Notes-3.0]]). The same source tree is compiled once per exact OpenSearch Dashboards version, so the zip for OSD 3.6.0 is the Wazuh 5.0 build and the 2.19.x zips are the Wazuh 4.x builds. Both lines are first-class: every page in this wiki is written for a 5.0 operator and a 4.x operator, and where the two lines differ the page says so.

> ⚠️ **Unofficial** — this plugin is not produced or endorsed by Wazuh Inc. It reads native Wazuh storage read-only and keeps all of its own state in separate `wazuh-alert-status-v2-*` and `wazuh-alert-manager-v2-*` indices; it never writes to native Wazuh storage.
>
> - **On Wazuh 5.0:** it reads the `wazuh-findings-v5-*` data streams (each hit comes from a physical `.ds-wazuh-findings-v5-<category>-N` backing index) and, on demand for a single record, the underlying `wazuh-events-v5-*` event.
> - **On Wazuh 4.x:** it reads the `wazuh-alerts-*` indices.

![Alert queue on the data grid: resizable columns, the Columns / Density / Reset layout controls above the table, operational summaries and filters](images/workbench-alert-queue.png)

## What changes between the two lines

The workbench, routes, settings pages and storage are identical on both lines. The native data is not, and the plugin adapts to it rather than hiding it:

| | **On Wazuh 5.0** | **On Wazuh 4.x** |
|---|---|---|
| Native source | `wazuh-findings-v5-*` data streams, read-only | `wazuh-alerts-*` indices, read-only |
| Name of the unit | **Findings** tab, **Finding queue**, **Finding ID**, **Related findings** / **Linked findings** | **Alerts** tab, **Alert queue**, **Alert ID**, **Related alerts** / **Linked alerts** |
| Severity | A label (`informational` / `low` / `medium` / `high` / `critical`) kept verbatim in `severity_label`; `rule.level` is null; the badge shows the band only (for example **High**) | A numeric `rule.level` 0–16; the badge shows band and number (for example **Critical 12**) |
| Severity bands (SLA targets, rule floors, reports) | Labels map onto the bands directly; `informational` counts as Low | 0–3 Low, 4–6 Medium, 7–11 High, 12+ Critical |
| Rule identity | `rule.id` is a UUID; rule groups are tags such as `attack.t1110`, `wazuh-fim`, `wazuh-generic-1` | `rule.id` is numeric (for example `5710`); rule groups are classic names such as `authentication_failed`, `sshd`, `syscheck` |
| Source-side severity floor | `wazuh_alert_manager.sync.minSeverityLabel` | `wazuh_alert_manager.sync.minRuleLevel` |
| Built-in enrichment | **Wazuh CTI catalog (local)** source (`wazuh_cti_local`) reads `wazuh-threatintel-enrichments*`; a **CTI Explorer** link sits beside every lookup | Not available; AbuseIPDB, MISP and Generic HTTP sources on both lines |
| Native cases | A finding that carries `wazuh.case.*` shows a read-only **Native case** chip with a link to the Wazuh Cases app | Not applicable |
| Asset context | **SCA checks** chip shows real counts from `wazuh-states-sca*` | **SCA checks** chip reads "not indexed on 4.x" and a **Configuration Assessment** deep link is offered instead |
| Roles the installer creates | `wazuh_alert_manager_store` (the indexer blocks the create-index API, so plugin indices are provisioned through a bootstrap write), `wazuh_alert_manager_native_read`, `wazuh_alert_manager_notify` | `wazuh_alert_manager_native_read`, `wazuh_alert_manager_notify` (the dashboard user already writes `wazuh-*`) |

Which family a build reads is decided by the build target; `wazuh_alert_manager.sync.sourceMode` (`auto` | `wazuh4_alerts` | `wazuh5_findings`, default `auto`) only names it explicitly and cannot unlock the other family. **Settings > Data > Storage & lifecycle** shows the live source state as **ready**, **waiting** (the family does not exist yet) or **blocked** (sync is stopped until the source validates). See [[Architecture#one-plugin-for-wazuh-50-and-wazuh-4x]].

## What it does

**Queues and flyouts.** The workbench opens on the **Alerts** (4.x) or **Findings** (5.0) queue: a data grid with a column selector, resizable columns, a **Density** popover, full screen and **Reset layout**, remembered per browser. A Lucene **Query** box, a **Time range** picker and structured filters (status, SLA, severity on 5.0 or level range on 4.x, rule, agent, type, assignee, enrichment verdict, disposition, asset criticality) are applied together. Selecting rows opens a bulk bar to **Set status**, **Assign**, **Add to case** or **Create case from selected**; closing always asks for a disposition and an optional closure reason. **Group by** (rule, agent, source IP, severity, assignee or technique, since 3.0.1) collapses a burst into one row per group that can be expanded, selected or turned into a filter. Each record opens in a flyout with a section rail — **Overview**, **Related alerts** / **Related findings**, **Enrichment**, **AI analysis**, **Comments**, **History**, **Fields**, **Raw JSON** — including a deterministic **Seen before** precedent callout and ranked **Suggested** related records (no LLM). See [[User Guide#the-work-queue-findings-on-50-alerts-on-4x]].

**Cases.** Bundle records into an investigation with severity, status, assignee, description and an SLA due date. The case flyout rail covers **Overview**, **Linked alerts** / **Linked findings**, **Assets**, **Timeline**, **Attack graph** (MITRE ATT&CK techniques and kill-chain phases over an entity graph), **Indicators**, **AI analysis**, **Tasks**, **Attachments**, **Comments** and **History**. Tasks come from reusable **task lists** (Settings > Workflow > Task lists), attachments hold links and files up to 2 MB, and a **Report** menu produces a Markdown or HTML case report or opens a print view for PDF. Closing a case resolves its linked live records with a disposition. See [[User Guide#cases]] and [[Case Evidence and Case Lifecycle|Case-Evidence-and-Case-Lifecycle]].

**Automation rules.** Settings > Workflow > Automation rules evaluates every newly ingested record in match, trigger and action stages: match on rule groups, rule IDs, agents, a minimum level (applied through the severity bands on 5.0) and a minimum asset criticality; trigger per record or on a correlated burst over an entity expression (source IP, user, hash, domain, URL and more); act by creating or extending a deduplicated case (optionally applying a task list), setting a status with a disposition, assigning an analyst and notifying channels. New rules are drafts until someone with the rule-management capability previews the saved definition and enables it; every save is a revision that can be rolled back, an enabled rule can be run once over the records of the last hour to 7 days (**Run on existing records**, 3.0.1), a rule can match on a stored enrichment verdict, and a durable queue with a dead-letter view keeps execution safe across replicas. See [[Automation Rules]].

**SLA.** Settings > Workflow > SLA holds the assign and resolve targets per severity band (defaults Critical 1h, High 4h, Medium 1d, Low 3d). Every record and case gets a due date, both queues show a **Due** column with **Breached** and **Due soon** badges and quick filters, and a lease-based scanner stamps breaches and applies escalations (assign, raise a case's severity, comment, notify) once a percentage of the resolve target has elapsed. Reports cite the targets. See [[Reporting#sla-targets]] and [[User Guide#settings]].

**Enrichment and indicators.** Indicators (IPs, domains, URLs, hashes, users, processes, hosts) are extracted from every record and from every case. Settings > Intelligence > Enrichment configures threat-intelligence sources — AbuseIPDB, MISP, Generic HTTP (JSON) and, on Wazuh 5.0, the built-in **Wazuh CTI catalog (local)** — with encrypted API keys and a verdict cache. Since 3.0.1 an optional background job can look up the indicators of new records above a severity floor (automatic enrichment, off by default). Lookups from a record are stored on it and surface as a **malicious** / **suspicious** badge and an **Enrichment verdict** filter in the queue; lookups from a case's **Indicators** section are session-only. See [[User Guide#settings]] and [[Security Model#outbound-request-policy]].

**Assets.** Settings > Intelligence > Assets defines asset criticality entries (agent name, glob, group, or 4.x agent label) that are stamped on records as they sync, shown as a badge in the queue, filterable, exported to CSV, and usable as a floor in automation rules. Alert and case flyouts add read-only asset context chips — operating system, IP addresses, open ports, vulnerabilities, SCA checks — read from `wazuh-states-*` with deep links into the Wazuh apps; this needs the installer-created `wazuh_alert_manager_native_read` role on the user. See [[User Guide#settings]].

**Notifications.** Settings > Workflow > Notifications binds case, SLA, automation and report events to your existing Wazuh Notifications channels (Slack, Teams, email, webhook, SNS, chime) or to direct HMAC-signed JSON webhooks. Deliveries go through a durable outbox with retries, a **Delivery outbox** panel and an administrator **Retry**. Delivery needs the installer-created `wazuh_alert_manager_notify` role on the dashboard user. See [[Notifications]].

**Reporting and exports.** The **Reporting** app shows the cohort of records that occurred in a period — status donuts, status over time, period-over-period deltas, mean time to assign and resolve, SLA compliance and breakdown by severity, dispositions and false-positive rate by rule, SLA enforcement, cases, and per-analyst workload, performance and leaderboard — plus an **ATT&CK coverage** tab (3.0.1) that lays the MITRE ATT&CK techniques seen in the period out as the enterprise matrix, and an **Export** menu writes HTML, Markdown, CSV, JSON or a print view for PDF. Both queues have **Export CSV** (capped at 10,000 rows), and Settings > Data > Reports defines up to 20 scheduled Markdown summaries delivered to notification channels. See [[Reporting]].

**AI analysis (optional).** Settings > Intelligence > AI analysis stores a bring-your-own key for OpenAI, DeepSeek, Google Gemini or Anthropic Claude, encrypted with `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY`. An analyst then clicks **Generate AI analysis** in a record or case flyout; only an allow-listed projection of the record leaves the network, never raw `data.*` or comment bodies. See [[AI Analysis]] and [[Security Model#ai-egress-boundary]].

**Background sync, storage and lifecycle.** A leader-locked sync job projects native records into the plugin's own stores with a scripted partial upsert that never overwrites workflow state, so N dashboard replicas are safe. Settings > Data > Background sync turns it on or off and sets the interval; Settings > Data > Storage & lifecycle shows the source state, store counts and generations, and lets an administrator roll, retire, restore, reopen or explicitly purge alert, activity, case and evidence generations — retention only marks generations **Due**, nothing is deleted automatically. See [[Architecture]] and [[Lifecycle, Retention and RBAC|Lifecycle-Retention-and-RBAC]].

**Security and RBAC.** Authorization follows the user's effective OpenSearch Security roles: index permissions decide which data a role reaches, and what it may do is a set of 22 plugin capabilities assigned to any role under Settings > Administration > Access since 3.0.1 (for example, manage automation rules without being able to close cases; see [[Building a custom role|Custom-Roles]]), while `all_access` or `index_management_full_access` manages lifecycle. Routes hard-code the indices they touch, write validation refuses every native Wazuh prefix, secrets are encrypted with an environment-variable key and never live in yml, and outbound requests (enrichment sources, webhooks) go through a bounded fetch with an egress allow-list (`WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS`). See [[Security Model]].

## Supported versions

| Wazuh release(s) | OpenSearch Dashboards | Plugin build |
|------------------|-----------------------|--------------|
| 5.0.0 | 3.6.0 | `wazuhAlertManager-3.6.0.zip` |
| 4.14.11–4.14.12 | 2.19.7 | `wazuhAlertManager-2.19.7.zip` (see known issue below) |
| 4.14.8–4.14.10 | 2.19.6 | `wazuhAlertManager-2.19.6.zip` |
| 4.14.5–4.14.7 | 2.19.5 | `wazuhAlertManager-2.19.5.zip` |
| 4.14.2–4.14.4 | 2.19.4 | `wazuhAlertManager-2.19.4.zip` |
| 4.14.0–4.14.1 | 2.19.3 | `wazuhAlertManager-2.19.3.zip` |
| 4.13.0–4.13.1 | 2.19.2 | `wazuhAlertManager-2.19.2.zip` |
| 4.12.0 | 2.19.1 | `wazuhAlertManager-2.19.1.zip` |

OpenSearch Dashboards only loads a plugin whose manifest version matches the running dashboard exactly, so pick the row for your dashboard version. The quickest install is the one-line installer, which reads the installed dashboard's exact OSD version, picks the matching artifact, verifies its SHA-256, backs up the previous plugin, rolls back on failure, and creates the role grants each line needs:

```bash
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash
```

Or download the zip matching the exact dashboard version from the **[Releases page](https://github.com/xrisbarney/Wazuh-alert-manager/releases)**. The source code is identical across builds, but each ZIP is compiled and stamped for one exact OSD version and one Wazuh line: the 3.6.0 build reads the `wazuh-findings-v5-*` data streams, the 2.19.x builds read `wazuh-alerts-*`. See [[Installation]].

> **Known issue on Wazuh 4.14.11 and 4.14.12 (OpenSearch Dashboards 2.19.7).** The dashboard's own `@osd/config-schema` does not enforce bounded-string request checks, so a hand-crafted API request can pass an empty string or a non-string where a `string({ minLength, maxLength })` is declared. The UI never sends such a request; unknown keys, enums, number bounds and array sizes are still rejected, and authorization is unaffected. Worst case is an empty-titled record or a 500 on that one request. Platform bug, not fixed by the plugin; the matching unit assertions are skipped on that target only.

Running the dashboard as a container? Each release in the table also has a prebuilt image, `ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:<wazuh version>`, which is the official `wazuh/wazuh-dashboard` image with the matching plugin preinstalled. See [[Installation#container-deployments-docker--kubernetes]].

## Where to next

- **[[Installation]]** — install or upgrade the plugin on either line, the installer's role grants, or pull a prebuilt container image.
- **[[User Guide]]** — the workbench: the Alerts / Findings queue, Cases, every Settings page (Workflow, Intelligence, Data, About) and the Reporting app.
- **[[Automation Rules]]** — the rule engine in depth: match, triggers, actions, preview and activation, revisions, queue and dead letters.
- **[[SLA]]** — severity bands, assign/resolve targets per band, due dates and the Breached / Due within 1h chips, the escalation scanner and the close-time verdict.
- **[[Enrichment]]** — threat-intelligence lookups: extracted indicators, AbuseIPDB / MISP / Generic HTTP sources, the built-in Wazuh CTI catalog (local) source on 5.0, caching and the queue verdict filter.
- **[[Assets]]** — asset criticality entries (badge, filter, CSV column, automation floor) and the read-only asset context chips from `wazuh-states-*` via the `wazuh_alert_manager_native_read` role.
- **[[Reporting]]** — metrics, SLA targets, dispositions, per-analyst tabs, exports, scheduled summaries, and the Discover / OpenSearch Reporting bridge.
- **[[Notifications]]** — channel kinds, events, roles, direct webhook signing, the outbox and delivery semantics.
- **[[AI Analysis]]** — the optional LLM integration: providers, key storage, and exactly what gets sent.
- **[[Lifecycle, Retention and RBAC|Lifecycle-Retention-and-RBAC]]** — rollover, retirement, restore, retention, and who may administer what.
- **[[Case Evidence and Case Lifecycle|Case-Evidence-and-Case-Lifecycle]]** — what remains live, what is archived, evidence holds, and how a case is reopened safely.
- **[[Security Model]]** — identity, data isolation, secrets at rest, the outbound request policy, and the roles each feature needs.
- **[[Architecture]]** — one plugin for Wazuh 4.x and 5.0, the sync adapters, plugin-owned storage and the background jobs.
- **[[Troubleshooting]]** — common issues on both lines, including the 5.0 "nothing appears in the Findings queue" and provisioning checks.
- **[[FAQ]]** — short answers on scope, versions, data handling and the AI feature.
- **[[Release Notes 3.0|Release-Notes-3.0]]** — what 3.0.0 ships, the support matrix, upgrading from 2.x, and known issues.
- **[[Release Notes 2.0|Release-Notes-2.0]]** — historical notes for the 2.0 line (last release 2.0.4).
- **[[Version 2.0.3 scope (historical)|Roadmap]]** — the historical scope statement of the 2.0 line.
