# Wazuh Alert Manager 3.0

This page documents the 3.0 line, the **3.0.0** release and the **3.0.1**
update: one plugin for Wazuh 4.12 through
4.14 and Wazuh 5.0. The same source tree and the same `*-v2-*` storage serve
both lines: a 4.x build reads `wazuh-alerts-*`, a 5.0 build reads the
`wazuh-findings-v5-*` data streams. Each artifact targets one exact
OpenSearch Dashboards version and the installer picks it for you.

The 2.0 line (last release 2.0.4) stays available and is untouched by this
release; its notes are on [[Release Notes 2.0.3 (historical)|Release-Notes-2.0]].

## 3.0.1

The current release of the 3.0 line. Same supported Wazuh releases, same
storage; no index or mapping migration.

**ATT&CK coverage**

- Reporting has an **ATT&CK coverage** tab: the MITRE ATT&CK techniques seen on
  the alerts or findings of the period, laid out as the enterprise matrix (14
  tactics in kill-chain order, gaps visible) with a sortable technique table.
  It shows detections seen, not rules installed.
- Each technique opens a detail with its status split, true-positive and
  false-positive counts, last seen, top rules and **Open in queue**. The queue
  accepts `?q=<lucene>` (and `from` / `to`) in the URL for that.
- New read-only route `GET /api/wazuh_alert_manager/reports/mitre`. See
  [[Reporting#attck-coverage-tab]].

**Roles and capabilities**

- What a role may do is now a set of 22 plugin capabilities that an
  administrator assigns to any OpenSearch Security role name under
  **Settings > Administration > Access**, in any combination (for example
  "may write automation rules but not close cases"). Data access still comes
  from index permissions.
- New roles `wazuh_alert_manager_admin` (administers the plugin without
  `all_access`) and `wazuh_alert_manager_readonly` (view and export only, with
  a **Read-only access** badge). `install.sh` creates them and
  `wazuh_alert_manager_analyst` on the two plugin prefixes only and maps
  nobody (`--skip-access-roles` to opt out, `--grant-roles` to re-create).
- Those three and `all_access` are fixed presets. With no access policy saved
  nothing changes for existing users; **Users with no listed role** work as
  analysts by default and can be switched to read-only.
- Every state-changing route is checked against one route table, and a 403
  names the missing capability. Lifecycle actions are not capabilities and
  still need `all_access` or `index_management_full_access`.
- `wazuh_alert_manager_admin` also carries `cluster:monitor/task/get` and
  `cluster:admin/tasks/cancel`, which the SLA due-date recalculation needs.
- New page [[Building a custom role|Custom-Roles]].

**Queue grouping**

- The work queue has a **Group by** control (None, Rule, Agent, Source IP,
  Severity, Assignee, Technique), remembered per browser: one row per group
  with its count, status split, highest severity, latest record, distinct
  agents and unassigned count.
- Expanding a group loads its records into the normal grid. **Select all**
  selects up to the 1,000 records a bulk action takes, and the filter icon
  applies the group as a filter. See [[User Guide#grouping-the-queue|User-Guide#grouping-the-queue]].
- New read-only route `GET /api/wazuh_alert_manager/alerts/groups`; the list,
  counts and CSV routes accept `groupBy` with `groupKey` or `groupMissing`.

**Automation**

- **Run on existing records**: an enabled rule whose current definition has a
  successful preview can be run over the records of the last 1 hour to 7 days,
  through the normal queue and executor, never acting twice on a record. At
  most 2,000 matching records per run from the UI (5,000 through the API).
- New match condition **Enrichment verdict** (malicious, suspicious, clean,
  unknown) for every-matching-alert rules. See [[Automation Rules|Automation-Rules]].

**Enrichment**

- **Automatic enrichment** (off by default, **Settings > Enrichment**): a
  background job looks up the indicators of new records at or above a severity
  floor, within a per-run lookup budget. Lookups are audited as
  `system:enrichment`. New yml keys
  `wazuh_alert_manager.enrichment.auto.enabled` and `.tickSeconds`. See
  [[Enrichment#automatic-enrichment]].

**Workbench**

- On Wazuh 5.0 the queue filter and the rule editor ask for a severity instead
  of a numeric level. Wazuh 4.x keeps the level range.
- The linked findings or alerts table of a case shows description, agent and
  rule, severity, status, evidence state and time, with a status summary.
- Long Wazuh 5.0 rule ids are shortened in tables; the full id is in the
  tooltip and the detail view.

**Fixes**

- The SLA due-date recalculation failed with a 403 for a plugin administrator
  who was not `all_access`.
- The ATT&CK tactic names "Defense Impairment" and "Stealth" used by the Wazuh
  5.0 ruleset are shown under Defense Evasion.

**Upgrading from 3.0.0**

- Install as usual: `sudo bash install.sh --version 3.0.1`.
- Re-run `sudo bash install.sh --grant-roles` if the access roles already
  exist, so `wazuh_alert_manager_admin` gains the two task permissions.
- Hard-reload the browser after the upgrade. The dashboard serves plugin code
  from a URL that only changes with the dashboard build, so a cached copy of
  the old plugin can show a blank page.
- Nothing changes for existing users until an access policy is saved.

## Supported releases

| Wazuh release(s) | OpenSearch Dashboards | Release asset |
|------------------|-----------------------|---------------|
| 4.12.0 | 2.19.1 | `wazuhAlertManager-2.19.1.zip` |
| 4.13.0–4.13.1 | 2.19.2 | `wazuhAlertManager-2.19.2.zip` |
| 4.14.0–4.14.1 | 2.19.3 | `wazuhAlertManager-2.19.3.zip` |
| 4.14.2–4.14.4 | 2.19.4 | `wazuhAlertManager-2.19.4.zip` |
| 4.14.5–4.14.7 | 2.19.5 | `wazuhAlertManager-2.19.5.zip` |
| 4.14.8–4.14.10 | 2.19.6 | `wazuhAlertManager-2.19.6.zip` |
| 4.14.11–4.14.12 | 2.19.7 | `wazuhAlertManager-2.19.7.zip` (see [Known issues](#known-issues)) |
| 5.0.0 | 3.6.0 | `wazuhAlertManager-3.6.0.zip` |

**Wazuh 5.0 is supported.** The artifact is built against the 5.0.0 GA
dashboard (OpenSearch Dashboards 3.6.0, the same as rc2); findings sync,
severity labels, cases, automation, enrichment and notifications were
exercised on a live 5.0 stack during the release candidates. 5.0 keeps
`rule.level` null and a label in `severity_label`, so numeric thresholds map
through severity bands.

Install with the one-line installer, which reads the dashboard's exact OSD
version, verifies the SHA-256 of the artifact, backs up the previous plugin
and rolls back on failure:

```bash
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash
# pinned to this release
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash -s -- --version 3.0.0
```

Prebuilt container images are published at
`ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:<wazuh version>` (and
`<wazuh version>-wam3.0.0`); see
[[Installation#container-deployments-docker--kubernetes]].

## What is new since the 2.0 line

### Threat-intelligence enrichment

Indicators (IPs, domains, URLs, hashes, users, processes, hosts) are extracted
from every record and aggregated per case, with lookups against AbuseIPDB,
MISP, a generic HTTP source, or the local CTI catalog on 5.0. Verdicts are
cached, stored on the alert and badged in the queue; keys are encrypted and
every call goes through the egress policy.

### Asset context and criticality

OS, addresses, open ports, CVE and SCA chips from `wazuh-states-*` with deep
links into the Wazuh apps, plus criticality rules stamped at sync time and
usable as a badge, a filter and an automation scope.

### Case structure

Tasks, reusable task lists, a merged timeline, attachments, and Markdown/HTML
case reports alongside CSV export. See
[[Case Evidence and Case Lifecycle|Case-Evidence-and-Case-Lifecycle]].

### SLA tracking

A policy edited in Settings instead of in source, due dates on alerts and
cases, breach detection and escalation.

### Notifications

Delivery channels with an outbox: retries, backoff, dead letters and a manual
retry from the UI. See [[Notifications]].

### Automation rules

Burst and co-occurrence triggers, case routing, cooldown and re-arm, a
preview of what a rule would do before you enable it, and revisions with
rollback. See [[Automation Rules]].

### Reworked queues

Alerts and cases on data grids: resize, show, hide and reorder columns,
change density; the layout is remembered per browser. See [[User Guide]].

## Upgrading from 2.x

In place, no reindex: the plugin applies additive mapping changes on start
(mapping version 25) and creates its new stores itself. Three things to know:

- **Run the SLA due backfill once.** Records projected before the due-date
  fields existed get them only from the backfill. Saving an SLA policy
  schedules it; an administrator can also start it with
  `POST /api/wazuh_alert_manager/sla/backfill`.
- **New role grants.** `install.sh` creates `wazuh_alert_manager_native_read`
  (asset context) and `wazuh_alert_manager_notify` (delivery). Map the first
  to your analyst groups; the installer prints the exact call. Without the
  grants the plugin degrades visibly rather than failing. See
  [[Lifecycle, Retention and RBAC|Lifecycle-Retention-and-RBAC]].
- **New environment variable.** `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS` is
  the only way to reach a private or `.local` enrichment source or webhook
  receiver. `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` is unchanged, but now also
  protects enrichment keys and webhook secrets. See [[Security Model]].

New optional config keys live under the snake_case `wazuh_alert_manager`
path; see [[Architecture]] and the repository `docs/` folder for the full reference.

## Known issues

- On Wazuh 4.14.11 and 4.14.12 (OpenSearch Dashboards 2.19.7) the dashboard's own
  `@osd/config-schema` does not enforce bounded-string request checks, so a
  hand-crafted API request can pass an empty string or a non-string where a
  `string({ minLength, maxLength })` is declared. The UI never sends such a
  request; unknown keys, enums, number bounds and array sizes are still
  rejected, and authorization is unaffected. Worst case is an empty-titled
  record or a 500 on that one request. Platform bug, not fixed by the plugin;
  the matching unit assertions are skipped on that target only.
- Co-occurrence rules keyed on `srcuser` cannot match 4.x `su` events: the 4.x
  decoder does not populate the field. The same rule works on 5.0.
- The critical severity band and real notification transports (Slack, Teams,
  email) are not yet exercised end to end in the lab; delivery is proven
  against a local receiver.
- A rule that matched but acted on nothing still reads "Never" under Last
  fired, and an entity-group edit needs the rule disabled first.
- The Assign-to list comes from the security plugin's internal users, not a
  directory.

Please report anything you hit on the
[issue tracker](https://github.com/xrisbarney/Wazuh-alert-manager/issues).

## Pre-releases

v3.0.0-rc.1 and v3.0.0-rc.2 were the pre-releases that preceded this release;
3.0.0 supersedes both.
