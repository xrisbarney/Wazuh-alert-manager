# Wazuh Alert Manager v3.0.1

## ATT&CK coverage

- Reporting has a new **ATT&CK coverage** tab: the MITRE ATT&CK techniques seen
  on the alerts or findings of the selected period, laid out as the enterprise
  matrix (all 14 tactics in kill-chain order, gaps visible), with a sortable
  technique table. It shows detections seen, not rules installed.
- Each technique opens a detail with its status split, true-positive and
  false-positive counts, last seen and top rules, plus **Open in queue**.
- The Workbench queue accepts `?q=<lucene>` (and `from` / `to`) in the URL to
  seed its query box and time range once on load.
- New read-only route `GET /api/wazuh_alert_manager/reports/mitre?from=&to=`.
  No mapping change: it aggregates the existing `rule.mitre.*` keyword fields.

## Roles

- New plugin roles: `wazuh_alert_manager_admin` administers the plugin without
  `all_access` (lifecycle still needs `all_access` or
  `index_management_full_access`); `wazuh_alert_manager_readonly` can read and
  export but gets a 403 on every state-changing route, and the UI shows a
  **Read-only access** badge with its controls locked.
- `install.sh` creates those two and `wazuh_alert_manager_analyst` with index
  permissions on the two plugin prefixes only, and maps nobody: map your own
  groups (`--skip-access-roles` to opt out, `--grant-roles` to re-create).
- **Capabilities replace the fixed tiers.** What a role may do is now a set of
  22 plugin capabilities (triage, close findings, comments, create / edit /
  close cases, tasks, attachments, enrichment lookups, AI analysis, manage
  rules, operate the automation queue, one per settings page, moderate content,
  manage access, system maintenance) that an administrator assigns to any
  OpenSearch Security role name under **Settings > Administration > Access**,
  in any combination, for example "may write automation rules but not close
  cases". Data access still comes from index permissions: give a custom role
  the same index permissions as `wazuh_alert_manager_analyst`.
- The four roles above are fixed presets and cannot be edited: `all_access` and
  `wazuh_alert_manager_admin` hold every capability,
  `wazuh_alert_manager_analyst` the analyst set, `wazuh_alert_manager_readonly`
  none (and it still wins over any other role except the two administrator
  presets). With no access policy saved, nothing changes for existing users.
  **Users with no listed role** work as analysts by default and can be switched
  to read-only.
- Every state-changing route (and the administrative reads) is checked against
  one route table; a 403 names the missing capability. Lifecycle actions are
  not capabilities and still need `all_access` or
  `index_management_full_access`.
- `GET /system/capabilities` also returns `readOnly` and `capabilities`; new
  routes `GET` / `PUT /system/access-policy` (need "Manage access").
- `wazuh_alert_manager_admin` now also carries `cluster:monitor/task/get` and
  `cluster:admin/tasks/cancel`. Without them the SLA due-date recalculation
  ended `failed` with a 403 for an administrator who is not `all_access`.
  Re-run `install.sh --grant-roles` to update an existing role.
- New wiki page **Building a custom role**: the two layers, the capability
  catalogue, the index permissions each feature needs, and tested recipes.

## Queue grouping

- The work queue has a **Group by** control (None, Rule, Agent, Source IP,
  Severity, Assignee, Technique), remembered per browser. Grouped, it lists one
  row per group with its count, status split, highest severity, latest record,
  distinct agents and unassigned count, under the active filters and time range.
- Expanding a group loads its records into the normal grid, paged within the
  group. **Select all** on a group selects up to the 1,000 records a bulk action
  takes; the filter icon applies the group as a filter in the flat list.
- New read-only route `GET /api/wazuh_alert_manager/alerts/groups` (the list
  filters plus `groupBy`, `sort` = `count` | `latest` | `severity`, `size` up to
  200). It reports the group total, the records in groups it did not return and
  the records with no value, which form a "(none)" group.
- `GET /alerts`, `/alerts/counts` and `/alerts/export.csv` accept `groupBy` with
  `groupKey` or `groupMissing=true` to narrow to one group. No mapping change:
  grouping aggregates keyword fields the projection already has.

## Automation

- **Run on existing records.** An enabled rule whose current definition has a
  successful preview can be run over the records of the last 1 hour to 7 days.
  It goes through the normal automation queue and executor (same actions,
  audit, case routing, notifications and safety caps) and never acts twice on
  a record the rule has already evaluated. At most 2,000 matching records per
  run from the UI (5,000 through the API), with truncation reported.
- A run evaluates only that rule: other rules' priority and stop settings are
  not replayed. Burst windows and cooldowns follow event time; preconditions
  see the record's current status and assignee.
- New match condition **Enrichment verdict** (malicious, suspicious, clean,
  unknown) for every-matching-alert rules. A record is evaluated at ingestion
  when it already has a verdict, otherwise once when a lookup stores one.
  Correlated-burst rules do not support it. Preview counts stored verdicts only.
- New routes `POST` and `GET /api/wazuh_alert_manager/rules/{id}/backfill`.
  Existing rules are unchanged; no mapping change and no new index.

## Enrichment

- **Automatic enrichment** (off by default, Settings > Enrichment): a
  background job looks up the indicators of new records at or above a severity
  floor through the configured sources and their cache, within a per-run
  lookup budget. Private and reserved addresses are never sent, and a failing
  source leaves the record untouched and retried.
- Automatic lookups are audited like manual ones, as `system:enrichment`.
- New yml keys `wazuh_alert_manager.enrichment.auto.enabled` (default `true`,
  a kill-switch) and `.tickSeconds` (default 30). The settings themselves live
  in the enrichment settings document.
- New route `GET /api/wazuh_alert_manager/enrichment/auto/status`.

## Workbench

- On Wazuh 5.0 the queue filter and the rule editor ask for a **severity**
  (informational, low, medium, high, critical) instead of a numeric level, which 5.0 findings
  do not carry. Wazuh 4.x keeps the level range.
- The linked findings or alerts table of a case is easier to scan: description
  with agent and rule underneath, severity, status, evidence state and time,
  with a status summary above it.
- Long Wazuh 5.0 rule ids are shortened in tables; the full id stays in the
  tooltip and the detail view.

## Fixes

- The SLA due-date recalculation failed with a 403 for a plugin administrator
  who was not `all_access` (see Roles).
- The ATT&CK tactic names "Defense Impairment" and "Stealth" used by the Wazuh
  5.0 ruleset are shown under Defense Evasion.

## Upgrading from 3.0.0

- Install as usual: `sudo bash install.sh --version 3.0.1`. No index or mapping
  migration is needed.
- Re-run `sudo bash install.sh --grant-roles` if the access roles already
  exist, so `wazuh_alert_manager_admin` gains the two task permissions.
- Hard-reload the browser after the upgrade. The dashboard serves plugin code
  from a URL that only changes with the dashboard build, so a cached copy of
  the old plugin can show a blank page.
- Nothing changes for existing users until an access policy is saved.
