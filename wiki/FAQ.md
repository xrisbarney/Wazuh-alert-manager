# FAQ

Short answers for operators of plugin 3.0 on Wazuh 5.0 or Wazuh 4.x. Each answer links to the page that goes deeper.

## General

**Is it official?**
No. It is an unofficial community plugin, not produced or endorsed by Wazuh Inc.

**Which versions are supported?**
Wazuh 5.0.0 (OpenSearch Dashboards 3.6.0) and Wazuh 4.12.0 through 4.14.12 (OpenSearch Dashboards 2.19.1 through 2.19.7). One plugin serves both lines; the installer picks the ZIP for your exact dashboard version, because the dashboard refuses a plugin whose target version differs. See [[Installation#supported-versions]]. If you need the 2.0 line, 2.0.4 is its last release and stays available.

**Does it modify my Wazuh data?**
No. It reads one native family and writes only to its own `wazuh-alert-status-v2-*` and `wazuh-alert-manager-v2-*` indices.
- On Wazuh 5.0: it reads the `wazuh-findings-v5-*` data streams (and, for one record's raw evidence, the `wazuh-events-v5-*` event it points to). Nothing in `wazuh-findings-*`, `wazuh-events-*` or `wazuh.case.*` is ever written.
- On Wazuh 4.x: it reads the `wazuh-alerts-*` indices.
**Settings > Data > Storage & lifecycle** states this and shows which family is being read.

**Why does my workbench say "Findings" while the docs say "alerts"?**
The build decides the noun. A 5.0 build labels the queue **Findings** / **Finding queue**, the flyout rail **Related findings**, the case rail **Linked findings** and the close dialog "Close this finding?". A 4.x build says **Alerts** everywhere. Routes, fields and index names are the same on both lines, and a few strings (the empty state "No alerts found", "Alert type" filter, "Alerts in Discover") stay hard-coded as "alert" on both. See [[User Guide]].

**Do I need to reindex anything?**
No. Upgrades are in place; the plugin applies additive mapping changes on start (mapping version 25). After a 2.x upgrade run the SLA due backfill once (see [[Installation#from-2x]]). If analyst metrics stay empty afterwards, see [[Troubleshooting#reporting-some-timing-is-unavailable-for-this-cohort-empty-analyst-metrics]].

## Wazuh 5.0 and 4.x differences

**How is severity handled on 5.0 when there is no `rule.level`?**
Every numeric threshold goes through the severity bands 0-3 Low, 4-6 Medium, 7-11 High, 12+ Critical.
- On Wazuh 5.0: a finding carries a label (`informational`, `low`, `medium`, `high`, `critical`) kept verbatim in `severity_label`; `rule.level` is null. The badge shows the band only ("High"); `informational` has no numeric range and counts as Low for SLA purposes. The queue **Level min** / **Level max** filter is translated into bands, so **Level min 7** means High + Critical. The **Severity** column sort has no effect on 5.0 (every row has `rule.level` null).
- On Wazuh 4.x: the badge shows band plus number ("Critical 12") from `rule.level` 0-16, and the level filters and sort are numeric.
See [[User Guide#severity-on-both-lines]].

**Why are my rule IDs UUIDs and my rule groups things like `attack.t1110`?**
- On Wazuh 5.0: `rule.id` is the finding's rule UUID (or sigma id) and `rule.groups` is filled from `wazuh.rule.tags` (for example `attack.t1110`, `wazuh-fim`, `wazuh-generic-1`). Use those values in the **Rule ID** / **Alert type** filters and in automation **Rule IDs** / **Rule groups**.
- On Wazuh 4.x: numeric rule ids such as `5710` and classic groups such as `authentication_failed`, `sshd`, `syscheck`.

**What is the "Native case" chip?**
Wazuh 5.0 only. When a finding carries the Wazuh Cases fields (`wazuh.case.*`), the queue shows a compact **Native: <status>** badge under the **Case** column and the flyout Overview shows a read-only **Native case** row with status, severity, priority, TLP, tags and title, plus an **Open Wazuh Cases** link. The plugin never writes those fields; edits made in the Wazuh Cases app are picked up by the next sync. A 4.x build never renders it. See [[User Guide#native-case-chip-wazuh-50-only]].

**Can one install read both `wazuh-alerts-*` and `wazuh-findings-v5-*`?**
No. Each ZIP is compiled for one line and reads only that line's family. `wazuh_alert_manager.sync.sourceMode` (`auto` | `wazuh4_alerts` | `wazuh5_findings`, default `auto`) must name an eligible family; an ineligible value does not unlock the other family, it stops sync with the reason "sourceMode X is not eligible for this build". `sync.sourceIndexPattern` is an optional override that must stay inside the family (never `.ds-` backing indices, never events).

**Sync is not running. Where do I look first?**
**Settings > Data > Storage & lifecycle**, the source-state callout:
1. **Reading Wazuh 5.0 findings from wazuh-findings-v5-*** / **Reading Wazuh 4.x alerts from wazuh-alerts-*** (green): sync is allowed to run.
2. **Waiting for Wazuh 5.0 findings (wazuh-findings-v5-*)** (blue): the pattern matches nothing yet; sync starts when Wazuh creates it.
3. **Sync is stopped: the native source could not be validated** (red): an ineligible `sourceMode`, a rejected `sourceIndexPattern`, a probe error, no mapped `@timestamp`, or on 5.0 a pattern that resolved to plain indices instead of data streams.
The body shows the reason, the build target, the mode and the probe counts. See [[Troubleshooting#nothing-in-the-queue-findings-on-50-alerts-on-4x]].

**Which severity floor setting do I use?**
- On Wazuh 5.0: `wazuh_alert_manager.sync.minSeverityLabel` (`informational` | `low` | `medium` | `high` | `critical`).
- On Wazuh 4.x: `wazuh_alert_manager.sync.minRuleLevel` (a number).
Each is ignored by the other line's build. Both are yml-only; the **Background sync** page edits only **Enable background sync** and **Sync interval**.

**What does Wazuh 5.0 need that 4.x does not?**
1. The `wazuh_alert_manager_store` role on the dashboard's indexer user. Wazuh 5.0 sets `cluster.blocks.create_index`, so the plugin creates its indices through a temporary template and a bootstrap write, which needs that role; without it **Storage & lifecycle** shows **Plugin storage is not provisioned**. `install.sh` creates and maps it (opt out with `--skip-store-role`). On 4.x the dashboard user already writes `wazuh-*` through `manage_wazuh_index`.
2. The `wazuh_alert_manager_native_read` role on the dashboard user and on analysts, for asset chips and the local CTI catalog.
See [[Installation#wazuh-50-specifics]].

**Is there a known issue on 4.14.11 or 4.14.12?**
Yes, one, on Wazuh 4.14.11 and 4.14.12 (OpenSearch Dashboards 2.19.7) only: On Wazuh 4.14.11 and 4.14.12 (OpenSearch Dashboards 2.19.7) the dashboard's own `@osd/config-schema` does not enforce bounded-string request checks, so a hand-crafted API request can pass an empty string or a non-string where a `string({ minLength, maxLength })` is declared. The UI never sends such a request; unknown keys, enums, number bounds and array sizes are still rejected, and authorization is unaffected. Worst case is an empty-titled record or a 500 on that one request. Platform bug, not fixed by the plugin; the matching unit assertions are skipped on that target only. See [[Release Notes 3.0|Release-Notes-3.0]].

## Features

**Can it automatically close or assign records?**
Yes, through [[Automation Rules]]. **Set status** = Closed (with a **Disposition**) is auto-close; **Assign to** is auto-assign. A rule can also create or extend a deduplicated case, apply a task list and notify channels. A new rule is always saved as a disabled draft; you must **Preview last 24 hours** on the exact saved revision before **Save and enable**. On 5.0 the **Minimum level** floor applies through the severity bands, so any value, even 0, excludes `informational` findings.

**What is a "task list"?**
A reusable set of case tasks (title, optional owner, optional due offset in minutes) kept under **Settings > Workflow > Task lists** and applied to a case from the **Create case** dialog, the case **Tasks** section or an automation rule. A list is applied at most once per case, a case holds at most 100 tasks, and tasks are read-only once the case is closed. See [[User Guide#tasks]].

**How do SLAs work?**
**Settings > Workflow > SLA** holds assign and resolve targets per band (defaults Critical 1h, High 4h, Medium 1d, Low 3d). Each record gets a due date at first sync and each case at creation; both queues show a **Due** column with **Breached** / **Due soon** badges and **Breached** / **Due within 1h** quick filters. A lease-based scanner stamps breaches and applies up to 20 escalation rules (assign, raise a case's severity, comment, notify) once a percentage of the resolve target has elapsed. Closed records keep the SLA verdict recorded at close. On 5.0 the labels map onto the bands directly and the page shows no level ranges; on 4.x it shows "level 12+", "level 7-11" and so on. See [[SLA]] and [[Reporting#sla-targets]].

**I changed the SLA targets. Do existing due dates move?**
Open and in-progress records are re-dated by a background backfill that the save starts automatically when a target changed; closed records and cases are never re-dated. The backfill has no UI; `GET` / `POST /api/wazuh_alert_manager/sla/backfill` report and re-run it.

**What is asset criticality?**
Administrator-defined entries under **Settings > Intelligence > Assets** (**Asset criticality**) that match an agent by exact name, glob, group or 4.x label and stamp `asset.criticality` plus tags on records as they sync. It drives the queue badge, the **Asset criticality** filter, a CSV column and the automation **Minimum asset criticality** floor. On 5.0 agent groups come from the finding itself; on 4.x they are fetched from the Wazuh server API through `wazuhCore` and **Agent label (4.x, key=value)** entries apply only there. Unmatched agents get no criticality and never meet a floor. See [[Assets]].

**Where do the asset context chips come from?**
The **Operating system**, **IP addresses**, **Open ports**, **Vulnerabilities** and **SCA checks** chips in the flyout header and the case **Assets** section are read live from the `wazuh-states-*` indices as the signed-in user, which needs `wazuh_alert_manager_native_read`.
- On Wazuh 5.0: SCA counts are real and the deep links are **IT Hygiene** and **Vulnerability Detection**.
- On Wazuh 4.x: the SCA chip reads **not indexed on 4.x** and a **Configuration Assessment** link is shown instead (**IT Hygiene** from 4.13 on).

**Does it look anything up on the internet?**
Only if you configure an enrichment source (AbuseIPDB, MISP or a generic HTTP JSON endpoint) under **Settings > Intelligence > Enrichment**, or enable AI analysis. Lookups are manual (per indicator or **Lookup all**); sync and automation never call a source. Outbound requests are HTTPS-only to public names, follow no redirects, are size- and time-capped, and the resolved address is checked; `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS` (an environment variable, never yml) is the one escape hatch for a private host. On Wazuh 5.0 the built-in **Wazuh CTI catalog (local)** source (`wazuh_cti_local`, enabled by default) makes no outbound request at all: it reads the `wazuh-threatintel-enrichments*` catalog Wazuh already syncs into the indexer, and a **CTI Explorer** link appears beside each indicator. On 4.x that source and link do not exist. See [[Enrichment]] and [[Security Model#outbound-request-policy]].

**Can it send to Slack, Teams or email?**
Yes, without reimplementing any of them: **Settings > Workflow > Notifications** binds case, SLA, automation and report events to channels you already have in the indexer's **Notifications** plugin, or to a direct HMAC-signed JSON webhook. Delivery goes through a durable outbox with retries and an administrator **Retry**. The dashboard user needs `wazuh_alert_manager_notify` (the installer maps it). On 5.0 the indexer refuses private receivers for Notifications channels by default (`host_deny_list`); use a direct webhook for those. See [[Notifications]].

**Does the AI feature send my data to a third party?**
Only if an administrator enables it under **Settings > Intelligence > AI analysis** and stores a provider key, and even then only when an analyst clicks **Generate AI analysis**. It sends an allowlisted projection (rule, level or severity label, description, groups, agent, decoder, location, a log excerpt; for a case up to 50 linked records and a comment count), never the raw document and never comment bodies. See [[AI Analysis]] and [[Security Model#ai-egress-boundary]].

**Can it export data?**
Yes. **Export CSV** on both queues (applied filters, capped at 10,000 rows), a Markdown/HTML **Report** per case, HTML/Markdown/CSV/JSON from the Reporting page **Export** menu, and up to 20 scheduled Markdown summaries under **Settings > Data > Reports**. "PDF" everywhere is the browser's own *Save as PDF* from a print view; no PDF library is bundled. The CSV writes `severity` (band) plus both `rule.level` (4.x) and `severity_label` (5.0). See [[Reporting#getting-data-out]].

**Why is there no "Open in Discover" deep link on 5.0?**
The bridge still creates the `wam-alerts` / `wam-cases` index patterns and saved searches on both lines, but the deep links on the **Discover and Reporting** card are built only for OpenSearch Dashboards 2.x. On OSD 3.6.0 the card shows plain app links and tells you to pick `wam-alerts` in Discover. See [[Reporting#discover-and-opensearch-reporting]].

## Security and operations

**Where are API keys and webhook secrets stored?**
Encrypted (AES-256-GCM) in the plugin's own meta index, with the key supplied through the `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` environment variable on the dashboard service. Without it a secret cannot be saved at all, and no secret is ever returned to the browser. See [[Security Model#secrets-at-rest]].

**Do I need extra OpenSearch roles?**
`install.sh` creates and maps three, each with an opt-out flag: `wazuh_alert_manager_store` (Wazuh 5.0 only, required for provisioning), `wazuh_alert_manager_native_read` (asset chips and the local CTI catalog; map it to analysts too) and `wazuh_alert_manager_notify` (delivery). Without the optional two the plugin degrades rather than failing: chips read "no access" and deliveries stay queued. It also creates, without mapping anyone, three access roles for people who do not hold `all_access`: `wazuh_alert_manager_admin` (plugin administrator), `wazuh_alert_manager_analyst` and `wazuh_alert_manager_readonly` (view and export only). Those three are fixed presets; for any other combination (say, automation rules without closing cases) an administrator assigns plugin capabilities to any security role under **Settings > Administration > Access**, and gives that role the index permissions of the analyst role. `all_access` and `wazuh_alert_manager_admin` hold every capability; lifecycle actions are separate and need `all_access` or `index_management_full_access`. See [[Security Model#roles-the-plugin-needs]] and [[Lifecycle, Retention and RBAC|Lifecycle-Retention-and-RBAC]].

**Can I create a role that can manage automation rules but not close cases?**
Yes, since 3.0.1. Duplicate `wazuh_alert_manager_analyst` in **Security > Roles** so the new role has the index permissions, map your users or groups to the copy, then open **Settings > Administration > Access**, add the role name and tick only **Manage automation rules** (`rules.manage`). Closing a case then answers 403 and its control is disabled. Keep in mind that a rule runs with the plugin's own account, so a rule author can still write a rule that closes alerts or findings (a rule cannot close a case). See [[Building a custom role|Custom-Roles]].

**Why is someone read-only even though I gave their role capabilities?**
Either they are also mapped to `wazuh_alert_manager_readonly`, which overrides every other role except `all_access` and `wazuh_alert_manager_admin` (remove that mapping), or **Users with no listed role** is set to **Read-only** and none of their effective roles is a preset or a role listed on the Access page (check the role name's spelling). A saved change takes up to 30 seconds to apply. `GET /api/wazuh_alert_manager/system/capabilities`, called as that user, shows what they hold. See [[Building a custom role|Custom-Roles]].

**Can it push responses back to agents (Active Response)?**
Not in this release; see [[Roadmap]].

**Will automation double-fire with multiple dashboards?**
No. The sync job holds a single-writer lease and admits each new record with its saved ruleset snapshot before committing the cursor; worker lanes use fenced leases and deterministic execution identities, so replicas, retries, restarts and lease loss do not duplicate actions. The SLA scanner, notification dispatcher and report scheduler use the same lease pattern. See [[Architecture]].

**Does anything get deleted automatically?**
No. Retention settings only mark a generation **Due**; retirement, restore and purge are separate administrator actions on **Storage & lifecycle**, and every open or in-progress record and every case-linked record is carried forward before a generation is retired. See [[Lifecycle, Retention and RBAC|Lifecycle-Retention-and-RBAC]].

**How do I install it in Docker or Kubernetes?**
Pull the prebuilt image for your Wazuh release, `ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:<wazuh version>` (for example `5.0.0` or `4.14.10`), and swap it in for `wazuh/wazuh-dashboard` in your compose file or manifest. Do not run the installer inside a container. See [[Installation#container-deployments-docker--kubernetes]].
