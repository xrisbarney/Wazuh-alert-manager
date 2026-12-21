# Wazuh Alert Manager 3.0

This page documents the **3.0.0** release: one plugin for Wazuh 4.12 through
4.14 and Wazuh 5.0. The same source tree and the same `*-v2-*` storage serve
both lines: a 4.x build reads `wazuh-alerts-*`, a 5.0 build reads the
`wazuh-findings-v5-*` data streams. Each artifact targets one exact
OpenSearch Dashboards version and the installer picks it for you.

The 2.0 line (last release 2.0.4) stays available and is untouched by this
release; its notes are on [[Release Notes 2.0.3 (historical)|Release-Notes-2.0]].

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
