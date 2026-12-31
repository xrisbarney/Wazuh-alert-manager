<!-- Reference page for the 3.0 line, split out of the project README so the README stays a landing page. -->

# Installation

## One-line installer (recommended)

`install.sh` detects the installed Wazuh Dashboard / OpenSearch Dashboards
version, picks the matching artifact, verifies its SHA-256 (and, when
configured, a minisign signature), backs up the current plugin, and swaps it
in with automatic rollback on failure. On Wazuh 5.0 it also grants the
dashboard's indexer user a least-privilege OpenSearch Security role
(`wazuh_alert_manager_store`, write access to the two exact plugin prefixes
only), because 5.0 ships that user read-only on `wazuh-*`; on a distributed
install without local admin credentials it prints the role to create instead.
It never modifies `wazuh-alerts-*` or 5.0 events/findings, never
deletes plugin data on upgrade, and fails closed on an unsupported dashboard
version.

```bash
# Latest compatible release
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash

# Pinned release (recommended)
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash -s -- --version 3.0.1

# Supply-chain-safe: download and verify the installer first
curl -fsSLO https://github.com/xrisbarney/Wazuh-alert-manager/releases/download/v3.0.1/install.sh
curl -fsSLO https://github.com/xrisbarney/Wazuh-alert-manager/releases/download/v3.0.1/install.sh.sha256
sha256sum -c install.sh.sha256
sudo bash install.sh --version 3.0.1

# Pinned release, verified before running (recommended)
curl -fsSLO https://github.com/xrisbarney/Wazuh-alert-manager/releases/download/v3.0.1/install.sh
curl -fsSLO https://github.com/xrisbarney/Wazuh-alert-manager/releases/download/v3.0.1/install.sh.sha256
sha256sum -c install.sh.sha256
sudo bash install.sh --version 3.0.1
```

It also handles `--dry-run`, `--no-restart`, `--rollback`,
`--uninstall-plugin` (retains all data), and a separately confirmed
`--remove-data`, which prints exact manual indexer cleanup instructions instead
of accepting indexer credentials or deleting data itself. Override
`WAM_RELEASE_BASE_URL` only for a private release mirror. See `wiki/Installation.md` for the full reference and the release-side
checksum/signature tooling (`scripts/make-release-artifacts.sh`).

## Manual install (alternative)

1. Install the plugin zip:

   ```bash
   sudo systemctl stop wazuh-dashboard
   sudo /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin remove wazuhAlertManager --allow-root   # if upgrading
   # Use the ZIP mapped to your exact dashboard version in SUPPORTED_VERSIONS.md.
   sudo /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin install file:///path/to/wazuhAlertManager-2.19.6.zip --allow-root
   sudo systemctl start wazuh-dashboard
   ```

2. Open **Wazuh Dashboard → Wazuh Alert Manager**. On first start the
   plugin creates its indices and starts copying alerts automatically -
   there is nothing else to configure. Give it a minute (default sync
   interval is 60s) and alerts will start appearing with `status: open`.

3. (Optional) Configure AI analysis - see [AI analysis integration](./ai-analysis.md).

## Configuration reference (`wazuh_alert_manager.*`)

Every key below is optional; the plugin runs with no configuration at all.
Overrides go in `opensearch_dashboards.yml` under the **snake_case**
`wazuh_alert_manager` path — see the config-loading note below before relying
on that on a Wazuh-packaged dashboard.

| Key | Default | What it does |
|---|---|---|
| `enabled` | `true` | Turns the whole plugin off. |
| `sync.enabled` | `true` | Runs the background sync job. |
| `sync.intervalSeconds` | `60` (min 15) | Seconds between sync ticks. |
| `sync.sourceMode` | `auto` | `auto` \| `wazuh4_alerts` \| `wazuh5_findings`. An explicit value must still be eligible for the build. |
| `sync.sourceIndexPattern` | the family default | Optional override; must stay inside the selected family, otherwise sync stops safely and says so in Storage Health. |
| `sync.initialLookbackMinutes` | `10` | How far back the first tick reads. |
| `sync.batchSize` | `10000` (100–10000) | Source hits per tick. |
| `sync.minRuleLevel` | unset | **Wazuh 4.x only**: numeric `rule.level` floor applied at the source. |
| `sync.minSeverityLabel` | unset | **Wazuh 5.0 only**: label floor (`informational` … `critical`) applied to `wazuh.rule.level` at the source. |
| `sync.overlapSeconds` | `120` (0–3600) | Replay window; partial upserts make the overlap safe. |
| `lifecycle.enabled` | `true` | Plugin-managed rollover and retention marking. |
| `lifecycle.rolloverAge` / `.rolloverPrimarySize` | `7d` / `20gb` | Rollover thresholds. |
| `lifecycle.operationalRetentionDays` | `90` (min 7) | Alert generations marked due for review. |
| `lifecycle.activityRetentionDays` | `365` (min 30) | Activity generations. |
| `lifecycle.caseRetentionDays` | `365` (min 30) | Case generations. |
| `lifecycle.evidenceRetentionDays` | `730` (min 30) | Evidence generations. |
| `migration.enabled` / `.batchSize` / `.shadowWriteDays` | `true` / `1000` / `14` | Legacy v1 → v2 migration. |
| `sla.escalation.enabled` | `true` | The SLA breach/escalation scanner. |
| `sla.escalation.tickSeconds` | `60` (15–3600) | Scanner tick. |
| `sla.escalation.breachNotifyGraceMinutes` | `1440` (0 = notify on every breach) | A record overdue longer than this is stamped but sends no `sla.breached` notification, so enabling SLA on a backlog does not flood channels. |
| `notifications.dashboardUrl` | unset | Public base URL (http/https, include `server.basePath`) used for deep links in notification payloads; unset means app-relative links. |
| `notifications.dispatcher.enabled` | `true` | The outbox dispatcher. |
| `notifications.dispatcher.tickSeconds` | `5` (1–300) | Dispatcher tick. |
| `reports.scheduler.enabled` | `true` | The scheduled-summary renderer. |
| `reports.scheduler.tickSeconds` | `60` (15–3600) | Scheduler tick. |
| `enrichment.auto.enabled` | `true` | Kill-switch for the automatic enrichment job on this replica. The job still does nothing until it is turned on under Settings > Enrichment. |
| `enrichment.auto.tickSeconds` | `30` (10–3600) | Automatic enrichment tick. |

The SLA policy, enrichment sources, asset criticality rules, notification
channels and report schedules are **not** yml settings: they are edited under
**Settings** and stored as documents in the plugin's meta index.

Two environment variables on the dashboard service complete the picture:

- `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` — required before any secret (AI
  provider key, enrichment API key, webhook HMAC secret) can be saved. See
  [AI analysis integration](./ai-analysis.md).
- `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS` — a comma-separated hostname
  allowlist. By default outbound requests (enrichment lookups, direct
  webhooks) must be https to a public name; a host named here may be a
  private or `.local`/`.internal` receiver. `localhost` and IP literals are
  never accepted. This is the supported way to reach an on-premises webhook
  receiver or a lab MISP.

## Configuring the sync job

Defaults live in `server/config.ts` (`sync.enabled`, `sync.intervalSeconds`,
`sync.sourceMode`, `sync.sourceIndexPattern`, `sync.initialLookbackMinutes`,
`sync.batchSize`, `sync.minRuleLevel`). `sync.sourceMode` is `auto` by
default: a Wazuh 4.x build reads `wazuh-alerts-*`, a Wazuh 5.0 build reads
`wazuh-findings-v5-*`; an explicit `wazuh4_alerts` / `wazuh5_findings` value
must still be eligible for the build. `sync.sourceIndexPattern` is an
optional override that must stay inside the selected family (anything else
stops sync safely and is explained in Storage Health). `sync.minRuleLevel`
is a 4.x numeric floor applied at the source; its 5.0 counterpart is
`sync.minSeverityLabel` (`informational` | `low` | `medium` | `high` |
`critical`), applied to `wazuh.rule.level` at the source. Each is ignored by
the other line. These are meant to be overridable via
`opensearch_dashboards.yml` (e.g. `wazuh_alert_manager.sync.intervalSeconds: 30`
— the path is the snake_cased plugin id)
the standard OSD way - **but see the config-loading caveat below** before
relying on that on a Wazuh-packaged dashboard. If you hit it, change the
default in `server/config.ts` and rebuild instead.

## Role grants

The core workbench needs nothing beyond what a stock Wazuh install already
gives the dashboard user on Wazuh 4.x. Three optional grants unlock the 3.0
features that touch storage or indexer plugins the base plugin never used.
`install.sh` applies them when it has indexer admin credentials (on Wazuh 5.0
it reads `/etc/wazuh-indexer/export/credentials.env`; on 4.x pass
`--indexer-admin-password` or set `WAZUH_INDEXER_ADMIN_PASSWORD`), prints a
banner listing which were applied, and can re-apply them later with
`--grant-roles`:

| Role | Who needs it | What it allows | Opt out |
|---|---|---|---|
| `wazuh_alert_manager_store` | the dashboard's indexer user, **Wazuh 5.0 only** | Write access to the two exact plugin prefixes (5.0 ships that user read-only on `wazuh-*`) plus point-in-time and bulk | `--skip-store-role` |
| `wazuh_alert_manager_native_read` | the dashboard's indexer user **and every analyst** who should see asset chips and local CTI verdicts | Read-only search of `wazuh-states-*` and (5.0) `wazuh-threatintel-enrichments*` | `--skip-native-read-role` |
| `wazuh_alert_manager_notify` | the dashboard's indexer user only | Execute an inline Alerting monitor whose action targets a Notifications channel, read a channel config, publish to it, and read the plugin's outbox index — nothing else | `--skip-notification-role` |

The installer maps `wazuh_alert_manager_native_read` to the dashboard user and
prints the exact `rolesmapping` call for your analyst groups; analysts who pick
delivery channels also need the reserved `notifications_read_access`, which the
installer deliberately does not grant. Without any of these the plugin
degrades rather than fails: asset and enrichment chips read "no access" and the
dispatcher records a 403 as `last_error` and leaves notifications queued.
Every grant is read-only or delivery-only; the plugin still never writes to
native Wazuh storage.

### Access roles for people

Routes read and write the plugin's stores **as the signed-in user**, so a user
without `all_access` needs index permissions on the two plugin prefixes. The
installer creates three roles for that and **maps nobody to them**; it prints
the `rolesmapping` calls for your own groups. Opt out with
`--skip-access-roles`; `--grant-roles` re-creates them.

| Role | For | Index permissions (only `wazuh-alert-status-v2-*`, `wazuh-alert-manager-v2-*`) | Plugin behaviour |
|---|---|---|---|
| `wazuh_alert_manager_admin` | A plugin administrator who must not hold `all_access` | Read and write documents, read index metadata; cluster `cluster_composite_ops` plus the three Notifications/Alerting permissions needed to list channels and send a test, and `cluster:monitor/task/get` / `cluster:admin/tasks/cancel` so the SLA due-date recalculation can track and cancel its own task | Preset holding every plugin capability (rules, AI, enrichment, notifications, assets, SLA, task lists, report schedules, automation queue, access policy). **Not** a lifecycle manager |
| `wazuh_alert_manager_analyst` | Analysts | Read and write documents, read index metadata; cluster `cluster_composite_ops` | Preset holding the analyst capabilities (triage and close, comments, cases, tasks, attachments, enrichment lookups, AI analysis): no administration |
| `wazuh_alert_manager_readonly` | Managers and auditors who only read | Read documents and index metadata; cluster `cluster_composite_ops_ro` | Preset holding no capability: every state-changing request answers 403, the UI shows a **Read-only access** badge and locks its controls. Reads and exports (CSV, case report, report export) stay available |

None of the three can create, delete, roll over or re-alias an index, and none
touches native Wazuh storage. Map them **in addition to** the user's usual
dashboard role (and `wazuh_alert_manager_native_read` for asset chips):

```
PUT _plugins/_security/api/rolesmapping/wazuh_alert_manager_readonly
{ "backend_roles": ["<your viewer group>"] }
```

Roles add up in OpenSearch Security. The plugin refuses writes from a
`wazuh_alert_manager_readonly` user whatever else is mapped, but the indexer
only stays read-only for that user if no other mapped role grants write on the
plugin prefixes (a role with write on `wazuh-*` does). An administrator
(`all_access` or `wazuh_alert_manager_admin`) is never read-only, even when
also mapped to the read-only role.

These three roles are fixed presets. To give a group any other combination
(for example automation rules without closing cases), create your own security
role with the index permissions of `wazuh_alert_manager_analyst` (duplicate it
in **Security > Roles**), map your group to it, and tick its capabilities under
**Settings > Administration > Access**. A signed-in user whose roles match no
preset and no role listed there works as an analyst by default; the same page
can switch that to read-only.
