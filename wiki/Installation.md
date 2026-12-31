# Installation

> **Using the 2.0 line?** This wiki documents the 3.0 release. The 2.0 line (last release 2.0.4, the version cited in the published evaluation) keeps its own documentation on the [`2.0` branch](https://github.com/xrisbarney/Wazuh-alert-manager/tree/2.0) and at the [`v2.0.4` tag](https://github.com/xrisbarney/Wazuh-alert-manager/tree/v2.0.4); its notes are at [[Release Notes 2.0|Release-Notes-2.0]].

## One-line installer

The commands are identical on Wazuh 5.0 and Wazuh 4.x; the installer picks the
right zip from the detected OpenSearch Dashboards version.

```bash
# Latest compatible stable release
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash

# Pinned release (recommended)
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash -s -- --version 3.0.1
```

For stronger supply-chain safety, download and verify the installer before
running it (recommended):

```bash
curl -fsSLO https://github.com/xrisbarney/Wazuh-alert-manager/releases/download/v3.0.1/install.sh
curl -fsSLO https://github.com/xrisbarney/Wazuh-alert-manager/releases/download/v3.0.1/install.sh.sha256
sha256sum -c install.sh.sha256
sudo bash install.sh --version 3.0.1
```

Offline or air-gapped hosts: copy the zip for your dashboard version and its
checksum, then point the installer at them. The installer still detects the
dashboard version and refuses a zip whose name does not match it.

```bash
# On Wazuh 5.0 (OpenSearch Dashboards 3.6.0)
sudo bash install.sh --artifact ./wazuhAlertManager-3.6.0.zip \
  --checksum ./wazuhAlertManager-3.6.0.zip.sha256

# On Wazuh 4.14.10 (OpenSearch Dashboards 2.19.6)
sudo bash install.sh --artifact ./wazuhAlertManager-2.19.6.zip \
  --checksum ./wazuhAlertManager-2.19.6.zip.sha256
```

The default release host is GitHub Releases (override with `--base-url` or the
`WAM_RELEASE_BASE_URL` environment variable for a private mirror). Versioned
artifacts are published under
`<base-url>/download/v<version>/wazuhAlertManager-<osd>.zip` plus `.sha256`
(required) and `.minisig` (optional, verified when `minisign` and
`WAM_MINISIGN_PUBLIC_KEY` are present). `<base-url>/latest/download/` resolves
the newest stable release for the "latest" mode.


Wazuh Alert Manager is an OpenSearch Dashboards plugin that installs into the
Wazuh Dashboard. Plugin 3.0.0 is **one plugin for Wazuh 4.12–4.14 and Wazuh
5.0**: one source tree, one plugin id, one set of `*-v2-*` stores, compiled once
per exact OpenSearch Dashboards version. A **one-line installer** detects the
dashboard version, verifies the artifact, backs up the current plugin, swaps it
in, grants the OpenSearch Security roles the 3.0 features need, and rolls back
on failure. The same steps apply on both Wazuh lines; wherever they differ, this
page shows **On Wazuh 5.0** and **On Wazuh 4.x** side by side.

## Where to install it

Install the plugin on the **Wazuh Dashboard node**. Do not install it on a
Wazuh manager, indexer-only node, or agent. The plugin runs inside the Dashboard
process and reaches the Wazuh Indexer/OpenSearch cluster through the
Dashboard's configured service identity (`kibanaserver` by default on both
lines).

For a distributed or highly available deployment:

1. Run the installer on **every Wazuh Dashboard replica** that can receive user
   traffic.
2. Use the artifact that exactly matches each replica's OpenSearch Dashboards
   version. A load balancer must not send users to a replica where the plugin is
   absent or has a different version.
3. Apply the same `wazuh_alert_manager.*` configuration and the same
   environment variables (see [Environment variables](#environment-variables-on-the-dashboard-service))
   to every replica, then restart them using the site's normal
   rolling-maintenance procedure.
4. Install nothing on manager, indexer-only, or agent nodes. Plugin data is
   stored centrally in the indexer under `wazuh-alert-status-v2-*` and
   `wazuh-alert-manager-v2-*`, so it remains available whichever Dashboard
   replica serves the request.

Multiple Dashboard replicas are supported. Distributed leases ensure that only
one healthy replica owns a given background sync, lifecycle, automation, SLA,
notification-dispatch or report-scheduler lane at a time; another replica takes
over after the lease expires. Installing on every Dashboard replica is
therefore required for consistent UI availability and does not multiply alert
processing.

## Supported versions

The plugin artifact must match the exact OpenSearch Dashboards version, or the
dashboard refuses to load it:

| Wazuh release(s) | OpenSearch Dashboards | Artifact | Native source the build reads |
|------------------|-----------------------|----------|-------------------------------|
| 5.0.0 | 3.6.0 | `wazuhAlertManager-3.6.0.zip` | `wazuh-findings-v5-*` data streams |
| 4.14.11–4.14.12 | 2.19.7 | `wazuhAlertManager-2.19.7.zip` (see known issue below) | `wazuh-alerts-*` indices |
| 4.14.8–4.14.10 | 2.19.6 | `wazuhAlertManager-2.19.6.zip` | `wazuh-alerts-*` indices |
| 4.14.5–4.14.7 | 2.19.5 | `wazuhAlertManager-2.19.5.zip` | `wazuh-alerts-*` indices |
| 4.14.2–4.14.4 | 2.19.4 | `wazuhAlertManager-2.19.4.zip` | `wazuh-alerts-*` indices |
| 4.14.0–4.14.1 | 2.19.3 | `wazuhAlertManager-2.19.3.zip` | `wazuh-alerts-*` indices |
| 4.13.0–4.13.1 | 2.19.2 | `wazuhAlertManager-2.19.2.zip` | `wazuh-alerts-*` indices |
| 4.12.0 | 2.19.1 | `wazuhAlertManager-2.19.1.zip` | `wazuh-alerts-*` indices |

Each artifact is compiled for one Wazuh line and reads only that line's native,
read-only source: the OSD 3.6.0 zip is the Wazuh 5.0 build (findings data
streams, label severities, `Findings` queue), the OSD 2.19.x zips are Wazuh 4.x
builds (alert indices, numeric `rule.level`, `Alerts` queue). The installer
picks the artifact from the running dashboard's exact OpenSearch Dashboards
version, so there is nothing to choose by hand and no way to install a 4.x
build on a 5.0 dashboard or the reverse. See
[[Architecture#one-plugin-for-wazuh-50-and-wazuh-4x]] for what the two builds share.

The installer reads the dashboard's own `package.json` (`version`) to select
the artifact and refuses any version not in this table — it never guesses.
Wazuh patch releases do not all use the same dashboard version, which is why
4.14 has five rows. Check this table again after upgrading Wazuh.

3.0.1 is the current release; the 2.0 line (last release 2.0.4) stays
available. Pin the version you want with `--version <version>`. Without
`--version` the installer selects the latest **stable** release; GitHub
pre-releases are installed only when named explicitly.

**Known issue on Wazuh 4.14.11 and 4.14.12 (OpenSearch Dashboards 2.19.7).** On those
releases the dashboard's own `@osd/config-schema`
does not enforce bounded-string request checks, so a hand-crafted API request
can pass an empty string or a non-string where a `string({ minLength, maxLength })`
is declared. The UI never sends such a request; unknown keys, enums, number
bounds and array sizes are still rejected, and authorization is unaffected.
Worst case is an empty-titled record or a 500 on that one request. Platform
bug, not fixed by the plugin; the matching unit assertions are skipped on that
target only.

## Before you start

- Root access on the dashboard host; the dashboard is managed by systemd as
  `wazuh-dashboard` and installed under `/usr/share/wazuh-dashboard`
  (override with `--dashboard-root`).
- Outbound HTTPS from the dashboard host to GitHub Releases, or a private
  mirror (`--base-url` / `WAM_RELEASE_BASE_URL`), or a locally copied zip and
  checksum for an offline install.
- Indexer admin credentials, **optional but recommended**, so the installer can
  create the Security roles described under [Role grants](#role-grants):
  - **On Wazuh 5.0:** nothing to pass on a single-host install. The installer
    reads `WAZUH_INDEXER_ADMIN_PASSWORD` from the file the Wazuh installer
    leaves at `/etc/wazuh-indexer/export/credentials.env`. On a distributed
    deployment where that file is not on the dashboard host, pass
    `--indexer-admin-password` (or set `WAZUH_INDEXER_ADMIN_PASSWORD`) and
    `--indexer-url https://<indexer>:9200`.
  - **On Wazuh 4.x:** that file does not exist; pass
    `--indexer-admin-password` or set `WAZUH_INDEXER_ADMIN_PASSWORD`. Without
    it the plugin still installs and works; only the optional grants are
    skipped (the banner says which) and can be applied later with
    `--grant-roles`.
- No Wazuh credentials are needed for the install itself. On first start the
  plugin provisions its own indices with the dashboard service identity.

### What the installer does

1. Detects the installed OpenSearch Dashboards version from the dashboard's
   `package.json`.
2. Selects the matching artifact; fails closed on unsupported versions.
3. Downloads the zip (or uses the local `--artifact`).
4. Verifies the SHA-256 checksum and, when available, the minisign signature.
5. Creates and maps the Security roles (see [Role grants](#role-grants)) when
   admin credentials are available; otherwise prints the exact role to create.
6. Backs up the currently installed plugin to
   `/var/lib/wazuh-alert-manager/backups` (fresh installs have nothing to back
   up).
7. Stops `wazuh-dashboard`.
8. Removes the previous plugin code and installs the new artifact with the
   dashboard plugin CLI, as the owner of the `plugins` directory:
   - **On Wazuh 5.0:** the dashboard tree is root-owned, so the CLI runs as root
     with `--allow-root`.
   - **On Wazuh 4.x:** the tree belongs to the `wazuh-dashboard` user, so the CLI
     runs as that user; ownership is re-aligned afterwards either way.
9. Restarts the dashboard and waits for it to answer on
   `https://127.0.0.1/app/login` — up to ten minutes, because the first start
   after a plugin install can rebuild the dashboard's optimizer cache on
   OpenSearch Dashboards 3.x.
10. Verifies the plugin backend route (`/api/wazuh_alert_manager/system/version`)
    and the browser login route.
11. Rolls back automatically if installation or startup fails.
12. Prints a success report, including which role grants were applied and which
    were not.

Admin credentials are passed to `curl` through a config file on a private file
descriptor, never on the command line.

### What the installer never does

- Modifies native Wazuh storage: `wazuh-alerts-*` on 4.x, or the
  `wazuh-events-v5-*` / `wazuh-findings-v5-*` data streams on 5.0 (read-only
  evidence sources).
- Deletes plugin data during an upgrade (data lives in OpenSearch, not on disk).
- Purges legacy `wazuh-alert-status` (retained read-only migration input).
- Grants anything beyond the plugin-scoped roles below, or maps any role to
  your own users or groups for you.
- Disables certificate verification for downloaded releases.

## Role grants

With indexer admin credentials the installer creates and maps the
least-privilege OpenSearch Security roles the 3.0 features need. Every grant is
idempotent, has an opt-out flag, and is listed in the completion banner as
applied or not applied; `install.sh --grant-roles` re-applies all of them at
any time without reinstalling.

| Role | Created on | Mapped by the installer to | Grants | Opt out |
|---|---|---|---|---|
| `wazuh_alert_manager_store` | **Wazuh 5.0 only** | the dashboard's indexer user (`--dashboard-user`, default `kibanaserver`) | `indices_all` on `wazuh-alert-status-v2-*` and `wazuh-alert-manager-v2-*` only, plus the `manage_point_in_time` and `cluster_composite_ops` cluster permissions | `--skip-store-role` |
| `wazuh_alert_manager_native_read` | both lines | the dashboard's indexer user; **map it to your analyst groups yourself** (below) | `read` on `wazuh-states-*` and `wazuh-threatintel-enrichments*` (asset context chips on both lines; the built-in local CTI enrichment source on 5.0) | `--skip-native-read-role` |
| `wazuh_alert_manager_notify` | both lines | the dashboard's indexer user only | `cluster:admin/opendistro/alerting/monitor/execute`, `cluster:admin/opensearch/notifications/configs/get`, `cluster:admin/opensearch/notifications/feature/publish`, and `read` on `wazuh-alert-manager-v2-notifications*` | `--skip-notification-role` |

Without a grant the plugin degrades rather than fails: asset and enrichment
chips read "no access", and notification deliveries record a 403 and stay
queued. The full reasoning behind each role is in
[[Security Model#roles-the-plugin-needs]].

### Access roles for people

Routes act as the signed-in user, so a person without `all_access` needs index
permissions on the plugin's two prefixes. The installer creates three roles for
that on both lines and maps **nobody** to them; map your own users or groups.
Opt out with `--skip-access-roles`.

| Role | Grants (only on `wazuh-alert-status-v2-*` and `wazuh-alert-manager-v2-*`) | In the plugin |
|---|---|---|
| `wazuh_alert_manager_admin` | document read and write, index metadata read, refresh; cluster `cluster_composite_ops`, the three delivery permissions of `wazuh_alert_manager_notify` (channel picker and test send), and `cluster:monitor/task/get` plus `cluster:admin/tasks/cancel` (SLA due-date recalculation) | Every capability. Not a lifecycle manager |
| `wazuh_alert_manager_analyst` | document read and write, index metadata read, refresh; cluster `cluster_composite_ops` | The analyst capabilities: triage, closing, comments, cases, enrichment lookups, AI analysis |
| `wazuh_alert_manager_readonly` | document read, index metadata read; cluster `cluster_composite_ops_ro` | No capability: view and export only |

None of them can create, delete, roll over or re-alias an index, and none
grants anything on native Wazuh storage. Map them in addition to the person's
usual dashboard role and `wazuh_alert_manager_native_read`:

```
PUT _plugins/_security/api/rolesmapping/wazuh_alert_manager_analyst
{ "backend_roles": ["<your analyst group>"] }
```

The two task permissions on `wazuh_alert_manager_admin` are new in 3.0.1.
**On an existing install, re-run `install.sh --grant-roles`** (with
`--indexer-admin-password` where the installer cannot read the credentials
file) so the role gains them; without them the SLA due-date recalculation ends
`failed` with a 403 for an administrator who is not `all_access`.

These three roles are fixed presets. For any other combination, for example a
role that may manage automation rules but not close cases, an administrator
assigns plugin capabilities to any security role under
**Settings > Administration > Access**; see [[Building a custom role|Custom-Roles]].

### The one mapping call left to you

The asset context chips and the 5.0 local CTI lookups read native indices **as
the signed-in analyst**, so every analyst needs `wazuh_alert_manager_native_read`
too. The installer never maps roles to your groups; it prints the call. Run it
as an administrator against the indexer (or add the backend role under
**Security > Roles > wazuh_alert_manager_native_read > Mapped users**):

```
PUT _plugins/_security/api/rolesmapping/wazuh_alert_manager_native_read
{ "users": ["kibanaserver"], "backend_roles": ["<your analyst group>"] }
```

Keep `kibanaserver` (or your `--dashboard-user`) in the mapping: the dashboard's
own identity needs the role as well. The people who pick channels under
**Settings > Notifications** additionally need the reserved
`notifications_read_access` role, which the installer does not grant.

What a person may do in the plugin is a set of capabilities, not a property
of the three service roles above: `all_access` and `wazuh_alert_manager_admin`
hold every capability, the other access roles hold their preset, and custom
roles hold what **Settings > Administration > Access** gives them (see
[[Building a custom role|Custom-Roles]]). Lifecycle controls are separate and need
`all_access` or `index_management_full_access`. See [[Lifecycle, Retention and RBAC|Lifecycle-Retention-and-RBAC]].

## Wazuh 5.0 specifics

Two platform differences on Wazuh 5.0 are handled for you:

- **Store ownership.** Wazuh 5.0 ships the dashboard's indexer user read-only
  on `wazuh-*`. The installer creates `wazuh_alert_manager_store` (write on the
  two exact plugin prefixes, nothing on native Wazuh storage) and maps the
  dashboard user to it, using the admin credentials from
  `/etc/wazuh-indexer/export/credentials.env`. On a distributed deployment
  without those credentials it prints the exact role to create by hand; apply
  it, then restart `wazuh-dashboard` or rerun `install.sh --grant-store-role`.
  Until the role exists, **Settings > Storage & lifecycle** shows the callout
  **Plugin storage is not provisioned** and the dashboard log says
  `failed to provision indices`.
- **Blocked create-index API.** The 5.0 indexer sets
  `cluster.blocks.create_index: true`, so the plain create-index call fails
  with `index_create_block_exception`. The plugin provisions each of its stores
  through a temporary plugin-owned index template plus one bootstrap write
  (which auto-creates the index with the right mappings and aliases), then
  removes both the bootstrap document and the template. Rollover generations
  are unaffected. You will see
  `Created <index> through a bootstrap write (this cluster blocks the create-index API; ...)`
  in the dashboard log on 5.0 — that line is normal.

Other things a 5.0 operator should know on day one:

- The build reads the `wazuh-findings-v5-*` data streams and shows a
  **Findings** tab, a **Finding queue** heading and label severities
  (informational / low / medium / high / critical); the source-side floor is
  `wazuh_alert_manager.sync.minSeverityLabel`, and `sync.minRuleLevel` is
  ignored. Nothing in Wazuh 5.0 needs to be reconfigured for the plugin.
- Sync starts only when source detection reports `ready`. Until the first
  finding exists the status is `waiting` ("matches no index or data stream
  yet; sync will start when Wazuh creates it"), which is expected on a fresh
  stack. See [[Troubleshooting#nothing-in-the-queue-findings-on-50-alerts-on-4x]].
- The installer's local availability probes fall back to `-k` on 5.0 because
  the dashboard certificate is signed by a per-component CA; release
  integrity verification is never relaxed.

## Wazuh 4.x specifics

- The dashboard's indexer user already writes `wazuh-*` through
  `manage_wazuh_index`, so no store role is created or needed; the installer
  skips it on OpenSearch Dashboards 2.x.
- The build reads `wazuh-alerts-*` and shows an **Alerts** tab, an **Alert
  queue** heading and numeric `rule.level` severities; the source-side floor is
  `wazuh_alert_manager.sync.minRuleLevel`, and `sync.minSeverityLabel` is
  ignored.
- Agent groups for asset criticality rules are fetched from the Wazuh server
  API through the dashboard's own `wazuhCore` plugin when it is present; no
  extra setup is required.
- Admin credentials for the optional grants must be passed explicitly (see
  [Before you start](#before-you-start)).

## Manual install (alternative)

Use this only when the installer cannot run (for example a policy against
piping scripts). The steps are the same as the installer's, without backup,
rollback and role grants; apply the grants afterwards with
`install.sh --grant-roles` or the REST calls under [Role grants](#role-grants).

1. Download the zip for your exact dashboard version from the
   [release page](https://github.com/xrisbarney/Wazuh-alert-manager/releases/tag/v3.0.1)
   together with its `.sha256`, and verify it: `sha256sum -c wazuhAlertManager-<osd>.zip.sha256`.
2. Stop the dashboard: `sudo systemctl stop wazuh-dashboard`.
3. Remove the previous plugin if upgrading, then install the zip with the
   dashboard plugin CLI:

   **On Wazuh 5.0** (root-owned dashboard tree):

   ```bash
   sudo /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin remove wazuhAlertManager --allow-root   # if upgrading
   sudo /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin install \
     file:///path/to/wazuhAlertManager-3.6.0.zip --allow-root
   ```

   **On Wazuh 4.x** (tree owned by `wazuh-dashboard`):

   ```bash
   sudo -u wazuh-dashboard /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin remove wazuhAlertManager   # if upgrading
   sudo -u wazuh-dashboard /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin install \
     file:///path/to/wazuhAlertManager-2.19.6.zip
   ```

   If you ran the 4.x CLI as root with `--allow-root` instead, restore
   ownership afterwards:
   `sudo chown -R wazuh-dashboard:wazuh-dashboard /usr/share/wazuh-dashboard/plugins/wazuhAlertManager`.
4. Start the dashboard: `sudo systemctl start wazuh-dashboard`. Allow up to ten
   minutes for the first start on OpenSearch Dashboards 3.x.
5. Apply the role grants: `sudo bash install.sh --grant-roles` (on 4.x add
   `--indexer-admin-password <pw>`), then the analyst mapping call above.
6. Verify as described under [Verify the install](#verify-the-install).

## Environment variables on the dashboard service

None of these are `opensearch_dashboards.yml` settings; they are environment
variables of the `wazuh-dashboard` service, identical on both lines, and must
hold the **same value on every replica**:

| Variable | When you need it |
|---|---|
| `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` | Before any secret can be saved from **Settings**: the AI provider key, enrichment source API keys (AbuseIPDB, MISP, generic HTTP) and direct-webhook signing secrets. 32+ characters; secrets are encrypted at rest with it and cannot be decrypted after it changes. Not needed to sync and manage cases. |
| `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS` | Comma-separated hostname allowlist for outbound enrichment lookups and direct webhooks. By default those must be HTTPS to a public name; naming a private or `.internal` / `.local` / `.home.arpa` host here is the only way to reach an on-premises MISP, a lab HTTP source or an internal webhook receiver. `localhost` and IP literals are never accepted. Once set, every remote enrichment host (including `api.abuseipdb.com`) must be listed. |
| `WAZUH_ALERT_MANAGER_AI_ALLOWED_HOSTS` | Only when the **API base URL override** under **Settings > AI analysis** points at a gateway other than the provider's default host. Separate from the egress list; local-suffix names are refused even when listed. |

On a package install, set them in a systemd drop-in and restart:

```bash
sudo mkdir -p /etc/systemd/system/wazuh-dashboard.service.d
sudo tee /etc/systemd/system/wazuh-dashboard.service.d/override.conf <<'EOF'
[Service]
Environment=WAZUH_ALERT_MANAGER_ENCRYPTION_KEY=<32+ random characters, e.g. output of `openssl rand -base64 32`>
Environment=WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS=misp.soc.internal,hooks.example.com
EOF
sudo systemctl daemon-reload
sudo systemctl restart wazuh-dashboard
```

Plugin configuration keys go in the dashboard's `opensearch_dashboards.yml`
under the **snake_case** path `wazuh_alert_manager.*` (not
`wazuhAlertManager`). Nothing is required for a default install. The keys an
operator most often sets at install time:

```yaml
wazuh_alert_manager.sync.intervalSeconds: 60          # min 15 in yml; 15-3600 when saved from Settings > Data > Background sync
wazuh_alert_manager.sync.sourceMode: auto             # auto | wazuh4_alerts | wazuh5_findings; auto picks the family the build was compiled for
wazuh_alert_manager.sync.minSeverityLabel: low        # Wazuh 5.0 builds only: informational | low | medium | high | critical
wazuh_alert_manager.sync.minRuleLevel: 3              # Wazuh 4.x builds only: numeric rule.level floor
wazuh_alert_manager.notifications.dashboardUrl: https://soc.example.com   # makes notification deep links absolute
```

`sync.sourceMode` cannot unlock the other line's family: a 5.0 build with
`wazuh4_alerts` (or a 4.x build with `wazuh5_findings`) reports the source as
`blocked` and sync stays stopped. The full key reference, including
`lifecycle.*`, `sla.escalation.*`, `notifications.dispatcher.*` and
`reports.scheduler.*`, is in [[Architecture#configuration-keys-opensearch_dashboardsyml]].

## Verify the install

1. Open the Wazuh dashboard side nav and choose **Wazuh alert manager**. The
   first tab reads **Findings** on Wazuh 5.0 and **Alerts** on Wazuh 4.x.
2. Open **Settings > About**. **Plugin version** reads `3.0.1`; **Target
   Wazuh** reads `5.0.0 (reads wazuh-findings-v5-* data streams, read only)`
   on 5.0 or, for example, `4.14.10 (reads wazuh-alerts-* indices, read only)`
   on 4.x.
3. Open **Settings > Data > Storage & lifecycle**. The source callout should
   read **Reading Wazuh 5.0 findings from wazuh-findings-v5-\*** or **Reading
   Wazuh 4.x alerts from wazuh-alerts-\***. **Waiting for Wazuh 5.0 findings
   (wazuh-findings-v5-\*)** on a fresh 5.0 stack means no finding has been
   written yet; **Sync is stopped: the native source could not be validated**
   names the configuration problem in its body. The **Plugin storage is not
   provisioned** callout on 5.0 means the store role is missing.
4. Open **Settings > Data > Background sync**. After the first cycle the
   **Runtime health** badge changes from **Awaiting first successful sync** to
   **Watermark advancing**.
5. From the host, `curl -sk https://127.0.0.1/api/wazuh_alert_manager/system/version`
   answers `401` without a session, which proves the route is registered; with
   a session cookie or basic auth it returns the plugin and target versions.

![Settings > About after an install: plugin version, build id and the Wazuh line the build targets](images/settings-about.png)

## Container deployments (Docker / Kubernetes)

If the dashboard runs as a container, do not run the installer inside it. Use
the prebuilt image for your Wazuh release instead. It is the official
`wazuh/wazuh-dashboard:<version>` image with the matching plugin zip
preinstalled and nothing else changed: same entrypoint, same user, same volumes
and environment variables.

```bash
# Wazuh 5.0
docker pull ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:5.0.0            # tracks the latest stable plugin release
docker pull ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:5.0.0-wam3.0.1   # pinned to this plugin release

# Wazuh 4.14.10
docker pull ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:4.14.10
docker pull ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:4.14.10-wam3.0.1
```

One tag exists per Wazuh release in the table above, so pick the tag that
equals your `wazuh/wazuh-dashboard` tag. Change **only** the image reference
of the `wazuh-dashboard` service (the `image:` line in `docker-compose.yml`,
the image field in your Helm values, or the container image in a `Deployment`
manifest) and keep every volume, certificate mount and environment variable as
it is. Images are published for `linux/amd64` and `linux/arm64`.

- **Role grants still apply.** The image installs the plugin; it does not talk
  to the indexer. Create and map the roles once against your indexer, either
  by running `install.sh --grant-roles --indexer-url https://<indexer>:9200 --indexer-admin-password <pw>`
  from any host that has the script (it only needs the dashboard version to
  decide whether the 5.0 store role applies, so run it on a host with the
  same dashboard package, or apply the printed REST calls directly). On Wazuh
  5.0 the store role is mandatory before the plugin can provision its indices.
- **Environment variables as container env.** Set
  `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` (and, if needed,
  `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS`) as container environment
  variables or through a Kubernetes `Secret`, with the exact same value on
  every replica. Nothing else needs configuring to sync and manage cases.
- **Stateless pods are fine.** The plugin keeps no state on local disk; all of
  its data lives in the plugin-owned `wazuh-alert-status-v2-*` and
  `wazuh-alert-manager-v2-*` indices, so no extra volume is needed.
- **Multiple replicas are safe.** Distributed leases ensure one replica runs
  each background work lane at a time; the others detect the held lease and
  skip it. Run the same image tag on every replica.
- **Upgrades.** Move to the image tag of the new Wazuh release (and the
  matching plugin release) the same way you roll out any image update.
- **Probes are unchanged.** The plugin adds no probe requirements.

The images are built by the repository's `publish-images.yml` workflow from
`docker/Dockerfile`, which downloads the zip and its checksum from the GitHub
release and verifies the SHA-256 before installing. The same Dockerfile builds
any supported pair locally. The 5.0 base image builds as root, so pass
`PLUGIN_UID=0`/`PLUGIN_GID=0` for it (the workflow does this for every 5.x
row); 4.x images build as uid 1000, the default.

```bash
# Wazuh 5.0
docker build -f docker/Dockerfile \
  --build-arg WAZUH_VERSION=5.0.0 --build-arg OSD_VERSION=3.6.0 \
  --build-arg PLUGIN_VERSION=3.0.1 --build-arg PLUGIN_UID=0 --build-arg PLUGIN_GID=0 \
  -t wazuh-dashboard-alert-manager:5.0.0 .

# Wazuh 4.14.10
docker build -f docker/Dockerfile \
  --build-arg WAZUH_VERSION=4.14.10 --build-arg OSD_VERSION=2.19.6 \
  --build-arg PLUGIN_VERSION=3.0.1 -t wazuh-dashboard-alert-manager:4.14.10 .
```

A two-line Dockerfile on top of the official image works as well if you prefer
to build your own; the zip must match the base image's dashboard version:

```dockerfile
# Wazuh 5.0
FROM wazuh/wazuh-dashboard:5.0.0
COPY wazuhAlertManager-3.6.0.zip /tmp/wazuhAlertManager.zip
RUN /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin install \
      file:///tmp/wazuhAlertManager.zip --allow-root
```

```dockerfile
# Wazuh 4.14.10
FROM wazuh/wazuh-dashboard:4.14.10
COPY wazuhAlertManager-2.19.6.zip /tmp/wazuhAlertManager.zip
RUN /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin install \
      file:///tmp/wazuhAlertManager.zip --allow-root
```

Verify an image before rolling it out; the 5.0 image runs the CLI as root, so
it needs `--allow-root`:

```bash
# Wazuh 5.0
docker run --rm --entrypoint /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin \
  ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:5.0.0 list --allow-root

# Wazuh 4.14.10
docker run --rm --entrypoint /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin \
  ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:4.14.10 list

# expected output includes: wazuhAlertManager@3.0.1
```

## Upgrading

### From another 3.0 build or between Wazuh patches

Rerun the installer (`--version 3.0.1` or latest). It backs up the current
plugin, swaps the code, keeps every plugin-owned index, and re-applies the role
grants. After a **Wazuh** upgrade that changes the dashboard version, rerun the
installer so the matching artifact is installed; the dashboard will not load
the previous zip. Moving a stack from Wazuh 4.x to Wazuh 5.0 is the same
operation from the plugin's point of view: the 5.0 build keeps its own sync
cursor (`sync_state:wazuh5_findings`), and records already in the plugin's
stores stay readable.

Two things to do after upgrading to 3.0.1:

- **Hard-reload the browser** (or clear the site data for the dashboard) when
  the dashboard version itself did not change. The dashboard serves plugin
  bundles from a URL that only changes with the dashboard build, so the browser
  can keep running the previous plugin's cached bundle. The symptom is a blank
  page with `n[e] is not a function` in the browser console.
- **Re-apply the role grants** if the access roles already exist and the
  installer had no indexer admin credentials during the upgrade:
  `install.sh --grant-roles --indexer-admin-password <pw>`. This adds the two
  task permissions to `wazuh_alert_manager_admin` (see
  [Access roles for people](#access-roles-for-people)). Nothing changes for
  existing users until an access policy is saved under
  **Settings > Administration > Access**.

### From 2.x

In place, no reindex: the plugin applies additive mapping changes on start
(mapping version 25) and creates its new stores itself. Run the installer on
every replica exactly as for a fresh install. Three things to know:

1. **Run the SLA due backfill once.** Records projected before the due-date
   fields existed get them only from the backfill. Saving an SLA policy under
   **Settings > Workflow > SLA** schedules it when the targets changed; an
   administrator can also start it and watch it from a terminal (there is no
   button for it):

   ```bash
   curl -sk -u <admin>:<password> -X POST -H 'osd-xsrf: true' \
     https://<dashboard>/api/wazuh_alert_manager/sla/backfill      # 202 running, or 200 skipped while a run holds the lease
   curl -sk -u <admin>:<password> \
     https://<dashboard>/api/wazuh_alert_manager/sla/backfill      # status: running | completed | partial | failed ({ status: null } before the first run)
   ```

   `partial` means version conflicts remained; run it again. Only open and
   in-progress alerts are touched; closed alerts and cases are never backfilled.
2. **New role grants.** `install.sh` creates `wazuh_alert_manager_native_read`
   (asset context, local CTI on 5.0) and `wazuh_alert_manager_notify`
   (delivery), and on Wazuh 5.0 `wazuh_alert_manager_store`. Map
   `wazuh_alert_manager_native_read` to your analyst groups — the installer
   prints the exact call (see [The one mapping call left to you](#the-one-mapping-call-left-to-you)).
   Without the grants the plugin degrades visibly rather than failing. It also
   creates the three access roles for people without `all_access`, mapped to
   nobody (see [Access roles for people](#access-roles-for-people)).
3. **New environment variables.** `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS`
   is the only way to reach a private or `.local` enrichment source or webhook
   receiver. `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` is unchanged, but now also
   protects enrichment keys and webhook secrets — keep the value you already
   have, or the saved AI provider key becomes undecryptable.

Everything else carries over: alert and case data, comments, audit history,
automation rules (migrated to the canonical schema on start), lifecycle
settings and the legacy v1 migration state. New optional config keys live under
the snake_case `wazuh_alert_manager` path.

## Rollback

`install.sh --rollback` stops the dashboard, replaces the plugin directory with
the most recent backup from `/var/lib/wazuh-alert-manager/backups`, fixes
ownership and starts the dashboard again. The installer also does this by
itself when an install or the post-install startup check fails.

```bash
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash -s -- --rollback
```

- Rollback restores **plugin code only**. Plugin data is never deleted or
  rewritten by an install, an upgrade or a rollback; every `*-v2-*` index stays
  as it is.
- The backup is the plugin that was installed before the last run of the
  installer, so a rollback right after a 2.x-to-3.0 upgrade returns to 2.x. The
  4.x sync cursor keeps its 2.x document id (`sync_state`) precisely so that a
  rolled-back 2.x build resumes where it left off.
- One backup is kept per installer run; `--rollback` always uses the newest.
  To return to a specific release instead, install it explicitly with
  `--version <version>`.

## Modes

| Command | Effect |
|---------|--------|
| `install.sh --version 3.0.1` | Fresh install, upgrade, or same-version reinstall |
| `install.sh --grant-roles [--indexer-admin-password <pw>]` | (Re)apply every role grant (store on 5.0, native read, notifications, the three access roles) without touching the installed plugin |
| `install.sh --grant-store-role` | Wazuh 5.0 only: (re)create the store role and map `--dashboard-user` to it |
| `install.sh --dry-run` | Resolve versions/artifacts and print the plan, including the grants it would apply, without changing anything |
| `install.sh --no-restart` | Install but leave the dashboard stopped |
| `install.sh --rollback` | Restore the most recent backup |
| `install.sh --uninstall-plugin` | Remove the plugin, retain all data |
| `install.sh --remove-data` | After a second confirmation, print exact manual indexer cleanup instructions. It never accepts indexer credentials or deletes data itself, and never targets native Wazuh storage. |

Options shared by the install and grant modes: `--dashboard-user` (default
`kibanaserver`), `--indexer-url` (default `https://127.0.0.1:9200`),
`--indexer-admin-password`, `--skip-store-role`, `--skip-native-read-role`,
`--skip-notification-role`, `--skip-access-roles`, `--base-url`, `--dashboard-root`.

## Release-side tooling

Generate checksums and signatures after building:

```bash
scripts/make-release-artifacts.sh build          # *.zip.sha256 (+ .minisig)
scripts/make-release-artifacts.sh --installer    # install.sh.sha256 (+ .minisig)
```

Set `WAM_MINISIGN_SECRET_KEY` to also produce minisign signatures; consumers set
`WAM_MINISIGN_PUBLIC_KEY` to verify them. Each zip is produced by
`node scripts/set-target-version.js --osd-version <osd> [--wazuh-version <wazuh>]`
followed by `yarn build` inside a wazuh-dashboard checkout; CI builds the whole
matrix, including the Wazuh 5.0 / OpenSearch Dashboards 3.6.0 row.
