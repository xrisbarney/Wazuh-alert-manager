# Installation

> **Using the 2.0 line?** This wiki documents the 3.0 release. The 2.0 line (last release 2.0.4, the version cited in the published evaluation) keeps its own documentation on the [`2.0` branch](https://github.com/xrisbarney/Wazuh-alert-manager/tree/2.0) and at the [`v2.0.4` tag](https://github.com/xrisbarney/Wazuh-alert-manager/tree/v2.0.4); its notes are at [[Release Notes 2.0|Release-Notes-2.0]].


Wazuh Alert Manager is an OpenSearch Dashboards plugin that installs into the
Wazuh Dashboard. It is a **single zip** per supported dashboard version, and a
**one-line installer** handles detection, integrity verification, backup, and
rollback.

## Where to install it

Install the plugin on the **Wazuh Dashboard node**. Do not install it on a
Wazuh manager, indexer-only node, or agent. The plugin runs inside the Dashboard
process and reaches the Wazuh Indexer/OpenSearch cluster through the
Dashboard's configured service identity.

For a distributed or highly available deployment:

1. Run the installer on **every Wazuh Dashboard replica** that can receive user
   traffic.
2. Use the artifact that exactly matches each replica's OpenSearch Dashboards
   version. A load balancer must not send users to a replica where the plugin is
   absent or has a different version.
3. Apply the same `wazuh_alert_manager.*` configuration and encryption-key
   environment variable to every replica, then restart them using the site's
   normal rolling-maintenance procedure.
4. Install nothing on manager, indexer-only, or agent nodes. Plugin data is
   stored centrally in the indexer under `wazuh-alert-status-v2-*` and
   `wazuh-alert-manager-v2-*`, so it remains available whichever Dashboard
   replica serves the request.

Multiple Dashboard replicas are supported. Distributed leases ensure that
only one healthy replica owns a given background sync, lifecycle, or automation
work lane at a time; another replica can take over after the lease expires.
Installing on every Dashboard replica is therefore required for consistent UI
availability and does not multiply alert processing.

## Supported versions

The plugin artifact must match the exact OpenSearch Dashboards version, or the
dashboard refuses to load it:

| Wazuh release(s) | OpenSearch Dashboards | Artifact |
|------------------|-----------------------|----------|
| 4.12.0 | 2.19.1 | `wazuhAlertManager-2.19.1.zip` |
| 4.13.0–4.13.1 | 2.19.2 | `wazuhAlertManager-2.19.2.zip` |
| 4.14.0–4.14.1 | 2.19.3 | `wazuhAlertManager-2.19.3.zip` |
| 4.14.2–4.14.4 | 2.19.4 | `wazuhAlertManager-2.19.4.zip` |
| 4.14.5–4.14.7 | 2.19.5 | `wazuhAlertManager-2.19.5.zip` |
| 4.14.8–4.14.10 | 2.19.6 | `wazuhAlertManager-2.19.6.zip` |
| 4.14.11 | 2.19.7 | `wazuhAlertManager-2.19.7.zip` (see known issue below) |
| 5.0.0 | 3.6.0 | `wazuhAlertManager-3.6.0.zip` |

The same plugin serves both Wazuh lines. A build for Wazuh 4.x reads
`wazuh-alerts-*`; a build for Wazuh 5.0 reads the `wazuh-findings-v5-*` data
streams. The installer picks the artifact from the running dashboard's exact
OpenSearch Dashboards version, so there is nothing to choose by hand. Wazuh
5.0.0 is supported: its dashboard is OpenSearch Dashboards 3.6.0, the same as
5.0.0-rc2; see [[Architecture#one-plugin-for-wazuh-4x-and-50]].

3.0.0 is the current release; the 2.0 line (last release 2.0.4) stays
available. Pin the version you want with `--version <version>`.

**Known issue on Wazuh 4.14.11 (OpenSearch Dashboards 2.19.7).** The
dashboard's own `@osd/config-schema` does not enforce bounded-string request
checks, so a hand-crafted API request can pass an empty string or a non-string
where a `string({ minLength, maxLength })` is declared. The UI never sends such
a request; unknown keys, enums, number bounds and array sizes are still
rejected, and authorization is unaffected. Worst case is an empty-titled record
or a 500 on that one request. Platform bug, not fixed by the plugin.

### Wazuh 5.0 specifics

Two platform differences on Wazuh 5.0 are handled for you:

- **Store ownership.** The dashboard's indexer user (`kibanaserver`) is read-only on
  `wazuh-*` on 5.0. The installer creates the OpenSearch Security role
  `wazuh_alert_manager_store` (`indices_all` on `wazuh-alert-status-v2-*` and
  `wazuh-alert-manager-v2-*` only, plus point-in-time and bulk cluster
  permissions) and maps that user to it, using the admin credentials the Wazuh
  installer leaves in `/etc/wazuh-indexer/export/credentials.env`. On a
  distributed deployment without those credentials it prints the exact role to
  create. Native Wazuh storage is not part of the role. Use `--dashboard-user`,
  `--indexer-url` or `--skip-store-role` to adjust.
- **Blocked create-index API.** The 5.0 indexer sets
  `cluster.blocks.create_index: true`. The plugin provisions each of its stores
  through a temporary plugin-owned index template and a bootstrap write (which
  auto-creates the index with the right mappings and aliases), then removes
  both the bootstrap document and the template. Rollover generations are
  unaffected. You will see `Created ... through a bootstrap write` in the
  dashboard log on 5.0.


The installer reads the dashboard's own `package.json` (`version`) to select the
artifact and refuses any version not in this table — it never guesses. Wazuh
patch releases do not all use the same dashboard version, which is why 4.14 has
five rows. Check this table again after upgrading Wazuh.

## One-line installer

```bash
# Latest compatible release
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash

# Pinned release (recommended)
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash -s -- --version 3.0.0

# Local / offline artifact
sudo ./install.sh --artifact ./wazuhAlertManager-2.19.6.zip \
  --checksum ./wazuhAlertManager-2.19.6.zip.sha256
```

For stronger supply-chain safety, download and verify the installer before
running it:

```bash
curl -fsSLO https://github.com/xrisbarney/Wazuh-alert-manager/releases/download/v3.0.0/install.sh
curl -fsSLO https://github.com/xrisbarney/Wazuh-alert-manager/releases/download/v3.0.0/install.sh.sha256
sha256sum -c install.sh.sha256
sudo bash install.sh --version 3.0.0
```

The default release host is GitHub Releases (override with `--base-url` or the
`WAM_RELEASE_BASE_URL` environment variable for a private mirror). Versioned artifacts are published under
`<base-url>/download/v<version>/wazuhAlertManager-<osd>.zip` plus `.sha256` (required)
and `.minisig` (optional, verified when `minisign` and
`WAM_MINISIGN_PUBLIC_KEY` are present). `<base-url>/latest/download/` resolves the newest
release for the "latest" mode.

## Container deployments (Docker / Kubernetes)

If the dashboard runs as a container, do not run the installer inside it. Use
the prebuilt image for your Wazuh release instead. It is the official
`wazuh/wazuh-dashboard:<version>` image with the matching plugin zip
preinstalled and nothing else changed: same entrypoint, same user, same volumes
and environment variables.

```bash
docker pull ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:4.14.10          # tracks the latest plugin release
docker pull ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:4.14.10-wam3.0.0  # pinned to this plugin release
```

One tag exists per Wazuh release in the table above, so pick the tag that
equals your `wazuh/wazuh-dashboard` tag. Change **only** the image reference
of the `wazuh-dashboard` service (the `image:` line in `docker-compose.yml`,
the image field in your Helm values, or the container image in a `Deployment`
manifest) and keep every volume, certificate mount and environment variable as
it is. Images are published for `linux/amd64` and `linux/arm64`.

- **Encryption key as an env var, if you store any secret.**
  `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` protects the AI provider key, enrichment
  API keys and direct-webhook secrets; set it as a container environment
  variable or through a Kubernetes `Secret`, with the exact same value on every
  replica. Nothing else needs configuring to sync alerts and manage cases.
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
any supported pair locally, and a two-line Dockerfile on top of the official
image works as well if you prefer to build your own:

```bash
docker build -f docker/Dockerfile \
  --build-arg WAZUH_VERSION=4.14.10 --build-arg OSD_VERSION=2.19.6 \
  --build-arg PLUGIN_VERSION=3.0.0 -t wazuh-dashboard-alert-manager:4.14.10 .
```

```dockerfile
FROM wazuh/wazuh-dashboard:4.14.10
COPY wazuhAlertManager-2.19.6.zip /tmp/wazuhAlertManager.zip
RUN /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin install \
      file:///tmp/wazuhAlertManager.zip --allow-root
```

Verify an image before rolling it out:

```bash
docker run --rm --entrypoint /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin \
  ghcr.io/xrisbarney/wazuh-dashboard-alert-manager:4.14.10 list
# expected output includes: wazuhAlertManager@3.0.0
```

## What the installer does

1. Detects the installed OpenSearch Dashboards version.
2. Selects the matching artifact; fails closed on unsupported versions.
3. Downloads the ZIP (or uses the local `--artifact`).
4. Verifies the SHA-256 checksum and, when available, the minisign signature.
5. Backs up the currently installed plugin to `/var/lib/wazuh-alert-manager/backups`.
6. Stops `wazuh-dashboard`.
7. Removes the previous plugin code and installs the new artifact via the
   dashboard plugin installer (as the `wazuh-dashboard` user).
8. Restarts the dashboard and waits for readiness.
9. Verifies the plugin backend route and the browser login route.
10. Rolls back automatically if installation or startup fails.
11. Prints a concise success report.

No Wazuh credentials are required for the install itself. On first startup the
plugin provisions or migrates its own indices using the dashboard service
identity.

### Optional role grants

When indexer **admin** credentials are available the installer also creates and
maps the least-privilege OpenSearch Security roles the 3.0 features need. On
Wazuh 5.0 it reads `/etc/wazuh-indexer/export/credentials.env`; on Wazuh 4.x
pass `--indexer-admin-password` or set `WAZUH_INDEXER_ADMIN_PASSWORD`. The
completion banner lists exactly which grants were applied and which were not,
and `install.sh --grant-roles` re-applies them at any time.

| Role | Applied to | Grants | Opt out |
|---|---|---|---|
| `wazuh_alert_manager_store` | the dashboard's indexer user (**Wazuh 5.0 only**) | `indices_all` on the two exact plugin prefixes, plus point-in-time and bulk | `--skip-store-role` |
| `wazuh_alert_manager_native_read` | the dashboard's indexer user; **map it to your analyst groups yourself** | `read` on `wazuh-states-*` and, on 5.0, `wazuh-threatintel-enrichments*` | `--skip-native-read-role` |
| `wazuh_alert_manager_notify` | the dashboard's indexer user only | inline Alerting monitor execute, Notifications config read + publish, `read` on `wazuh-alert-manager-v2-notifications*` | `--skip-notification-role` |

Credentials are passed to `curl` through a `-K` file, never on the command
line. Without a grant the plugin degrades rather than fails — see
[[Security Model#roles-the-trial-features-need]].

## What the installer never does

- Modifies `wazuh-alerts-*` or the 5.0 events/findings streams (read-only
  evidence sources).
- Deletes plugin data during an upgrade (data lives in OpenSearch, not on disk).
- Purges legacy `wazuh-alert-status` (retained read-only migration input).
- Grants anything beyond the three plugin-scoped roles above, or maps
  `wazuh_alert_manager_native_read` to your analyst groups for you.
- Disables certificate verification for downloaded releases.

## Modes

| Command | Effect |
|---------|--------|
| `install.sh --version 3.0.0` | Fresh install, upgrade, or same-version reinstall |
| `install.sh --grant-roles --indexer-admin-password <pw>` | (Re)apply the optional role grants without touching the installed plugin |
| `install.sh --dry-run` | Resolve versions/artifacts and print the plan without changing anything |
| `install.sh --no-restart` | Install but leave the dashboard stopped |
| `install.sh --rollback` | Restore the most recent backup |
| `install.sh --uninstall-plugin` | Remove the plugin, retain all data |
| `install.sh --remove-data` | After a second confirmation, print exact manual indexer cleanup instructions. It never accepts indexer credentials or deletes data itself, and never targets `wazuh-alerts-*`. |

## Release-side tooling

Generate checksums and signatures after building:

```bash
scripts/make-release-artifacts.sh build          # *.zip.sha256 (+ .minisig)
scripts/make-release-artifacts.sh --installer    # install.sh.sha256 (+ .minisig)
```

Set `WAM_MINISIGN_SECRET_KEY` to also produce minisign signatures; consumers set
`WAM_MINISIGN_PUBLIC_KEY` to verify them.
