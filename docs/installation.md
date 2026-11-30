<!-- Moved out of README.md so the README can stay a landing page.
     Content is unchanged except for the heading level and cross-links. -->

# Installation

## One-line installer (recommended)

`install.sh` detects the installed Wazuh Dashboard / OpenSearch Dashboards
version, picks the matching artifact, verifies its SHA-256 (and, when
configured, a minisign signature), backs up the current plugin, and swaps it
in with automatic rollback on failure. It never modifies `wazuh-alerts-*`, never
deletes plugin data on upgrade, and fails closed on an unsupported dashboard
version.

```bash
# Latest compatible release
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash

# Pinned release (recommended)
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash -s -- --version 2.0.4

# Supply-chain-safe: download and verify the installer first
curl -fsSLO https://github.com/xrisbarney/Wazuh-alert-manager/releases/download/v2.0.4/install.sh
curl -fsSLO https://github.com/xrisbarney/Wazuh-alert-manager/releases/download/v2.0.4/install.sh.sha256
sha256sum -c install.sh.sha256
sudo bash install.sh --version 2.0.4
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

3. (Optional) Configure AI analysis - see **AI analysis integration** below.

## Configuring the sync job

Defaults live in `server/config.ts` (`sync.enabled`, `sync.intervalSeconds`,
`sync.sourceIndexPattern`, `sync.initialLookbackMinutes`, `sync.batchSize`,
`sync.minRuleLevel`). These are meant to be overridable via
`opensearch_dashboards.yml` (e.g. `wazuhAlertManager.sync.intervalSeconds: 30`)
the standard OSD way - **but see the config-loading caveat below** before
relying on that on a Wazuh-packaged dashboard. If you hit it, change the
default in `server/config.ts` and rebuild instead.
