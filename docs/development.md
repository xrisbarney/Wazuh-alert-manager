<!-- Reference page for the 3.0 line, split out of the project README so the README stays a landing page. -->

# Building from source and CI

## Building from source

This plugin follows the standard OpenSearch Dashboards plugin layout and
must be built from inside a `wazuh-dashboard` checkout:

```bash
git clone --branch v4.14.10 https://github.com/wazuh/wazuh-dashboard.git
cd wazuh-dashboard
git clone <this repo> plugins/wazuhAlertManager
yarn osd bootstrap
cd plugins/wazuhAlertManager
node scripts/set-target-version.js --osd-version 2.19.6
yarn build
```

Each production build generates a unique artifact ID that is embedded in both
the server plugin and browser bundle. Workbench checks the server's no-store
`/api/wazuh_alert_manager/system/version` response and displays an update banner
if a cached browser bundle does not match the installed server build. The IDs
are also visible under **Settings > About**.

OpenSearch Dashboards may cache a plugin bundle under an unchanged URL for up to
one year. After upgrading the plugin, use the update banner's reload action. If
the old interface remains, perform a hard refresh or open Workbench in a fresh
private/incognito window before validating the deployed UI.

The zip is written to `plugins/wazuhAlertManager/build/`.

To target a different Wazuh/dashboard release, see
[SUPPORTED_VERSIONS.md](../SUPPORTED_VERSIONS.md).

Lifecycle administration, retention safeguards, and the way internal users,
SSO groups, and LDAP/AD groups inherit access are documented in the
[Lifecycle, retention, and Wazuh RBAC wiki page](../wiki/Lifecycle-Retention-and-RBAC.md).

---

# CI: automated builds and releases

`.github/workflows/build-and-release.yml` builds this plugin against the
*real* wazuh-dashboard source tree for all six OSD versions used by supported
Wazuh patches (2.19.1 through 2.19.6) plus Wazuh 5.0.0 /
OSD 3.6.0 entry - the same process documented
under **Building from source**, not just a relabeled manifest. Building
this way is the point: it catches real API incompatibilities between OSD
releases, not just a version-string mismatch.

- **Manual run**: use the "Run workflow" button on the Actions tab for a
  one-off build of every matrix entry (e.g. to sanity-check a branch)
  without cutting a release. Zips land as downloadable workflow artifacts.
- **Release**: push a tag matching `v*` to build every matrix entry and
  attach the zips to a GitHub Release automatically.

The workflow bakes in every gotcha this session hit doing the same build
by hand: the exact Node version pinned by wazuh-dashboard's own
`.nvmrc`, skipping the cypress/chromedriver/puppeteer postinstall
binary downloads that were observed to hang rather than fail cleanly,
and generous timeout/memory headroom for what is a genuinely heavy
monorepo bootstrap + TypeScript project-reference build on a standard
GitHub-hosted runner.

---
