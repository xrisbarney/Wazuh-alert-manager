# Wazuh Alert Manager 2.0.4

A compatibility release. Wazuh 4.14.11 ships OpenSearch Dashboards 2.19.7,
which no previously published artifact targets, so 2.0.4 adds that build. The
plugin's behaviour is unchanged from 2.0.3.

## Compatibility

Seven independently compiled plugin archives:

| Wazuh release(s) | OpenSearch Dashboards | Release asset |
|---|---|---|
| 4.12.0 | 2.19.1 | `wazuhAlertManager-2.19.1.zip` |
| 4.13.0–4.13.1 | 2.19.2 | `wazuhAlertManager-2.19.2.zip` |
| 4.14.0–4.14.1 | 2.19.3 | `wazuhAlertManager-2.19.3.zip` |
| 4.14.2–4.14.4 | 2.19.4 | `wazuhAlertManager-2.19.4.zip` |
| 4.14.5–4.14.7 | 2.19.5 | `wazuhAlertManager-2.19.5.zip` |
| 4.14.8–4.14.10 | 2.19.6 | `wazuhAlertManager-2.19.6.zip` |
| **4.14.11** | **2.19.7** | **`wazuhAlertManager-2.19.7.zip`** |

OpenSearch Dashboards refuses a plugin whose `opensearchDashboardsVersion` is
not an exact match, so each archive targets one dashboard version. The
installer reads the installed dashboard's version and picks the right one.

## What changed since 2.0.3

- **Wazuh 4.14.11 support.** Added to `supported-wazuh-versions.json`,
  `SUPPORTED_VERSIONS.md` and the CI build matrix, and to the installer's
  supported list so it stops refusing a 2.19.7 dashboard.
- **A README you can read.** The project page is now a landing page — what it
  is, an animated demo, the install command and a documentation index. The
  reference material it used to carry moved to [`docs/`](./docs/) unchanged.
- **`SECURITY.md`.** An explicit threat model: what is read, what is written
  and how that is enforced, that nothing leaves your network until an AI
  provider is configured, which hosts are called, what the egress projection
  allows through, and how to audit all of it yourself.

No plugin code changed between 2.0.3 and 2.0.4. Index mappings, stored data and
the API are identical, so this is a drop-in upgrade in either direction.

## Upgrading

```bash
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash
```

The installer backs up the current plugin, verifies the new artifact's SHA-256,
and rolls back if anything fails. Plugin data is never touched on upgrade.

## Also available

**v3.0.0-rc.1** is published as a pre-release: one plugin for both Wazuh 4.x
and Wazuh 5.0, with threat-intelligence enrichment, asset context, case tasks,
SLA tracking, notifications and reworked queues. It is not selected
automatically — see the README for how to install it by version. That RC
predates 2.19.7; the next 3.0 pre-release includes it.
