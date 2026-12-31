# 🚨 Wazuh Alert Manager

A SOC triage desk inside your Wazuh dashboard — alerts with owners, statuses
and SLAs; cases; automation rules; threat-intel and asset context; reports.
One plugin for **Wazuh 4.12–4.14 and Wazuh 5.0**.

## Install

Run this on the dashboard host, then restart the dashboard:

```bash
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash
```

It detects your dashboard version, picks the matching artifact, verifies its
SHA-256, backs up the current plugin and rolls back if anything fails. Open
**Alert Manager** in the side navigation when the dashboard is back.

- Container? Use the prebuilt image — see [deployment](./docs/deployment.md).
- Pin a version, verify the installer first, or install by hand —
  [installation](./docs/installation.md).
- Supported: **Wazuh 4.12.0 – 4.14.12** and **Wazuh 5.0.0**
  ([matrix](./SUPPORTED_VERSIONS.md)). Wazuh 4.14.11 and 4.14.12 have a platform-side
  validation quirk — see the [release notes](./RELEASE_NOTES_v3.0.0.md#known-issues).

[![Latest release](https://img.shields.io/github/v/release/xrisbarney/Wazuh-alert-manager?sort=semver)](https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.22093124.svg)](https://doi.org/10.5281/zenodo.22093124)
[![License](https://img.shields.io/github/license/xrisbarney/Wazuh-alert-manager)](./LICENSE)

![The alert queue, an alert with its SLA and indicators, a case opened automatically by an automation rule with its linked alerts, the automation runtime, and the threat-intelligence sources](docs/media/demo.gif)

## What it does

- **Triage** — open → in progress → closed, with assignee, disposition, SLA
  due dates and a full audit trail.
- **Cases** — link alerts into an investigation with tasks, task lists, a
  timeline, attachments, an attack-path view and printable reports.
- **Automation** — burst and co-occurrence rules with routing, cooldown,
  preview-before-enable and rollback.
- **Context** — indicators per case, threat-intel lookups (AbuseIPDB, MISP,
  generic HTTP, the local CTI catalog on 5.0), asset chips from `wazuh-states-*`.
- **Notifications and reporting** — channels with a retrying outbox, scheduled
  summaries, CSV export, MTTA / MTTR / SLA metrics.
- **Optional AI analysis** — OpenAI, DeepSeek, Gemini or Claude; off by default.

## Is it safe?

Native Wazuh storage is read-only; every write goes to the plugin's own
`wazuh-alert-status-v2-*` / `wazuh-alert-manager-v2-*` indices, enforced by a
fail-closed check. Nothing leaves your network until you configure an AI
provider, an enrichment source or a notification channel, and every such call
goes through one egress policy. Details, and a ten-minute self-audit, in
[SECURITY.md](./SECURITY.md).

## Documentation

[Wiki](https://github.com/xrisbarney/Wazuh-alert-manager/wiki) for the user
guide; [`docs/`](./docs/) for installation, deployment, architecture, AI,
reporting, features, limitations and development.

## Status

**v3.0.1** is current ([notes](./RELEASE_NOTES_v3.0.1.md); 3.0.0 [notes](./RELEASE_NOTES_v3.0.0.md)). The 2.0 line ends
at **v2.0.4** — the version cited in the published evaluation — and keeps its
docs on the [`2.0` branch](https://github.com/xrisbarney/Wazuh-alert-manager/tree/2.0)
and the [`v2.0.4` tag](https://github.com/xrisbarney/Wazuh-alert-manager/tree/v2.0.4).

Issues and pull requests welcome; security reports via [SECURITY.md](./SECURITY.md).
Not officially supported by Wazuh.
