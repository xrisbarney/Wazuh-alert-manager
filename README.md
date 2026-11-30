# 🚨 Wazuh Alert Manager

**A SOC triage desk inside your Wazuh dashboard.** Give every alert an owner, a
status and a history; group the related ones into a case; and measure how long
triage actually takes.

[![Latest release](https://img.shields.io/github/v/release/xrisbarney/Wazuh-alert-manager?sort=semver)](https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.22093124.svg)](https://doi.org/10.5281/zenodo.22093124)
[![License](https://img.shields.io/github/license/xrisbarney/Wazuh-alert-manager)](./LICENSE)

![The alert queue: triage status counts, structured filters, and a work queue with severity, status, assignee and case per alert](docs/media/hero.png)

Wazuh tells you *that* something happened. This plugin is where your team
decides *what was done about it* — without leaving the dashboard, and without
touching `wazuh-alerts-*`, which stays read-only.

- **Triage with a real lifecycle.** Open → in progress → closed, with an
  assignee, a disposition and a full audit trail of who changed what and when.
- **Cases.** Link any number of alerts into one investigation with its own
  status, severity, comments, evidence and attack-path view.
- **Work the queue fast.** Dropdown filters (status, level, rule, agent, type,
  assignee), multi-select, and bulk close/assign/case-create in one action.
- **Report on it.** Mean time to assign, mean time to resolve, SLA compliance
  and per-analyst breakdowns for any period.
- **Optional AI analysis.** Summary, severity assessment and next steps from
  OpenAI, DeepSeek, Gemini or Claude — off by default, key encrypted at rest.

## Install

One line on the dashboard host. The installer detects your dashboard version,
picks the matching artifact, verifies its SHA-256, backs up the current plugin
and rolls back automatically if anything fails:

```bash
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash
```

Restart the dashboard, then open **Alert Manager** in the side navigation.
Nothing else to configure: the plugin creates its own indices and starts
syncing on a timer.

Running the dashboard in a container? Use the prebuilt image instead of the
installer — see [deployment](./docs/deployment.md).

Works with **Wazuh 4.12.0 – 4.14.10**. Each release ships one artifact per exact
OpenSearch Dashboards version and the installer picks it for you; the full
matrix is in [SUPPORTED_VERSIONS.md](./SUPPORTED_VERSIONS.md). To pin a version,
verify the installer before running it, or install by hand, see
[installation](./docs/installation.md).

## Is it safe to install?

It is security software for security people, so the honest answers are written
down rather than implied:

- Native Wazuh storage is **read-only**. Every write the plugin makes is
  restricted to its own `wazuh-alert-status-v2-*` and `wazuh-alert-manager-v2-*`
  indices, enforced by a fail-closed check that refuses native prefixes by name.
- **Nothing leaves your network unless you turn it on.** There is no telemetry,
  no update check and no outbound call of any kind until you configure an AI
  provider or a notification channel yourself.
- Releases are built in CI from this source against the official Wazuh Dashboard
  tree, and every artifact ships a `.sha256` next to it.

[SECURITY.md](./SECURITY.md) has the full threat model — what is read, what is
written, what is sent where, and how to audit the whole thing yourself in about
ten minutes.

## Documentation

The [wiki](https://github.com/xrisbarney/Wazuh-alert-manager/wiki) is the user
guide. In-repo reference lives in [`docs/`](./docs/):

| | |
|---|---|
| [Installation](./docs/installation.md) | Pinned versions, verified installs, manual install, sync configuration |
| [Deployment](./docs/deployment.md) | Docker and Kubernetes, prebuilt images, multi-replica notes |
| [Architecture](./docs/architecture.md) | Layout, data model, rollover and retention, the security boundary |
| [AI analysis](./docs/ai-analysis.md) | Providers, the encryption key, what is sent and when |
| [Reporting](./docs/reporting.md) | MTTA/MTTR/SLA methodology and attack-path analysis |
| [Features](./docs/features.md) | What v2.0 added, in detail |
| [Limitations](./docs/limitations.md) | Known limitations and what is coming |
| [Development](./docs/development.md) | Building from source, CI and releases |

## Status

**v2.0.3 is the current stable release.** A **v3.0.0-rc.1** pre-release is
available for testing: one plugin for both Wazuh 4.x and Wazuh 5.0, with
threat-intelligence enrichment, asset context, case tasks, SLA tracking and
notifications. It is a pre-release — `install.sh` will not pick it up unless you
ask for it by version — and 3.0.0 final follows Wazuh 5.0 GA.

Known limitations worth reading before you deploy are listed in
[limitations](./docs/limitations.md).

## Contributing

Issues and pull requests are welcome. For a bug, the dashboard log lines around
the failure and your Wazuh/OSD versions make it far easier to reproduce. For a
security issue, please follow [SECURITY.md](./SECURITY.md) instead of opening a
public issue.

## Disclaimer

This plugin is not officially supported by Wazuh.
