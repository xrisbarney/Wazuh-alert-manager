# 🚨 Wazuh Alert Manager

**A SOC triage desk inside your Wazuh dashboard.** Give every alert an owner, a
status and a history; group the related ones into a case; automate the routine
decisions; and measure how long triage actually takes. One plugin for
**Wazuh 4.12 – 4.14 and Wazuh 5.0**.

[![Latest release](https://img.shields.io/github/v/release/xrisbarney/Wazuh-alert-manager?sort=semver)](https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.22093124.svg)](https://doi.org/10.5281/zenodo.22093124)
[![License](https://img.shields.io/github/license/xrisbarney/Wazuh-alert-manager)](./LICENSE)

![The alert queue, an alert with its SLA and indicators, a case opened automatically by an automation rule with its linked alerts, the automation runtime, and the threat-intelligence sources](docs/media/demo.gif)

Wazuh tells you *that* something happened. This plugin is where your team
decides *what was done about it* — without leaving the dashboard, and without
touching native Wazuh storage, which stays read-only.

- **Triage with a real lifecycle.** Open → in progress → closed, with an
  assignee, a disposition, SLA due dates and a full audit trail of who changed
  what and when.
- **Cases.** Link any number of alerts into one investigation with tasks,
  reusable task lists, a merged timeline, attachments, evidence, an attack-path
  view and printable reports.
- **Automation rules.** Burst and co-occurrence triggers, case routing, cooldown
  and re-arm, a preview of what a rule would do before you enable it, and
  revisions with rollback.
- **Context.** Indicators extracted from every record and aggregated per case,
  threat-intelligence lookups (AbuseIPDB, MISP, a generic HTTP source, and the
  local CTI catalog on 5.0), and asset chips read from `wazuh-states-*`.
- **Notifications and reporting.** Delivery channels with an outbox that
  retries and dead-letters, scheduled summaries, CSV export, and MTTA / MTTR /
  SLA metrics for any period.
- **Optional AI analysis.** Summary, severity assessment and next steps from
  OpenAI, DeepSeek, Gemini or Claude — off by default, key encrypted at rest.

## Install

One line on the dashboard host. The installer detects your dashboard version,
picks the matching artifact, verifies its SHA-256, backs up the current plugin
and rolls back automatically if anything fails:

```bash
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash
```

Restart the dashboard, then open **Alert Manager** in the side navigation. The
plugin creates its own indices and starts syncing on a timer; on Wazuh 5.0 the
installer also creates the two roles the plugin needs and prints the one call
left for you (mapping the read role to your analyst groups).

Running the dashboard in a container? Use the prebuilt image instead of the
installer — see [deployment](./docs/deployment.md).

Works with **Wazuh 4.12.0 – 4.14.11** and **Wazuh 5.0.0**. Each release ships
one artifact per exact OpenSearch Dashboards version and the installer picks it
for you; the full matrix is in [SUPPORTED_VERSIONS.md](./SUPPORTED_VERSIONS.md).
To pin a version, verify the installer before running it, or install by hand,
see [installation](./docs/installation.md).

> **Wazuh 4.14.11:** its dashboard (OpenSearch Dashboards 2.19.7) does not
> enforce bounded-string request checks in its own `@osd/config-schema`, so a
> hand-crafted API request can pass an empty string or a non-string where a
> bounded string is declared. The UI never sends such a request, unknown keys,
> enums, number bounds and array sizes are still rejected, and authorization is
> unaffected. Platform bug, tracked in the release notes.

## Is it safe to install?

It is security software for security people, so the honest answers are written
down rather than implied:

- Native Wazuh storage is **read-only** — `wazuh-alerts-*` on 4.x, the
  `wazuh-findings-v5-*` data streams on 5.0, and the `wazuh-states-*` and
  threat-intel indices it reads for context. Every write the plugin makes is
  restricted to its own `wazuh-alert-status-v2-*` and `wazuh-alert-manager-v2-*`
  indices, enforced by a fail-closed check that refuses native prefixes by name.
- **Nothing leaves your network unless you turn it on.** No telemetry, no update
  check, no outbound call of any kind until you configure an AI provider, an
  enrichment source or a notification channel yourself — and every such call
  goes through one egress policy (HTTPS only, no private or loopback hosts
  unless you allowlist them, no redirects, bounded size and time).
- Releases are built in CI from this source against the official Wazuh
  Dashboard tree, and every artifact ships a `.sha256` next to it.

[SECURITY.md](./SECURITY.md) has the full threat model — what is read, what is
written, what is sent where, and how to audit the whole thing yourself in about
ten minutes.

## Documentation

The [wiki](https://github.com/xrisbarney/Wazuh-alert-manager/wiki) is the user
guide. In-repo reference lives in [`docs/`](./docs/):

| | |
|---|---|
| [Installation](./docs/installation.md) | Pinned versions, verified installs, manual install, configuration reference, sync settings, role grants |
| [Deployment](./docs/deployment.md) | Docker and Kubernetes, prebuilt images, multi-replica notes |
| [Architecture](./docs/architecture.md) | Layout, data model, rollover and retention, the security boundary |
| [AI analysis](./docs/ai-analysis.md) | Providers, the encryption key, what is sent and when |
| [Reporting](./docs/reporting.md) | MTTA/MTTR/SLA methodology and attack-path analysis |
| [Features](./docs/features.md) | What 3.0 adds, and what 2.0 added before it |
| [Limitations](./docs/limitations.md) | Known limitations and what is coming |
| [Development](./docs/development.md) | Building from source, CI and releases |
| [Security](./SECURITY.md) | Threat model, egress, secrets, how to audit it |

## Status

**v3.0.0 is the current release.** Release notes:
[RELEASE_NOTES_v3.0.0.md](./RELEASE_NOTES_v3.0.0.md).

**The 2.0 line.** Its last release is **v2.0.4**, the version cited in the
published evaluation of this plugin. It keeps its own documentation on the
[`2.0` branch](https://github.com/xrisbarney/Wazuh-alert-manager/tree/2.0) and
at the [`v2.0.4` tag](https://github.com/xrisbarney/Wazuh-alert-manager/tree/v2.0.4),
and its artifacts stay on the
[v2.0.4 release](https://github.com/xrisbarney/Wazuh-alert-manager/releases/tag/v2.0.4).
Existing 2.x installs upgrade to 3.0 in place — see the release notes.

Known limitations worth reading before you deploy are listed in
[limitations](./docs/limitations.md).

## Contributing

Issues and pull requests are welcome. For a bug, the dashboard log lines around
the failure and your Wazuh/OSD versions make it far easier to reproduce. For a
security issue, please follow [SECURITY.md](./SECURITY.md) instead of opening a
public issue.

## Disclaimer

This plugin is not officially supported by Wazuh.
