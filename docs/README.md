# Documentation

The [wiki](https://github.com/xrisbarney/Wazuh-alert-manager/wiki) is the user
guide — how to triage, run cases, read the reports. This is the 3.0 line. These pages are the in-repo
reference: the detail that used to live in a very long README.

| Page | What is in it |
|---|---|
| [Installation](./installation.md) | One-line installer, pinning a version, verified installs, manual install, the `wazuh_alert_manager.*` configuration reference, sync settings, role grants |
| [Deployment](./deployment.md) | Docker and Kubernetes, prebuilt images, encryption key and multi-replica notes, legacy cron sync |
| [Architecture](./architecture.md) | Source layout, data model, rollover/retention/retirement, the read-only boundary |
| [AI analysis](./ai-analysis.md) | Supported providers, the encryption key, what is sent to a provider and when |
| [Reporting](./reporting.md) | MTTA, MTTR and SLA methodology; attack-path analysis |
| [Features](./features.md) | What 3.0 adds (Wazuh 5.0, enrichment, assets, SLA, notifications, task lists) and what 2.0 added before it |
| [Limitations](./limitations.md) | Known limitations, and what is coming |
| [Development](./development.md) | Building from source, the CI matrix, how releases are cut |

Security questions — threat model, egress, secrets, how to audit it yourself —
are in [SECURITY.md](../SECURITY.md).
