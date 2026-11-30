# Documentation

The [wiki](https://github.com/xrisbarney/Wazuh-alert-manager/wiki) is the user
guide — how to triage, run cases, read the reports. These pages are the in-repo
reference: the detail that used to live in a very long README.

| Page | What is in it |
|---|---|
| [Installation](./installation.md) | One-line installer, pinning a version, verified installs, manual install, configuring the sync job |
| [Deployment](./deployment.md) | Docker and Kubernetes, prebuilt images, encryption key and multi-replica notes, legacy cron sync |
| [Architecture](./architecture.md) | Source layout, data model, rollover/retention/retirement, the read-only boundary |
| [AI analysis](./ai-analysis.md) | Supported providers, the encryption key, what is sent to a provider and when |
| [Reporting](./reporting.md) | MTTA, MTTR and SLA methodology; attack-path analysis |
| [Features](./features.md) | What v2.0 added over the original plugin |
| [Limitations](./limitations.md) | Known limitations, and what is coming |
| [Development](./development.md) | Building from source, the CI matrix, how releases are cut |
| [Wazuh 4.14.11](./wazuh-4.14.11-validation.md) | Why no artifact is built for Dashboard 2.19.7 |

Security questions — threat model, egress, secrets, how to audit it yourself —
are in [SECURITY.md](../SECURITY.md).
