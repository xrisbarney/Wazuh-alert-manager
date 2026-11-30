# Wazuh Alert Manager 2.0.4

A compatibility bump. Wazuh 4.14.11 ships OpenSearch Dashboards 2.19.7, which no
earlier artifact targets, so this release adds `wazuhAlertManager-2.19.7.zip`.

No plugin code changed since 2.0.3 — same mappings, same stored data, same API.

| Wazuh | OpenSearch Dashboards | Asset |
|---|---|---|
| 4.12.0 | 2.19.1 | `wazuhAlertManager-2.19.1.zip` |
| 4.13.0–4.13.1 | 2.19.2 | `wazuhAlertManager-2.19.2.zip` |
| 4.14.0–4.14.1 | 2.19.3 | `wazuhAlertManager-2.19.3.zip` |
| 4.14.2–4.14.4 | 2.19.4 | `wazuhAlertManager-2.19.4.zip` |
| 4.14.5–4.14.7 | 2.19.5 | `wazuhAlertManager-2.19.5.zip` |
| 4.14.8–4.14.10 | 2.19.6 | `wazuhAlertManager-2.19.6.zip` |
| **4.14.11** | **2.19.7** | **`wazuhAlertManager-2.19.7.zip`** |

```bash
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash
```

The installer picks the archive for your dashboard version, verifies its
SHA-256, backs up the current plugin and rolls back on failure.
