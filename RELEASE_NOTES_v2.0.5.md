# Wazuh Alert Manager 2.0.5

**Withdraws the Wazuh 4.14.11 target that 2.0.4 added.** If you installed 2.0.4
on Wazuh 4.14.11, upgrade to 2.0.5 and move the dashboard back to 4.14.10 or
earlier. No other change: the plugin code is identical to 2.0.3 and 2.0.4.

## Why

Wazuh 4.14.11 ships OpenSearch Dashboards 2.19.7, whose rewritten
`@osd/config-schema` silently degrades bounded-string validation. A field
declared `string({ minLength, maxLength })` stops checking that the value is a
string at all, so a number, boolean, array or object reaches the route handler.
Unknown keys, enums, number bounds and array sizes are unaffected.

2.0.4 shipped a `wazuhAlertManager-2.19.7.zip` before this was understood. That
artifact has been removed from the 2.0.4 release, and `install.sh` no longer
offers 2.19.7 — a 4.14.11 dashboard is now refused rather than given an
artifact with weaker request validation.

Full detail, including the reproduction and the upstream fix:
[docs/wazuh-4.14.11-validation.md](./docs/wazuh-4.14.11-validation.md).

## Compatibility

| Wazuh | OpenSearch Dashboards | Asset |
|---|---|---|
| 4.12.0 | 2.19.1 | `wazuhAlertManager-2.19.1.zip` |
| 4.13.0–4.13.1 | 2.19.2 | `wazuhAlertManager-2.19.2.zip` |
| 4.14.0–4.14.1 | 2.19.3 | `wazuhAlertManager-2.19.3.zip` |
| 4.14.2–4.14.4 | 2.19.4 | `wazuhAlertManager-2.19.4.zip` |
| 4.14.5–4.14.7 | 2.19.5 | `wazuhAlertManager-2.19.5.zip` |
| 4.14.8–4.14.10 | 2.19.6 | `wazuhAlertManager-2.19.6.zip` |
| 4.14.11 | 2.19.7 | *not built — see above* |

```bash
curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash
```

The installer picks the archive for your dashboard version, verifies its
SHA-256, backs up the current plugin and rolls back on failure.
