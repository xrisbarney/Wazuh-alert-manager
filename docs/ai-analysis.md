<!-- Moved out of README.md so the README can stay a landing page.
     Content is unchanged except for the heading level and cross-links. -->

# AI analysis integration

## AI analysis integration

This is security tooling, so provider API keys are never stored in
plaintext. Before you can save one, set an environment variable for the
wazuh-dashboard service (not `opensearch_dashboards.yml` - see the caveat
below for why):

```bash
sudo mkdir -p /etc/systemd/system/wazuh-dashboard.service.d
sudo tee /etc/systemd/system/wazuh-dashboard.service.d/override.conf <<'EOF'
[Service]
Environment=WAZUH_ALERT_MANAGER_ENCRYPTION_KEY=<32+ random characters, e.g. output of `openssl rand -base64 32`>
EOF
sudo systemctl daemon-reload
sudo systemctl restart wazuh-dashboard
```

Then go to **AI Settings**: pick a provider (OpenAI, DeepSeek, Gemini, or
Anthropic Claude), paste the API key, save. The key is encrypted
(AES-256-GCM, key derived from `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY`)
before it's written to `wazuh-alert-manager-meta`, and is decrypted only
in-memory, server-side, for the duration of an analysis request -
`GET .../ai/settings` never returns it, not even in encrypted form.

If you rotate the encryption key, any previously saved provider key
becomes undecryptable and must be re-entered. Treat this environment
variable the same as any other credential (don't log it, don't commit the
systemd drop-in with a real value to source control) - it is the thing
actually protecting the provider key at rest.

#### Config-loading note: the yml key is snake_case, not the plugin id

This plugin declares a normal `server/config.ts` schema, the standard OSD
way to accept `opensearch_dashboards.yml` overrides. The gotcha: OSD
derives a plugin's config path by snake_casing its manifest `id` unless
`opensearch_dashboards.json` sets an explicit `configPath` - for
`"id": "wazuhAlertManager"` that's **`wazuh_alert_manager`**, not
`wazuhAlertManager`. Confirmed by inspecting the dashboard's injected
metadata at runtime
(`"id":"wazuhAlertManager","configPath":"wazuh_alert_manager"`). So any
override goes under the snake_case key:

```yaml
wazuh_alert_manager.sync.intervalSeconds: 30
```

The AI provider API key is deliberately **not** wired through this config
schema at all, snake_case or otherwise - it's delivered via the
`WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` environment variable (see above),
since an env var is the more conventional place for a secret than a YAML
file that might end up copy-pasted or checked into version control by
mistake.
