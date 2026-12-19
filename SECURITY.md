# Security

This plugin runs inside your Wazuh dashboard and reads your alerts, so "trust
me" is not good enough. Everything below is checkable against this repository,
and the last section shows you how to check it in about ten minutes.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Open a private
report through GitHub's
[security advisories](https://github.com/xrisbarney/Wazuh-alert-manager/security/advisories/new)
for this repository. Include the plugin version, your Wazuh/OSD versions, and
what an attacker gets out of it. Expect a first reply within a week.

If a fix is needed, the usual path is a patch release plus an advisory naming
the affected versions. Credit is given unless you ask otherwise.

## Threat model

### What it reads

- The native alert source — **read-only**, on a timer, to build its own
  projection: `wazuh-alerts-*` on Wazuh 4.x, the `wazuh-findings-v5-*` data
  streams on Wazuh 5.0 (a build reads only the family its target line allows).
- `wazuh-states-*` for asset context and, on 5.0, `wazuh-threatintel-enrichments*`
  for the local CTI source, through `server/lib/native_read.ts`, which refuses
  writes and treats a 403 or 404 as "no access" / "not available". The role
  grants come from `install.sh`.
- The OpenSearch Security plugin's `/account` and internal-users APIs, to
  attribute actions to the logged-in user and populate the assignee picker.
  Both are best-effort: on a cluster without them the plugin degrades to a
  generic identity and free-text assignment.

### What it writes

Only its own indices, all prefixed `wazuh-alert-status-v2-` or
`wazuh-alert-manager-v2-` (`MANAGED_INDEX_PREFIXES` in `common/constants.ts`).

This is enforced, not merely intended: every write resolves its target through
`server/lib/index_namespace.ts`, which fails closed on anything outside those
two prefixes and refuses native Wazuh prefixes by name. Native Wazuh storage is
never written, never deleted and never reindexed. Uninstalling the plugin leaves
your alert data exactly as it was.

### What leaves your network

**Nothing, until you configure it.** There is no telemetry, no analytics, no
update check and no license call. A default install makes zero outbound
connections.

Three things can make the plugin call out, each off until you configure it:

1. **AI analysis** — off until you save a provider key. When enabled, the
   plugin calls exactly one host for the provider you chose:

| Provider | Host |
|---|---|
| OpenAI | `api.openai.com` |
| DeepSeek | `api.deepseek.com` |
| Gemini | `generativelanguage.googleapis.com` |
| Anthropic Claude | `api.anthropic.com` |

**What is sent is a fixed allowlist, not the alert.** The alert index is
`dynamic: true`, so a raw `_source` can contain anything that landed in a log
line, including credentials. Rather than trusting a reviewer to notice that,
`server/lib/egress/projection.ts` makes it a compile error: the AI call accepts
only a *branded* `ProjectedAlert` / `ProjectedCase` type, and the only way to
obtain one is the projection function, which copies a fixed field list
(timestamp, rule id/level/description/groups, agent name and IP, decoder,
location, and a log excerpt truncated to 1500 characters) and nothing else. A
case projection caps at 50 linked alerts and truncates descriptions at 3000
characters. External code cannot fabricate the brand without an `as any` cast.

2. **Enrichment lookups** — the sources you add in **Settings > Enrichment**:
   AbuseIPDB, MISP (your own instance) or a generic HTTP source, each at the
   base URL you enter. Lookups are on demand, cached, and never performed by
   automation rules (rules read only what is already stored). The 5.0
   `wazuh_cti_local` source reads the local indexer and makes no outbound call.
3. **Notifications** — the channels you bind in **Settings > Notifications**:
   the indexer's own Notifications channels (delivered through an inline
   Alerting execute, so the indexer makes the call), or a direct HMAC-signed
   webhook at the receiver URL you enter.

Every outbound call from the plugin goes through one policy
(`server/lib/egress/url_policy.ts` and `server/lib/egress/http.ts`): HTTPS
only, no credentials in the URL, no loopback, link-local or private hosts, no
`.local` / `.internal` / `.home.arpa` names, no redirects, a response-size cap
and an abort timeout that covers DNS. The one escape hatch is the
`WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS` environment variable — an explicit
hostname allowlist for a private receiver or lab source, never a yml setting.

To keep the plugin fully offline: configure none of the three. With no AI key,
no enrichment source and no channel stored, no route can reach outside the
cluster. To guarantee it at the network layer, block egress from the dashboard
host — nothing else in the plugin needs outbound access.

### Secrets at rest

Every stored secret — the AI provider key, enrichment API keys and direct
webhook HMAC secrets — is encrypted with AES-256-GCM (`server/lib/crypto.ts`)
using a key you supply in the `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` environment
variable. The key is never returned to the browser: the settings API answers only
`configured: true|false`, never the value itself (`server/routes/ai.ts`). It is stored in the plugin's own OpenSearch index rather than a
dedicated secrets manager, which is a deliberate trade-off for self-hosted
deployments; see [limitations](./docs/limitations.md).

Set the same value on every dashboard replica. If the variable is missing or
changed, stored keys cannot be decrypted and AI analysis fails closed rather
than falling back to plaintext.

### Authorization

Routes validate their request shape and hard-code the index they touch. The
browser never proxies raw queries — an earlier design used
`/api/console/proxy` from the browser, which is exactly the hole this plugin
was rewritten to close (`docs/architecture.md`).

Destructive lifecycle operations (rollover, retirement, restore, purge) require
the OpenSearch `all_access` or `index_management_full_access` role
(`server/lib/authorization.ts`). Ordinary triage does not.

### Supply chain

Release artifacts are built by GitHub Actions from this repository against the
official Wazuh Dashboard source tree for each supported version — see
`.github/workflows/build-and-release.yml`. Every artifact ships a `.sha256`
beside it, and `install.sh` verifies the checksum before swapping the plugin in,
backs up the previous version, and rolls back on failure. The installer also
verifies a minisign signature when both the signature and a public key are
available.

Verify the installer itself before running it:

```bash
curl -fsSLO https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh
curl -fsSLO https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh.sha256
sha256sum -c install.sh.sha256
sudo bash install.sh
```

## Audit this yourself in ten minutes

You do not have to read the whole codebase to check the claims that matter:

1. **Writes stay in our own indices.** Read `server/lib/index_namespace.ts`
   (about 60 lines). Then grep for callers:
   `grep -rn "assertManagedWriteTarget" server/`.
2. **Native indices are only read.** `grep -rn "wazuh-alerts" server/ --include='*.ts' | grep -v test`
   — every hit should be a search or a constant, never an index/update/delete.
3. **Nothing phones home.** `grep -rln "boundedFetch\|fetch(" server/ --include='*.ts' | grep -v test`
   — the outbound call sites are `ai_providers.ts`, `enrichment/provider.ts`,
   `notifications/transports.ts` and the egress layer itself; each resolves
   its URL through `egress/url_policy.ts`, and the only hard-coded hosts are
   the four AI providers.
4. **Only the projection can be sent.** Open `server/lib/egress/projection.ts`
   and check the field list; then confirm `generateAiAnalysis` takes only the
   branded type.
5. **The key is encrypted and never served back.** `server/lib/crypto.ts` for
   the cipher, then `grep -n apiKey server/routes/ai.ts` — the GET response
   carries `configured`, not the key.
6. **The artifact matches the source.** Compare the release `.sha256` with what
   you downloaded, and the workflow run that produced it with the tag.

If any of those do not hold, that is a security bug — please report it.
