# Security Model

This plugin handles security data, so it is deliberately conservative about identity, data at rest, and data egress. One plugin build line (3.0) serves **Wazuh 4.12–4.14 (OpenSearch Dashboards 2.19.x)** and **Wazuh 5.0 (OpenSearch Dashboards 3.6.0)**; everything below applies to both lines unless an "On Wazuh 5.0 / On Wazuh 4.x" pair says otherwise.

## Identity & attribution

- The acting user is resolved **only** from the OpenSearch Security plugin (`GET /_plugins/_security/api/account`, `server/lib/identity.ts`). The resolver deliberately never reads a request header such as `x-forwarded-user`: a header is client-controlled, and an audit record that can be forged is worse than none.
- When the Security plugin cannot name the user, the identity is the explicit **`anonymous`** state (displayed as `dashboard_user`). That state is safe to show but **never** satisfies an authorization check, so every privileged or destructive route (administration, lifecycle, deleting a comment, attachment or task) refuses it.
- Authorization evaluates the **effective Security roles** the plugin returns — the mapped result of internal users, SAML groups and LDAP/AD backend roles — so no plugin-specific role mapping is needed to administer the plugin (`server/lib/authorization.ts`): plugin administrator = `all_access`; lifecycle manager = `all_access` or `index_management_full_access`.
- Workflow changes write an activity/audit event with the actor and timestamp, alongside a bounded embedded history (capped at 1000 rows) where the mutable alert, finding or case record requires one. Background work is attributed to fixed system actors (`correlation-rule` for automation, `system:sla` for the SLA scanner) and uses deterministic document ids, so a retry cannot append the same event twice.

## Data isolation

### Native Wazuh storage is read only

- The plugin **never modifies** native Wazuh storage. Every write passes `assertManagedWriteTarget` (`server/lib/index_namespace.ts`), which allows only the exact prefixes `wazuh-alert-status-v2-` and `wazuh-alert-manager-v2-` **and** refuses every native prefix **by name**, independent of the service account's privileges: `wazuh-alerts-`, `wazuh-archives-`, `wazuh-events-`, `wazuh-findings-`, `.ds-wazuh-`, `wazuh-states-`, `wazuh-monitoring-`, `wazuh-statistics-`, `wazuh-case-management-`, `wazuh-threatintel-`, `.wazuh-cti-`, `wazuh-active-responses`. Wildcards, commas and whitespace in a write target are refused too. Even an over-privileged dashboard user cannot turn a programming mistake into a native write.
- Each build reads exactly one native family — the one its target Wazuh line allows (`TARGET_WAZUH_MAJOR` in `common/build_info.ts`). `wazuh_alert_manager.sync.sourceMode` (`auto` | `wazuh4_alerts` | `wazuh5_findings`) cannot unlock the other family: an ineligible value leaves sync **blocked**, visible in **Settings > Data > Storage & lifecycle** as the native-source callout (`ready` | `waiting` | `blocked`). An optional `sync.sourceIndexPattern` must stay inside the selected family; `.ds-` backing indices, `wazuh-events*`, `*` and `_all` are rejected.
  - **On Wazuh 5.0** the source is the `wazuh-findings-v5-*` data streams; every hit's physical index is `.ds-wazuh-findings-v5-<category>-NNNNNN`. The finding's `event.index` / `event.doc_id` may be followed, read only, to the underlying event in `.ds-wazuh-events-v5-*` / `.ds-wazuh-events-raw-v5-*` when a single record is opened; nothing else ever reads the events streams. Findings may carry native case fields (`wazuh.case.*`); a bounded copy is projected read-only as `native_case` and shown as the **Native case** chip. The plugin has no write path to findings and never writes a native case back.
  - **On Wazuh 4.x** the source is the `wazuh-alerts-*` indices. Raw evidence is re-read from the exact stored physical index only; there is no second hop.
- Native indices **outside** the alert/finding family — `wazuh-states-*` for the asset chips and, on Wazuh 5.0, `wazuh-threatintel-enrichments*` for the built-in **Wazuh CTI catalog (local)** source — are read through a dedicated read-only helper (`server/lib/native_read.ts`) that refuses writes and reads as the **signed-in user** (`asCurrentUser`). The role grant therefore decides what an analyst sees: a 403 becomes a "no access" chip (or the source error "No read access to wazuh-threatintel-enrichments*") rather than a server error, and a 404 becomes "not available".
- Queue, case, report and export routes also run as the signed-in user, so index permissions on the plugin's own `wazuh-alert-status-v2-*` and `wazuh-alert-manager-v2-*` families still apply to reads. Only the background jobs (sync, lifecycle, automation worker, SLA scanner, notification dispatcher, report scheduler) run as the dashboard's indexer user.

### Plugin-owned state survives re-sync

- The sync is a scripted partial-update upsert, never a `_reindex`. Plugin-owned fields (`status`, `assigned_to`, `case_id`, `disposition`, `closure_reason`, `related_alert_ids`, `ai_analysis`, `enrichment`, `reporting`, `sla`, `updated_at`, `updated_by`, `history`, `ingested_at`, `state_version`; `PLUGIN_OWNED_FIELDS` in `server/lib/sync_job.ts`) are **protected on re-sync** — a same-named field arriving from Wazuh cannot clobber an analyst's decision or a stored enrichment verdict. `asset` is the deliberate exception: it is re-stamped from **Settings > Intelligence > Assets** on every resync so a criticality change propagates.
- Retirement keeps every open/in-progress record and every record linked to a case; a retired generation is write-blocked and retained, and restore is insert-only (a newer live record is never overwritten). See [[Lifecycle, Retention and RBAC|Lifecycle-Retention-and-RBAC]].

### Provisioning the plugin's own indices

- **On Wazuh 5.0** the indexer pins `cluster.blocks.create_index`, so the create-index API fails with `index_create_block_exception`. The plugin then creates each of its indices through a temporary plugin-owned index template matching that exact name plus one bootstrap write of a `_wam_bootstrap` document, which it deletes along with the template. This needs the dashboard's indexer user to hold `wazuh_alert_manager_store` (see the roles table); otherwise **Storage & lifecycle** shows **Plugin storage is not provisioned**.
- **On Wazuh 4.x** the normal create-index API is used; the dashboard user already writes `wazuh-*` through `manage_wazuh_index`, so no extra grant is needed.

### Case attachments

Case attachments live in the plugin-owned `wazuh-alert-manager-v2-attachments` index and never on disk. A file is capped at **2 MiB of decoded bytes** (the base64 length is not what is measured), a case holds at most **20** attachments, and only an allowlisted media type is accepted (`text/plain`, `text/csv`, `application/json`, `application/pdf`, `image/png`, `image/jpeg`, `application/zip`, `application/x-pcap`, `application/vnd.tcpdump.pcap`); the file name never decides the type, and the SHA-256 is stored with the file. A write is refused with `503` while the index is not provisioned (it is never auto-created with a dynamic mapping). Bytes are stored base64-encoded in a field that is not indexed and leave the server only through the download route, which always answers `Content-Disposition: attachment` with a sanitised ASCII `filename` (extension kept, so a non-ASCII name such as `отчёт.pdf` still saves as `attachment.pdf`) plus an RFC 5987 `filename*` carrying the percent-encoded original name, the stored allowlisted `Content-Type` (re-validated on download), `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'` and `Cache-Control: no-store` — an uploaded file is never rendered inline on the dashboard origin. Link attachments accept http/https URLs without embedded credentials (internal hosts included, as the server never fetches them; the egress allowlist does not apply); every attachment carries its `case_id`, every route checks it against the path, and removal is limited to the author or an `all_access` administrator with `attachment_added` / `attachment_removed` audit events on the case.

<a name="secrets"></a>
## Secrets at rest

The plugin stores three kinds of secret: the **AI provider API key**, each **enrichment source's API key**, and each **direct webhook's HMAC signing secret**. All three are encrypted by `server/lib/crypto.ts` (the AI key directly from `server/routes/ai.ts`; the enrichment and webhook secrets through the shared `server/lib/plugin_settings.ts` helper):

- A secret is encrypted with **AES-256-GCM** using a key derived (SHA-256) from the `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` environment variable before it is written to the plugin's meta index. The variable must be **at least 32 characters** or it is treated as unset. **Without it a secret cannot be saved at all** — the plugin answers `400` naming the variable rather than storing plaintext, and **Settings > Intelligence > AI analysis**, **Settings > Intelligence > Enrichment** and **Settings > Workflow > Notifications** each show the danger callout **Encryption key not configured** with `openssl rand -base64 32`.
- It is **never returned to the browser**, not even encrypted. A read replaces the secret with a sibling boolean (`configured` for the AI key, `apiKeyConfigured` per enrichment source, `webhook.secretConfigured` per channel), so the UI can only say **Configured** / **Not set**. Writing back an empty string (or, for the shared helper, the keep-marker `{ hasSecret: true }`) leaves the stored secret untouched; enrichment sources and webhook channels clear a stored secret by sending `null` (**Clear saved key** / **Clear saved secret** in the editors).
- It is decrypted in memory, server-side, only for the duration of the request or delivery that uses it, and a decrypted settings document is never returned from a route.
- The variable is deliberately **not** a config-schema key, so it cannot end up in a copied or committed `opensearch_dashboards.yml`. Treat it like any other credential. Rotating it makes previously saved secrets undecryptable: they must be re-entered. An AI analysis then fails with *"has WAZUH_ALERT_MANAGER_ENCRYPTION_KEY changed? Re-save it under AI Settings."*, a key-bearing enrichment source errors individually while key-less sources still run, and a webhook delivery whose secret cannot be decrypted is retried an hour later rather than on the usual backoff table; each of those retries still consumes a delivery attempt, so the entry is dead-lettered after five.
- In a multi-replica deployment **every replica must be given the same value**, because a secret encrypted by one replica is decrypted by whichever replica later serves the request.

<a name="egress"></a>
## Outbound request policy

The dashboard server makes outbound requests to something that is not the indexer on exactly **three paths**: **enrichment source lookups**, **direct webhook deliveries**, and **AI provider calls**. All three share the string-level URL policy in `server/lib/egress/url_policy.ts`; the first two also go through `boundedFetch` (`server/lib/egress/http.ts`), the AI path does not (see below).

### Rules shared by all three paths

- **https only.** No embedded credentials, no `localhost` or `*.localhost`, no IP literals, no local-suffix names (`.local`, `.internal`, `.home.arpa`).
- `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS` (an environment variable on the dashboard service, comma-separated hostnames; never yml) is the **one documented escape hatch** for enrichment sources and webhooks. Once it is set it is exclusive: every public receiver host must be listed, and a listed local-suffix name may be a private receiver — which is how an on-premises webhook receiver or a lab MISP is reached. `localhost` and IP literals are never accepted, even on the allowlist. Entries are normalised like URL hostnames (lower-cased, IDN to punycode, trailing dot stripped).
- The policy is enforced when settings are saved and again at send time. If the allowlist later changes so a stored webhook URL no longer passes, that channel is read back as `enabled: false` with the reason (**Blocked by egress policy**) rather than failing the whole settings document, and its pending deliveries are dead-lettered.

### Enrichment sources and direct webhooks (`boundedFetch`)

- **The resolved address is checked too**: the hostname is resolved before connecting and refused if *any* address is loopback, private, link-local, CGNAT, multicast, reserved, or an IPv4-mapped/NAT64 form. That check is skipped only for an allowlisted local-suffix name. (A DNS rebind *after* the lookup is a documented residual risk.)
- **No redirects are followed** (a 3xx is an error), the response is capped (1 MiB default; an oversized body aborts, it is never truncated), and one abort deadline covers DNS as well as the transfer (10 s default, 60 s maximum; enrichment sources use their **Timeout (ms)** setting of 1000–30000).
- **Insecure transport (lab only)** on an enrichment source or webhook channel is honoured **only** for an allowlisted host: plain `http` for a listed host, and an unverified (self-signed) TLS certificate only for a listed local-suffix `https` name. It is a lab affordance, not a production one.
- Direct webhook deliveries are signed **HMAC-SHA256 over `<x-wam-timestamp>.<body>`** in the `x-wam-signature: sha256=<hex>` header when a secret is configured; see [[Notifications]] for the verification recipe. An unsigned webhook is allowed but is labelled **Unsigned** in the channel table. Operator-supplied extra headers (at most 10) cannot set `authorization`, `content-type`, `content-length`, `host` or any `x-wam-*` header.
- Delivery through an indexer **Notifications channel** makes no outbound request from the dashboard at all — the indexer owns that egress. **On Wazuh 5.0** the indexer's `host_deny_list` refuses private receivers for Notifications channels by default; use a direct webhook for those or override the list on the indexer. Both lines need the dashboard user to hold `wazuh_alert_manager_notify` for the dispatcher to execute the inline monitor.

### AI providers

- The **API base URL override** (Settings > Intelligence > AI analysis > **Advanced**) is validated at save time with the same string-level policy, but against a different allowlist: the provider's default host (`api.openai.com`, `api.deepseek.com`, `generativelanguage.googleapis.com`, `api.anthropic.com`) plus `WAZUH_ALERT_MANAGER_AI_ALLOWED_HOSTS` (environment variable, comma-separated). `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS` does **not** apply to AI base URLs, and local-suffix names are refused for AI even when listed.
- The provider request itself uses Node's global `fetch`, not `boundedFetch`: there is no plugin-imposed timeout, redirect block or response-size cap on an AI call, and no resolved-address check. What leaves is bounded by the projection below, not by the transport.

<a name="ai-egress"></a>
## AI egress boundary

When [[AI Analysis]] is enabled, what leaves your network is tightly controlled (`server/lib/egress/projection.ts`):

- Only a **branded, allowlisted projection** of an alert or case can be sent to the provider. Passing a raw `_source` through the egress boundary is a **compile-time error**, not a runtime check — the brand is a type-only unique symbol, so it cannot happen by accident and never appears in the JSON.
- Per record the projection carries only `@timestamp`, `rule.id`, `rule.level` (4.x) / `severity_label` (5.0), `rule.description` (500 chars), `rule.groups`, `agent.name`, `agent.ip`, decoder, location (300 chars) and a `full_log` excerpt (1500 chars). Raw `data.*`, `syscheck.*` and `previous_output` never leave. A case sends its title, severity, status, a description excerpt (3000 chars) and at most **50** linked records.
- **Comment bodies are never sent** — only a count.
- Nothing is sent unless **Enable AI analysis** is on and a provider key is stored; analysis runs only when an analyst clicks **Generate AI analysis** / **Regenerate analysis**. Nothing triggers it automatically.
- The generated text is stored on the record as `ai_analysis` with an `ai_analysis_generated` audit event; it is never included in case reports or notification payloads.

## Automation & blast radius

- Automation administration is authorized only from the effective Wazuh/OpenSearch Security identity. Create, edit, preview, activation, rollback, deletion, queue settings, dead-letter retry and resolve require `all_access`; SSO/LDAP/OU labels are not trusted directly. See the [Wazuh user administration documentation](https://documentation.wazuh.com/current/user-manual/user-administration/index.html).
- A new rule is always saved as a **disabled draft**; enabling it requires a successful **Preview** of the exact saved revision, and entity-group edits require the rule to be disabled first. Every save is an immutable revision with an audit event; rollback produces a new, disabled revision.
- The durable automation queue uses a fenced worker lease and deterministic execution identities (`op_type: create` on every queue and execution document), so replicas, retries, restarts, and lease loss cannot duplicate actions.
- Events retain the ruleset snapshot and exact rule revisions captured at ingestion. Queue resume and DLQ retry complete that ingestion-time work; they do not evaluate old alerts or findings against current rules.
- Entity values are normalized before comparison and identity-key construction. Missing entities do not become an attacker-controlled `unknown` aggregation bucket.
- Case creation is deduplicated by the configured routing scope. Optimistic concurrency and deterministic keys prevent simultaneous threshold crossings from creating duplicates. Deduplication lookup errors defer/retry rather than being treated as "no case."
- Per-run action/case caps, execution rate limits, queue backlog/deferred caps, cooldown, and quiet-period rearm bound noisy rules. Preview exposes truncation, conflicts, missing entities, and cap/rate skips before activation.
- Alert writes are optimistic: the update no-ops when the record's state changed since the plan was built, so an analyst's edit always wins over a late automation write.
- **Auto-close / auto-assign** act on attacker-influenceable fields (rule ids, groups/tags, entity values). Scope **Match** and entity predicates carefully, preview the exact saved revision, and prefer a deduplicated case over silently closing when uncertain. Automation never performs an enrichment lookup, AI call or Wazuh API call; it reads only fields already on the projected record.
- Notify actions reach only channels already bound in **Settings > Workflow > Notifications**; a rule cannot name a webhook URL.

## Deliberately not included

**Active Response** (pushing commands back to agents) is intentionally not shipped. It warrants a dedicated review of the command path and authorization model before it can be trusted. The plugin also never writes to Wazuh Cases on 5.0: the **Native case** chip is read-only.

## Known platform issue (Wazuh 4.14.11 and 4.14.12 only)

On Wazuh 4.14.11 and 4.14.12 (OpenSearch Dashboards 2.19.7) the dashboard's own `@osd/config-schema` does not enforce bounded-string request checks, so a hand-crafted API request can pass an empty string or a non-string where a `string({ minLength, maxLength })` is declared. The UI never sends such a request; unknown keys, enums, number bounds and array sizes are still rejected, and authorization is unaffected. Worst case is an empty-titled record or a 500 on that one request. Platform bug, not fixed by the plugin; the matching unit assertions are skipped on that target only.

## Recommended hardening

1. Set `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` (32+ characters) on the dashboard service **before** anyone configures AI analysis, an enrichment source or a signed webhook (see **Secrets at rest** above), and give every dashboard replica the same value.
2. Leave `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS` unset unless you genuinely need a private receiver, and list only the exact hostnames you need. Leave `WAZUH_ALERT_MANAGER_AI_ALLOWED_HOSTS` unset unless you route AI calls through a non-default provider host.
3. Keep **Insecure transport (lab only)** off outside a lab.
4. Grant `wazuh_alert_manager_native_read` to analyst groups rather than widening `all_access`, and do not map the reserved `alerting_full_access` to the dashboard user — the plugin's own `wazuh_alert_manager_notify` role is deliberately narrower.
5. If you restrict who can see which alerts or findings, apply document-level security to the plugin's `wazuh-alert-status-v2-*` indices: restrictions on the native `wazuh-alerts-*` indices (4.x) or `wazuh-findings-v5-*` data streams (5.0) do **not** carry through the sync copy, because the sync runs as the dashboard's indexer user.

## Who can do what

| Action | Required identity |
|---|---|
| Read alerts/findings, cases, comments, timeline, indicators, reports, exports, SLA policy, notification outbox (redacted) | any signed-in dashboard user (routes run as `asCurrentUser`, so index permissions still apply) |
| Change status/assignment/disposition, comment, create and edit cases, add and tick tasks, apply a task list, add attachments, link related records, run an enrichment lookup, generate an AI analysis | any signed-in dashboard user |
| Delete a comment | its author or a plugin administrator (a trusted identity is required) |
| Delete an attachment | its author or a plugin administrator |
| Delete a case task | its author, the case assignee, or a plugin administrator |
| Automation rule create/edit/preview/activate/rollback/delete, queue settings, dead-letter retry and resolve | plugin administrator (effective `all_access`) |
| Save AI, enrichment, asset, SLA, notification and report-schedule settings; create/edit/delete task lists; test a source or channel; start the SLA backfill; run a report schedule now; retry an outbox entry; read a full delivery error or a lease holder | plugin administrator |
| Background sync enable/interval, lifecycle policy, rollover, retirement, restore, purge, reopening an archived case, evidence holds | lifecycle manager (effective `all_access` or `index_management_full_access`) — see [[Lifecycle, Retention and RBAC|Lifecycle-Retention-and-RBAC]] |

Identity comes only from the OpenSearch Security plugin. SSO, LDAP or organizational-unit names are not authorization inputs by themselves; map them to Wazuh user roles as described in the [Wazuh user administration documentation](https://documentation.wazuh.com/current/user-manual/user-administration/index.html). Non-administrators reading `GET /notifications/settings` or the outbox receive a redacted view with no receiver URLs, extra headers, allowlists, lease holders or verbatim delivery errors.

## Roles the plugin needs

Beyond the stock dashboard user, the plugin touches three things: native Wazuh **asset-state** indices, the **threat-intel enrichment** index on Wazuh 5.0, and the indexer's **Alerting/Notifications** plugins for delivery. **On Wazuh 5.0** it additionally needs a grant to write **its own** two index families, because that line ships the dashboard's indexer user read-only on `wazuh-*`; **on Wazuh 4.x** `manage_wazuh_index` already covers them. On a stock install only `all_access` holds any of these, so `install.sh` applies the grants below when it has indexer admin credentials: on Wazuh 5.0 it reads the installer's `/etc/wazuh-indexer/export/credentials.env` by default; on Wazuh 4.x (where that file does not exist) pass `--indexer-admin-password` or set `WAZUH_INDEXER_ADMIN_PASSWORD`, or run `--grant-roles` with them later. Without credentials the installer prints the exact role JSON and `rolesmapping` calls and continues. The completion banner lists exactly which grants were applied and which were not; each grant has an opt-out flag. Every grant is read-only, delivery-only, or scoped to the plugin's own indices; the plugin still never writes to native Wazuh storage.

| Grant | Who needs it | What it allows | Installer |
|---|---|---|---|
| `wazuh_alert_manager_store` (new role: `indices_all` on `wazuh-alert-status-v2-*` and `wazuh-alert-manager-v2-*`, plus cluster `manage_point_in_time` and `cluster_composite_ops`) | The dashboard's indexer user, **Wazuh 5.0 only** | Lets the plugin provision and write its own two index families at all (including the bootstrap-write provisioning described above). It grants nothing on any native Wazuh index | Created and mapped to the dashboard user on OSD 3.x; skipped on OSD 2.x. `--skip-store-role`, `--grant-store-role` |
| `wazuh_alert_manager_native_read` (new role: `read` on `wazuh-states-*`, `wazuh-threatintel-enrichments*`; no cluster permissions) | The dashboard's indexer user **and every analyst** who should see asset chips and, on 5.0, local CTI verdicts | Read-only search of native inventory/ports/vulnerability/SCA state and the 5.0 CTI enrichment index. On 4.x the dashboard user already reads `wazuh-*`, so the role matters mainly for analysts | Created and mapped to the dashboard user, both lines; **map it to your analyst groups yourself** (the installer prints the exact `rolesmapping` call). `--skip-native-read-role` |
| `wazuh_alert_manager_notify` (new role: cluster `cluster:admin/opendistro/alerting/monitor/execute`, `cluster:admin/opensearch/notifications/configs/get`, `cluster:admin/opensearch/notifications/feature/publish`; `read` on `wazuh-alert-manager-v2-notifications*`) | The dashboard's indexer user only | Lets the dispatcher execute an inline, never-persisted Alerting monitor whose action targets a Notifications channel: load the channel config, publish to it, and run the monitor's query on the outbox. It cannot create, list or modify monitors or channels, and holds no permission on any other index. The reserved `alerting_full_access` role is deliberately **not** used: it is cluster-wide alerting administration plus metadata read on every index | Created and mapped to the dashboard user, both lines. `--skip-notification-role` |
| `notifications_read_access` (reserved role) | Administrators who pick channels in **Settings > Workflow > Notifications** | Lists Notifications channels in the channel picker (without it the editor offers a free-text config id field) | **Not** granted by the installer; map it to the people who configure notifications |

A **Test** send from Settings > Notifications runs as the signed-in administrator and therefore needs that user's own `alerting monitor/execute` grant; background delivery runs as the dashboard user. Without the grants the plugin degrades rather than fails: asset and enrichment chips show "no access", the 5.0 CTI source reports no read access, and the dispatcher records a 403 as `last_error` with the role hint and leaves notifications queued. The installer-created roles grant index and delivery access only; they do **not** make anyone a plugin administrator or lifecycle manager — that still needs `all_access` or `index_management_full_access`. The optional `wazuhCore` dependency (agent groups on 4.x) uses the Wazuh server API credential that plugin already holds and only from the background sync job, never on an analyst's behalf.
