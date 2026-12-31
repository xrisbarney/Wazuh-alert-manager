# Troubleshooting

Organised by symptom. Wazuh Alert Manager 3.0 is one plugin for Wazuh 5.0
(OpenSearch Dashboards 3.6.0) and Wazuh 4.12.0-4.14.12 (OpenSearch Dashboards
2.19.1-2.19.7); where the two lines behave differently each section carries an
**On Wazuh 5.0** / **On Wazuh 4.x** pair. The first place to look for almost
everything below is **Settings > Data > Storage & lifecycle** (source status,
provisioning, store counts) and **Settings > Data > Background sync** (sync
health), both backed by `GET /api/wazuh_alert_manager/system/health`.

Everything the plugin logs goes through the `wazuh-dashboard` service; there is
no separate log file:

```bash
sudo journalctl -u wazuh-dashboard -b --no-pager | \
  grep -iE 'wazuhAlertManager|wazuh-alert-manager|ResponseError'
```

---

## The plugin doesn't appear in the navigation

1. Confirm it is installed:
   `sudo /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin list`
   should print `wazuhAlertManager@3.0.1`.
2. The **first start after an install or upgrade** rebuilds browser bundles and
   can take several minutes. Wait, then hard-refresh the browser.
3. Check that the dashboard is healthy: `sudo systemctl status wazuh-dashboard`.
4. **The dashboard version must match the build exactly.** Each release zip is
   compiled for one OpenSearch Dashboards version and the dashboard refuses to
   load any other. After a Wazuh upgrade that changes the dashboard version
   (for example 4.14.10 -> 4.14.11, or 4.x -> 5.0) rerun the installer so the
   matching artifact is installed:

   ```bash
   curl -fsSL https://github.com/xrisbarney/Wazuh-alert-manager/releases/latest/download/install.sh | sudo bash -s -- --version 3.0.1
   ```

   The installer picks the zip by the running dashboard's exact version. If
   that version is not in its list it stops with
   `Unsupported OpenSearch Dashboards version '<version>'. Supported: 2.19.1 2.19.2 2.19.3 2.19.4 2.19.5 2.19.6 2.19.7 3.6.0.`
   — see [[Installation#supported-versions]].
5. In a container, confirm the running image actually contains the plugin:
   `docker run --rm --entrypoint /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin <image> list`
   should print `wazuhAlertManager@3.0.1`. The prebuilt images under
   `ghcr.io/xrisbarney/wazuh-dashboard-alert-manager` do; a plain
   `wazuh/wazuh-dashboard` image does not. See
   [[Installation#container-deployments-docker--kubernetes]].

Once the app loads, **Settings > About** shows **Plugin version**, **Target
OpenSearch Dashboards** and **Target Wazuh** (`5.0.0 (reads wazuh-findings-v5-*
data streams, read only)` or, for example, `4.14.10 (reads wazuh-alerts-*
indices, read only)`), so you can confirm the right build is running.

---

## Blank page after upgrading the plugin (`n[e] is not a function`)

The app opens to a blank page and the browser console shows
`n[e] is not a function` (or a similar error from a plugin bundle) right after
the plugin was upgraded on an unchanged dashboard version, for example 3.0.0 to
3.0.1 on the same Wazuh release.

The dashboard serves plugin bundles from a URL that only changes with the
dashboard build, so the browser keeps running its cached copy of the previous
plugin against the new server. Hard-reload the page (Ctrl+Shift+R, or
Cmd+Shift+R on macOS) or clear the site data for the dashboard, in every
browser that had the app open. Nothing is wrong on the server:
`GET /api/wazuh_alert_manager/system/version` answers with the new version.
**Settings > About** reads **Bundle state: Current** once the browser and the
server run the same release.

---

## A control is disabled, or an action answers 403

Two layers decide what a person can do, and each fails differently:

- **A 403 that names a capability** (*This action needs the "Close cases"
  capability*), or a disabled control whose tooltip names one: the person's
  roles do not hold that plugin capability. An administrator grants it under
  **Settings > Administration > Access**.
- **A 403 with `security_exception`**: the person's OpenSearch role lacks an
  index or cluster permission. Compare it with the installer's access roles.
- **Read-only access badge although the role was given capabilities**: the
  person is also mapped to `wazuh_alert_manager_readonly`, which overrides
  every custom role, or **Users with no listed role** is set to **Read-only**
  and none of their roles is listed.
- **A change on the Access page has not applied yet**: each dashboard process
  caches the access policy for 30 seconds.

`GET /api/wazuh_alert_manager/system/capabilities`, called as that person,
lists what they hold. See [[Building a custom role|Custom-Roles]].

---

<a name="indexer-503"></a>
## Dashboard shows HTTP 503 / "failed to start wazuh-indexer"

**Symptom.** After a restart (especially an unclean shutdown, or on a smaller VM), the dashboard returns **503** and `systemctl status wazuh-indexer` shows `Active: failed (Result: timeout)`. The indexer log shows steady startup progress that simply gets cut off.

**Cause.** This is **stock Wazuh**, not the plugin. `wazuh-indexer` (OpenSearch) loads many plugins (ML, KNN, neural-search, ...) on a modest heap and can take **longer than systemd's default 3-minute start timeout** to become ready. systemd then SIGTERMs it mid-boot. It happens on both lines.

**Fix — raise the start timeout:**

```bash
sudo mkdir -p /etc/systemd/system/wazuh-indexer.service.d
printf '[Service]\nTimeoutStartSec=900\n' | \
  sudo tee /etc/systemd/system/wazuh-indexer.service.d/override.conf
sudo systemctl daemon-reload
sudo systemctl start wazuh-indexer
```

Then wait for it to come up (watch the cluster health go **red -> yellow**):

```bash
curl -sk -u admin:<password> https://localhost:9200/_cluster/health | jq .status
```

On a **single-node** cluster, **yellow is normal and healthy** (replicas have nowhere to go). Once the indexer is yellow/green, the dashboard clears its 503. In Kubernetes, raise the dashboard/indexer pod probe timeouts instead (see [[Installation#container-deployments-docker--kubernetes]]).

---

## "No API available" / Wazuh API connection error (dashboard-wide)

A Wazuh server-side issue, not the plugin — usually the `wazuh-manager` API daemon is down:

```bash
sudo systemctl restart wazuh-manager
```

---

<a name="wazuh-50-nothing-appears-in-the-findings-queue"></a>
<a name="alerts-stop-syncing-after-a-dashboard-or-vm-restart"></a>
## Nothing in the queue (Findings on 5.0, Alerts on 4.x)

The queue only shows what the background sync has projected from the native
Wazuh source into `wazuh-alert-status-v2-*`. Work through these in order.

### 1. Read the source status

Open **Settings > Data > Storage & lifecycle**. The callout at the top (or
`source` in `GET /api/wazuh_alert_manager/system/health`) is what the sync
worker decided on its last tick; it is persisted in the meta index as the
document `source_state`:

```bash
curl -sk -u admin:<password> 'https://localhost:9200/wazuh-alert-manager-v2-meta/_doc/source_state?pretty'
```

| Callout title | `status` | Meaning | What to do |
|---|---|---|---|
| **Reading Wazuh 5.0 findings from wazuh-findings-v5-\*** / **Reading Wazuh 4.x alerts from wazuh-alerts-\*** | `ready` | The family resolved and `@timestamp` is mapped | Nothing here; go to step 3 |
| **Waiting for Wazuh 5.0 findings (wazuh-findings-v5-\*)** / **Waiting for Wazuh 4.x alerts (wazuh-alerts-\*)** | `waiting` | The pattern is valid but `<pattern> matches no index or data stream yet; sync will start when Wazuh creates it.` Expected on a fresh stack before the first finding or alert | Confirm the manager is shipping (step 2); the sync starts by itself |
| **Sync is stopped: the native source could not be validated** | `blocked` | The configuration cannot be honoured, or the probe failed | Read the reason in the callout body and fix the yml (below); the plugin never falls back to another pattern |
| **Native source not checked yet** | `unknown` | No tick has run yet (the plugin is still starting, or sync is off) | Wait one interval; check **Settings > Data > Background sync** |

The callout body also shows **Build target: Wazuh X / OpenSearch Dashboards Y**,
**Source mode**, **Eligible** families and the probe counts
(`Resolved N data stream(s), N index(es), N alias(es)`), which is enough to
diagnose every `blocked` reason:

- `sourceMode wazuh5_findings is not eligible for this build (eligible: wazuh4_alerts).`
  (or the reverse) — `wazuh_alert_manager.sync.sourceMode` names the other
  line's family. Each build reads exactly one family: a 5.0 build (OSD 3.6.0)
  reads `wazuh-findings-v5-*`, a 4.x build (OSD 2.19.x) reads
  `wazuh-alerts-*`. Leave `sourceMode` at `auto` or set it to the family the
  build target allows; the setting cannot unlock the other family.
- `sourceIndexPattern rejected for <family>: ...` — the optional
  `wazuh_alert_manager.sync.sourceIndexPattern` override must stay inside the
  family. **On Wazuh 5.0** each part must start with `wazuh-findings-v5` and
  be a logical data-stream name (never a `.ds-` backing index, never
  `wazuh-events-*`). **On Wazuh 4.x** each part must start with
  `wazuh-alerts-`. `*`, `_all` and anything overlapping the plugin's own
  stores are refused on both lines. Remove the override to get the default
  back.
- `wazuh-findings-v5-* resolved to plain indices, not data streams; refusing to guess the 5.0 layout.`
  (5.0 only) — something created plain indices under the findings name.
  Check `GET _data_stream/wazuh-findings-v5-*` on the indexer.
- `<pattern> has no mapped @timestamp field; this is not a ... source.` — the
  pattern matched something that is not Wazuh alert/finding storage.
- `resolve failed: ...` — the dashboard's indexer user cannot resolve the
  pattern. **On Wazuh 5.0** this usually means the role grants were not
  applied; rerun `install.sh --grant-roles --indexer-admin-password <pw>` (see
  [[Installation#role-grants]]).

The same information is logged once per tick as
`wazuh-alert-manager sync: source <status>: <reason>` (`blocked` at error
level, `waiting` at info level).

### 2. Confirm the native source actually holds data

**On Wazuh 5.0** (Dev Tools or curl; `numeric_type: date` is needed because
5.0 maps `@timestamp` as `date_nanos`, and it is what the plugin's own cursor
uses):

```http
GET _data_stream/wazuh-findings-v5-*
GET _cat/indices/.ds-wazuh-findings-v5-*?v&s=index&expand_wildcards=all
GET wazuh-findings-v5-*/_search
{
  "size": 1,
  "sort": [{ "@timestamp": { "order": "desc", "numeric_type": "date" } }],
  "_source": ["@timestamp", "wazuh.agent.name", "wazuh.rule.level", "wazuh.rule.title", "wazuh.rule.id", "wazuh.case"]
}
```

`wazuh.rule.level` is the severity **label** (`informational` / `low` /
`medium` / `high` / `critical`), `wazuh.rule.id` is a UUID, and each hit's
`_index` is the physical backing index `.ds-wazuh-findings-v5-<category>-NNNNNN`.

**On Wazuh 4.x:**

```http
GET _cat/indices/wazuh-alerts-*?v&s=index
GET wazuh-alerts-*/_search
{
  "size": 1,
  "sort": [{ "@timestamp": "desc" }],
  "_source": ["@timestamp", "agent.name", "rule.level", "rule.id", "rule.description"]
}
```

`rule.level` is the numeric level 0-16 and `rule.id` is numeric.

If the newest native document is old on either line, the problem is upstream
(`sudo journalctl -u wazuh-manager -b`, `sudo tail -n 200 /var/ossec/logs/ossec.log`,
and on 4.x `sudo journalctl -u filebeat -b`).

### 3. Check the sync cursor and the sync health

Open **Settings > Data > Background sync**. The **Runtime health** badge is one
of:

| Badge | Meaning |
|---|---|
| **Paused** | **Enable background sync** is off (saved from this page; the yml `sync.enabled` is only the default) |
| **Awaiting first successful sync** | No cursor document exists yet |
| **Catching up** | A continuation cursor exists: the backlog exceeded `sync.batchSize` and the worker is draining it tick after tick |
| **Stale watermark** | **Last successful watermark** is older than 3 x the interval (minimum 5 min) |
| **Watermark advancing** | Normal |

The cursor is one document per family, so a 4.x cursor is never replayed
against findings:

```http
# On Wazuh 5.0
GET wazuh-alert-manager-v2-meta/_doc/sync_state:wazuh5_findings

# On Wazuh 4.x
GET wazuh-alert-manager-v2-meta/_doc/sync_state

# both lines
GET wazuh-alert-manager-v2-meta/_doc/sync_settings
GET wazuh-alert-manager-v2-meta/_doc/sync_lock
GET wazuh-alert-status-v2-read/_search
{ "size": 1, "sort": [{ "@timestamp": "desc" }], "_source": ["@timestamp", "agent.name", "rule.level", "severity_label", "source_index"] }
GET _cat/aliases/wazuh-alert-status-v2-*?v
```

- `sync_settings.enabled` should be `true`; `completed_at` / `updated_at` on
  the cursor should advance by one interval.
- A missing `sync_lock` is harmless for up to one interval (the leader
  recreates it). A missing lock **and** a frozen cursor mean the worker never
  started: look for `failed to provision indices` in the dashboard log (see
  the provisioning section below), because sync only starts after
  provisioning succeeds.
- Do not delete the cursor, reset its watermark or create the lock by hand.
  The stored watermark is the safe resume point.
- `source_index` on a projected record is the physical index the record was
  read from (`.ds-wazuh-findings-v5-...` on 5.0, `wazuh-alerts-4.x-...` on
  4.x); the flyout's **Raw JSON** re-reads that exact index, so once native
  retention has deleted it the flyout shows **Original Wazuh evidence is no
  longer available**.

### 4. The cursor advances but the queue is still empty

- **Severity floor at the source.** **On Wazuh 5.0** the floor is
  `wazuh_alert_manager.sync.minSeverityLabel` (`informational` | `low` |
  `medium` | `high` | `critical`); `sync.minRuleLevel` is ignored and logged as
  `sync.minRuleLevel is ignored for wazuh5_findings (labelled severity)`. A
  label set too high silently filters everything. **On Wazuh 4.x** the floor
  is `wazuh_alert_manager.sync.minRuleLevel` (numeric); `sync.minSeverityLabel`
  is ignored.
- **Queue filters.** The queue loads with **Status** = Open + In progress and
  **Time range** = Last 24 hours. Widen the range or add **Closed** and click
  **Apply** before concluding nothing was synced. The **Total** tile in the
  summary counts every status within the other filters.
- **Level min / Level max on 5.0.** The numbers map to bands (0-3 low, 4-6
  medium, 7-11 high, 12+ critical), so **Level min** 7 means High + Critical
  and **Level max** 3 means Low + Informational. A narrow range can hide every
  finding.

### 5. Sync stopped after a dashboard or VM restart

Native storage keeps receiving data but the newest record in the queue stays
fixed at the time of a restart, while `wazuh-dashboard` and `wazuh-indexer`
both report `active (running)`.

```bash
sudo systemctl --no-pager --full status wazuh-dashboard wazuh-indexer wazuh-manager
sudo /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin list | grep -i wazuhAlertManager
sudo journalctl -u wazuh-dashboard --since '2026-11-01' --no-pager | \
  grep -iE 'failed to provision|wazuh-alert-manager sync|sync lock|ResponseError'
```

If the log shows `wazuhAlertManager: failed to provision indices: ...`, plugin
initialisation stopped before the lifecycle, automation and sync workers were
started; the dashboard process itself stays healthy. Fix the cause named in
the message (on 5.0 almost always the store role, next section) and restart
`wazuh-dashboard`. A restart surfaces such a problem because provisioning and
retirement recovery run again; repeated VM shutdowns do not corrupt the
watermark.

**Known early-v2 failure.** Some development builds labelled `2.0.0` queried
the `_id` metadata field with a prefix query during retirement recovery and
logged `Can only use prefix queries on keyword and text fields - not on [_id]`
under `failed to provision indices`. Installing 3.0.0 fixes it; the stored
watermark is reused and, if the backlog exceeds the batch size, the worker
persists a point-in-time cursor and drains it batch by batch (**Catching up**).

---

## Provisioning errors: "Plugin storage is not provisioned"

**Symptom.** **Settings > Data > Storage & lifecycle** shows the danger callout
**Plugin storage is not provisioned**, `GET /system/health` answers
`provisioned: false`, and the dashboard log has
`wazuhAlertManager: failed to provision indices: ...`. Nothing syncs until this
is fixed, because every background worker starts after provisioning.

**On Wazuh 5.0** there are two platform differences, both handled by the
plugin once the role exists:

1. **The dashboard's indexer user is read-only on `wazuh-*`.** It needs the
   installer-created `wazuh_alert_manager_store` role (`indices_all` on the two
   exact plugin prefixes `wazuh-alert-status-v2-*` and
   `wazuh-alert-manager-v2-*`, plus the cluster permissions
   `manage_point_in_time` and `cluster_composite_ops`; nothing on native
   storage). A 403 on `wazuh-alert-status-v2-*` or `wazuh-alert-manager-v2-*`
   in the provisioning message means the role is missing or not mapped. Rerun
   the installer's grants:

   ```bash
   sudo /path/to/install.sh --grant-store-role    # store role only
   sudo /path/to/install.sh --grant-roles         # store + native read + notify
   ```

   On 5.0 the installer reads the admin password from
   `/etc/wazuh-indexer/export/credentials.env` when it exists; otherwise pass
   `--indexer-admin-password <pw>` or set `WAZUH_INDEXER_ADMIN_PASSWORD`. If
   no credentials are available it prints the exact role and
   `rolesmapping` REST calls to apply by hand (the dashboard user defaults to
   `kibanaserver`; use `--dashboard-user` otherwise). Then restart
   `wazuh-dashboard`.
2. **`cluster.blocks.create_index` is set**, so the plain create-index call
   fails with `index_create_block_exception`. The plugin falls back to a
   temporary plugin-owned index template plus one bootstrap write (document
   `_wam_bootstrap`, deleted again together with the template) and logs
   `Created <index> through a bootstrap write (this cluster blocks the create-index API; mappings and aliases came from a temporary plugin-owned template)`.
   **That line is normal on 5.0.** If you see the block exception in the
   `failed to provision indices` message instead, the template could not be
   put — again a privilege problem on the dashboard user; apply the store role.

**On Wazuh 4.x** the dashboard's indexer user already writes `wazuh-*` through
`manage_wazuh_index`, so no store role is created or needed (the installer
skips it on OpenSearch Dashboards 2.x) and the plain create-index API is used.
A provisioning failure on 4.x is a genuine indexer problem (red cluster, disk
watermark, a hand-edited mapping that no longer validates — the message says
`required mapping for <index> ...`). Fix it and restart `wazuh-dashboard`.

Related: **Settings > Data > Storage & lifecycle** answers 404
`Lifecycle settings are not provisioned yet.` for the lifecycle policy until
the meta index exists; the same fix applies.

---

<a name="asset-or-enrichment-chips-read-no-access"></a>
## Enrichment or asset chips read "no access", lookups refused by the egress policy

### "no access" / "No read access to wazuh-threatintel-enrichments*"

The asset context chips read `wazuh-states-*` and the 5.0 built-in **Wazuh
CTI catalog (local)** enrichment source reads `wazuh-threatintel-enrichments*`,
both **as the signed-in analyst**, so a 403 becomes a soft state rather than
an error:

- A chip reads **no access** with the tooltip
  `<chip>: no read access to the Wazuh states index (map the wazuh_alert_manager_native_read role to this user).`
- The CTI source answers
  `No read access to wazuh-threatintel-enrichments*; map the wazuh_alert_manager_native_read role (install.sh) to this user.`

Fix: map the installer-created `wazuh_alert_manager_native_read` role (read on
`wazuh-states-*` and `wazuh-threatintel-enrichments*`) to the analysts'
backend role. The installer maps it to the dashboard user and prints the
call for everyone else:

```http
PUT _plugins/_security/api/rolesmapping/wazuh_alert_manager_native_read
{ "users": ["kibanaserver"], "backend_roles": ["<analyst group>"] }
```

**On Wazuh 5.0** the dashboard user needs the role too (that line ships it
read-only on `wazuh-*`). **On Wazuh 4.x** the indexer user already reads
`wazuh-*`, so the role matters mainly for analysts. `install.sh --grant-roles`
re-applies it on both lines. See [[Assets#the-wazuh_alert_manager_native_read-role]].

### "n/a" / "not indexed on 4.x" / "not available on this install"

- **On Wazuh 4.x** the **SCA checks** chip always reads **not indexed on
  4.x** (SCA results live in the manager, not the indexer) and a
  **Configuration Assessment** deep link is shown instead. This is not an
  error. **On Wazuh 5.0** the chip shows real `<n> failed` counts from
  `wazuh-states-sca*`.
- A chip reading **n/a** means the states index for that family does not
  exist on this install (tooltip: `<chip>: not available on this Wazuh line.`);
  **no data** means it exists but holds nothing for this agent.
- The CTI source answering
  `The local CTI catalog (wazuh-threatintel-enrichments*) is not available on this install (Wazuh 5.0 with a synced CTI catalog is required).`
  means the catalog index is missing or empty. It is a 5.0 feature; on a 4.x
  build the source is not listed at all.
- The **Lookups** cell warning
  `No enrichment source is enabled for this type (Settings > Enrichment).`
  means no enabled source supports that indicator type; enable one under
  **Settings > Intelligence > Enrichment** and click **Save enrichment
  settings**.

### "host ... is not allowed" / "cannot target localhost" (egress policy)

Remote enrichment sources (AbuseIPDB, MISP, Generic HTTP) and direct-webhook
receivers are validated by the same outbound policy, at save time and again
at send time. The messages tell you which rule refused the URL:

| Message | Cause | Fix |
|---|---|---|
| `... host <h> is not allowed. Add it to WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS on the dashboard service.` | The env var is set, so every public host must be listed | Add the hostname (including `api.abuseipdb.com` if you use AbuseIPDB) to the comma-separated list on the `wazuh-dashboard` service and restart it |
| `... cannot target localhost or a local hostname.` | `localhost`, `*.localhost`, or a `.internal` / `.local` / `.home.arpa` name that is not allowlisted | List the local-suffix name in `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS`; that is the only way to reach a private receiver or lab intel service |
| `... cannot target an IP literal; use a public hostname.` | IP address in the URL | Use a DNS name (IP literals are never accepted) |
| `... must use HTTPS.` | Plain `http` | Use HTTPS, or for a lab host that is allowlisted switch on **Insecure transport (lab only)** |

The env var is set on the dashboard service, never in the yml; the current
list is echoed to users who can configure those pages as **Currently allowed hosts:** at the top of
**Settings > Intelligence > Enrichment** and in the **Channels** help text of
**Settings > Workflow > Notifications**. See
[[Enrichment#egress-policy-and-wazuh_alert_manager_egress_allowed_hosts]] and
[[Installation#environment-variables-on-the-dashboard-service]].

### "Encryption key not configured"

The danger callout on **Settings > Intelligence > Enrichment**,
**Settings > Workflow > Notifications** and **Settings > Intelligence > AI
analysis** means `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` (32+ characters) is not How to set it (systemd drop-in or container env): [[Installation#environment-variables-on-the-dashboard-service]].
set on the dashboard service. No API key or webhook secret can be saved until
it is. If the key was rotated after a secret was saved, key-bearing sources
error individually (`<source>: error` badge) while key-less sources still
run; re-enter the secret. See [[Security Model|Security-Model#secrets-at-rest]].

---

## Notifications stay queued, fail, or never arrive

Open **Settings > Workflow > Notifications** and read the **Delivery outbox**
panel (every signed-in user sees it; with the **Notifications** capability,
`settings.notifications`, you also see the **Lease holder**, the recorded error
text and the **Retry** action).

1. **Nothing is ever queued.** The **Delivery** switch must read
   **Notifications enabled**; while it reads **Notifications disabled
   (bindings are kept, nothing is sent)** nothing is enqueued and automation
   logs `rule.action skipped, notifications are disabled in Settings > Notifications`.
   A channel whose **Events** list is empty is kept but receives nothing;
   check the **Events** column. Rule, SLA-escalation and report-schedule
   channel ids bypass the event binding but still need the channel to exist and
   be enabled.
2. **Entries stay `pending`.** The **Last dispatcher tick** stat reads
   **disabled** or **never**, or the warning
   `The dispatcher is disabled on this dashboard replica (wazuh_alert_manager.notifications.dispatcher.enabled: false); queued entries stay pending unless another replica delivers them.`
   is shown. Set `wazuh_alert_manager.notifications.dispatcher.enabled: true`
   on at least one replica. `GET /api/wazuh_alert_manager/notifications/status`
   returns the last tick.
3. **`failed` with `HTTP 403`.** The recorded error ends with
   `(hint: map role wazuh_alert_manager_notify to the dashboard user)`; for a
   Notifications channel it also says
   `The acting user needs the alerting monitor/execute permission`. The
   background dispatcher sends as the dashboard's indexer user, which needs the
   installer-created `wazuh_alert_manager_notify` role (alerting
   `monitor/execute`, notifications `configs/get` and `feature/publish`, read
   on `wazuh-alert-manager-v2-notifications*`). Re-apply with
   `install.sh --grant-roles --indexer-admin-password <pw>` on either line,
   then **Retry** the entries. A **Test** send runs as *you* and needs the
   same grant on your own account.
4. **`failed` with `The Alerting plugin is not available on this indexer.`**
   Notifications channels are delivered through an inline Alerting monitor;
   the indexer must have the Alerting and Notifications plugins (stock Wazuh
   indexers do).
5. **A direct webhook fails with an egress message.** See the egress table
   above; the dispatcher re-checks the policy at send time. If
   `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS` was narrowed after the channel
   was saved, the channel loads as **Blocked by egress policy** with the
   callout `<id>: disabled by the server`, its pending entries are
   dead-lettered with `Channel "<id>" is blocked by the egress policy: ...`,
   and the settings cannot be saved until it is edited or removed.
6. **Retried an hour later rather than on the backoff table (30 s, 2 min,
   10 min, 30 min, 1 h).** The webhook signing secret could not be decrypted:
   `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` is unset or differs from the value used
   when the secret was saved. Each such retry still consumes one of the five
   attempts, so the entry becomes `dead`; set the variable (or re-enter the
   secret), then **Retry**.
7. **`dead`.** Five attempts failed, or the channel was removed, disabled or
   blocked by the policy (those are dead-lettered immediately). **Retry**
   (needs `settings.notifications`) puts it back to `pending` with the attempt count
   kept, so a persistent failure is dead again after one more try: fix the
   cause first.
8. **A Notifications-channel delivery "succeeds" but arrives as plain text.**
   The picker warns
   `This webhook channel sets header_params without "Content-Type: application/json", so the indexer delivers text/plain. Add the header in the Notifications app.`
   Fix it in the Notifications app, not in the plugin.

**On Wazuh 5.0** two more things apply:

- The indexer refuses private receivers for Notifications channels by default
  (`host_deny_list`); use a direct webhook for a private receiver (allowlisted
  by a local-suffix name) or override the list on the indexer.
- Wazuh 5.0 ships placeholder Notifications channels (`default_*`, disabled,
  placeholder URL). The picker flags them:
  `Wazuh 5.0 placeholder channel: it is disabled and carries a placeholder URL. Configure and enable it in the Notifications app before binding it.`

**On Wazuh 4.x** there is no `host_deny_list` hint and no placeholder channels;
everything else, including the `wazuh_alert_manager_notify` role, is the same.
See [[Notifications#delivery-outbox]].

---

## An automation rule isn't firing

1. **Is it enabled, and is the queue running?** On **Settings > Workflow >
   Automation rules** the **State** switch must be on and the **Automation
   runtime** badge must read **Queue running**. A disabled rule and a paused
   queue are independent. A new rule is always saved as a **Draft**; flipping
   its switch opens the editor on **6. Preview** with the toast **Preview
   required before activation**. Run **Preview last 24 hours** on the *saved*
   definition (the button is disabled until the draft is saved; a changed
   definition shows **Preview is stale**), then switch on **Enable after save**
   and save. The server refuses otherwise with
   `Preview the current saved rule definition successfully before enabling it.`
2. **Rules act on first ingestion only.** An alert or finding is evaluated
   once, when the sync first projects it. Creating, editing or enabling a rule
   does not evaluate records already in the queue, and there is no replay or
   backfill control; **Preview** is a read-only simulation.
3. **Read the preview numbers.** **Matching alerts** 0 means the Match stage
   never hits; a high **Missing entities** rate means the Trigger's entity
   predicates cannot be resolved from the matched records (a missing field
   never forms an `unknown` group); **Precondition/planner skips** means the
   record was not in an allowed status or was already assigned;
   **Skipped by safety caps** / **Rate cap reached** point at the Safety tab.
4. **Match values differ by line.**
   **On Wazuh 5.0**: **Rule IDs** are UUIDs (`wazuh.rule.id`), **Rule
   groups** are the finding's tags (`attack.t1110`, `wazuh-fim`,
   `wazuh-generic-1`), and **Minimum level** applies through the severity
   bands — any value, even 0, excludes `informational` findings because that
   label has no numeric range. Entities such as **Source user** come from ECS
   fields (`source.user.name`, `user.name`); `data.audit` is always empty so
   the **Process** entity has no auditd fallback.
   **On Wazuh 4.x**: **Rule IDs** are numeric (`5710`), **Rule groups** are
   the classic decoder groups (`authentication_failed`, `sshd`, `syscheck`),
   and **Minimum level** compares `rule.level` directly. Alerts decoded by the
   JSON decoder (Windows Event Channel included) usually have no
   `data.srcuser` / `data.dstuser`, so user entities count as missing; and
   co-occurrence rules keyed on `srcuser` cannot match 4.x `su` events because
   the decoder does not populate the field (the same rule works on 5.0).
   See [[Automation-Rules#match-values-on-wazuh-50-and-wazuh-4x]].
5. **Last fired reads "Never" although Preview matched.** The companion
   counter is written only for rules that *applied* an action in a batch. A
   rule that matched but changed nothing (the status was already set, the
   record was already assigned under the **Only unassigned alerts**
   precondition, a higher-priority rule with **Stop processing** won) stays
   at **Never**.
6. **Entity normalisation.** Ports must be integers 0-65535, user and process
   values are lower-cased, IPs are canonicalised, and an **Equals** predicate
   with a blank value is rejected; a burst's threshold and window apply per
   resolved group, and cooldown / **Rearm after quiet** can legitimately
   suppress a sustained burst.
7. **Editing entity groups** needs the rule disabled first:
   `Disable and save the rule before changing entity groups, then save, preview, and enable the new definition.`

### Queue paused or admission closed

- **Queue paused** keeps enabled rules and admitted events but processes
  nothing; someone with the **Operate the automation queue** capability
  (`automation.operate`) switches **Process automation queue** back on and
  clicks **Save queue settings**.
- The runtime line reads `Admission is closed` when the active backlog reaches
  **Active backlog cap** (events are then `deferred`) or the **Deferred cap**
  is reached (events go to the dead-letter queue with stage `admission` and
  error `automation deferred backlog limit reached`). Raise the caps only
  after checking that workers are healthy; work completed after a resume is
  delayed completion of ingestion-time events with their captured ruleset, not
  a historical replay.
- Read-only controls mean none of your effective Security roles holds the
  capability: `rules.manage` for the rules, `automation.operate` for the queue
  and dead letters. An SSO/LDAP group name alone is not enough; the role it is
  mapped to counts (see [[Building a custom role|Custom-Roles]] and
  [[Lifecycle-Retention-and-RBAC#authorization-matrix]]).

### Dead-letter queue

- The list is cursor-paginated (25 per page); use **Next** / **Previous**.
- **Retry** re-queues the original ingestion-time event with its captured
  ruleset snapshot (idempotent); it never applies current rules to old
  records. **Resolve** removes the entry without running it.
- Both need the `automation.operate` capability. The same stage and error recurring after a retry
  points at a mapping, payload, authorization or storage problem; read the
  dashboard log before retrying again.

---

## SLA fields are missing (no Due countdown, empty SLA report, no escalations)

Due timestamps are stamped once, when a record is first projected
(`reporting.sla_due_at` / `reporting.assign_due_at` on alerts and findings,
`sla_due_at` on cases); they are never rewritten by a sync replay.

| Symptom | Cause | What to do |
|---|---|---|
| **Due** column shows `—` on records synced before an upgrade or a policy change | They were projected under an older policy (or none) | A targets change saved under **Settings > Workflow > SLA** starts the due-date backfill automatically; otherwise run it by hand (below) |
| **Due** is `—` on a case created by an automation rule | Automation-created cases carry no `sla_due_at` | Expected. The scanner and **Currently breached** still treat such a case as due at `created_at` + its band's resolve target; the queue chips **Breached** / **Due within 1h** do not match it |
| **Due** is `—` on a record with no severity | No band -> no target | Expected (an unrecognised 5.0 label, or a 4.x alert without `rule.level`) |
| **Due** is `—` on closed records | Closed records never show a countdown | Expected; their verdict is in `reporting.sla_tier` / `reporting.sla_met` |
| No **Escalated** badges, no **SLA breached** history rows | The escalation scanner is not running, or no rule qualifies yet | Read the status line under **Escalations** on **Settings > Workflow > SLA** (below) |

**Run the due-date backfill (needs the `settings.sla` capability, API only — there is no button):**

```bash
# start (202 running, 200 skipped when another replica holds the lease)
curl -sk -u <admin>:<pw> -X POST -H 'osd-xsrf: true' \
  https://<dashboard>/api/wazuh_alert_manager/sla/backfill

# progress
curl -sk -u <admin>:<pw> https://<dashboard>/api/wazuh_alert_manager/sla/backfill
```

`status` is `running`, `completed`, `partial` (documents changed concurrently
on every pass — run it again), `failed` (the short reason is in `error`, the
full text in the dashboard log) or `skipped`. The backfill touches **only
open / in-progress alerts and findings**: closed records keep their due date
and verdict, and cases are never backfilled (a case's `sla_due_at` is
recomputed when its severity is changed). It derives the band from
`rule.level` **on Wazuh 4.x** and from `severity_label` **on Wazuh 5.0**
(`informational` counts as Low), so one run works on either line.

A run that ends `failed` with a 403 (`security_exception`) was started by a
user without the cluster permissions `cluster:monitor/task/get` and
`cluster:admin/tasks/cancel`. `all_access` has them; `wazuh_alert_manager_admin`
gained them in 3.0.1, so re-run `install.sh --grant-roles` on an install that
created the role earlier, then start the backfill again.

**Scanner status** (line under **Escalations** on **Settings > Workflow > SLA**,
also `GET /api/wazuh_alert_manager/sla/escalation/status`):

- `Scanner disabled on this dashboard (wazuh_alert_manager.sla.escalation.enabled).`
  — enable it on at least one replica.
- `Scanner not running on this dashboard (plugin not initialised).` —
  provisioning failed on start; see the provisioning section.
- `Scanner enabled (every 60s); no tick recorded yet.` — wait one tick.
- `Last tick <time>: N alert(s) and N case(s) newly breached, N escalated ...; N recent error(s).`
  — the errors are sanitised (type + HTTP status); the full text is in the
  dashboard log.

Remember that a breach is stamped once and never cleared, escalations fire
once per record per rule, and `sla.breached` notifications are suppressed for
records whose due date passed more than
`wazuh_alert_manager.sla.escalation.breachNotifyGraceMinutes` (default 1440)
before the stamping tick — the log then says
`... stamped without an sla.breached notification`. The label of the
escalation editor's **Channel ids** field says nothing is sent yet; that text
is stale — `sla.escalated` *is* delivered to those ids when notifications are
enabled. See [[SLA#the-due-date-backfill]] and [[Reporting#sla-targets]].

---

## Reporting: "Some timing is unavailable for this cohort", empty analyst metrics

- The warning on the **Reporting** page means some alerts in the cohort were
  closed or assigned before the write-time `reporting.*` fields existed (a
  2.x upgrade). They are omitted from timing, not estimated. The plugin
  materialises them with a resumable backfill on every start (500 per page);
  if it is interrupted the log says
  `wazuhAlertManager: reporting backfill will retry on next start` and the next
  restart continues. Reload the page after it finishes.
- Empty **Workload** / **Performance** / **Leaderboard** tabs with data in the
  queue usually mean the cohort window (default **now-7d** to **now**) holds
  no assigned or resolved records; the metrics read the live
  `wazuh-alert-status-v2-read` alias only, never archived generations.
- **SLA breakdown by severity** lists only closed alerts that carry a
  resolution time. **On Wazuh 5.0** the **Targets:** line shows no level
  ranges; **On Wazuh 4.x** it reads `Critical (level 12+) 1h · ...`.

---

## Upgrade didn't pick up new fields

Mapping changes are applied idempotently on start. If an additive change could
not be applied it is logged and skipped (fail-safe). Check the dashboard log
for `wazuh-alert-manager` migration lines; a reindex of the affected
plugin-owned generation resolves anything incompatible. Never point the plugin
at a native Wazuh index or broaden its managed write prefixes to work around a
failed migration; repair the failed provisioning or migration step instead.

---

## Known issues

- On Wazuh 4.14.11 and 4.14.12 (OpenSearch Dashboards 2.19.7) the dashboard's own
  `@osd/config-schema` does not enforce bounded-string request checks, so a
  hand-crafted API request can pass an empty string or a non-string where a
  `string({ minLength, maxLength })` is declared. The UI never sends such a
  request; unknown keys, enums, number bounds and array sizes are still
  rejected, and authorization is unaffected. Worst case is an empty-titled
  record or a 500 on that one request. Platform bug, not fixed by the plugin;
  the matching unit assertions are skipped on that target only.
- Co-occurrence rules keyed on `srcuser` cannot match 4.x `su` events: the 4.x
  decoder does not populate the field. The same rule works on 5.0.
- The critical severity band and real notification transports (Slack, Teams,
  email) are not yet exercised end to end in the lab; delivery is proven
  against a local receiver.
- A rule that matched but acted on nothing still reads "Never" under Last
  fired, and an entity-group edit needs the rule disabled first.

See [[Release-Notes-3.0#known-issues]].
