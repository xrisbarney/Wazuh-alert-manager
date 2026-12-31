# Assets

The plugin knows two things about the host behind a finding (Wazuh 5.0) or an alert (Wazuh 4.x):

- **Asset criticality** — a business rating (Low / Medium / High / Critical) plus tags that *you* define under **Settings > Intelligence > Assets** and that the background sync stamps onto every record it projects. It drives a badge in the queue, a queue filter, a CSV column and the **Minimum asset criticality** floor of automation rules.
- **Asset context** — a read-only row of chips (operating system, IP addresses, open ports, vulnerabilities, SCA checks) read live from the native `wazuh-states-*` indices as the signed-in user, with deep links into the Wazuh apps. Nothing here is stored by the plugin and nothing is ever written to native storage.

Both work the same way on Wazuh 4.x and Wazuh 5.0; the differences (where agent groups come from, agent labels, the SCA chip and the deep links) are called out below.

## Before you start

| Need | Why | Where |
|------|-----|-------|
| The **Asset criticality** capability (`settings.assets`) | Needed to open the settings page and to add, edit or delete asset entries. The `all_access` and `wazuh_alert_manager_admin` roles hold it. Everyone else still sees the resulting badge and filter. | [[Building a custom role|Custom-Roles]] |
| `wazuh_alert_manager_native_read` on the dashboard's service identity | The asset context chips read `wazuh-states-*` live; without the role the row shows **Not available**. The installer grants it. | [[Installation#role-grants]] |
| The dashboard's own `wazuhCore` plugin (Wazuh 4.x only) | Agent group entries on 4.x are resolved through the Wazuh server API; it is present on every Wazuh Dashboard and needs no setup. | [[Installation#wazuh-4x-specifics]] |
| Enrichment (optional) | Indicator verdicts sit beside the asset chips in the same flyout rail. | [[Enrichment]] |

## Asset context chips

### Where they appear

- **Alert / finding flyout** — the chip row sits in the flyout header, after the status, severity, agent, timestamp and **Resolve** countdown. It loads after the flyout is on screen (`Loading asset context` while it fetches) and never blocks it.
- **Case flyout > Assets section** — one collapsible row per distinct agent among the case's linked alerts/findings, each with the same chip row and links. The section intro reads *"N agent(s) among the linked findings. Expand a row to read its asset context (operating system, addresses, open ports, vulnerabilities, SCA) from the Wazuh states indices."* on Wazuh 5.0 and *"N agent(s) among the linked alerts. ..."* on Wazuh 4.x. A row fetches only when you first expand it; a single-agent case opens its only row automatically. The case header shows a **N agent(s)** button with the aggregated **`c critical / h high`** and **`n SCA failed`** badges of the rows that have loaded; clicking it jumps to the Assets section. The rail badge on **Assets** is the number of distinct agents. Empty state: *"No agent among the linked findings yet."* (5.0) / *"No agent among the linked alerts yet."* (4.x).

![Case flyout Assets section: one collapsible row per agent with the OS, addresses, open ports, vulnerability and SCA chips and the deep links](images/case-assets.png)

### The five chips

| Chip | Reads | Shows when data exists | Tooltip |
|------|-------|------------------------|---------|
| **Operating system** | `wazuh-states-inventory-system*` (`host.os.name`, `host.os.version`) | `Ubuntu 22.04.4 LTS` | `Host <hostname>` |
| **IP addresses** | `wazuh-states-inventory-networks*` (`network.ip`) | up to 3 addresses, then `+n` (8 distinct addresses are read) | the full list |
| **Open ports** | `wazuh-states-inventory-ports*` (`interface.state`) | `N open, M listening` (N = port records, M = those in state `listening`) | — |
| **Vulnerabilities** | `wazuh-states-vulnerabilities*` (`vulnerability.severity`, `vulnerability.score.base`) | `c critical / h high` (red when c > 0, amber when h > 0); CVEs still `under_evaluation` are excluded, as the Wazuh app does | `Top CVEs: id (score), …` (top 3 by base score) |
| **SCA checks** | `wazuh-states-sca*` (`check.result`) | `n failed` (amber when n > 0) | — |

A chip whose index answered but holds nothing for this agent reads **`no data`**.

**On Wazuh 5.0** the SCA family is a real state index, so **SCA checks** carries counts and the case header can add the **`n SCA failed`** badge.

**On Wazuh 4.x** SCA results live in the manager database, not the indexer, so the chip reads **`not indexed on 4.x`** and the tooltip says *"SCA checks: SCA results are not indexed on Wazuh 4.x (the SCA module reads them from the manager API); open Configuration Assessment for this agent."* The **Configuration Assessment** link beside the chips takes you there. The other four chips read the 4.x state indices (named `wazuh-states-<family>-<cluster name>` on 4.x, bare names on 5.0; the plugin's patterns match both).

### Deep links

After the chips, app-relative links open the Wazuh apps for the same agent in a new tab:

| Link | Opens | Available |
|------|-------|-----------|
| **IT Hygiene** | `/app/it-hygiene#/overview/?tab=it-hygiene&tabView=dashboard&agentId=<id>` | Every 5.0 build; 4.x builds from 4.13 (the app does not exist on 4.12, so a 4.12 build omits the link) |
| **Vulnerability Detection** | `/app/vulnerability-detection#/overview/?tab=vuls&tabView=dashboard&agentId=<id>` | Always |
| **Configuration Assessment** | `/app/configuration-assessment#/overview/?tab=sca&tabView=inventory&agentId=<id>` | 4.x builds only (5.0 indexes SCA results, so the chip carries the counts instead) |

The line (field map, index patterns, links) follows the build target (`TARGET_WAZUH_MAJOR` in `common/build_info.ts`), not runtime detection.

### How the read works

- Every family is queried in parallel, **as the signed-in user**, through the plugin's read-only native-read helper (it issues only searches and refuses writes). One 5-second budget covers all five; a family still pending at the deadline comes back as `unavailable` (tooltip *"the read timed out"*) without delaying the others.
- Identity: the agent **id** is tried first (`wazuh.agent.id` then `agent.id` on a 5.0 build, the reverse on 4.x); the agent **name** is used only when no id is known. An empty answer falls through to the next identity field.
- Results are cached in server memory for 60 seconds per user + line + agent (at most 500 entries). A response in which any family errored is never cached, so a transient failure is retried on the next flyout open.

### Chip states and what they mean

| Chip text | Tooltip | Cause | Fix |
|-----------|---------|-------|-----|
| `no data` | the chip title | the index exists and is readable, but holds nothing for this agent | inventory the agent (Syscollector / vulnerability scanner / SCA) |
| `no access` | *"<chip>: no read access to the Wazuh states index (map the wazuh_alert_manager_native_read role to this user)."* | the search answered 403 for **you** | map `wazuh_alert_manager_native_read` to your user or backend role (below) |
| `n/a` (or `not indexed on 4.x`) | *"<chip>: <reason>"* | the index does not exist on this line (404) | nothing to fix; on 4.x use the Configuration Assessment link |
| `unavailable` | *"<chip>: the read timed out."* or the error message | that one family timed out or failed | retry; check indexer health |
| a single **Asset context unavailable** chip | the request error | the `GET /assets/context` request itself failed (for example no agent id or name on the record) | — |

## The `wazuh_alert_manager_native_read` role

The chips (and, on 5.0, the local CTI enrichment source) read as the signed-in user, so **every analyst** who should see them needs read access to `wazuh-states-*` — not only the dashboard's indexer user. `install.sh` creates the role and maps it to the dashboard user; mapping your analyst groups is a one-line call it prints at the end:

```
PUT _plugins/_security/api/roles/wazuh_alert_manager_native_read
{
  "cluster_permissions": [],
  "index_permissions": [{
    "index_patterns": ["wazuh-states-*", "wazuh-threatintel-enrichments*"],
    "allowed_actions": ["read"]
  }]
}
PUT _plugins/_security/api/rolesmapping/wazuh_alert_manager_native_read
{ "users": ["kibanaserver"], "backend_roles": ["<your analyst group>"] }
```

1. Run `install.sh` with indexer admin credentials (`--indexer-admin-password` or `WAZUH_INDEXER_ADMIN_PASSWORD`; a Wazuh 5.0 host can read `/etc/wazuh-indexer/export/credentials.env`), or re-apply the grants later with `install.sh --grant-roles`. `--skip-native-read-role` opts out; without credentials the installer prints the JSON above and continues.
2. Map the role to every analyst backend role with the `rolesmapping` call above (OpenSearch Security roles decide, not SSO/LDAP group names).
3. Open any alert or finding: the chips should turn from **`no access`** to values or `no data`.

**On Wazuh 5.0** the dashboard's indexer user needs the role too (that line ships it read-only on `wazuh-*`). **On Wazuh 4.x** the indexer user already reads `wazuh-*` through `manage_wazuh_index`, so the role matters mainly for analysts. Without the role nothing else is affected: the chips read `no access` and the record, queue and case work as usual. See also [[Security Model|Security-Model#roles-the-plugin-needs]] and [[Troubleshooting|Troubleshooting#enrichment-or-asset-chips-read-no-access-lookups-refused-by-the-egress-policy]].

## Settings > Intelligence > Assets (asset criticality)

The page title is **Asset criticality**. Opening it and changing it both need the **Asset criticality** capability (`settings.assets`), which the `all_access` and `wazuh_alert_manager_admin` roles hold and an administrator can grant to any other role under **Settings > Administration > Access** (see [[Building a custom role|Custom-Roles]]); everyone else sees the callout *"Asset criticality is administered by Wazuh administrators"* and the note that analysts still see the criticality badge, filter and automation floors an administrator configured. The entries live in the plugin's meta index (document `asset_settings`); there is no `opensearch_dashboards.yml` key for assets and no secret is involved.

![Settings > Intelligence > Assets with one criticality entry: the agent named ubuntu is high, tagged lab](images/settings-assets.png)

### An entry

| Field | Rules |
|-------|-------|
| **Id** | 1-64 lower-case letters, digits, `-` or `_`; unique in the list. While you add a new entry it is derived from the **Value** until you type in the Id field yourself. |
| **Match by** | **Agent name (exact)**, **Agent name (glob: \* and ?)**, **Agent group**, **Agent label (4.x, key=value)**. New entries default to the glob kind. |
| **Value** | Required, one line, at most 256 characters. A glob must contain at least one `*` or `?` (*"Only \* and ? are wildcards; everything else is literal."* — use the exact kind for a plain name); a label is written `key=value`. Placeholders: `db-prod-01`, `web-*`, `pci`, `env=prod`. |
| **Criticality** | Low / Medium / High / Critical (a new entry starts at High). |
| **Tags** | Comma separated, at most 20, each up to 64 characters (for example `pci, crown-jewel`). Tags are stamped on the record with the criticality. |

![The entry editor: Id, Match by, Value, Criticality and Tags](images/settings-assets-editor.png)

At most 500 entries.

### Matching precedence

For every record the sync resolves **one** entry:

1. an exact **name** match beats
2. a **glob** match, which beats
3. an **agent group** match, which beats
4. a **label** match.

Inside one kind the entry listed **first** wins — for groups, the first *configured* group entry the agent belongs to (not the agent's own group order). Use the **Order** arrows (**Move up** / **Move down**) to set that order. Names and globs are case-insensitive; groups and labels compare exactly. Globs are linear-time (`*` = any run including empty, `?` = exactly one character), never regular expressions. An agent that matches nothing is stamped with no criticality.

**On Wazuh 5.0** agent groups come from the finding itself (`wazuh.agent.groups`), so **Agent group** entries work out of the box. Agent labels were removed in 5.0, so a **label** entry never matches a finding.

**On Wazuh 4.x** alerts carry no groups; the sync job looks them up through the optional `wazuhCore` plugin (`GET /agents?agents_list=…&select=id,group` on the Wazuh server API, 100 ids per call, a 30-second budget per batch, cached 10 minutes per agent id). When `wazuhCore` is unavailable or the call fails, every agent resolves to no groups — silently, with a debug log line — and group entries never match; name, glob and label entries still do. Labels come from the alert's `agent.labels` (Wazuh's `a.b=c` label syntax is flattened to the key `a.b`).

### Add an entry

1. Open **Settings > Intelligence > Assets** and click **Add asset** (disabled while an editor is open or at 500 entries).
2. Pick **Match by**, type the **Value** (the **Id** fills itself; edit it if you prefer), choose the **Criticality** and optional **Tags**.
3. Click **Apply**. The entry joins the **Entries** table (columns **Order**, **Id**, **Match**, **Criticality**, **Tags**, **Actions**) and an **Unsaved changes** callout appears. Use the pencil (**Edit**) and trash (**Remove**) icons or the arrows to adjust the list.
4. Click **Save** (enabled only when the list changed and no editor is open); **Discard** reloads the stored list. The toast reads *"Asset settings saved — Criticality is stamped on alerts as they sync; existing alerts update on their next resync."* The footer shows `n/500 entries · last saved by <user>` and every save writes an `asset_settings_updated` audit event.

### Test match

The **Test match** panel runs the **saved** entries (not unsaved edits — the button's tooltip says *"Save first to test the current list"* while the list is dirty) exactly the way the sync job does:

1. Fill **Agent name**, **Groups** (comma separated, e.g. `default, pci`) and/or **Labels (4.x)** (`env=prod`, comma separated).
2. Click **Test match**.
3. Read the callout: **Resolved** — *"`<input>` resolves to **High** via glob entry `web` with tags …"* — or **No asset entry matches** — *"`<input>` would be synced with no criticality, so automation floors on asset criticality never match it."*

## Stamping at sync time, and the lag

- The sync job loads the matcher **once per batch** (a missing or unreadable settings document means "no criticality", logged, and the tick still completes) and writes an `asset` object on every projected record: `criticality`, `tags`, `groups`, `labels` (4.x only), `matched_id`, `matched_by`. The badge tooltip shows the last two (*"Asset criticality: High (matched by glob "web")"*).
- `asset` is deliberately **not** one of the plugin-owned fields the upsert protects, so it is **re-stamped from the current entries every time the sync revisits a record**. The sync revisits records inside its overlap window (`wazuh_alert_manager.sync.overlapSeconds`, default 120 s, before the last watermark) and while it is catching up a backlog; anything older keeps the stamp it got. In practice a saved change reaches new records on the next sync tick and recently synced ones shortly after; it never rewrites history and there is no re-stamp / backfill button.
- Unmatched agents get `criticality: null`: no badge in the queue, excluded from the **Asset criticality** filter, and never meeting an automation floor.
- Native storage is untouched; the stamp lives only on the plugin's `wazuh-alert-status-v2-*` record. `asset.labels` is stored but not indexed, so labels cannot be searched.

## Using criticality

### Queue badge

The alert/finding queue draws a compute-icon badge with the word (**Low** / **Medium** / **High** / **Critical**) on the second line of the **Agent / IP** column, next to the IP, only for records that carry a criticality. Its tooltip gives the criticality, which entry matched and how, then `Tags: …` and `Groups: …`.

### Filter and export

- **Asset criticality** in the queue filter panel is a multi-select (placeholder **Any**) over Low / Medium / High / Critical; apply it with **Apply** like every other filter. For scripting it is `GET /api/wazuh_alert_manager/alerts?assetCriticality=high,critical`.
- **Export CSV** includes an `asset.criticality` column.

### In the flyout

The **Overview** section's *Detection* group shows the agent with a **`<Criticality> asset`** badge on the **Agent** row and, when the record carries groups or tags, an **Asset** row with one badge per agent group (people icon, title `Agent group <g>`) and per tag (tag icon, title `Asset tag <t>`).

### Automation floor

In **Settings > Workflow > Automation rules**, the **2. Match** tab has **Minimum asset criticality** with the options **Any asset**, **Low or higher**, **Medium or higher**, **High or higher**, **Critical or higher** (help: *"Criticality stamped on the alert from Settings > Assets (agent name, glob, group or label). Alerts of agents that match no asset entry never meet a floor."*). The floor is a `terms` filter on `asset.criticality` over every band at or above it, in both the preview and the live evaluation; it counts as a match restriction, so a rule with only this floor does not need the match-all acknowledgment. Because the stamp is written at projection time, a new floor only sees records projected after the asset entries were saved. See [[Automation Rules|Automation-Rules]].

## Routes (for scripting)

All under `/api/wazuh_alert_manager`:

| Route | Who | Purpose |
|-------|-----|---------|
| `GET /assets/settings` | `settings.assets` | the stored entries plus `updated_at` / `updated_by` |
| `PUT /assets/settings` `{ "assets": [ … ] }` | `settings.assets` | replace the whole list (400 names the offending entry, e.g. *Asset "web": a glob match needs at least one \* or ? wildcard*) |
| `GET /assets/resolve?agentName=&groups=&labels=` | `settings.assets` | the **Test match** call (`groups` and `labels` comma separated, labels as `key=value`) |
| `GET /assets/context?agentId=&agentName=` | any signed-in user | the chip data; 400 unless one parameter is given; each family answers with its own `status` (`ok`, `no_access`, `not_available`, `error`) and the response carries `line` (4 or 5) and the deep links |

## Limits and things that do not exist

- Match kinds are exactly name, glob, group and label: no CIDR / IP / subnet, no agent id, no OS or `host.*` match, no regular expressions.
- Criticality comes only from your entries; vulnerability counts, SCA failures or any `wazuh-states-*` data never change it, and the chips never influence filters or automation.
- No asset inventory page, no import/export of the entry list, no drag-and-drop ordering (arrows only), no re-stamp button.
- No criticality on cases, case rows, reports or notifications; no sort by criticality; no tag- or group-based rule match (rules use the floor only).
- No SCA data of any kind on Wazuh 4.x beyond the Configuration Assessment link; no agent labels on Wazuh 5.0.

## Known issue on Wazuh 4.14.11 and 4.14.12

On Wazuh 4.14.11 and 4.14.12 (OpenSearch Dashboards 2.19.7) the dashboard's own `@osd/config-schema` does not enforce bounded-string request checks, so a hand-crafted API request can pass an empty string or a non-string where a `string({ minLength, maxLength })` is declared. The UI never sends such a request; unknown keys, enums, number bounds and array sizes are still rejected, and authorization is unaffected. Worst case is an empty-titled record or a 500 on that one request. Platform bug, not fixed by the plugin; the matching unit assertions are skipped on that target only.

For this page that concerns the string fields of `PUT /assets/settings` (`id`, `match.value`, `tags`) and the `GET /assets/context` parameters; the plugin's own semantic validation of ids, values and tags still runs.
