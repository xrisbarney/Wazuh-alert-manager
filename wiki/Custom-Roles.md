# Building a custom role

The plugin ships three roles for people: administrator, analyst and read-only. This page shows how to build any other combination, for example someone who may create automation rules but may not close cases.

## How access is decided

Two layers decide what a person can do, and a custom role needs both.

| Layer | Decides | Where you set it |
| --- | --- | --- |
| 1. Data access | Which of the plugin's indices the person can read and write | OpenSearch Security: **Security > Roles** |
| 2. Capabilities | Which actions the plugin allows on that data | The plugin: **Settings > Administration > Access** |

Capabilities are not OpenSearch objects. Nothing is created in the indexer for them. The plugin stores one document that maps a security role name to a list of capabilities, reads the signed-in person's role names from OpenSearch Security, and allows or refuses each action.

The second layer exists because index permissions cannot tell the plugin's features apart. Editing a case and closing it write the same indices, and every settings page saves to one shared index.

## Quick start: a rule author who cannot close cases

1. **Create the data role.** In **Security > Roles**, duplicate `wazuh_alert_manager_analyst` and name the copy, for example `soc_rule_author`. The JSON is under [Layer 1](#layer-1-data-access-opensearch-security).
2. **Map people to it.** On the role's **Mapped users** tab, add your users or backend roles (SAML, LDAP or AD groups). They also need whatever role lets them open the dashboard at all, as every Wazuh dashboard user does.
3. **Grant the capability.** Sign in as a plugin administrator and open **Settings > Administration > Access**. Type `soc_rule_author` under **Roles**, select **Add**, tick **Manage automation rules**, and save.

The change applies within 30 seconds. On a Wazuh 5.0 lab this role could create, preview, enable, run over existing records and delete rules. Closing a case, closing or assigning a finding, commenting and every settings change answered `403` with the name of the missing capability, and the matching controls were disabled in the UI.

## Layer 2: capabilities

### The catalogue

| Group | Capability | Id | Allows |
| --- | --- | --- | --- |
| Findings | Triage findings | `alerts.triage` | Change status (except closing), assign, link related records, add findings to a case |
| Findings | Close findings | `alerts.close` | Close a finding and set its disposition, singly or in bulk |
| Findings | Write comments | `comments.write` | Comment on findings and cases, delete their own comments |
| Cases | Create cases | `cases.create` | Open a case, optionally from selected findings |
| Cases | Edit cases | `cases.edit` | Change title, description, severity, assignee and status (except closing); link and unlink findings |
| Cases | Close cases | `cases.close` | Close a case, which also closes its linked findings |
| Cases | Manage case tasks | `cases.tasks` | Add, tick, edit and remove their own tasks; apply a task list |
| Cases | Manage case attachments | `cases.attachments` | Add links and files, remove their own |
| Intelligence | Run enrichment lookups | `enrichment.lookup` | Look up or refresh an indicator |
| Intelligence | Run AI analysis | `ai.analyze` | Generate an AI analysis of a finding or case |
| Automation | Manage automation rules | `rules.manage` | Create, edit, preview, enable, roll back and delete rules; run a rule on existing records |
| Automation | Operate the automation queue | `automation.operate` | Pause the queue, change its limits, retry or resolve dead letters |
| Settings | Task lists | `settings.taskLists` | Create, edit and delete task lists |
| Settings | SLA policy | `settings.sla` | Change targets and escalations, recalculate due dates |
| Settings | Notifications | `settings.notifications` | Manage channels and bindings, send a test, retry deliveries, see full delivery errors |
| Settings | Enrichment sources | `settings.enrichment` | Configure sources and automatic enrichment, test a source |
| Settings | AI provider | `settings.ai` | Configure provider, model and API key |
| Settings | Asset criticality | `settings.assets` | Define criticality rules and preview matches |
| Settings | Report schedules | `settings.reports` | Create and edit scheduled reports, run one now |
| Administration | Moderate content | `content.moderate` | Delete other people's comments, attachments and tasks |
| Administration | Manage access | `access.manage` | Edit the access policy |
| Administration | System maintenance | `system.maintain` | Run maintenance jobs such as the case evidence backfill, see internal diagnostics |

On Wazuh 4.x the queue says "alerts"; the capability names say "findings" on both lines.

Viewing needs no capability. Anyone whose data role can read the indices can open the queue, cases, rules, reports and exports. The exceptions are the settings pages for enrichment, assets and report schedules, and the access policy itself, which need their capability to open as well as to change.

### Preset roles

These four are fixed in code. They do not appear as editable rows, so nobody can lock the deployment out of its own settings.

| Role | Capabilities |
| --- | --- |
| `all_access` | All 22 |
| `wazuh_alert_manager_admin` | All 22 |
| `wazuh_alert_manager_analyst` | The Findings, Cases and Intelligence groups (10) |
| `wazuh_alert_manager_readonly` | None: view and export only |

### How roles combine

- A person holds the capabilities of **every** listed role they are mapped to. Mapping someone to `wazuh_alert_manager_analyst` and `soc_rule_author` gives an analyst who can also manage rules.
- `wazuh_alert_manager_readonly` overrides everything except the two administrator roles. A person mapped to it and to a custom role stays read-only. Remove the read-only mapping to grant more.
- A signed-in person whose roles match no preset and no custom role gets the **default**. It starts as *Analyst*, which is how the plugin behaved before capabilities existed. Switch **Users with no listed role** to *Read-only* if only named roles should be able to change anything.
- You cannot save a change that removes your own **Manage access** capability.
- The policy holds up to 50 custom roles.

### What capabilities do not cover

- **Storage and lifecycle** (background sync settings, rollover, retirement, restore, purge, reopening archived cases, evidence holds) still need `all_access` or `index_management_full_access`. No capability grants them.
- **What a rule does.** A rule runs in the background with the plugin's own account. Someone with `rules.manage` can write a rule that assigns findings, closes findings, opens cases or sends notifications, even if they cannot do those things by hand. A rule cannot close a case. Treat `rules.manage` as a trusted capability.
- **Direct indexer access.** Capabilities are enforced by the plugin's API. A person with write permission on the plugin's indices who also reaches the indexer directly (Dev Tools, curl) is outside this layer, and that includes the access policy document. Give custom roles the index permissions below and nothing broader.

## Layer 1: data access (OpenSearch Security)

Every request a person makes in the plugin runs against the indexer **as that person**. No route borrows the dashboard's service account. A role therefore needs real index permissions on the plugin's own two index families before any capability can do anything.

The plugin stores everything under two patterns:

| Pattern | Holds |
| --- | --- |
| `wazuh-alert-status-v2-*` | The work queue: one record per alert or finding, with status, assignee, verdicts |
| `wazuh-alert-manager-v2-*` | Everything else: cases, evidence, comments and audit, rules, settings, task lists, attachments, notifications, automation queues |

### Start from one of two templates

Index permissions cannot separate most features from each other, because settings for AI, enrichment, SLA, notifications, assets and the access policy all live in one index (`wazuh-alert-manager-v2-meta`), and closing a case writes the same indices as editing one. So do not try to carve features out with index permissions. Give the role one of two data templates and let capabilities (layer 2) decide what it may do.

**Read and write** (anyone who changes anything). Duplicate `wazuh_alert_manager_analyst`, or create:

```json
PUT _plugins/_security/api/roles/my_custom_role
{
  "cluster_permissions": ["cluster_composite_ops", "indices:data/read/scroll/clear"],
  "index_permissions": [{
    "index_patterns": ["wazuh-alert-status-v2-*", "wazuh-alert-manager-v2-*"],
    "allowed_actions": [
      "read", "write", "indices:admin/refresh*",
      "indices:admin/get", "indices:admin/aliases/get*", "indices:admin/aliases/exists*",
      "indices:admin/mappings/get", "indices:monitor/settings/get"
    ]
  }]
}
```

**Read only** (viewers and auditors). Duplicate `wazuh_alert_manager_readonly`: the same block without `write` and `indices:admin/refresh*`, and with `cluster_composite_ops_ro` in place of `cluster_composite_ops`.

Neither template can create, delete or roll over an index, or change an alias, and neither grants anything on a native Wazuh index.

### Extra permissions some features need

| Feature | Needs in addition | Without it |
| --- | --- | --- |
| Asset chips on a finding or alert | Role `wazuh_alert_manager_native_read` (`read` on `wazuh-states-*`) | Chip reads "no access" |
| Wazuh CTI catalog (local) enrichment source, 5.0 | Role `wazuh_alert_manager_native_read` (`read` on `wazuh-threatintel-enrichments*`) | Source reports no read access |
| Recalculate SLA due dates (starts when a policy with changed targets is saved, or through `POST /sla/backfill`) | Cluster `cluster:monitor/task/get` and `cluster:admin/tasks/cancel` | Backfill ends `failed` with a 403 |
| Pick a notification channel from a list | Reserved role `notifications_read_access` | Editor offers a free-text channel id instead |
| Send a test notification | Cluster `cluster:admin/opendistro/alerting/monitor/execute`, `cluster:admin/opensearch/notifications/configs/get`, `cluster:admin/opensearch/notifications/feature/publish` | Test send fails with a 403 |
| Assignee picker listing users | Security REST API access to internal users (in practice `all_access`) | Picker falls back to typing a name |
| Storage and lifecycle actions (rollover, retire, restore, purge) | `all_access` or `index_management_full_access` | Not available. Capabilities do not cover this |

### What each feature reads and writes

Use this to audit a role, or to understand a 403. "Status" is `wazuh-alert-status-v2-*`; every other name is the suffix after `wazuh-alert-manager-v2-`.

| Feature | Reads | Writes |
| --- | --- | --- |
| Work queue: list, counts, groups, filters, detail, related, export | status | none |
| Triage: status, assignee, verdict, bulk update | status, meta, cases, evidence | status, activity (linking to a case also writes evidence, cases) |
| Comments | activity, plus status or cases | activity |
| Cases: list, detail, timeline, attack path, report, export | cases, evidence, meta, status, activity, attachments | none |
| Create a case | meta, cases, status, evidence, task-lists | cases, status, evidence, activity |
| Edit a case | cases | cases, activity (changing linked items also writes status, evidence) |
| Close a case | cases, evidence, meta, status | status (the linked items), activity, cases |
| Case tasks, apply a task list | cases, task-lists | cases, activity |
| Attachments | cases, attachments | attachments, activity |
| Enrichment lookup | meta, enrichment-cache, native CTI index | enrichment-cache, status, activity |
| AI analysis | meta, status or cases, activity | status or cases, activity |
| Automation rules: view | rules | none |
| Automation rules: create, edit, delete, roll back, enable | rules, meta | rules, activity |
| Automation rules: preview, run over existing records | rules, status, automation-executions, cases, meta | meta, activity |
| Automation queue and dead letters: view | automation-queue, automation-dlq, automation-executions | none |
| Automation queue: retry, discard | same | automation-queue, automation-dlq, automation-executions |
| Task lists | task-lists | task-lists, activity |
| Settings: SLA, notifications, enrichment, AI, assets | meta | meta, activity (SLA backfill also updates status; notifications also writes notifications) |
| Reporting: metrics, ATT&CK coverage, export | status, cases, activity, meta | none |
| Report schedules | meta | meta, activity |
| System health | meta and index metadata of every family | none |

Two behaviours are worth knowing when a role is missing a permission:

- Closing a case always answers `200`. If the indexer refused a write, the body carries `ok: false` and the errors, and the case stays open.
- A bulk triage update answers `207` with a per-item result rather than failing as a whole.

## Recipes

Each recipe uses the read and write data template unless it says otherwise.

| Role you want | Capabilities to tick | Extra data permissions |
| --- | --- | --- |
| Rule author who cannot close cases | `rules.manage` | none |
| Analyst who can also manage rules | Map to `wazuh_alert_manager_analyst` and to a custom role with `rules.manage` | none |
| Junior analyst: triage and comment, no closing | `alerts.triage`, `comments.write`, `cases.tasks`, `enrichment.lookup` | `wazuh_alert_manager_native_read` for asset chips |
| Case manager | The whole Cases group, `comments.write`, `content.moderate` | none |
| SLA owner | `settings.sla` | `cluster:monitor/task/get`, `cluster:admin/tasks/cancel` |
| Notifications owner | `settings.notifications` | The three delivery permissions and `notifications_read_access` from the table above |
| Auditor | none: map to `wazuh_alert_manager_readonly` | Read-only template |

The rule author, the SLA owner (policy save and a completed recalculation), the default switch and the read-only override were exercised on a Wazuh 5.0 lab. The other recipes follow from the same route table but were not run end to end.

## Checking and troubleshooting

- **See what a person holds.** Signed in as them, `GET /api/wazuh_alert_manager/system/capabilities` lists their capabilities.
- **A `403` that names a capability** ("This action needs the "Close cases" capability") is layer 2. Grant it under Settings > Administration > Access.
- **A `403` with `security_exception`** is layer 1. The data role lacks an index or cluster permission; compare it with the tables above.
- **A person is read-only unexpectedly.** They are mapped to `wazuh_alert_manager_readonly`, or they match no listed role while the default is *Read-only*.
- **A change has not applied.** Each dashboard process caches the policy for 30 seconds.

See [[Security Model]] for the full route-to-capability table and [[Installation]] for the installer's role grants.
