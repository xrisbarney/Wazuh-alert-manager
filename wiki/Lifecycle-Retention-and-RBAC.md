# Lifecycle, retention, and Wazuh RBAC

![Storage generations, lifecycle policy, rollover, retention, retirement, and restore controls](images/storage-lifecycle.png)

Wazuh Alert Manager uses the identity and effective roles already established by the Wazuh indexer Security plugin. It does not maintain a second user database, accept client-supplied identity headers, or define a plugin-specific *administrator* role. The three roles `install.sh` creates in 3.0 (see [Installer-created roles](#installer-created-roles-30)) grant index access to the dashboard's service user and, optionally, to analysts; they never make anyone a plugin administrator.

Everything on this page applies to both supported lines — Wazuh 5.0 (OpenSearch Dashboards 3.6.0) and Wazuh 4.12–4.14 (OpenSearch Dashboards 2.19.x). The plugin's own stores, aliases, retention rules and role checks are identical; only the native read-only source and the 5.0 provisioning path differ, and those differences are called out where they occur.

## Authorization matrix

The plugin recognises exactly two effective OpenSearch Security roles:

- **Plugin administrator** = `all_access`.
- **Lifecycle manager** = `all_access` or `index_management_full_access`.

| Operation | Required effective OpenSearch Security role |
| --- | --- |
| View Workbench storage health, source state, lifecycle policy, migration status, and generation state | Any user who can use the plugin |
| Save rollover and retention settings (**Save lifecycle policy**) | `all_access` or `index_management_full_access` |
| Enable/disable background sync and change the **Sync interval** | `all_access` or `index_management_full_access` |
| Manually roll an alert, activity, case, or evidence generation | `all_access` or `index_management_full_access` |
| Carry active records forward and retire an alert or case generation | `all_access` or `index_management_full_access` |
| Compact and retire an evidence generation; retire an activity generation | `all_access` or `index_management_full_access` |
| Restore missing alerts from a retained generation; reopen an archived case | `all_access` or `index_management_full_access`, plus explicit confirmation |
| Permanently purge a validated, retained generation | `all_access` or `index_management_full_access`, plus explicit confirmation |
| Place or release an evidence hold on a linked record in a case | `all_access` or `index_management_full_access` |
| Save AI analysis settings; create, update, preview, enable, roll back or delete automation rules; pause the automation queue or retry/resolve its dead letters | `all_access` |
| Save task lists, the SLA policy, notification channels, enrichment sources, asset criticality entries and report schedules; run a notification test, an SLA backfill or a report **Run now** | `all_access` |
| Remove another user's comment, attachment or case task | `all_access` (the author, and for tasks the case assignee, may remove their own) |

All checks are repeated in the server route. Disabling or hiding a Workbench control is only a usability aid and is not the security boundary. A user the Security plugin cannot name (anonymous identity) is refused every gated action.

`index_management_full_access` is an existing OpenSearch Security role for delegated index-management operations. `all_access` is the existing cluster administrator role. The plugin reads the effective `roles` collection returned by the authenticated Security-plugin account endpoint. It does not authorize a user merely because an untrusted or unmapped backend group happens to be named `admin`.

## Installer-created roles (3.0)

`install.sh` creates and maps up to three OpenSearch Security roles. They are **service grants**: they let the plugin read or write specific indices. None of them grants plugin administration or lifecycle management, which still require `all_access` or `index_management_full_access` in the user's effective roles.

| Role | Grants | Mapped to | When | Opt-out |
| --- | --- | --- | --- | --- |
| `wazuh_alert_manager_store` | `indices_all` on `wazuh-alert-status-v2-*` and `wazuh-alert-manager-v2-*`; cluster `manage_point_in_time`, `cluster_composite_ops` | The dashboard's indexer user (default `kibanaserver`, `--dashboard-user`) | **Wazuh 5.0 only** | `--skip-store-role` |
| `wazuh_alert_manager_native_read` | `read` on `wazuh-states-*` and `wazuh-threatintel-enrichments*` | The dashboard's indexer user; **map it to analyst groups yourself** (the installer prints the `rolesmapping` call) | Both lines | `--skip-native-read-role` |
| `wazuh_alert_manager_notify` | cluster `cluster:admin/opendistro/alerting/monitor/execute`, `cluster:admin/opensearch/notifications/configs/get`, `cluster:admin/opensearch/notifications/feature/publish`; `read` on `wazuh-alert-manager-v2-notifications*` | The dashboard's indexer user only | Both lines | `--skip-notification-role` |

**On Wazuh 5.0:** the indexer ships the dashboard user read-only on `wazuh-*` and pins `cluster.blocks.create_index`, so without `wazuh_alert_manager_store` the plugin cannot provision its stores. **Settings > Data > Storage & lifecycle** then shows **Plugin storage is not provisioned**; map the role and restart `wazuh-dashboard`. The installer reads the admin password from `--indexer-admin-password`, `WAZUH_INDEXER_ADMIN_PASSWORD` or `/etc/wazuh-indexer/export/credentials.env`.

**On Wazuh 4.x:** the dashboard user already holds `manage_wazuh_index` (write on `wazuh-*`), so the store role is neither created nor needed; the installer returns early for OpenSearch Dashboards 2.x.

Re-apply every grant later with `install.sh --grant-roles` (or the store role alone with `--grant-store-role`). Without the two optional roles the plugin degrades rather than fails: asset chips read "no access" and notification deliveries stay queued with a 403 in `last_error`. See [[Security Model#roles-the-plugin-needs]].

## Internal users

Follow the Wazuh procedure for creating an internal user and mapping it to an indexer role and a Wazuh role. A normal Wazuh administrator mapped to `all_access` automatically receives plugin administration and lifecycle administration. A storage operator can instead be mapped to the existing `index_management_full_access` role to receive lifecycle controls without receiving the plugin's broader administrator operations. Analysts who should see asset context chips and local CTI verdicts also need `wazuh_alert_manager_native_read`.

Wazuh documentation: [Wazuh RBAC—create and map internal users](https://documentation.wazuh.com/current/user-manual/user-administration/rbac.html)

## SSO

Wazuh SAML configurations use `roles_key` to receive IdP groups/roles as backend roles. Map the administrator or storage-operator group to `all_access` or `index_management_full_access` in the Wazuh indexer, and the analyst group to `wazuh_alert_manager_native_read`. The resulting effective role is what the plugin evaluates, so no plugin configuration changes are required when the IdP, group name, or organizational structure changes.

Wazuh documentation: [Single Sign-On](https://documentation.wazuh.com/current/user-manual/user-administration/single-sign-on/index.html)

## Active Directory and LDAP

Wazuh's LDAP/AD integration obtains group membership from the configured group OU and exposes those groups as backend roles. Map the appropriate group—for example, the organization's existing Wazuh administrators or index-management operators—to an effective role listed in the matrix. Users in read-only groups see lifecycle state but cannot mutate it.

Wazuh documentation: [Active Directory and LDAP integration](https://documentation.wazuh.com/current/user-manual/user-administration/ldap.html)

## Retention safety model

### What each setting means

The policy is edited under **Settings > Data > Storage & lifecycle > Lifecycle policy**. The `opensearch_dashboards.yml` keys below only seed the stored policy when the plugin provisions its meta index for the first time; after that the Workbench page is authoritative and a yml change has no effect.

| Workbench field | yml key (`wazuh_alert_manager.lifecycle.*`) | Meaning | Default | Allowed |
|---|---|---|---:|---:|
| **Automatic rollover** | `enabled` | About every five minutes, checks the four plugin-owned rollover families (alerts, activity, cases, evidence) and rolls a writer when either configured limit is reached. It does not retire or delete the old generation and never rolls a native Wazuh index. | Enabled | — |
| **Maximum generation age** | `rolloverAge` | Age of the current write generation before rollover. Examples: `12h`, `7d`, `30d`. | `7d` | `<n>s`, `<n>m`, `<n>h` or `<n>d` |
| **Maximum generation size** | `rolloverPrimarySize` | Size of the current writer before rollover. Examples: `500mb`, `20gb`, `1tb`. | `20gb` | `<n>kb`, `<n>mb`, `<n>gb` or `<n>tb` |
| **Alert retention (days)** | `operationalRetentionDays` | Age at which a non-write alert generation is marked **Due** for reviewed retirement. | `90` | `7`–`3650` |
| **Activity retention (days)** | `activityRetentionDays` | Age at which a comments/audit generation is marked **Due** and may be retired from live views and operational reports. | `365` | `30`–`3650` |
| **Closed case retention (days)** | `caseRetentionDays` | How long closed cases remain live-searchable; at case retirement, closed cases older than this become archive-only. | `365` | `30`–`3650` |
| **Full evidence retention (days)** | `evidenceRetentionDays` | Required age of a retired alert archive, counted from its retirement, before it may be purged while case evidence still references it. | `730` | `30`–`3650` |

Units are lower-cased on save. A threshold creates eligibility, never automatic deletion. On a Wazuh 5.0 build the store tiles read **Operational findings** instead of **Operational alerts**; the generation panels, retention fields and modals keep the word "alert" on both lines.

### Reading the Storage & lifecycle page

Everything on **Settings > Data > Storage & lifecycle** renders the same way on Wazuh 5.0 and Wazuh 4.x; only the first store tile changes its noun.

- **Legacy migration callout.** Shown when a 1.x/2.x install is being migrated: **Legacy migration: running | completed | failed | not started** with *Phase: alerts | related-data | complete · Migrated: N · Legacy indices are retained.* It is backed by the migration document `legacy-v1-to-v2` in `wazuh-alert-manager-v2-migration`; the yml keys `wazuh_alert_manager.migration.*` govern it (see [[Architecture#configuration-keys-opensearch_dashboardsyml]]). The legacy v1 indices are never deleted or written to; they stay read-only inputs.
- **Stores tiles.** **Operational findings** (5.0) / **Operational alerts** (4.x), **Cases**, **Evidence relationships**, **Activity events** and **Failed sync items**. The last one is the sync dead-letter count and turns red when it is above zero; the same number is reported as **Failures** on **Settings > Data > Background sync**. The store table beneath lists every plugin-owned index, including the row **Legacy alerts (retained)** for the pre-v2 `wazuh-alert-status` index.
- **Generation tables.** One table per rollable family (alerts/findings, activity, cases, evidence) with the physical index, **Total** and **Active** counts, **Age** in days, a **Retention** badge and a **Role** badge. **Retention** reads **Current** for the write generation, **Due** when a non-write generation is at or past the family's retention days, and **Within policy** otherwise; a **Due** badge creates eligibility only, nothing is deleted automatically. **Role** reads **Current writer** or **Retirable**; the retire / restore / purge actions live on the retirable rows.
- **Refresh health.** Re-reads `GET /api/wazuh_alert_manager/system/health` without restarting anything.
- **Unavailable.** A count the signed-in user is not allowed to read (for example a read-only analyst opening the page) renders as **Unavailable** instead of an error; the rest of the page still loads.

### Rollover, retirement, restore, and purge are different

- **Rollover** creates a fresh writer and leaves the prior generation live.
- **Retirement** plans and validates carry-forward, write-blocks and detaches the
  source from live aliases, and retains the physical generation.
- **Restore** copies only missing documents from a trusted retired generation to
  the current writer. It never overwrites a newer live document.
- **Reopen archived case** copies retained case metadata into the current case
  writer with Open status and an audit entry.
- **Purge** permanently deletes an already-retired, validated physical
  generation. It is separately confirmed and blocked by active-case/hold rules.

### Example policy

With rollover age `7d`, rollover size `20gb`, alert retention `90` days and
activity retention `365` days, a high-volume cluster may roll several times per
day because size wins first. Those generations remain live until at least 90
days old and a lifecycle manager explicitly executes alert retirement.
Open/In-progress records (alerts on 4.x, findings on 5.0) are copied forward.
Closed records needed by an active case or evidence hold are also copied. Other
closed records become archive-only while the physical source remains retained.
At 365 days, an eligible activity generation may leave live comments, audits,
reports, and SLA calculations; it is still not purged automatically.

1. Automatic rollover creates bounded physical generations behind plugin-owned read/write aliases.
2. The Workbench marks non-write generations as **Due** according to the configured retention period.
3. Alert retirement write-blocks the source, carries `open` and `in_progress` records plus records required by cases or evidence holds, validates counts, and atomically swaps the read alias.
4. Activity retirement requires the configured age, then write-blocks and detaches the generation from live comments, audit views, and reports. This implements the accepted policy that operational reports use unarchived data.
5. Evidence retirement copies every relationship (with its snapshot, archive locator and hold state) insert-only into the current writer before detaching the source.
6. Retired physical indices remain present for backup, validation, and rollback.
7. Purge is a separate, privileged, explicitly confirmed action. It is never performed merely because an age threshold elapsed.

### How to retire, restore and purge an alert generation

All steps are on **Settings > Data > Storage & lifecycle** and need the lifecycle role.

1. If the generation you want to retire is still the **Current writer**, click **Roll alert generation** under **Manual rollover** first; the old generation becomes **Retirable**.
2. In **Alert generations**, click **Plan retirement** on the row. The **Retire \<index\>?** dialog shows how many open/in-progress records, closed case-linked records and archive-only records it found; confirm with **Carry active alerts and retire**.
3. The retained index now appears under **Retained retired generations** with a **Purge guard** of **Eligible** or **Blocked (n)**; hover the badge to read the blocking reasons (evidence holds, active case references, evidence retention not yet met).
4. To bring missing records back, click **Restore to live** and confirm **Restore missing alerts**; records already live are preserved and counted, the archive stays retained.
5. To delete the archive for good, click **Purge permanently** on an **Eligible** row and confirm **Purge permanently**. A tombstone is recorded for every document before deletion.

Case, activity and evidence generations follow the same pattern with their own panels (**Case generations** / **Archived case generations** with **Reopen a case**, **Activity generations** / **Retained activity archives**, **Evidence generations** / **Retired evidence generations**). The confirmation strings the API expects (`<index>`, `RESTORE <index>`, `PURGE <index>`) are supplied by the Workbench; only operators scripting the routes need them.

### Failure and recovery behavior

- A failed carry, malformed bulk result, unsafe index name, or count mismatch
  stops before alias detachment.
- Carry-forward waits for search visibility, so successful retirement cannot
  expose a transient "case not found" gap after cutover.
- If metadata recording fails after detachment, the server attempts to restore
  the read alias and remove the temporary write block; an unrecoverable rollback
  error is surfaced rather than hidden.
- Repeating a completed retirement is refused. Restore is idempotent for already
  live IDs. Purge requires the exact displayed physical index confirmation.
- Retirement holds a short lease that is renewed during the copy, and a recovery sweep on start-up finishes or rolls back an interrupted run, so several dashboard replicas are safe.

Retirement removes archive-only records from live Workbench and reporting aliases. Reports use live, unarchived alerts and cases; retired activity can also limit historical timing and SLA calculations. Restoring missing records copies them into the current writer without overwriting newer live records, but can make them reappear and change report results for historical time ranges. These operational reports are not immutable compliance records.

This differs deliberately from a simple Wazuh ISM delete policy on the native indices: operational state cannot be deleted solely by age while unresolved work remains. For comparison, see Wazuh's [index lifecycle management guidance](https://documentation.wazuh.com/current/user-manual/wazuh-indexer-cluster/index-lifecycle-management.html).

Case-linked evidence has a separate bounded lifecycle and must not force every
closed record to remain operational forever. See
[[Case evidence and case lifecycle|Case-Evidence-and-Case-Lifecycle]].

## Storage boundary

The only writable families are `wazuh-alert-status-v2-*` and `wazuh-alert-manager-v2-*`. The server rejects all other write targets before issuing an OpenSearch request. Native Wazuh storage is a read-only evidence source and is never attached to plugin aliases, rollover, retirement, or purge operations:

- **On Wazuh 5.0:** the `wazuh-findings-v5-*` data streams (hits come from their `.ds-wazuh-findings-v5-<category>-N` backing indices) and the `wazuh-events-v5-*` event streams the plugin follows for a single record's underlying event. Their ISM policies remain Wazuh's.
- **On Wazuh 4.x:** the `wazuh-alerts-*` indices.

The source the running build reads, and whether it is **ready**, **waiting** or **blocked**, is shown in the callout at the top of **Storage & lifecycle** together with the build target and `sync.sourceMode`. See [[Architecture#one-plugin-for-wazuh-50-and-wazuh-4x]].
