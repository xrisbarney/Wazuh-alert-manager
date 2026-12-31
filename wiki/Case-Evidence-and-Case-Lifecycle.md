# Case evidence and case lifecycle

This page explains what stays live, what is archived, how a case keeps its
evidence after an alert or finding generation is retired, how evidence holds
work, and how a case is reopened safely. It applies to one plugin build on both
Wazuh lines: the plugin reads **`wazuh-findings-v5-*` data streams on Wazuh 5.0**
and **`wazuh-alerts-*` indices on Wazuh 4.x**, and in both cases the records it
manages, archives and restores are its own `wazuh-alert-status-v2-*` copies.
Native Wazuh storage is never written, retired or purged.

Terminology: a 5.0 build labels the unit **Finding** / **Findings** (the case
rail says **Linked findings**); a 4.x build says **Alert** / **Alerts** (**Linked
alerts**). The evidence badges, the **Archived alert evidence** dialog and the
Storage & lifecycle panels say "alert" on both lines. This page uses "record"
where the behaviour is identical.

For the retention settings, the authorization matrix and the generation-level
controls see [[Lifecycle, Retention and RBAC|Lifecycle-Retention-and-RBAC]].

## Architecture decision

Since 2.0.3 the plugin does not keep every case-linked record in the live
operational alias forever. Doing so would recreate unbounded storage as closed
cases accumulate. The shipped design separates:

1. the mutable operational record used by triage (`wazuh-alert-status-v2-*`);
2. a compact, durable case-evidence relationship and snapshot
   (`wazuh-alert-manager-v2-evidence-*`); and
3. the immutable full record in a retained, write-blocked physical archive
   generation.

Inspecting one archived case record must not require restoring a complete
generation. The server resolves the live record first, then reads the exact
document from a trusted plugin-owned archive locator stored on the
relationship. Full-generation restore is reserved for rollback and disaster
recovery.

Archived records and cases are outside the live reporting aliases. Restoring
missing records can make them reappear in the Workbench and alter totals,
timing and SLA results for historical periods; newer live records are never
overwritten. Reports are operational views rather than immutable compliance
records.

## Rollable evidence relationships

The evidence family is alias-backed with numeric rollover generations:

```text
wazuh-alert-manager-v2-evidence-read
wazuh-alert-manager-v2-evidence-write
wazuh-alert-manager-v2-evidence-000001
```

One document represents one case-record relationship. Its ID is the SHA-256 of
`case_id` + `alert_id`, so the same link always maps to the same document
whichever code path created it (manual link, bulk **Add to case**, **Create
case from selected**, automation case routing, or the compatibility backfill).

Each relationship stores:

- `relationship_state`: `linked`, `held`, `archived`, `purged` or `legacy`;
- the trusted plugin archive locator (`archive_index`, `archive_id`,
  `archived_at`), set at retirement and always inside `wazuh-alert-status-v2-*`;
- read-only native provenance (`source_index`, `source_id`) — never written
  back to Wazuh storage;
- an optional hold (`hold_reason`, `hold_by`, `hold_since`) and `linked_at`;
- a bounded `snapshot`: status, `@timestamp`, assignee, agent (id, name, ip),
  rule (id, level, description, MITRE ids/techniques/tactics), `severity_label`,
  `source_family`, and the source/destination IP, user and process entities that
  case context and attack-path reconstruction need.

The snapshot is not a second full copy. Raw payloads, comments, AI output,
enrichment and mutable triage history stay in their own stores.

Where the two lines differ inside the snapshot:

- **On Wazuh 5.0** — `rule.level` is `null`, `severity_label` carries the
  finding's label verbatim (`informational`, `low`, `medium`, `high`,
  `critical`), `rule.id` is the rule UUID, `source_family` is
  `wazuh5_findings` and `source_index` is the physical backing index of the
  data stream, e.g. `.ds-wazuh-findings-v5-<category>-000001`.
- **On Wazuh 4.x** — `rule.level` is the numeric level (0-16),
  `severity_label` is `null`, `rule.id` is the numeric rule id,
  `source_family` is `wazuh4_alerts` and `source_index` is the
  `wazuh-alerts-*` index the alert came from.

An archived case therefore still explains its severity on either line; the
timeline, attack graph and report derive the band (Low / Medium / High /
Critical) from whichever field is present.

### Compacting an evidence generation

Rollover alone does not leave every evidence generation searchable forever.
From **Settings > Data > Storage & lifecycle**, panel **Evidence generations**,
a lifecycle manager can compact any generation that is not the **Current
writer**:

1. Click the archive icon **Compact and retire** on a **Retirable** row.
2. Confirm **Carry all relationships and retire** in the dialog
   **Compact and retire `<index>`?**.

The server copies every relationship insert-only into the writer (holds,
snapshots and archive locators included; a relationship already present in the
writer counts as `already_current`), verifies every bulk item, refreshes the
writer, then write-blocks the source and detaches it from both aliases. A
failure after detachment re-attaches the read alias and clears the write
block. The source appears under **Retired evidence generations** with
**Status** `completed` and can be purged later with **Purge permanently**
(**Purge redundant source**) because every live relationship has already been
carried forward.

## Alert / finding retirement

Retirement of a `wazuh-alert-status-v2-*` generation is planned from
**Storage & lifecycle > Alert generations** (**Plan retirement**, then
**Carry active alerts and retire**). The current write generation cannot be
retired ("Roll over before retiring the current write generation."); use
**Manual rollover > Roll alert generation** first.

Before alias cutover the plan classifies every record in the generation:

- `open` and `in_progress` records are always carried;
- a `closed` record linked to a case is carried only while that case is still
  `open` / `in_progress` or the relationship has an explicit evidence hold;
- a `closed` record whose case is closed and not held becomes archive-only; its
  relationship is stamped with the archive locator (`archive_index` = the
  retiring generation) and moves to state `archived` (or stays `held`);
- a record with an unclassifiable status is carried, to fail safe.

Execution write-blocks the source, copies the carried records into a
deterministic compact carry index (`wazuh-alert-status-v2-carry-<digest>`),
checks that the copied count equals the planned count, archives the evidence
relationships of the archive-only records, and only then swaps the read alias
atomically. A lease (two-minute TTL, renewed while copying) and a recovery
sweep make the transaction safe across dashboard replicas: if a replica dies
mid-way, the next sweep completes the retirement when the alias cutover had
already happened and otherwise rolls it back (write block lifted, evidence
locators cleared, carry index deleted). The
retired source is retained, write-blocked and listed under **Retained retired
generations**.

The confirmation dialog states the counts: "`N` open or in-progress alerts and
`N` closed alerts from active or held cases will be carried forward. `N` closed
alerts from closed, non-held cases will become archive-only and leave live
reports."

## What an analyst sees after retirement

![Case flyout, Linked alerts section: Evidence column badges and the View evidence, hold and unlink actions](images/case-linked-evidence.png)

The case flyout section **Linked alerts** (**Linked findings** on 5.0) lists
the first 25 relationships (page with **Previous** / **Next**). The
**Evidence** column shows one badge per row:

| Badge | Meaning |
| --- | --- |
| **Live** | The record is in the live read alias; the row shows the live document. |
| **Held** | An evidence hold is set; the tooltip shows the hold reason. |
| **Archived** | The record left the live alias; the tooltip names the trusted archive (`Trusted archive: <index>`). |
| **Purged snapshot** | The archive was purged; only the bounded snapshot remains. |
| **Legacy link** | A pre-evidence `alert_ids` entry that has no relationship document yet. |

To inspect one piece of evidence:

1. Click the eye icon **View evidence** on the row.
2. If the record is live, the normal alert / finding flyout opens.
3. Otherwise the dialog **Archived alert evidence** opens with
   **Evidence availability** (`archived`, `purged`, `archive offline` or
   `snapshot only`), the **Alert ID**, **Archive state**, **Archived at** and the
   JSON under **Resolved full alert or retained snapshot**.

The lookup is `GET /api/wazuh_alert_manager/cases/{caseId}/evidence/{alertId}`.
The server resolves the live record first, then reads the exact document from
the archive locator stored on the relationship; the browser cannot supply an
index name, and a locator outside `wazuh-alert-status-v2-*` is refused. If the
archive is offline or was purged, the snapshot is shown and the availability
says so precisely; the plugin never substitutes an unrelated record.

The timeline, attack graph, indicators and case report work from the same
relationship list (live, archived or snapshot), so a closed case keeps its
narrative after its records are archived.

## Evidence holds

A hold protects one case-record relationship: the record is carried forward at
retirement even when its case is closed, the relationship cannot be unlinked
("Held evidence cannot be unlinked."), and every purge that touches it is
blocked. Holds need the lifecycle-manager role (`all_access` or
`index_management_full_access`); other users do not see the lock icon.

1. Open the case, section **Linked alerts** / **Linked findings**.
2. Click the lock icon **Set evidence hold** on the row.
3. In **Place evidence hold**, enter the **Hold reason** (1-1000 characters) and
   click **Place hold**. The badge turns to **Held**.
4. To release it, click **Release evidence hold** (open-lock icon).

Both actions are audited on the case (`evidence hold set` / `evidence hold
released`) and are available as `PUT` / `DELETE
/api/wazuh_alert_manager/cases/{caseId}/evidence/{alertId}/hold`.
**Storage & lifecycle** shows the totals in the callout **Evidence state:
`N` held · `N` archived · `N` purged stubs**.

Known issue on one OpenSearch Dashboards version: on Wazuh 4.14.11 and 4.14.12 (OpenSearch Dashboards 2.19.7)
the dashboard's own `@osd/config-schema` does not enforce bounded-string
request checks, so a hand-crafted API request can pass an empty string or a
non-string where a `string({ minLength, maxLength })` is declared. The UI never
sends such a request; unknown keys, enums, number bounds and array sizes are
still rejected, and authorization is unaffected. Worst case is an empty-titled
record or a 500 on that one request. Platform bug, not fixed by the plugin; the
matching unit assertions are skipped on that target only. (The hold route
additionally trims the reason and answers 400 "A hold reason is required."
when it is blank.)

## Archive purge and restore

Under **Retained retired generations** each retired alert / finding archive
shows a **Purge guard** badge: **Eligible** or **Blocked (N)** with the reasons
in the tooltip. **Purge permanently** stays disabled while any of these hold:

- the archive has evidence holds ("The archive has evidence holds and cannot be
  purged.");
- a referenced case is still active, or cannot be read ("The archive is
  referenced by an active or unavailable case and cannot be purged.");
- referenced evidence is younger than **Full evidence retention (days)**,
  counted from the retirement's completion ("Full-evidence retention requires
  `N` days; this archive is `M` days old.");
- the index is attached to a live alias, has no completed retirement record, or
  is not write-blocked.

A purge first writes and verifies a `retired-alert:<id>` tombstone for every
document, then deletes the index and marks every referencing relationship
`purged` (badge **Purged snapshot**). The background sync honours the
tombstones: a purged record is never re-ingested from native storage, on either
line.

**Restore to live** (**Restore missing alerts**) copies documents insert-only
into the current writer, so a record that is already live is never overwritten
("`N` missing alerts restored; `N` newer live records were preserved."). The
archive stays retained and is never attached to the live alias itself.

## Rollable cases

The case store is alias-backed:

```text
wazuh-alert-manager-v2-cases-read
wazuh-alert-manager-v2-cases-write
wazuh-alert-manager-v2-cases-000001
```

Rollover alone is not sufficient if every generation remains in the live read
alias. From **Storage & lifecycle > Case generations**, **Plan retirement**
then **Carry active cases and retire** on a non-writer generation:

- `open` and `in_progress` cases are copied insert-only to the current writer;
- `closed` cases whose `closed_at` is within **Closed case retention (days)**
  are copied too, so they stay live-searchable;
- expired closed cases stay only in the detached generation, which becomes an
  **Archived case generation** and remains directly retrievable while retained;
- the source is write-blocked and detached from both aliases; a failure after
  detachment re-attaches the read alias.

To reopen an archived case:

1. Under **Archived case generations**, click the folder icon **Reopen a case**.
2. Paste the **Case ID** and click **Reopen case**.

The case is copied into the current writer as `open` with `closed_at` cleared
and a history entry `case_reopened` (`archived` to `open`); the archived
original is retained. The copy is insert-only, so a case ID that is already
live is refused. Reopening restores the case document only; records that live
in a retired alert / finding archive stay archived (their evidence badges still
resolve) unless an administrator deliberately uses **Restore to live** on that
generation.

**Purge permanently** on an archived case generation is refused while any
evidence hold references a case in it ("Case generation purge is blocked by
evidence holds."), while the generation is attached to an alias, has no
retirement record, or is not write-blocked.

Case documents remain bounded metadata: title, status, severity, owner,
counters, timestamps and summaries. The relationship family — not an
indefinitely growing `alert_ids` array — is the long-term source of truth for
membership.

## Workbench policy

The settings for operational records, closed cases, full case evidence and
activity data are distinct and explained in place. Rollover, retention
eligibility, retirement, archive lookup, restore and permanent purge are
separate operations. Retention thresholds only mark generations **Due**;
nothing is deleted automatically.

Every mutation goes through the lifecycle-manager gate (`all_access` or
`index_management_full_access`). The API also expects an explicit confirmation
string on the retirement, restore and purge routes; the Workbench supplies it
after the confirm dialog.

Example lifecycle:

1. Record `A` is linked to active case `C`; a retirement carries `A` forward.
2. `C` is closed and its hold is released.
3. A later generation retirement archives `A` instead of copying the full
   operational document forever; the relationship records the archive locator.
4. `C` still shows the evidence snapshot and **View evidence** resolves the full
   retained record.
5. If `C` itself ages beyond **Closed case retention (days)**, a case-generation
   retirement moves it to an archived case generation.
6. **Reopen a case** copies `C` to the current writer; restoring a whole
   alert / finding generation is unnecessary unless an administrator wants those
   records live again.

## Upgrading from older releases

Upgrades are non-destructive. On start the plugin:

- provisions the case and evidence alias families without changing existing
  stores;
- migrates the pre-alias v2 singleton `wazuh-alert-manager-v2-cases` into the
  cases family insert-only (idempotent, resumable, completion marker
  `cases_alias_migration` in the meta index) and keeps the singleton read-only;
- keeps legacy v1 indices as read-only migration inputs.

Case membership for cases created before the evidence family exists in the
compatibility `alert_ids` list (bounded to 1,000 IDs). Until the evidence
backfill is marked complete, the case views append a bounded `legacy`
relationship (badge **Legacy link**) for each `alert_ids` entry that has no
relationship document; existing relationships are never replaced or hidden.
Every link or unlink made through the Workbench writes the relationship first
and rebuilds `alert_ids` as a compatibility view.

The backfill itself needs the **System maintenance** capability (`system.maintain`, held by `all_access` and `wazuh_alert_manager_admin`; see [[Building a custom role|Custom-Roles]]) and is resumable in batches:

```text
POST /api/wazuh_alert_manager/cases/evidence-backfill   {"batchSize": 50}
```

Repeat the call until the response reports `completed: true` (progress is kept
in meta doc `case_evidence_backfill_v1`). Relationships are created insert-only
with state `linked` when the record can still be resolved and `legacy` when it
cannot. There is no Workbench button for this route.
