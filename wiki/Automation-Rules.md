# Automation Rules

Automation rules act on alerts (Wazuh 4.x) or findings (Wazuh 5.0) when they are first ingested into the Workbench operational store. Manage them under **Settings -> Workflow -> Automation rules** (the default Settings section).

One plugin build serves both lines: the Match, Trigger, Actions and Safety model is identical on Wazuh 5.0 and Wazuh 4.x. What differs is the *values* a rule compares against (UUID rule ids and ATT&CK-style tags on 5.0, numeric ids and classic groups on 4.x) and how a numeric level floor is applied to a labelled 5.0 severity. The editor and this page say "alert" on both lines; on a 5.0 build read it as "finding".

![Automation rule administration and durable queue status](images/automation-rules.png)

Rules are evaluated in this order:

1. **Match** selects the records in scope.
2. **Trigger** applies entity predicates and decides when to fire.
3. **Actions** update Workbench status, assignment, a deduplicated case, or send a notification.

Rule editing, preview, activation, rollback, deletion and running a rule on existing records need the **Manage automation rules** capability (`rules.manage`). Queue settings and dead-letter retry or resolve need **Operate the automation queue** (`automation.operate`). The `all_access` and `wazuh_alert_manager_admin` roles hold both, and an administrator can grant either one to any other OpenSearch Security role under **Settings > Administration > Access** (see [[Building a custom role|Custom-Roles]]). Everyone else sees the page read-only, with the callout **Automation rules are read only for your role**. A rule runs in the background with the plugin's own account, so someone with `rules.manage` can write a rule that assigns or closes records they could not change by hand; treat it as a trusted capability. SSO, LDAP, or organizational-unit names are not authorization inputs by themselves; configure the mapped Wazuh user roles as described in the [Wazuh user administration documentation](https://documentation.wazuh.com/current/user-manual/user-administration/index.html). The installer-created roles (`wazuh_alert_manager_store` on Wazuh 5.0, `wazuh_alert_manager_native_read` and `wazuh_alert_manager_notify` on both lines) grant index and delivery access only; they carry no capability.

## Before you start

| Need | Why | Where |
|------|-----|-------|
| The **Manage automation rules** capability (`rules.manage`) | Creates, previews, enables, rolls back and deletes rules and runs one on existing records; everyone else reads them. The `all_access` and `wazuh_alert_manager_admin` roles hold it. | [[Building a custom role|Custom-Roles]] |
| The **Operate the automation queue** capability (`automation.operate`) | Pauses the queue, changes its caps, retries or resolves dead letters. Held by the same two roles. | [[Building a custom role|Custom-Roles]] |
| Task lists (optional) | The **Apply task list** action on a created case needs a task list defined first. | [[User Guide#task-lists|User-Guide#task-lists]] |
| Notification channels (optional) | The **Notify** action needs channel ids from **Settings > Workflow > Notifications**. | [[Notifications]] |
| Asset entries (optional) | The **Asset criticality** match condition compares against the entries under **Settings > Intelligence > Assets**. | [[Assets]] |
| Enrichment sources (optional) | The **Enrichment verdict** match condition needs a verdict on the record: at least one enabled source, and automatic enrichment switched on unless analysts look records up by hand. | [[Enrichment]] |
| Source-side severity floor | `wazuh_alert_manager.sync.minSeverityLabel` (5.0) / `sync.minRuleLevel` (4.x) drops records before any rule sees them. | [[Architecture#configuration-keys-opensearch_dashboardsyml]] |

## The rule editor

**New rule** (tooltip *Create a disabled draft rule*) opens the editor flyout. It has the tabs **1. Basics**, **2. Match**, **3. Trigger**, **4. Actions**, **5. Safety**, **History** (saved rules only) and **6. Preview**; the footer offers **Cancel**, **Back**, **Next** and the final **Save draft** / **Save and enable** / **Save changes**. The badge beside the title reads **Draft** or **Enabled**.

![The rule editor open on an enabled burst rule: match, trigger, actions and safety sections](images/automation-rule-editor.png)

### 1. Basics

| Field | Meaning |
|-------|---------|
| **Name** | 1-200 characters. Names are not unique; the list distinguishes rules by revision and owner. |
| **Priority** | 0-1000, default 100. *Lower priorities run first.* |
| **Sort order** | 0-1000000, default 0. *Breaks ties between rules with the same priority.* |
| **Enabled** / **Enabled after save** | A new rule is always saved disabled; the switch is unavailable until the draft is saved and previewed (see [Preview and activation](#preview-and-activation)). |

### 2. Match

All populated Match fields are combined with **AND**. Agent/host scope belongs here and is not repeated as a separate trigger filter.

| Field | Meaning |
|-----------|---------|
| **Rule groups** | Up to 50 values from the record's `rule.groups`. |
| **Rule IDs** | Up to 50 values compared against `rule.id` as text. |
| **Agents** | Up to 50 agent names (`agent.name`). |
| **Minimum level** (4.x) / **Minimum severity** (5.0) | On 4.x a number 0-16 compared with `rule.level`. On 5.0 a select (**Any**, **Low and above**, **Medium and above**, **High and above**, **Critical**), stored as the band's lowest level (0, 4, 7, 12) and applied through the severity band (below). |
| **Minimum asset criticality** | **Any asset**, **Low or higher**, **Medium or higher**, **High or higher** or **Critical or higher**: the lowest criticality (from Settings > Intelligence > Assets) the record's agent must carry. Records whose agent matches no asset entry never meet a floor. |
| **Enrichment verdict** | Any of `malicious`, `suspicious`, `clean`, `unknown`: the record's worst verdict must be one of them. Every-matching-alert triggers only. See below. |

Each of **Rule groups**, **Rule IDs** and **Agents** has a **Match mode** of **Any of** or **All of**. **Any of** accepts any listed value. **All of** is only available on a **Correlated burst** trigger, where it requires every listed value to occur for the same resolved correlation key within the window; the editor shows **All-of is disabled for per-alert triggers** otherwise, because one immediate record has no co-occurrence window.

A match definition with no restrictions matches every record. The editor shows **This definition matches every alert** and the rule cannot be saved until the checkbox **I understand this rule has no match restrictions** is ticked. Changing any Match field clears that acknowledgment (**Match-all acknowledgment is definition-bound** on the Safety tab).

**Asset criticality is stamped at sync time**, so **Minimum asset criticality** only matches records whose agent matched an asset entry when the record was projected. Save the asset entry first, then expect one sync tick before new records carry the stamp.

**Enrichment verdict (3.0.1).** The condition compares the record's worst verdict: the stored lookup verdict (`enrichment.worst_verdict`, written by an analyst's lookup or by automatic enrichment) and the native verdicts the record arrived with (`threat.matches[].verdict`), worst first (malicious, suspicious, clean, unknown). A record with no verdict never matches.

- A record that already carries a verdict when it is ingested is evaluated then, like any other rule.
- A record without one is skipped at ingestion. When a lookup later stores a verdict, the record is put back into the automation queue for the rules that carry this condition, and only those, within a few seconds.
- Each rule acts on a record at most once across both moments. A verdict that changes later (clean, then malicious after a refresh) queues the record again, but a rule that already evaluated it does not act a second time.
- Forward-only still applies: a record ingested before the rule took effect is not acted on because it was enriched afterwards. Use **Run on existing records** for those.
- Priority, **Stop** and conflict policy apply among the verdict rules of that re-evaluation, not against the rules that ran when the record was first ingested.
- **Correlated burst** triggers do not support the condition (the server answers *The enrichment verdict condition is only supported by every-matching-alert triggers.*): a burst counts records inside an event-time window, and verdicts arrive later.
- With automatic enrichment off, the editor warns **Automatic enrichment is off**: only records an analyst looks up by hand, or that arrive with a native verdict, can match.
- Preview counts only records that carry one of the chosen verdicts now (**Only stored verdicts are counted**); records nobody has looked up yet are not in the number.

**Enrichment boundary.** Evaluating a rule never performs an enrichment lookup or a Wazuh API call. Rules only read fields already on the projected record (including the `asset` object stamped at sync time and a verdict stored earlier), so a slow or failing enrichment source can never stall the automation queue. Lookups are run by analysts or by the separate automatic enrichment job ([[Enrichment]]).

#### Match values on Wazuh 5.0 and Wazuh 4.x

The fields are the same on both lines, but the values are not, so a rule written for one line does not port to the other unchanged. Read the live values from the queue's **Rule ID** and **Alert type** filters or from a record's **Fields** section rather than guessing them.

| | Wazuh 5.0 | Wazuh 4.x |
|---|---|---|
| **Rule groups** | the finding's `wazuh.rule.tags`, projected into `rule.groups`: `attack.t1110`, `attack.t1548`, `wazuh-generic-1`, `wazuh-fim`, ... | classic decoder groups: `authentication_failed`, `sshd`, `sudo`, `syscheck`, `pam`, ... |
| **Rule IDs** | UUIDs from `wazuh.rule.id` (or `wazuh.rule.sigma_id`), e.g. `8784f095-729a-5912-9315-119722b444ed` | numeric, e.g. `5710`, `5503`, `80792`, `550` |
| **Minimum level** / **Minimum severity** | `rule.level` is null; the floor is applied through the band of the record's `severity_label` (0-3 low, 4-6 medium, 7-11 high, 12+ critical) | the numeric `rule.level` 0-16 on the record |
| **Agents** | `wazuh.agent.name` (falling back to `agent.name` or the host name) | `agent.name` |

**On Wazuh 5.0** the editor shows **Minimum severity** instead of a number (since 3.0.1), because findings carry no numeric level. **High and above** (stored as level `7`) means High and Critical findings; **Medium and above** (`4`) means Medium and above. Any floor, including **Low and above** (`0`), excludes `informational` findings, because that label has no numeric range. If a rule must see informational findings, choose **Any**. The source-side floor `wazuh_alert_manager.sync.minSeverityLabel` (yml) can keep low labels out of the queue altogether; see [[Installation]].

**On Wazuh 4.x**, **Minimum level** compares the numeric `rule.level` directly. The source-side floor is `wazuh_alert_manager.sync.minRuleLevel`; each floor key is ignored by the other line's build.

### 3. Trigger

**Trigger type** is **Every matching alert** or **Correlated burst**.

![Immediate trigger entity expression using the Is present operator](images/automation-trigger-entities.png)

#### Entity expression

The Trigger tab supports a constrained expression with no free-form query syntax:

- predicates inside a group are joined with **AND** (**Group N: all predicates must match (AND)**);
- groups are joined with **OR** (**Add OR group**);
- a rule may contain at most five groups and five predicates in total (the header counts **N/5 OR groups; N/5 predicates**);
- each predicate has an **Entity**, an **Operator** (**Equals** or **Is present**) and, for **Equals**, a **Value**;
- duplicate predicates and blank or invalid values are rejected before save;
- the panel under the groups reads the expression back (**Reads as: ...**).

Example:

```text
(Source IP equals 10.20.30.40 AND Destination port equals 22)
OR
(Source user equals administrator AND Process equals sshd)
```

#### Supported entity fields

Entities are a fixed set. Each reads exactly one canonical path from the projected record; the sync adapters write that path from the native 4.x decoder field or the 5.0 ECS field, so one rule reads the same way on both lines.

| Trigger dropdown | Entity key | Projected field read | Wazuh 5.0 native source | Wazuh 4.x native source |
|------------------|------------|----------------------|-------------------------|-------------------------|
| **Source IP** | `srcip` | `data.srcip` | `source.ip` | `data.srcip` |
| **Destination IP** | `dstip` | `data.dstip` | `destination.ip` | `data.dstip` |
| **Source port** | `srcport` | `data.srcport` | `source.port` | `data.srcport` |
| **Destination port** | `dstport` | `data.dstport` | `destination.port` | `data.dstport` |
| **Source user** | `user` | `data.srcuser` | `source.user.name`, then `user.name` | `data.srcuser` |
| **Destination user** | `dstuser` | `data.dstuser` | `destination.user.name` | `data.dstuser` |
| **Process** | `process` | `data.process.name`, falling back to `data.process`, then `data.audit.exe` | `process.name` (`data.audit` is always null on 5.0) | `data.process.name` or auditd `data.audit.exe` |
| **File hash** | `hash` | `syscheck.sha256_after`, `syscheck.sha1_after`, `syscheck.md5_after` (any of them) | `file.hash.sha256` / `.sha1` / `.md5` | `syscheck.*_after` |
| **Domain** | `domain` | `data.hostname` | `dns.question.name`, then `url.domain`, then `destination.domain` | `data.hostname` |
| **URL** | `url` | `data.url` | `url.full`, then `url.original` | `data.url` |
| Agent (API only) | `agent` | `agent.name` | `wazuh.agent.name` | `agent.name` |

The `agent` entity is accepted by the rules API and the evaluator but is not offered in the Trigger dropdown. Agent scope belongs on Match.

Fields are not selectable by arbitrary path. The sync job copies only a bounded projection of each native record into plugin-owned storage (see [[Architecture]]). Other fields, such as Windows `data.win.eventdata.targetUserName` on 4.x or arbitrary ECS fields on 5.0, are not entities.

**On Wazuh 4.x**, `data.srcuser` and `data.dstuser` are populated by Wazuh's regex-based decoders through the decoder `order` option ([Wazuh decoder syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html)). Windows Event Channel alerts are decoded by the [JSON decoder](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/json-decoder.html) into `data.win.*` and normally carry no `data.srcuser` or `data.dstuser`, so **Source user** and **Destination user** do not match them; the 4.x `su` decoder does not populate `srcuser` either (see [Known limitations](#known-limitations)). Preview reports such records in the missing-entity count.

**On Wazuh 5.0**, the same entities read the ECS `source.user.name` / `user.name` and `destination.user.name` fields the engine writes, so user co-occurrence rules work where the 5.0 decoder fills those fields.

Preview and live execution use the same normalization and expression evaluator. IP addresses are canonicalized, ports are validated as integers from 0 through 65535, user and process values are lowercased, and hash/domain/URL values use the same canonical forms as the indicator extractor. A missing field does not form an `unknown` bucket; that group does not match. If one record satisfies multiple OR groups, actions run once and all matching-group provenance is retained.

| Definition | Result |
|------------|--------|
| **Equals** with a valid value | Matches only that normalized value. |
| **Equals** with a blank or invalid value | Rejected; the rule cannot be saved. A blank value never becomes a wildcard. |
| **Is present** | Requires the field but no configured value. The actual value observed on the record becomes the correlation and case-deduplication identity. |
| No entity groups (**No entity predicates**) | Every record that passes Match qualifies. With one-case-per-rule routing, matching records share the active rule case. |

For example, `Source IP is present` does not put all source addresses into an anonymous bucket. With **Separate by entity group**, `10.0.0.5` and `10.0.0.8` have different identities and therefore different active cases. For a compound group such as `Source IP is present AND Destination port is present`, the identity is the normalized tuple, for example `10.0.0.5 + 22`.

#### Every matching alert

Each newly ingested record that passes Match and the entity expression fires immediately (**Immediate per-alert evaluation**). There is no threshold, correlation window, cooldown, or quiet-period setting.

All actions are available, including **Create or update a deduplicated case**. The case identity is the rule plus the normalized matched entity-group values. A later record with the same identity extends the active case rather than creating a duplicate. Closed or archived cases are not silently reopened; a later match creates a new case generation.

#### Correlated burst

| Field | Range | Meaning |
|-------|-------|---------|
| **Threshold** | 2-1000 (editor default 3) | Qualifying records for the same resolved key needed inside the window. |
| **Window (minutes)** | 1-1440 (default 10) | Sliding correlation window. |
| **Case routing** | see below | *Applies only when the case action is selected.* |
| **Cooldown (minutes)** | 1-10080 (default 10) | *Suppresses repeated firings for the same resolved group/key.* |
| **Rearm after quiet (minutes)** | 1-10080 (default 10) | *A sustained burst stays disarmed until this quiet period passes.* |

Threshold and window are shared settings but apply independently to each resolved OR group/key. Each key keeps its own counters, cooldown, rearm state and provenance; a record contributing to several groups does not receive the same non-case action twice. The evaluator looks at up to 1,000 records per window and flags the window as truncated beyond that.

For `Source IP is present`, a threshold of five means five qualifying records for the **same** normalized source IP inside the window, not five records with five arbitrary addresses. When the threshold fires, the qualifying records in that key's window are linked to its case. A later eligible burst for the same key extends that active case; after the case is closed, a later burst starts a new case generation.

When case creation is enabled, **Case routing** controls the deduplication scope:

| Routing | Behavior |
|---------|----------|
| **Separate by entity group (recommended)** | Default. One active case per rule, group, and normalized entity tuple. |
| **Consolidate overlapping bursts** | Combines groups only when their triggering record sets overlap in the same correlation window; a consolidated duplicate case is closed with disposition `duplicate`. |
| **One active case per rule (advanced)** | All bursts update one rule case. The editor warns **Advanced routing can mix unrelated activity**. |

Every routing mode is deterministic and replay-safe: repeated durable execution cannot duplicate an action or case, and case history records the contributing correlation provenance.

### 4. Actions

Choose at least one action, or the save is refused with *Select at least one action: create case, set status, assign to an analyst, or notify channels.*

| Action | Effect |
|--------|--------|
| **Set status** | **No change**, **Open**, **In progress** or **Closed**. When **Closed** is chosen a **Disposition** select appears (**None**, **True positive**, **False positive**, **Benign**, **Duplicate**, **Undetermined**); it is recorded on every record the rule closes and named on the close entry in History, and silently dropped for any other status. |
| **Assign to** | **No assignment** or a user. Assigns the matching records and any case the rule creates. |
| **Create or update a deduplicated case** | Creates a case titled `<rule name>: automated incident` (description *Opened automatically by rule "<rule name>".*, created by `correlation-rule`) with the chosen **Case severity** (Low / Medium / High / Critical, default Medium), or extends the active case for the effective deduplication scope. |
| **Apply task list** | With the case action only. When the rule creates a **new** case, the tasks of the selected task list (Settings > Workflow > Task lists) are appended to it, with due dates counted from creation. Extending an existing case never re-applies the list, and a list is applied at most once per case. A **(disabled)** or **(missing)** task list, or a case already at its 100-task cap, is skipped: the case and its evidence are kept, the execution record counts `counters.taskListFailures`, and a warning is written to the dashboard log; the queue never retries a task list. |
| **Notify channels** | Up to 20 channels from Settings > Workflow > Notifications (a Wazuh Notifications channel or a direct webhook). Every record the rule fires on is sent as a `rule.action` notification with the allowlisted record projection, the rule `{id, name}` and `actions {status, assignee, caseId}` naming what the rule actually applied. Saving a rule that names an id no longer in the channel list is refused with *Unknown notification channel id(s): ... Bind the channel in Settings > Notifications first.*; a disabled channel is accepted and skipped at execution. Delivery goes through the notification outbox with the deterministic id `notify:<rule id>:<record id>:<channel id>`, so a retry or a second replica never sends twice. A rule with only this action is valid. See [[Notifications]]. |

**Preconditions and processing** sits under the actions:

| Field | Meaning |
|-------|---------|
| **Allowed statuses** | Checkboxes Open / In progress / Closed. The **Set status** action is applied only to records currently in one of these statuses. The help text says *Leave all unchecked to allow every status*, but at runtime an empty list is treated as **Open** only; since first-ingestion records are always Open this rarely matters, but tick the statuses explicitly if you rely on it. |
| **Assignment precondition** | **Only unassigned alerts** (default) or **Any assignment**: with the default, **Assign to** is skipped on records that already have an assignee. |
| **After this rule** | **Continue processing** (default) or **Stop processing**: stop halts lower-priority rules for that record. |

Preconditions gate **Set status** and **Assign to** only; **Create or update a deduplicated case** and **Notify channels** follow the match and trigger regardless.

Rules are evaluated per record in ascending **Priority**, then **Sort order**, then id. The first rule to propose a status or assignment wins; later differing proposals are recorded as conflicts (visible in preview). Writes are optimistic: if an analyst changed the status or assignment after the plan was built, the analyst's edit wins and the rule's write is a no-op. Every applied action leaves a History row by user `correlation-rule` with action `rule:<rule id>`.

### 5. Safety

| Field | Range | Meaning |
|-------|-------|---------|
| **Maximum actions per run** | 1-10000 (blank = *No cap*) | Status and assignment writes per rule per worker batch. |
| **Maximum cases per run** | 1-10000 (blank = *No cap*) | Case creations per rule per batch; additionally capped at 20 per batch by the plugin. |
| **Rate limit executions** -> **Maximum executions** / **Window (minutes)** | 1-100000 (default 100) / 1-10080 (default 60) | Triggers beyond the count inside the window are refused (**Rate cap reached** in preview, *Skipped by safety caps* at runtime). |

Exceeding a per-run cap marks the batch for continuation rather than dropping work. At most 200 rules can be enabled at once (*At most 200 automation rules may be enabled.*).

## Preview and activation

New rules are always saved as disabled drafts (the API refuses `enabled: true` on create with *New rules must be created disabled, then previewed before activation.*). Activation is an explicit workflow:

1. Fill in the rule and click **Save draft**. The toast reads **Draft rule saved**.
2. Reopen the rule, go to **6. Preview** and click **Preview last 24 hours** (disabled until the draft is saved: *Save the disabled draft first*).
3. Read the result: **Preview passed: N matching alert(s)** with the saved revision, the interval and, for bursts, how many resolved groups/keys cross the threshold and how many cases would be created or extended; the stats **Matching alerts**, **Missing entities (x%)**, **Notifications**, **Precondition/planner skips**, **Skipped by safety caps** and **Conflicts**; the callouts **Bounded simulation**, **Rate cap reached** and **Representative conflicts**; and the **Representative alerts** badges.
4. Switch on **Enable after save** and click **Save and enable**. The toast reads **Rule saved and enabled**.

Flipping the **State** switch of a disabled rule in the table does not enable it: it opens the editor on the Preview tab with the toast **Preview required before activation**. Switching an enabled rule off saves it disabled at once (**Rule disabled**).

Preview is historical and read-only. It reads up to 5,000 records from the live store over the last 24 hours (plus the largest enabled window), simulates with every enabled rule plus the candidate using the same normalized planner, sliding-window evaluation, preconditions, deduplication, routing, conflict policy and safety caps as live execution, consults live trigger/rate-limit state and open cases, and writes nothing except an approval record for that exact revision. The approval is bound to the saved definition: editing a previewed definition shows **Preview is stale** (*The rule changed after this preview. Run it again before activation.*) and the server answers 409 *Preview the current saved rule definition successfully before enabling it.* if you try to enable anyway. Preview times out after 10 seconds (*Preview timed out.*).

An already-enabled rule can be edited without a new preview: the edit saves as a new revision and the rule stays enabled (**Rule updated** / *Revision N is live; the rule stays enabled.*). The one exception is the entity expression: changing entity groups on an enabled rule is refused with *Disable and save the rule before changing entity groups, then save, preview, and enable the new definition.*

## Revisions and rollback

Every save increments the rule's revision and stores an immutable snapshot plus an audit event (`rule_created`, `rule_updated`, `rule_enabled`, `rule_disabled`, `rule_deleted`, `rule_rolled_back`, `rule_previewed`, `rule_preview_failed`). The rules table shows **Revision N · priority P / order O** under each name.

To roll back:

1. Open the rule and go to **History** (**Revision history**: columns **Revision**, **Change**, **Changed by**, **Changed**, **Action**).
2. Click **Rollback** on the target row (disabled on the current revision) and confirm **Roll back to revision N?** with **Roll back**.
3. The snapshot is re-validated and becomes a **new, disabled** revision (toast **Rolled back to revision N**). History is never erased. Preview and enable the restored definition as for any draft.

Concurrent edits are detected: if the rule changed on the server since you opened it, the save is refused (*Rule revision is stale.* / *Rule concurrency token is stale.*) and the editor reloads the latest copy with the toast **Rule changed on the server**.

**Delete** (trash icon, confirm **Delete "<name>"?**: *Existing cases are kept. New alerts will no longer be acted on by this rule.*) is a tombstone: the rule is marked deleted and disabled as a new revision. A deleted rule can only be restored through rollback (`GET /api/wazuh_alert_manager/rules?includeDeleted=true` lists tombstones).

## Forward-only semantics

Creating, editing, or enabling a rule does not scan or mutate records already ingested by the plugin. Two things evaluate a record again, both explicit: **Run on existing records** (below), which someone with `rules.manage` starts for one rule, and the enrichment verdict condition, which re-evaluates a record once when its verdict is stored.

Only records new to the operational store are admitted to the automation queue; records revisited by the sync overlap window are never re-admitted. A genuinely new late-arriving record is evaluated even when its event timestamp is old. At admission the enabled ruleset is snapshotted, and only records that match at least one enabled rule's Match (and its entity expression, when present) become queue candidates. Queued work that completes after a pause, outage, or restart is delayed completion of that original ingestion-time event using the captured snapshot, not retroactive evaluation.

## Run on existing records

The play icon in the **Manage** column of an enabled rule opens **Run "<name>" on existing records**. It evaluates that one rule revision over records already in the queue and acts on the ones that match, through the same executor as live records: the same actions, history and audit entries, case routing, notifications, `maxActionsPerRun` / `maxCasesPerRun` and rate limit.

1. Choose **Records from**: last hour, 6 hours, 24 hours or 7 days (event time). The dialog shows what the rule's last preview matched as an estimate.
2. Click **Run on existing records**. The run is queued and the dialog shows progress: matched and queued, processed, acted on, skipped, failed.
3. When it reads **Last run finished**, the counts are final. Closing the dialog does not stop the run; reopen it to see the last run.

Preconditions (the action is disabled, or the dialog says why): the **Manage automation rules** capability (`rules.manage`); the rule is **enabled**; and the rule's current definition has a successful preview. The preview that enabling consumed counts while the definition is unchanged; a rule edited while enabled must be previewed again (*Preview the current rule definition first.*). One run per rule at a time.

What a run does and does not do:

- **Never twice.** A record the rule has already evaluated, live or in an earlier run, is not acted on again. Repeating a run, or running while live records arrive, is safe.
- **Only this rule.** Other rules' priority, **Stop** and conflict policy are not replayed; they applied when the record was first ingested.
- **Event time for bursts.** Burst windows, cooldown and re-arm are evaluated in event time against the same trigger state live processing uses, oldest record first. A window that already fired live does not fire again.
- **Current state for preconditions.** Allowed statuses and assignment are checked against the record as it is now, so an analyst's later edit wins.
- **Rate limit is shared and wall-clock.** A record the limit refuses during the run is skipped, as live.
- **Bounded.** At most 2,000 matching records per run (5,000 through the API), oldest first. A window with more reports **truncated**; run a shorter window for the rest. Records enter the queue 200 at a time and only while the queue has room, so live automation is not held up; a paused queue pauses the run.
- **Tied to the revision.** If the rule is edited, disabled or deleted during a run, records already queued finish under the requested revision and the rest are not evaluated; the run ends as stopped early.

API: `POST /api/wazuh_alert_manager/rules/{id}/backfill` with `{ "hours": 1-168, "maxRecords": 1-5000 }` (needs `rules.manage`), and `GET .../rules/{id}/backfill` for the last run. The request and the result are audited on the rule (`rule_backfill_requested`, `rule_backfill_finished`).

## Worked examples

Each example is shown for both lines. The structure is identical; only the Match values change.

### Immediate case per source IP on SSH brute force

**On Wazuh 5.0**

```text
Match
  Rule groups: attack.t1110 (Any of)
  Minimum severity: High and above   (High and Critical findings)

Trigger: Every matching alert
  Source IP is present

Actions
  Set status: In progress
  Create or update a deduplicated case: High
  Apply task list: Brute-force triage
  Case routing: Separate by entity group
```

**On Wazuh 4.x**

```text
Match
  Rule group: authentication_failed (Any of)
  Minimum level: 7

Trigger: Every matching alert
  Source IP is present

Actions
  Set status: In progress
  Create or update a deduplicated case: High
  Apply task list: Brute-force triage
  Case routing: Separate by entity group
```

The first newly ingested matching record from `203.0.113.88` creates one case and applies the task list once. Later matching records from the same address extend that case while it is Open or In progress; records from `203.0.113.89` open a separate case. If the earlier case is Closed or archived, the next record creates a new active case; automation never silently reopens finished work.

### Correlated burst on specific rules

**On Wazuh 5.0**

```text
Match
  Rule IDs: 8784f095-729a-5912-9315-119722b444ed (Any of)

Trigger: Correlated burst
  Source IP is present
  Threshold: 5
  Window: 10 minutes
  Cooldown: 10 minutes
  Rearm after quiet: 10 minutes
  Case routing: Separate by entity group

Actions
  Create or update a deduplicated case: Critical
  Notify channels: slack-soc
```

**On Wazuh 4.x**

```text
Match
  Rule IDs: 5710, 5716 (Any of)

Trigger: Correlated burst
  Source IP is present
  Threshold: 5
  Window: 10 minutes
  Cooldown: 10 minutes
  Rearm after quiet: 10 minutes
  Case routing: Separate by entity group

Actions
  Create or update a deduplicated case: Critical
  Notify channels: slack-soc
```

Five records from `.88` inside ten minutes create or update the `.88` case and send one `rule.action` notification per record to `slack-soc`; five from `.89` create a separate `.89` case. Counters, cooldown, rearm, and provenance are independent per address, so unrelated attackers are not merged merely because they matched one rule. Copy the 5.0 UUID from the queue's **Rule ID** filter or the finding's **Fields** section.

### File-integrity change on a critical asset

**On Wazuh 5.0**

```text
Match
  Rule groups: wazuh-fim (Any of)
  Minimum asset criticality: High or higher

Trigger: Every matching alert
  File hash is present

Actions
  Assign to: fim-analyst
  Notify channels: webhook-soar
```

**On Wazuh 4.x**

```text
Match
  Rule groups: syscheck (Any of)
  Minimum asset criticality: High or higher

Trigger: Every matching alert
  File hash is present

Actions
  Assign to: fim-analyst
  Notify channels: webhook-soar
```

Only records whose agent was stamped High or Critical under Settings > Assets qualify. The observed hash is the identity, so a notify-only or assign-only rule still fires once per record; add the case action if one case per hash is wanted.

### Boolean identity with overlapping consolidation

```text
(Source IP equals 10.20.30.40 AND Destination port equals 22)
OR
(Source user equals administrator AND Process equals sshd)
```

With **Separate by entity group**, each branch has its own case identity. With **Consolidate overlapping bursts**, branches consolidate only when their firing record sets overlap inside the same window. **One active case per rule** ignores that separation and should be reserved for intentionally broad campaigns. On Wazuh 4.x the second branch needs a decoder that fills `data.srcuser`; on 5.0 it reads `source.user.name`.

### Choosing values safely

- Put host/agent scope on Match. The Agent entity is API-only and is not needed for host scoping.
- Use **Is present** when existence matters regardless of value; it still separates identities by each observed value under **Separate by entity group**.
- Prefer **Separate by entity group** unless analysts explicitly want campaign-wide consolidation.
- Start with conservative action/case caps and inspect preview conflicts and missing-entity counts before activation.
- Leave **Minimum severity** on **Any** on 5.0 when the rule must see `informational` findings.
- Preview answers "what would this definition have done?" It never makes the rule retroactive.

## Automation runtime, queue and dead letters

The **Automation runtime** panel at the top of the page shows the badge **Queue running**, **Queue paused** or **Health unavailable**, a **Refresh runtime** button, and the stats:

| Stat | Meaning |
|------|---------|
| **Queue lag** | Events in the pending, claimed, retry and deferred states. |
| **Scheduled retries** | Events waiting for a backoff retry (5 s doubling to 5 min, up to 8 attempts). |
| **Dead letters** | Documents in the dead-letter queue (red when non-zero). |
| **Oldest queued** | Age in seconds of the oldest queued event. |

Under the stats, **Rules fired:** lists each rule that applied an action as `<name> (N matched, <relative time>)`, or *none yet*, and **Queue states:** lists the per-state counts, whether **Admission is open** or **closed**, and the deferred count. The same **Last fired** / *N matched* figures appear in the **Last fired** column of the **Rules** table (**Never** when the rule has not applied an action).

The panel distinguishes two independent states:

- disabling a rule (the **State** switch) prevents that rule from receiving newly admitted work;
- pausing the queue stops processing while preserving enabled rule definitions and durable queued events.

### Queue settings

1. Toggle **Process automation queue** to pause or resume (toasts **Automation queue paused** / **Automation queue resumed**). Pausing is not a historical replay.
2. Set **Active backlog cap** (1-1000000, default 10,000) and **Deferred cap** (1-5000000, default 50,000), then click **Save queue settings**.

An event is admitted as pending unless the queue is paused or the active backlog is at the cap, in which case it is deferred; once the deferred count reaches its cap, new events go straight to the dead-letter queue with stage `admission` and the error *automation deferred backlog limit reached*. Worker concurrency (8 lanes per replica), poll interval, batch size and retry policy are fixed; there is no `wazuh_alert_manager.automation.*` yml key.

### Dead-letter queue

The **Dead-letter queue** table lists **Event**, **Stage**, **Attempts**, **Error** and **Actions**, 25 per page with **Previous** / **Next**. Stages include `enqueue`, `enqueue-item` and `admission` (ingestion side) and `rule_loading` / `execution_state` (worker side).

- **Retry** (*Return this ingestion-time event to the durable queue with its captured ruleset snapshot.*) re-creates the event in the retry state with zero attempts, using the ruleset snapshot and rule revisions captured at admission, then removes the dead letter. Toast: **Automation event queued for retry**.
- **Resolve** (*Remove this dead letter without executing it. This is not a replay.*) deletes the dead letter. Toast: **Dead letter resolved**.

Both are idempotent and need the **Operate the automation queue** capability (`automation.operate`), as does saving the queue settings. For scripting, the routes are `POST /api/wazuh_alert_manager/system/automation/dlq/retry` (`{eventId}`), `POST .../system/automation/dlq/resolve` (`{id}`), `GET .../system/automation/dlq`, `GET .../system/automation/queue` and `GET`/`PUT .../system/automation/queue/settings`.

See [[Troubleshooting]] for queue and rule diagnostics and [[Security Model]] for authorization and blast-radius controls.

## Known limitations

- **Co-occurrence rules keyed on `srcuser` cannot match 4.x `su` events: the 4.x decoder does not populate the field. The same rule works on 5.0.**
- **"Last fired" reads "Never" for a rule that matched but acted on nothing.** The executor writes the per-rule execution companion (`matchCount`, `lastFired`, `counters`) only for rules that applied an action in the batch. Confirm such a rule fired from the record's History section (a `correlation-rule rule:<id>` entry), from the case it opened, or from the Notifications outbox for a notify action.
- **An enabled rule's entity-group edit still needs the rule disabled** (the server answers 409). Every other edit saves as a new revision with the rule left enabled; the preview gate applies to the disabled -> enabled transition only.
- **Duplicate rule names are accepted.** Two drafts can carry the same name; the list distinguishes them by revision and owner.
- **Any Minimum severity floor excludes `informational` findings on Wazuh 5.0**, because the label has no numeric band; choose **Any** to include them.
- **The Allowed statuses help text overstates the default.** With nothing ticked, **Set status** applies to Open records only.
- On Wazuh 4.14.11 and 4.14.12 (OpenSearch Dashboards 2.19.7) the dashboard's own `@osd/config-schema` does not enforce bounded-string request checks, so a hand-crafted API request can pass an empty string or a non-string where a `string({ minLength, maxLength })` is declared. The UI never sends such a request; unknown keys, enums, number bounds and array sizes are still rejected, and authorization is unaffected. Worst case is an empty-titled record or a 500 on that one request. Platform bug, not fixed by the plugin; the matching unit assertions are skipped on that target only.

## Operational checklist

1. Confirm Background sync is current (Settings > Data > Background sync) and the native source reads **ready** on Settings > Data > Storage & lifecycle.
2. Save the rule as a disabled draft.
3. Preview the exact saved revision and examine truncation, conflicts, and caps.
4. Activate it during a monitored change window.
5. Watch **Queue lag**, **Scheduled retries**, **Dead letters**, cases created, and the **Rules fired** line.
6. Pause processing, not rule definitions, if queued work must be preserved while investigating an operational problem.
7. Disable the rule to stop admission of new work for that rule.
