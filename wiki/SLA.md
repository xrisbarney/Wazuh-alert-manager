# SLA

Wazuh Alert Manager 3.0 tracks how long an alert (Wazuh 4.x) or finding (Wazuh 5.0) and a case stay open against targets you set per severity band. The targets live in **Settings > Workflow > SLA**, every record gets a due date when it enters the queue, the queues and flyouts count down to it, a background scanner stamps breaches and applies escalation rules, and the Reporting app measures compliance against the same targets. Everything on this page works the same on Wazuh 5.0 (OpenSearch Dashboards 3.6.0) and Wazuh 4.x (OpenSearch Dashboards 2.19.x); the only difference is how a record's severity is turned into a band, covered first.

| Piece | Where | Who |
|-------|-------|-----|
| Targets per band and escalation rules | **Settings > SLA** | the **SLA policy** capability (`settings.sla`) edits; everyone else reads |
| Due date on every alert/finding and case | **Due** column, **Breached** / **Due within 1h** chips, flyout countdowns | every signed-in user |
| Breach stamps and escalations | background scanner (one dashboard replica at a time) | automatic, actor `system:sla` |
| SLA compliance, breakdown by severity, enforcement figures | **Reporting** app | every signed-in user, see [[Reporting#sla-targets]] |
| One-time due-date backfill after an upgrade | `POST /api/wazuh_alert_manager/sla/backfill` | the **SLA policy** capability (`settings.sla`) |

## Before you start

| Need | Why | Where |
|------|-----|-------|
| The **SLA policy** capability (`settings.sla`) | Edits the targets and the escalation rules and starts the due-date backfill; everyone else reads. The `all_access` and `wazuh_alert_manager_admin` roles hold it. A custom role also needs the cluster permissions `cluster:monitor/task/get` and `cluster:admin/tasks/cancel` for the backfill. | [[Building a custom role|Custom-Roles]] |
| Notification channels (optional) | An escalation rule can notify by **Channel ids**; the ids come from **Settings > Workflow > Notifications**. | [[Notifications]] |
| `wazuh_alert_manager.sla.escalation.*` in `opensearch_dashboards.yml` (optional) | Turns the scanner off, changes its tick, or the grace period before a breach notification. Defaults need no change. | [[Architecture#configuration-keys-opensearch_dashboardsyml]] |
| Automation rules (optional) | A rule can assign, move or case a record as soon as it is ingested, which is what the assign target measures. | [[Automation Rules|Automation-Rules]] |

## Severity bands

The policy has exactly four bands: **Critical**, **High**, **Medium** and **Low**. A record is placed in a band by the one band model every numeric threshold in the plugin uses (`common/severity.ts`).

**On Wazuh 5.0** a finding carries a severity label (`informational`, `low`, `medium`, `high`, `critical`; the aliases `info`/`informative`, `minor`, `moderate`, `major` and `severe` are accepted) in `severity_label`, and `rule.level` is null. The label maps straight onto the band of the same name; **informational counts as Low** for every SLA purpose (due dates, scanner, close verdict). The header of **Settings > SLA** reads *Wazuh 5.0 severity labels map onto the bands directly (informational counts as Low)* and the **Severity** column shows only the band badge.

**On Wazuh 4.x** an alert carries a numeric `rule.level` 0-16: **Low** 0-3, **Medium** 4-6, **High** 7-11, **Critical** 12+. The header reads *Bands follow rule.level: Low 0-3, Medium 4-6, High 7-11, Critical 12+* and the **Severity** column adds *level 12+*, *level 7-11*, *level 4-6*, *level 0-3* beside each badge.

A record with neither a numeric level nor a recognised label has no band and therefore no due date, and the scanner never touches it. Case severities (**Low** / **Medium** / **High** / **Critical**) map 1:1 onto the bands on both lines.

### Built-in targets

These are in effect until an administrator saves a policy (the page shows the **Default policy** callout while they are).

| Band | 4.x level | 5.0 label | Assign within | Resolve within |
|------|-----------|-----------|---------------|----------------|
| Critical | 12+ | `critical` | 15 min | 1h |
| High | 7-11 | `high` | 1h | 4h |
| Medium | 4-6 | `medium` | 6h | 1d |
| Low | 0-3 | `low`, `informational` | 18h | 3d |

The assign target defaults to 25 % of the resolve target, floored at 15 minutes.

## Settings > SLA

Open **Settings**, then **Workflow > SLA**. The page title is **SLA targets**.

![Settings > Workflow > SLA: assign and resolve targets per severity band, and the Escalations panel](images/settings-sla.png)

Editing it needs the **SLA policy** capability (`settings.sla`). The `all_access` and `wazuh_alert_manager_admin` roles hold it, and an administrator can grant it to any other OpenSearch Security role under **Settings > Administration > Access** (see [[Building a custom role|Custom-Roles]]). Everyone else sees the callout **SLA targets are administered by Wazuh administrators** and a read-only line such as *Current targets (default policy): Critical 1h · High 4h · Medium 1d · Low 3d*. SSO or LDAP group names do not count by themselves; what counts is the OpenSearch Security role they are mapped to.

### Set the targets

1. In the **Targets per severity band** panel, type whole minutes into **Assign within** and **Resolve within** for each band (1 to 525600, one year). The helper under each field shows the value as *45 min*, *4h* or *3d*; an invalid value shows *1-525600 whole minutes* and blocks **Save**.
2. An **Unsaved changes** callout appears. **Discard** reverts; **Reset to defaults** loads the built-in table (disabled when the draft already equals it).
3. Click **Save**. The toast reads **SLA policy saved** - *New closes and reports use the new targets within a minute on every dashboard replica; the escalation scanner picks the rules up on its next tick.* The footer shows *Last saved by <user> on <date>* (or *Never saved*).

What a saved change does:

- Alerts and findings closed from now on get their SLA verdict from the new targets; records closed earlier keep the verdict recorded at close time.
- Every dashboard replica caches the policy for up to 60 seconds; the saving replica refreshes at once.
- When the targets differ from the stored ones, the server schedules the [due-date backfill](#the-due-date-backfill) in the background so open and in-progress alerts get new due dates. An escalation-only edit or a no-op save schedules nothing.
- The save is audited as `sla_policy_updated` on the system target with a before/after summary such as `critical=60/15,high=240/60,medium=1440/360,low=4320/1080;escalations=2`.

If the stored policy document no longer validates (hand-edited or written by a newer build), the page shows **Stored policy is unreadable**, the built-in targets are in effect, and a **Save** replaces the document.

### Escalation rules

The **Escalations** panel under the targets holds up to 20 rules; they are saved together with the targets by the same **Save** button. See [The escalation scanner](#the-escalation-scanner) for what they do; the editing steps are there too.

## Due dates

### Alerts and findings

When the background sync first projects a record into the queue it stamps two timestamps from the policy in force at that moment:

- `reporting.sla_due_at` = the record's `@timestamp` plus the band's **Resolve within** target
- `reporting.assign_due_at` = `@timestamp` plus the band's **Assign within** target

Both adapters (`wazuh4_alert_adapter`, `wazuh5_finding_adapter`) go through the same band model, so a 5.0 finding labelled `high` gets exactly the targets a 4.x level 7-11 alert gets. The sync never rewrites a due date on a replay (the fields are seeded only when absent); a later policy change reaches existing records only through the backfill.

### Cases

A case created from the queue gets `sla_due_at` = `created_at` plus the **Resolve within** target of the case severity. Changing the severity in the case flyout recomputes it from `created_at`; the same severity leaves it alone. Cases have no assign target.

Cases created by an automation rule carry **no** `sla_due_at`: their **Due** column reads *—* and the **Breached** / **Due within 1h** chips do not match them. The scanner and the Reporting app still treat such a case as due at `created_at` plus its band's resolve target, so it is stamped and counted as breached once that instant passes.

### Where the due date shows

- **Queue** (**Findings** on 5.0, **Alerts** on 4.x) and **Cases** queue: the **Due** column, sortable (undated rows last). A compact cell shows a **Breached** badge with *-45m overdue*, a **Due soon** badge with *2h 14m left* (inside 60 minutes), or a plain *5h 10m left* / *due in 3d 4h*; the tooltip carries the absolute time. Closed records and records without a due date show *—*. The countdown refreshes once a minute without refetching.
- **Alert/finding flyout**: a **Resolve** countdown in the header while the record is open, and in **Overview > Triage** the **Due** row with the **Resolve** countdown plus an **Assign** countdown that appears only while the record is unassigned and has `reporting.assign_due_at`.
- **Case flyout**: a **Due** countdown in the header and the **SLA due** row under **Overview > Progress**, both hidden once the case is closed.
- **Export CSV**: column `reporting.sla_due_at` on the queue export, `sla_due_at` on the case export.
- **Notifications**: every alert or case payload carries `sla_due_at`, and the plain-text body has an *SLA due* line (see [[Notifications]]).

## Breached and Due within 1h

Both queues have an **SLA** filter row with two exclusive chips; a second click clears the chip.

- **Breached**: open or in-progress records whose resolve due date is in the past.
- **Due within 1h**: open or in-progress records due in the next 60 minutes and not yet breached.

Closed records never match either chip, and a record without a due date matches neither. The tooltip wording on the queue says *alerts* on both lines; the **Cases** queue says *cases*. For scripts, `GET /api/wazuh_alert_manager/alerts` and `GET .../cases` accept `slaState=breached|due_soon|on_track` and sort on `sortField=sla_due_at`.

## The escalation scanner

One dashboard replica at a time (the holder of the `sla_escalation` lease in the meta index) runs a tick every `wazuh_alert_manager.sla.escalation.tickSeconds` (default 60). Each tick loads the policy and runs two passes.

### Breach pass

Every open or in-progress alert/finding whose `reporting.sla_due_at` has passed, and every non-closed case whose `sla_due_at` has passed (or, for a case without `sla_due_at`, whose `created_at` plus its band's resolve target has passed), gets:

1. one `sla_breached` activity event, then
2. the marker `sla.breached_at` and a history row that the flyout **History** section shows as **SLA breached (resolve target passed)** by `system:sla` (the case **Timeline** labels it **SLA breached**).

The marker is written once and never cleared: a record that is reopened or reassigned after a breach gets no second event. At most 5,000 alerts and 5,000 cases are stamped per tick; the remainder follows on the next tick and the status line says *(capped, continuing next tick)*.

A newly stamped record also sends an `sla.breached` notification to the channels bound to that event in **Settings > Notifications**, **unless** its due date passed more than `breachNotifyGraceMinutes` (default 1440, 24 hours) before the tick. Such backlog records are stamped (badge, history, activity) but not notified, so switching the scanner on over an old queue does not flood a channel; the server log counts them. Set the key to `0` to notify on every stamp.

### Escalation pass

For every enabled rule, in the order they appear on the page, the scanner looks for records that have used the rule's percentage of their band's **Resolve within** target and match its condition, and applies the rule's actions once per record under the actor `system:sla`.

The threshold is measured from the record's start (`@timestamp` for alerts, `created_at` for cases) against the **current** policy, not the stored due date, so a changed target takes effect on the next tick even before the backfill has run. Candidates are alerts in **Open** or **In progress** (target **Alerts**) or cases that are not closed (target **Cases**) whose `sla.escalated[]` marker does not yet hold the rule id.

Conditions:

| Condition | Matches |
|-----------|---------|
| **Unassigned** | no assignee |
| **Untouched (open, never assigned, no analyst activity)** | unassigned, still **Open**, never assigned before (alerts: no `reporting.first_assigned_at`) and no history row other than the case-created row or rows written by `system:sla` itself; a breach stamp or an earlier escalation does not count as a touch |
| **Any** | no extra condition |

Actions, applied in this order (at least one is required):

1. **Assign to** - sets the assignee (skipped when the record already has that assignee) and moves an **Open** record to **In progress**; on alerts this records the first assignment the SLA metrics use.
2. **Raise severity** (**One band up**; cases only) - low > medium > high > critical, capped at critical, with the case due date recomputed from `created_at`.
3. **Comment** - a comment on the record; `{{id}}`, `{{severity}}`, `{{due_at}}` and `{{escalation}}` are substituted, anything else is left as typed.
4. **Channel ids** - the `sla.escalated` notification of this rule is delivered to these channel ids from **Settings > Notifications** instead of the channels bound to the event (the field's help text predates delivery and still says *nothing is sent yet*; the ids are delivered once notifications are enabled and the channels exist and are enabled). Unknown or disabled ids are logged and skipped. The ids are also recorded on the `sla_escalated` activity event.

Then one `sla_escalated` activity event is written, the rule id is pushed onto `sla.escalated[]`, and the history gets an **applied an SLA escalation** row (case **Timeline**: **SLA escalated**). The flyouts show the rules that fired as amber badges after **Escalated:** (alert flyout **Overview > Triage**, case flyout header). For a case, the actions also fire `case.assigned` / `case.severity_raised` notifications when they changed those fields.

Each rule fires at most once per record, there is no de-escalation and no repeat, and every write re-checks the record at write time (closed meanwhile, already marked, assignee or severity already equal, condition no longer true) and becomes a no-op rather than a duplicate. At most 500 records are escalated per tick across all rules; the rest wait for the next tick.

### Add an escalation rule

1. Under **Escalations**, click **Add escalation** (disabled while another rule is being edited or at 20 rules). The **New escalation** panel opens.
2. **Name** (up to 120 characters). The **Id** is suggested from the name (*First response* becomes `first-response`); it must be lower-case letters, digits, `-` or `_`, is stored on every escalated record, and is locked once the rule exists.
3. **Target**: **Alerts** or **Cases**.
4. **Threshold (% of resolve target elapsed)**: 1 to 100, default 50.
5. **Condition**: **Unassigned**, **Untouched (open, never assigned, no analyst activity)** or **Any**.
6. Fill at least one action: **Assign to** (a user name), **Raise severity** (only enabled when **Target** is **Cases**), **Comment**, **Channel ids** (one per line or comma-separated, at most 20).
7. Leave **Enabled** on, click **Add** (or **Apply** when editing), then click **Save** on the targets panel: rules are saved with the policy. A validation problem shows as a red callout, for example *At least one action (assign to, raise severity, comment, notify) is required.*

![The escalation editor with an example rule: 50 % of the resolve target elapsed, assign to admin and leave a comment](images/settings-sla-escalation.png)

The table lists **Name** (with the id), **Target**, **Threshold** (*50% of resolve target*), **Condition**, **Actions** (*assign to bob · raise severity · comment · notify 2*) and an **Enabled** switch, with pencil and trash icons to edit or delete. Deleting a rule does not clear the markers it already wrote.

Example: *First response*, **Alerts**, 50 %, **Unassigned**, **Assign to** `tier-1`, comment *{{escalation}}: {{id}} is at half of its {{severity}} target, due {{due_at}}*. An unassigned High alert is assigned to `tier-1` and moved to **In progress** two hours after it fired (50 % of 4h).

### Scanner status

A line under the **Escalations** intro reports the scanner, loaded once when the page opens:

- *Scanner disabled on this dashboard (wazuh_alert_manager.sla.escalation.enabled).* - the key is `false` on this replica.
- *Scanner not running on this dashboard (plugin not initialised).* - the plugin's start sequence has not reached the scanner on this replica.
- *Scanner enabled (every 60s); no tick recorded yet.*
- *Last tick <time>: N alert(s) and N case(s) newly breached, N escalated (capped, continuing next tick); N recent error(s).*

Errors on the line are sanitised (error type and HTTP status only); the full text is in the wazuh-dashboard server log. The same data is at `GET /api/wazuh_alert_manager/sla/escalation/status` for any signed-in user (the lease `holder`, hostname and pid, only with the `settings.sla` capability).

## The SLA verdict at close

When an alert or finding is closed (from the flyout, a bulk update, an automation rule or a case close) the plugin stamps `reporting.sla_tier` (Critical / High / Medium / Low) and `reporting.sla_met` (true when the minutes from `@timestamp` to the close are within the band's **Resolve within** target under the policy in force at that moment). Reopening clears both; closing again stamps them anew. Closed records keep their verdict when the policy changes.

**On Wazuh 5.0** a label-only finding is classified by the lowest level of its band (low 0, medium 4, high 7, critical 12), so it never claims a stricter tier than the equivalent 4.x alert. **On Wazuh 4.x** the numeric `rule.level` is used directly.

## The due-date backfill

Alerts and findings projected before the due-date fields existed (any record synced by a 2.x build) have no `reporting.sla_due_at` / `reporting.assign_due_at` and therefore no **Due** countdown and no breach detection until the backfill writes them. Run it **once after upgrading to 3.0**, and it runs by itself whenever an administrator saves a policy whose targets changed.

What it does: one throttled `update_by_query` (500 documents per second) over the live alert read alias that computes both fields from `@timestamp` and the current targets, for **open and in-progress records only**. Closed records keep the due date they had, like they keep their verdict; cases are never backfilled (a case written before 3.0 without `sla_due_at` is still handled by the scanner and the reports, see [Cases](#cases)). The band is derived in the script from `rule.level` (4.x) or `severity_label` (5.0). Records that an analyst or the sync changed while a pass ran are re-run in up to three passes; one run is capped at six hours.

There is no button for it in the UI. From a shell on a host that can reach the dashboard:

```bash
# start it (needs the settings.sla capability); 202 with status "running", or 200 "skipped" when another run holds the lease
curl -sk -u admin:'<password>' -H 'osd-xsrf: true' -X POST \
  https://<dashboard>/api/wazuh_alert_manager/sla/backfill

# progress (any signed-in user); {"status":null} before the first run
curl -sk -u admin:'<password>' https://<dashboard>/api/wazuh_alert_manager/sla/backfill
```

The status document (`sla_due_backfill` in the meta index) answers `status` as `running`, `completed`, `partial` (every pass ended with documents changed concurrently - run it again), `failed` or `skipped`, with `started_at`, `finished_at`, `heartbeat_at`, `updated`, `failures`, `version_conflicts`, `policy_version` and a sanitised `error`. A `running` run whose heartbeat stopped for 30 minutes is answered as `failed` (*stale run*). Two replicas cannot run it at once: a `sla-due-backfill` lease in the meta index makes the loser answer `skipped`.

The backfill runs as the user who started it or who saved the policy, and it polls and cancels its own `update_by_query` task. That user therefore needs the cluster permissions `cluster:monitor/task/get` and `cluster:admin/tasks/cancel` in addition to `settings.sla`. `all_access` has them, and from 3.0.1 the installer puts them on `wazuh_alert_manager_admin` (re-run `install.sh --grant-roles` on an existing install). Without them the run ends `failed` with a 403.

## Configuration keys

All under the snake_case path in `opensearch_dashboards.yml`; a change needs a dashboard restart. These are the only SLA keys - the targets and rules are not yml.

```yaml
wazuh_alert_manager.sla.escalation.enabled: true           # start the scanner on this replica
wazuh_alert_manager.sla.escalation.tickSeconds: 60         # 15-3600; lease TTL = max(3 x tick, 120 s)
wazuh_alert_manager.sla.escalation.breachNotifyGraceMinutes: 1440   # 0-43200; 0 = notify on every breach stamp
```

With several dashboard replicas leave `enabled` on everywhere; the lease picks one holder and the others take over when it stops.

## How SLA feeds Reporting

The **Reporting** app (and the scheduled Markdown summaries) read the stored verdicts and the scanner's events; nothing is recomputed from the targets at report time except the *Targets:* line. In short:

- **SLA compliance** and **SLA breakdown by severity** use `reporting.sla_tier` / `reporting.sla_met` of the alerts closed in the cohort. The *Targets:* line under the breakdown cites the current policy with *(default policy)*, *(policy saved by <user>)* or *(custom policy)*; **on Wazuh 4.x** it adds the level ranges (*Critical (level 12+) 1h · ...*), **on Wazuh 5.0** it reads *Critical 1h · High 4h · Medium 1d · Low 3d*.
- **SLA enforcement**: **Currently breached (alerts / cases)** is a live count at load time, **Breaches in period** and **Escalations in period** count the scanner's `sla_breached` / `sla_escalated` activity events in the selected window, with a table of the rules applied. When no rule exists the table is replaced by *No escalation rules are configured. Add them under Settings > SLA ...*.

The full definitions, bounds and payload fields are in [[Reporting#sla-targets]] and [[Reporting#sla-enforcement]].

## API summary

| Route | Who | Purpose |
|-------|-----|---------|
| `GET /api/wazuh_alert_manager/sla/policy` | any signed-in user | `{ policy: { targets, escalations }, updated_at, updated_by, defaults, storedInvalid? }` |
| `PUT /api/wazuh_alert_manager/sla/policy` | `settings.sla` | full replace of targets and escalations; audited; schedules the backfill when targets changed |
| `GET /api/wazuh_alert_manager/sla/backfill` | any signed-in user | last or current backfill run (`{ status: null }` before the first) |
| `POST /api/wazuh_alert_manager/sla/backfill` | `settings.sla` | start the backfill now (202 running, 200 skipped) |
| `GET /api/wazuh_alert_manager/sla/escalation/status` | any signed-in user | last scanner tick plus this replica's `enabled` and `tickSeconds` (the lease `holder` only with `settings.sla`) |

Policy body for `PUT`: `targets.{critical|high|medium|low}.{resolveMinutes,assignMinutes}` (1-525600) and `escalations[]` with `id`, `name`, `target` (`alert` | `case`), `thresholdPercent` (1-100), `condition` (`unassigned` | `untouched` | `any`), `actions.{assignTo,raiseSeverity,comment,notify[]}` and `enabled`.

## Known issue (Wazuh 4.14.11 and 4.14.12 only)

The `PUT /sla/policy` body declares bounded strings (escalation id, name, assign-to, comment, channel ids). On Wazuh 4.14.11 and 4.14.12 (OpenSearch Dashboards 2.19.7) the dashboard's own `@osd/config-schema` does not enforce bounded-string request checks, so a hand-crafted API request can pass an empty string or a non-string where a `string({ minLength, maxLength })` is declared. The UI never sends such a request; unknown keys, enums, number bounds and array sizes are still rejected, and authorization is unaffected. Worst case is an empty-titled record or a 500 on that one request. Platform bug, not fixed by the plugin; the matching unit assertions are skipped on that target only. The plugin's own id check (`^[a-z0-9][a-z0-9_-]{0,63}$`) still applies on every target.

## Limits worth knowing

- Four bands only; there is no separate informational band, no per-rule, per-agent, per-asset-criticality or per-case-type target, no business-hours calendar and no clock-stop while a record is **In progress**.
- The assign target is displayed (the **Assign** countdown) but not enforced: chips, scanner, reports and notifications act on the resolve due date only. Cases have no assign target.
- Thresholds are 1-100 % of the resolve target: nothing fires after 100 % (for example "two hours after breach"), and there is no repeat, de-escalation or manual reset of `sla.breached_at` / `sla.escalated[]`.
- Escalation actions are assign to (a user name), raise severity (cases only), comment and notify; there is no close, no lower-severity, no case creation and no webhook URL per rule (use channel ids).
- No preview, dry run, test button or per-rule counter on the settings page (per-rule counts are in the Reporting **Escalations in period** table); no policy revisions or rollback (only the `sla_policy_updated` audit event).
- The scanner status line is loaded once per page open; the backfill has no UI at all.
