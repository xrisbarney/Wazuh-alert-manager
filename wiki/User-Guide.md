# User Guide

The plugin adds a collapsible **Wazuh alert manager** group to the left navigation with two apps:

- **Workbench** — day-to-day triage. Its header reads **Security operations workbench** and carries three tabs: the work queue (**Findings** on Wazuh 5.0, **Alerts** on Wazuh 4.x), **Cases** and **Settings**.
- **Reporting** — metrics and analyst breakdowns (see [[Reporting]]).

The plugin title appears in the breadcrumb bar, matching the Wazuh modules.

> **One plugin, two Wazuh lines.** Plugin 3.0 serves Wazuh 5.0 (OpenSearch Dashboards 3.6.0) and Wazuh 4.12–4.14 (OpenSearch Dashboards 2.19.x) with the same screens, routes and storage. What changes is the native source and the wording:
>
> - **On Wazuh 5.0** the unit of work is a **finding**, read from the `wazuh-findings-v5-*` data streams. The queue tab and heading read **Findings** / **Finding queue**, the flyout says **Finding details** and **Finding ID**, the rails say **Related findings** / **Linked findings**, and the close dialog asks **Close this finding?**
> - **On Wazuh 4.x** the unit is an **alert**, read from the `wazuh-alerts-*` indices, and the same places read **Alerts** / **Alert queue** / **Alert details** / **Alert ID** / **Related alerts** / **Linked alerts** / **Close this alert?**
>

**What you can change depends on your role.** Viewing and exporting need no capability. Every action (triage, closing, comments, case edits, tasks, attachments, enrichment lookups, AI analysis, each settings page) needs a plugin capability that an administrator assigns to your OpenSearch Security role. A control whose capability you lack is disabled, with a tooltip that names the capability, and a role with no capability at all shows a **Read-only access** badge in the header. See [Settings > Administration > Access](#settings) and [[Building a custom role|Custom-Roles]].

---

## The work queue (Findings on 5.0, Alerts on 4.x)

![Alert queue on the data grid: filters above, the summary tiles, the Columns / Density / Reset layout controls, and the resizable columns](images/workbench-alert-queue.png)

The first Workbench tab is a filterable data grid of alerts/findings with the plugin's workflow state (status, assignee, case, disposition, SLA, enrichment, asset criticality) layered on top. Native Wazuh storage is never written; everything you change here lives in the plugin's own `wazuh-alert-status-v2-*` store.

The queue heading reads **Finding queue** (5.0) or **Alert queue** (4.x) with the subtitle *Prioritized triage with explicit query and time-range controls.* The header carries **Hide summary** / **Show summary** (collapses the four tiles **Open**, **In progress**, **Closed**, **Total**), **Export CSV**, and an **Auto-refresh on · 5 min** / **Auto-refresh off** badge that mirrors the auto-refresh switch at the bottom of the filter panel.

### What you see on load

- **Status** filter preset to **Open** + **In progress**, so closed noise stays out of the way.
- **Time range** preset to **Last 24 hours**.
- Sorted by **When**, newest first; 20 rows per page (page sizes 10 / 20 / 50 / 100).
- The result line reads *Showing x–y of n alerts*. The summary tiles ignore the Status chips on purpose: they always show the Open / In progress / Closed split within the other filters, so you can see what is closed without changing the filter.

### Status lifecycle

Every record has a status: **Open → In progress → Closed**. Status is stored by the plugin, separate from the native document, so a re-sync never overwrites an analyst's decision. Moving to **Closed** always opens the close dialog (see [Closing with a disposition](#closing-with-a-disposition)).

### Severity on both lines

Severity is shown as a coloured band badge in the **Severity** column and in the flyout.

- **On Wazuh 5.0** a finding carries a severity **label** (`informational`, `low`, `medium`, `high`, `critical`) and no numeric level. The badge shows the band only, for example **High**; an **Info** band exists only here. The flyout's Overview row is labelled **Severity**.
- **On Wazuh 4.x** an alert carries the numeric `rule.level` (0–16). The badge shows the band plus the number, for example **Critical 12**, and the flyout row is labelled **Level**.

The bands are the same everywhere in the plugin (filters, SLA targets, automation floors, reports): **Low** 0–3, **Medium** 4–6, **High** 7–11, **Critical** 12+. A 5.0 label maps straight onto its band; `informational` counts as Low wherever a numeric threshold is applied.

### Filters

The filter panel sits above the grid. Edits are drafts until you apply them:

1. Type an optional **Query** (Lucene syntax, combined with the structured filters using AND; for example `rule.description:*ssh* AND NOT agent.name:"server1"`). Press Enter or click **Apply**.
2. Open **Time range** to pick a **Quick range** (Last 15 minutes … Last 30 days) or a **Custom range** with start/end pickers and **Use custom range**.
3. Set any of the structured filters below.
4. Click **Apply** (the notice *Filters or time range changed. Apply to update the results.* reminds you). Applying clears the selection and returns to page 1.

| Filter | What it does |
|---|---|
| **Status** | Chips **Open**, **In progress**, **Closed**. |
| **SLA** | Two exclusive chips: **Breached** (open or in-progress records whose resolve due date has passed) and **Due within 1h**. A second click clears the chip. |
| **Severity** (5.0) / **Level min** and **Level max** (4.x) | **On 5.0** a multi-select of severities (**Critical**, **High**, **Medium**, **Low**, **Informational**; placeholder **Any**), because findings carry a label and no numeric level. **On 4.x** a numeric floor and ceiling on `rule.level`; Apply is blocked while min > max. |
| **Rule ID** | Exact rule ids, free text allowed. **On 5.0** rule ids are UUIDs; **on 4.x** they are numbers such as `5710`. |
| **Agent** | Agent names, free text allowed. |
| **Alert type** | The record's rule groups. **On 5.0** these are the finding's tags, for example `attack.t1110`, `wazuh-fim`, `wazuh-generic-1`; **on 4.x** the classic group names such as `authentication_failed`, `sshd`, `syscheck`. |
| **Assigned to** | Assignee names (placeholder **Anyone**). |
| **Enrichment verdict** | **Any** / **Malicious** / **Suspicious** / **Clean** — the worst stored enrichment verdict on the record (see [Enrichment](#enrichment)). |
| **Disposition** | **True positive** / **False positive** / **Benign** / **Duplicate** / **Undetermined**; meaningful together with the **Closed** status. |
| **Asset criticality** | **Low** / **Medium** / **High** / **Critical**, as stamped by the rules under **Settings > Assets**. Records whose agent matches no asset entry never match this filter. |
| **Auto refresh every 5 minutes** | Refetches rows and counts every five minutes while on. Off by default; not remembered. |

### Columns and grid controls

Default columns, in order: **When** (relative age, absolute time in the tooltip; click to open the record), **Agent / IP** (name, IP and the asset criticality badge), **Rule** (description, `Rule <id>`, and a `malicious` / `suspicious` badge when an enrichment verdict is stored), **Severity**, **Status** (plus the disposition badge on closed records), **Due** (SLA countdown), **Assigned to**, **Case** (the linked case; on 5.0 also the **Native case** chip, see below), **Actions** (the expand icon). Hidden by default and available from the column selector: **Manager**, **Alert ID**, **Agent IP**.

![The column selector of the queue grid: show, hide and reorder columns](images/queue-column-selector.png)

![Compact density, with a column resized by dragging its header edge](images/queue-density-compact.png)

Both work queues are data grids, so the layout is yours:

- **Columns** — the toolbar's column selector shows, hides and reorders columns.
- **Resize** — drag the right-hand edge of a column header (the Actions column is fixed).
- **Density** — **Compact** (default), **Normal** or **Expanded** row heights.
- **Full screen** — expands the grid over the whole window.
- **Sort** — one column at a time. In this queue **When**, **Severity** and **Due** are sortable. **On 5.0** sorting by Severity has no effect because findings carry no numeric level; sort by When or Due instead.
- **Reset layout** — restores the default columns, widths, density, sort and page.

Every choice is remembered **per browser** (local storage, `wam.alertsGrid.*` and `wam.casesGrid.*`), not per user account. A column added by a later plugin version appears automatically; a column you hid stays hidden.

### Grouping the queue

During a burst the queue can be hundreds of rows of the same rule. **Group by** in the queue header collapses them: **None** (default), **Rule**, **Agent**, **Source IP**, **Severity**, **Assignee** or **Technique**. The choice is remembered per browser (`wam.alertsGrid.groupBy`) and works together with every filter, the time range and auto refresh. The count tiles do not change.

Each group row shows the group (for a rule: its description and `Rule <id>`), the number of records, the **Open** / **In progress** / **Closed** split, the highest severity in the group, the latest record, the number of distinct agents and how many records are unassigned. Records that have no value for the field (no source IP, nobody assigned) form their own **(none)** group at the end.

- **Sort groups by** — **Count** (default), **Latest** or **Severity** (groups holding the most severe records first).
- **Expand** — click a row or its arrow. The group's records load into the normal grid, with the same columns, sorting, flyout and paging, 20 per page. Several groups can be open at once; collapsing a group drops its rows.
- **Select** — tick rows inside expanded groups as usual; the bulk bar counts the selection across groups. **Select all** on a group row selects every record of the group, up to the 1,000 a bulk action takes. A larger group shows **Select first 1,000**: apply the action, then select the rest.
- **Filter icon** — applies the group as a normal filter and returns to the flat list. Rule, agent and assignee land in their filter fields, severity in the severity filter (5.0) or the level range (4.x), and source IP, technique and **(none)** in the search box.

At most 50 groups are listed (200 with **Show the top 200**). When there are more, the footer says so: *Showing the top 50 of ~1,240 groups; 8,310 alerts are in other groups.* A `~` marks an estimated group count. Narrow the filters to reach the rest.

**Technique** groups on the MITRE ATT&CK technique ID. A record with several techniques is counted in each of its groups, so the group counts can add up to more than the total. **Severity** groups on the band (Info, Low, Medium, High, Critical), so it works for 4.x levels and 5.0 labels alike.

### Row actions and bulk actions

- Click any non-interactive part of a row to open the **detail flyout**. The checkbox, links and badges do not open it.
- Tick one or more rows and the bulk bar appears with **N selected** and:
  - **Set status** → **Open** / **In progress** / **Closed** (Closed opens the close dialog once for the whole selection).
  - **Assign** → pick a user and click **Assign**, or **Unassign**.
  - **Add to case** → pick an existing case and click **Add selected alerts to this case**; the case opens afterwards.
  - **Create case from selected** → see [Creating a case](#creating-a-case-from-the-queue).
  - **Clear selection**.

A partial failure keeps the failed rows selected and toasts *Updated x of y alerts* in red. Changing sort, page or page size clears the selection. Export CSV is never limited to the selection.

### Creating a case from the queue

1. Tick the records that belong together and click **Create case from selected**.
2. In the **Create case** modal fill in **Title** (required), **Description**, **Severity** (**Low** / **Medium** / **High** / **Critical**, default Medium) and **Assign to**.
3. Optionally pick a **Task list**; its tasks are added to the new case the moment it is created (a failure to apply the list never undoes the case).
4. Click **Create case**. The new case opens in the case flyout. Its SLA due date is created-time plus the resolve target of its severity (see [[Reporting#sla-targets]]).

Cases are created only from the work queue (or by [[Automation Rules]]); the Cases tab has no *New case* button.

### Native case chip (Wazuh 5.0 only)

A Wazuh 5.0 finding may belong to a case in the native **Wazuh Cases** app. The plugin projects those `wazuh.case.*` fields read-only:

- In the queue, a compact **Native: <status>** (or **Native case**) badge under the **Case** column.
- In the flyout Overview, a **Native case** row with the status, severity, **Priority N**, **TLP X**, tags and title, the note *Read-only copy of the Wazuh Cases fields; changes are made in the Wazuh Cases app and picked up by the next sync.* and a link **Open Wazuh Cases** (opens the native cases list, not a specific case).

The plugin never writes back to Wazuh Cases, and a 4.x build never shows this chip.

---

## The alert/finding flyout

![Alert flyout: title row, one metadata row (status, severity, agent, time, due) and the Overview on a fixed label column](images/alert-flyout.png)

Open a record by clicking its row, its **When** link, or the expand icon in **Actions**. The header shows the rule description as the title (**Finding details** / **Alert details** when there is none), then **Open case** (only when linked), **Expand** / **Collapse** (95 % of the viewport) and **Close**. The metadata row carries the status and disposition badges, the severity badge, the agent as `name (ip)`, the absolute timestamp, the **Resolve** SLA countdown while the record is open, and the asset context chips (see [Assets](#assets)).

The sections sit on a left-hand rail (heading **Sections**) grouped as Overview | Investigation | Work | Detail. **Collapse navigation** at the bottom shrinks it to an icon strip (tooltips carry the labels, count badges stay visible); the choice is remembered per browser.

![Alert flyout with the section rail collapsed to an icon strip: tooltips carry the section names and count dots stay visible](images/alert-nav-collapsed.png)

### Overview

- A **Seen before** callout when the same rule has fired on the same host before: *rule <id> has fired N times on <agent> — x closed · y in progress · z open*, with *· n escalated to a case* when relevant. It turns green with *— usually closed, likely routine.* once there are more than three occurrences and at least 80 % are closed. This is a plain aggregation; no AI is involved.
- The three controls you actually touch: **Status** (segmented **Open** / **In progress** / **Closed**), **Assigned to** and **Case**. Each saves immediately; clearing the Case picker unlinks the record from its case. Choosing Closed opens the close dialog.
- The record on a grouped grid:
  - **Detection** — **Rule**, **Severity** (5.0) or **Level** (4.x), **Agent** with its criticality badge, **Asset** (agent groups and tags, when stamped), **Timestamp**, **Manager**.
  - **Triage** — **Due** (the **Resolve** countdown plus an **Assign** countdown while the record is unassigned), **Escalated** (SLA escalation badges), **Closure reason**, **Enrichment verdict** (or *Not looked up*), and on 5.0 **Native case**.
  - **Record** — **Finding ID** / **Alert ID**, **Last updated**.
- An **Indicators** panel listing the IPs, domains, URLs, file hashes, users, processes and hosts extracted from the record, with **Copy all indicators**. Verdict badges here are native hints (on 4.x the VirusTotal / Maltiverse sibling alerts and CDB IOC rules; on 5.0 the engine's own threat enrichments) and GeoIP comes from the native database.

### Related findings / Related alerts

- **Currently linked** — records you have explicitly linked, each with **View** and **Unlink**.
- **Suggested** — up to eight records within ±24 h that share the host, source IP, user or rule, ranked by overlap, each with **View** and a one-click **Link**.
- **Link another alert** — search by rule description, agent, rule id, or paste an id, then **Link selected**. Links are bidirectional (up to 50 per request) and written to History.

### Enrichment

The **Enrichment lookups** panel lists the record's lookupable indicators (ip, domain, url, hash) in a table with **Type**, **Value**, **Native verdicts**, **Lookups** and **Actions**.

1. Click **Lookup** on a row, or **Lookup all (n)** for every row, to query the sources an administrator enabled under **Settings > Enrichment** (AbuseIPDB, MISP, generic HTTP, and on 5.0 the built-in **Wazuh CTI catalog (local)**).
2. Each source answers with its own badge (`<source>: <verdict> <score>`), a report link when the source gave one, or `<source>: error`. The refresh icon bypasses the cache and asks every source again.
3. Results are **stored on the record**: the queue's **Rule** column shows a `malicious` / `suspicious` badge, the **Enrichment verdict** filter finds it, the CSV carries `enrichment.worst_verdict`, and History gets an entry.

**On Wazuh 5.0** every lookupable row also offers a **CTI Explorer** link that opens the dashboard's CTI Explorer so you can search the local catalog for that value. User, process and host rows and path-only URLs (such as `/wp-login.php` from 4.x web decoders) read `n/a`. When no enabled source answers that indicator type the panel says so and points at Settings > Enrichment. See [[Enrichment]] for the sources and how verdicts are scored.

### AI analysis

**Generate AI analysis** (later **Regenerate analysis**) sends an allowlisted projection of the record to the provider configured under **Settings > AI analysis** and stores the result on the record. When nothing is configured the panel shows **AI analysis is not configured**. See [[AI Analysis]].

### Comments

A thread on the record: type in **Add a comment...** and click **Add comment** (1–5,000 characters). **Load more comments (x of y)** pages the thread; the rail shows the count. Comments cannot be edited or deleted from the thread.

### History

The full audit trail of the record (status, assignee and case changes, closes with their disposition, related-link changes, enrichment lookups, AI analyses, SLA breaches and escalations by `system:sla`). Empty state: *No history recorded yet.*

### Fields

Every field of the record on a flat, searchable table (**Search fields or values**) with **Field**, **Value**, **Source** (**Operational** = part of the plugin projection, **Raw only** = only in the native document) and **Filter**. The plus (**Filter for this value**) and minus (**Exclude this value**) icons, available on scalar operational fields, append `field:"value"` or `NOT field:"value"` to the queue's **Query**, apply it immediately and close the flyout.

### Raw JSON

The native document, copyable. **On 5.0** this is the finding re-read from its `.ds-wazuh-findings-v5-<category>-N` backing index; **on 4.x** the alert re-read from its `wazuh-alerts-*` index. When native retention has already removed it, the section shows **Original Wazuh evidence is no longer available** and falls back to the plugin's projection.

---

## Closing with a disposition

Closing an alert/finding or a case records a **disposition**, the outcome of the detection:

| Value | Meaning |
|---|---|
| **True positive** | Confirmed malicious or policy-violating activity that needed a response. |
| **False positive** | The detection fired, but the activity was not what the rule describes. |
| **Benign** | Real activity matching the rule, but expected and authorised (no response needed). |
| **Duplicate** | Already covered by another alert or case. |
| **Undetermined** | Closed without a conclusive outcome (the default, and what the API stores when a client sends none). |

Every close goes through the same dialog:

1. Choose **Closed** in the flyout's **Status** control, **Set status > Closed** on a selection, or **Closed** in a case's Overview. The dialog is titled **Close this finding?** / **Close this alert?**, **Close N findings?** / **Close N alerts?** or **Close this case?**
2. Pick the **Disposition** (default **Undetermined**).
3. Optionally type a **Closure reason** (up to 2,000 characters; *Kept with the record and shown in the case report.*).
4. Click **Close** / **Close N** / **Close case…**.

Closing a case stamps the chosen disposition and reason on the case **and on every linked live record it closes**; records that were already closed keep their own outcome. The badge (**True positive** red, **False positive** grey, **Benign** green, **Duplicate** outlined, **Undetermined** amber) appears next to the status in both queues and both flyouts only while the record is closed: reopening keeps the stored value for audit but hides the badge. **History** names the disposition, the case report lists disposition and closure reason, both queues filter by **Disposition**, both CSV exports carry a `disposition` column, and an [[Automation Rules]] rule whose action sets **Closed** can carry a disposition too. Reporting shows the outcome mix under **Dispositions** (see [[Reporting#dispositions]]).

---

## Cases

![Case queue on the data grid: resizable columns, the Columns / Density / Reset layout controls above the table, collapsible summary, severity, assignee, status, date and search filters](images/workbench-case-queue.png)

A **case** groups related alerts/findings into one investigation. The **Case queue** (*Investigations across ownership, severity, and lifecycle state.*) has the same **Hide summary** / **Show summary** and **Export CSV** header buttons and the same **Open** / **In progress** / **Closed** / **Total** tiles.

### Queue filters

Unlike the work queue, case filters apply as you change them (the **Search** box refetches on every keystroke; **Refresh** reloads with the same filters):

| Filter | What it does |
|---|---|
| **Search** | Plain text matched against title and description (not Lucene). |
| **Created** | A date picker on the creation time (default last year). |
| **Status** | Multi-select; default **Open** + **In progress**. |
| **Severity** | Multi-select **Critical** / **High** / **Medium** / **Low**. |
| **SLA** | **Breached** / **Due within 1h** chips. |
| **Disposition** | The five outcomes. |
| **Assignee** | Multi-select, including an **Unassigned** entry. |

Filters combine with **AND**; inside one multi-select, `High + Critical` means either severity and `admin + Unassigned` means either ownership state. The tiles use the same filters except Status. Only the first 10,000 matches are browsable; the result line says so when there are more.

### Columns and bulk actions

Default columns: **Title** (with `Case <id>` beneath), **Severity**, **Status** (plus disposition when closed), **Due**, **Findings** (5.0) / **Alerts** (4.x) count, **Tasks** (`done/total`), **Assigned to**, **Updated** (hover for created/updated by whom), **Actions**. Hidden by default: **Case ID**, **Created by**. Title, Severity, Status, Due, Assigned to, Updated and Created by are sortable; the default is **Updated**, newest first; pages of 10 / 20 / 50.

The bulk bar offers **Set status** (**Open** / **In progress** only), **Assign** / **Unassign** and **Clear selection**. Cases are closed one at a time from the case flyout, so linked records and retained evidence are handled safely.

---

## The case flyout

![Case flyout Overview: left section list with counts, metadata row and the editable fields on one form grid](images/case-overview.png)

The header shows the title, then one metadata row: status badge, severity badge, disposition badge (closed cases), **Assigned to <user>** / **Unassigned**, **Created … · updated …**, the **Due** countdown while open, and a `done/total tasks` chip. Actions: **Report** (see [Printing a case report](#printing-a-case-report)), **Expand** / **Collapse** and **Close**. Beneath it sit the escalation line and an **N agent(s)** summary that jumps to the Assets section.

The sections sit on the same rail as the alert flyout, grouped as Overview | evidence (**Linked findings** / **Linked alerts**, **Assets**, **Timeline**, **Attack graph**, **Indicators**, **AI analysis**) | work (**Tasks**, **Attachments**, **Comments**) | **History**. The linked count is always shown; Tasks shows `done/total`; Assets, Attachments and Comments show counts once loaded.

![Case flyout with the section navigation collapsed to an icon rail (the toggle restores it; the choice is remembered per browser)](images/case-nav-collapsed.png)

### Overview

**Title** and **Description** are edited on the form and saved with **Save** (enabled only when something changed; **Cancel** reverts). **Severity** (**Low** / **Medium** / **High** / **Critical**), **Status** (**Open** / **In progress** / **Closed**) and **Assigned to** save on click; changing the severity recomputes the SLA due date from the creation time. Below the form: **Record** (**Created**, **Last updated**, **Closed**, **Disposition** with the closure reason) and **Progress** (**SLA due**, **Tasks** `x of y done`).

### Linked findings / Linked alerts

![Case flyout Linked alerts section: the evidence table with the Evidence state badge, the View / hold / Remove actions and the picker to add an existing record](images/case-linked-evidence.png)

The case's evidence as a table: **Timestamp**, **Rule ID**, **Agent**, **Status**, **Evidence** (**Live**, **Held**, **Archived**, **Purged snapshot** or **Legacy link**), **Description**, **Actions**. Pages of 25 with **Previous** / **Next**.

- **View evidence** (eye) opens the live record, or an **Archived alert evidence** view for retired evidence.
- The lock icon (**Set evidence hold** / **Release evidence hold**) is shown only to lifecycle managers; **Place evidence hold** asks for a **Hold reason** and the hold blocks that evidence from any archive purge (see [[Case Evidence and Case Lifecycle]]).
- **Remove from case** unlinks the record.
- The picker **Add an existing alert to this case** with **Add to case** links more records.

### Assets

![Case flyout Assets section: one collapsible row per agent of the linked alerts with the OS, addresses, open ports, vulnerability and SCA chips and the deep links; the header keeps the agent count and aggregated counts](images/case-assets.png)

One accordion row per distinct agent among the linked records (*N agent(s) among the linked findings/alerts. Expand a row to read its asset context…*). A row fetches only when first opened (a single-agent case opens automatically) and shows the chips **Operating system**, **IP addresses**, **Open ports**, **Vulnerabilities** (critical / high, top CVEs in the tooltip) and **SCA checks**, read from the `wazuh-states-*` indices as you, plus deep links.

- **On Wazuh 5.0** the **SCA checks** chip shows real failed counts and the links are **IT Hygiene** and **Vulnerability Detection**.
- **On Wazuh 4.x** the chip reads *not indexed on 4.x* (SCA results live in the manager, not the indexer) and a **Configuration Assessment** link takes you there; **IT Hygiene** is present from 4.13 and **Vulnerability Detection** always.

A chip reading *no access* means your user lacks the `wazuh_alert_manager_native_read` role the installer creates; ask an administrator to map it to you. The same chip row appears in the alert/finding flyout header. See [[Assets]] for the criticality entries and the chips in detail.

### Timeline

![Case flyout Timeline section: alerts, comments, task due dates and audit events grouped by day](images/case-timeline.png)

Linked records, comments, case audit events (status, assignee, links, tasks, task lists, SLA breaches and escalations, attachments, AI analyses, enrichment lookups) and the due dates of open tasks, merged into one list grouped by day, with **Load more**. Record rows carry an **Alert · <band>** badge: on 5.0 the detail reads *rule <uuid> · on <agent> · <band>*, on 4.x *rule <id> · on <agent> · <band> (<level>)*. A case linking more than 1,000 records shows the warning **This case links more alerts than the timeline shows**.

### Attack graph

![Case flyout Attack graph: the entity graph of hosts, accounts and techniques with the Mapped techniques and Kill-chain phases panels](images/case-attack-graph.png)

A dependency-free entity graph of the case's records across hosts, accounts and techniques, with **View** toggles **Entity graph** / **Alert timeline**, the **Mapped techniques** (MITRE ATT&CK) and **Kill-chain phases** panels, and a canvas toolbar (**Reset layout**, zoom, **Fit to view**; *drag boxes to move · drag empty space to pan*). Clicking a technique or entity filters the linked-records table (*Showing x of y alerts linked to <label>*, with **Clear filter**). Node layouts are remembered per browser and per case. The graph loads when you first open the section.

![Case flyout Attack graph in Alert timeline view: the linked records ordered in time under the technique rows](images/case-alert-timeline.png)

### Indicators

*N indicator(s) across M linked findings/alerts*: every IP, domain, URL, hash, user, process and host across the case's records, with **Type**, **Value**, the record count, **First seen** / **Last seen**, **Native verdicts**, **Lookups** and **Actions**. **Copy all** copies the values, **Refresh** re-aggregates, and **Lookup** / **Lookup all** query the enrichment sources. Unlike the record-level lookups these results are shown and cached but **not stored on the case** (a stored verdict always lives on the record). **On Wazuh 5.0** each row also carries the **CTI Explorer** link. Cases with more than 5,000 linked records show *Only the first 5000 linked … were aggregated.*

### AI analysis

The same **Generate AI analysis** / **Regenerate analysis** control as the record flyout; it summarises the linked records and comments together (comment bodies are never sent, only their count). See [[AI Analysis]].

### Tasks

![Case flyout Tasks section: checklist rows applied from a task list, with owner and due date](images/case-tasks.png)

A checklist stored on the case (up to 100 tasks):

1. Click **Add task**, fill in **Task** (what needs doing, up to 200 characters), optionally **Owner** and **Due**, and click **Add**.
2. Tick the checkbox to mark it done (the plugin records who and when); untick to reopen.
3. Use the pencil (**Edit task**) or trash (**Remove task**) on a row. Only the task's author, the case assignee or someone with the **Moderate content** capability (`content.moderate`) may remove a task.
4. To append a reusable set, pick one in **Apply task list…** and click **Apply**. Due dates are counted from the moment of applying, and a task list is applied at most once per case (*Task list already applied* otherwise). Task lists are defined under **Settings > Task lists**.

On a closed case the section is read-only (*case is closed, tasks are read-only*).

### Attachments

*N of 20 attachments. Files up to 2 MB; links open in a new tab.*

- **Add link** — **Name** and **URL** (http or https; internal addresses are fine because only your browser opens them), then **Attach link**.
- **Upload file** — pick a **File** (up to 2 MiB: text, CSV, JSON, PDF, PNG, JPEG, ZIP or PCAP), optionally change **Name**, then **Upload**.
- Each row offers **Download** (files always download as an attachment, never render in the dashboard) or **Open link**, and **Remove** (the uploader, or someone with the **Moderate content** capability).

Files are stored in the plugin's own index; nothing is fetched server-side.

### Comments and History

Identical to the record flyout: **Add a comment...** / **Add comment** with **Load more comments**, and the case's full audit trail.

### Closing a case

1. In **Overview** choose **Closed** in the **Status** control.
2. The **Close this case?** dialog asks for the **Disposition** and an optional **Closure reason**.
3. The warning **This will also close linked live alerts** lists every open linked record on the loaded page with a checkbox; untick any you want to leave open.
4. Click **Close case and N alert(s)** (or **Close case** when none are ticked).

The server resolves every linked record, closes the live ones you left ticked with the same disposition and reason, keeps archived and snapshot-only evidence attached, and marks the case closed only when every step succeeded. The toast **Case closed** reports *N linked alert(s) closed; M archive/snapshot-only link(s) retained.* Reopen a case with **Open** or **In progress**; the disposition is kept for audit but the badge disappears.

### Printing a case report

The **Report** button in the case header offers:

- **Download Markdown** — saves `wam-case-<id>-<date>.md`.
- **Download HTML** — saves a self-contained `wam-case-<id>-<date>.html`.
- **Print / PDF** — opens the HTML report in a new tab and calls the browser's Print dialog; pick *Save as PDF* as the destination. No PDF library is bundled, so this is the only PDF path.

The report contains the summary, description, disposition and closure reason, tasks, timeline (first 500 entries), every linked record (up to 5,000; the Severity column shows the 4.x level or the 5.0 label), indicators, stored enrichment verdicts, the MITRE ATT&CK table, the attack graph (inline SVG in HTML, an entity list in Markdown), attachment metadata with SHA-256 (never the bytes) and comments (first 500). Operators scripting it call `GET /api/wazuh_alert_manager/cases/{id}/report?format=markdown|html`.

---

## Exporting CSV

Both queues have an **Export CSV** button:

1. Apply the filters you want (the export follows the applied filters, never the selection).
2. Click **Export CSV**. The browser saves `wam-alerts-<date>.csv` or `wam-cases-<date>.csv`.
3. If more than 10,000 rows match, the file holds the first 10,000 and a toast **Export truncated** asks you to narrow the filters.

The record export carries `id, timestamp, status, assignee, severity` (the band), `rule.level` (filled on 4.x, empty on 5.0), `severity_label` (filled on 5.0, empty on 4.x), `rule.id, rule.description, agent.id, agent.name, data.srcip, data.dstip, asset.criticality, enrichment.worst_verdict, reporting.sla_due_at, case_id, disposition, last_updated`. The case export carries `id, title, status, severity, assignee, created_by, created_at, updated_at, closed_at, alert_count, disposition, sla_due_at`. A cell that looks like a spreadsheet formula is prefixed with an apostrophe and quoted, so it opens as text and never executes.

### Routes for scripting

All under `/api/wazuh_alert_manager`; every route runs as the signed-in user and the UI is the primary way to use them. Bounds are enforced by request validation (400 when exceeded).

| Route | Bounds and notes |
|-------|------------------|
| `GET /alerts` | `size` 1-500 (default 20), `from_offset` >= 0, `sortField` (the alias `sla_due_at` resolves to `reporting.sla_due_at`; default `@timestamp`), `sortDirection` `asc` \| `desc`; comma-separated `statuses`, `ruleIds`, `agentNames`, `alertTypes` (= `rule.groups`), `assignedTo`, `assetCriticality`, `disposition`; `levelMin` / `levelMax` (numeric on 4.x, mapped through the severity bands on 5.0), `enrichmentVerdict`, `slaState` (`breached` \| `due_soon` \| `on_track`), `caseId` (API-only, no queue control), `q` (Lucene, `default_operator` AND), `from` / `to`. |
| `GET /alerts/export.csv` | The same filters as `GET /alerts`; first 10,000 rows. |
| `POST /alerts/bulk-update` | `ids` 1-1000 unique; at least one of `status`, `caseId`, `assignedTo`; `disposition` and `closureReason` (max 2000 characters) when closing; answers HTTP 207 with a per-id result when only part of the batch succeeded. |
| `POST /alerts/{id}/related` | `relatedIds` 1-50, `mode` `add` \| `remove`. |
| `GET /cases` | `size` 1-200 (default 50), `from_offset` >= 0 with `from_offset + size` <= 10,000 (400 *Case pagination is limited to the first 10000 results*), `sortField` one of `title` \| `severity` \| `status` \| `assigned_to` \| `created_by` \| `created_at` \| `updated_at` \| `sla_due_at`; comma-separated `status`, `severity`, `assignedTo` (`__unassigned__` selects cases without an assignee), `disposition`; `slaState`, `q`, `from` / `to`. |
| `GET /cases/export.csv` | The same filters as `GET /cases`. |
| `POST /cases` | `title` 1-256, `description` <= 5000, `severity`, `alertIds` <= 1000, optional `assignedTo`, optional `taskListId` (applies that task list on creation). |
| `PUT /cases/{id}` | `title`, `description`, `severity`, `assignedTo`, `status` `open` \| `in_progress` only (`closed` is rejected with *Use POST .../cases/{id}/close ...*), `addAlertIds` / `removeAlertIds` <= 1000 each. |
| `POST /cases/{id}/close` | `excludeAlertIds` <= 1000 (linked records to leave open), `disposition`, `closureReason` <= 2000. |
| `POST /cases/bulk-update` | `ids` 1-1000, `status` `open` \| `in_progress`, `assignedTo` (nullable). |
| `GET /cases/{id}/timeline` | `cursor` <= 4096 characters (opaque, scoped to the case), `limit` 1-500 (default 100). |

---

## Settings

![Settings > Task lists: reusable case task sets edited beside the grouped settings navigation](images/settings-task-lists.png)

![Settings: the navigation rail with its Workflow, Intelligence, Data and About groups](images/settings-nav.png)

![Settings > Notifications: delivery channels, event subscriptions and the delivery outbox](images/settings-notifications.png)

![Settings with the section navigation collapsed to an icon rail (the toggle above the list restores it; the choice is remembered per browser)](images/settings-nav-collapsed.png)

Settings sits beside a grouped navigation rail that collapses to an icon strip; the choice is remembered per browser, and `?tab=settings` deep links still work. Each page needs its own capability to change; the `all_access` and `wazuh_alert_manager_admin` roles hold all of them. Most pages are readable by everyone, while **Enrichment**, **Assets**, **Reports** and **Access** need their capability to open as well. See [[Building a custom role|Custom-Roles]].

**Workflow**

- **Automation rules** — ingestion-time rules with match, trigger and action stages; a draft must be previewed before it is enabled. On 5.0 the floor is a **Minimum severity** applied through the severity bands, and **Rule IDs** / **Rule groups** take UUIDs and tags. See [[Automation Rules]].
- **Task lists** — reusable sets of case tasks (title, owner, due offset). Apply one from the create-case modal, a case's Tasks section, or an automation rule that opens a case. Details under [Task lists](#task-lists) below.
- **SLA** — assign and resolve targets per severity band (on 5.0 the labels map onto the bands directly, informational counting as Low) and up to 20 escalation rules. See [[Reporting#sla-targets]].
- **Notifications** — bind delivery channels (an existing Wazuh Notifications channel, or a direct HMAC-signed webhook), choose which events each one receives, send a test, and watch the delivery outbox. See [[Notifications]].

**Intelligence**

- **AI analysis** — configure an optional LLM provider. API keys stay server-side and require the `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` environment variable. See [[AI Analysis]].
- **Enrichment** — threat-intelligence sources: AbuseIPDB, MISP, generic HTTP (JSON), and on a Wazuh 5.0 build the built-in **Wazuh CTI catalog (local)** that reads the locally synced `wazuh-threatintel-enrichments*` index. Each source has the indicator types it answers, a cache TTL, a timeout and a **Test** button. API keys are encrypted at rest and never returned to the browser. See [[Enrichment]].
- **Assets** — asset criticality entries matched by agent name, glob, agent group or (4.x only) agent label, each giving a criticality and tags. Criticality is stamped on records as they sync and re-stamped when a record is revisited by the sync, so a changed entry reaches recent records on their next resync; a **Test match** control shows what the saved entries resolve for an agent. On 5.0 agent groups come from the finding itself; on 4.x they are looked up from the Wazuh server API, and label entries apply to 4.x only. See [[Assets]].

**Data**

- **Reports** — scheduled Markdown summaries (daily or weekly UTC slots, a range in days, and the channels to deliver to). See [[Reporting#scheduled-summaries]].
- **Background sync** — enable or pause the sync and set its interval (15–3,600 s); the runtime health panel shows the watermark and failures. The page also carries the **Discover and Reporting** card (see [[Reporting#discover-and-opensearch-reporting]]). The native source (`wazuh-findings-v5-*` on 5.0, `wazuh-alerts-*` on 4.x) is read only; everything else about the source is configured in `opensearch_dashboards.yml` (see [[Architecture#configuration-keys-opensearch_dashboardsyml]]). Details under [Background sync](#background-sync) below.
- **Storage & lifecycle** — the source-state callout (**Reading Wazuh 5.0 findings from wazuh-findings-v5-\*** / **Reading Wazuh 4.x alerts from wazuh-alerts-\***, or *waiting* / *blocked* with the reason), generation rollover and retention, every plugin-owned store, and the reviewed retire / restore / purge operations. Mutating controls need the lifecycle role. See [[Lifecycle Retention and RBAC]] and [[Case Evidence and Case Lifecycle]].

**Administration**

- **Access** — which OpenSearch Security roles may do what. Type a security role name under **Roles**, select **Add**, tick its capabilities (22 of them, grouped as Findings, Cases, Intelligence, Automation, Settings and Administration) and click **Save access policy**. **Users with no listed role** decides what a signed-in user gets whose roles match no row: **Analyst (default)** or **Read-only**. The four preset roles (`all_access`, `wazuh_alert_manager_admin`, `wazuh_alert_manager_analyst`, `wazuh_alert_manager_readonly`) are fixed and cannot be edited. A change applies within 30 seconds. The page needs the **Manage access** capability (`access.manage`), and it decides actions only: which data a role can read and write still comes from its OpenSearch index permissions. Storage and lifecycle actions are not capabilities. See [[Building a custom role|Custom-Roles]].

**About**

- **About** — plugin version, build IDs, **Target OpenSearch Dashboards** and **Target Wazuh** (which reads *reads wazuh-findings-v5-\* data streams, read only* on 5.0 and *reads wazuh-alerts-\* indices, read only* on 4.x). **Bundle state** reads **Current** when the browser and server bundles came from the same release; **Update available** prompts a reload.

### Task lists

**Settings > Workflow > Task lists** (page title **Task lists**, subtitle *Reusable task checklists. Apply one from the Create case dialog, the case Tasks tab or an automation rule; each task list is applied at most once per case.*). Reading the page is open to every signed-in user; creating, editing, enabling and deleting need the **Task lists** capability (`settings.taskLists`, held by `all_access` and `wazuh_alert_manager_admin`; see [[Building a custom role|Custom-Roles]]), otherwise the page shows the callout **Task lists are administered by Wazuh administrators** and the table is read-only. The page is identical on Wazuh 5.0 and Wazuh 4.x.

![Settings > Workflow > Task lists](images/settings-task-lists.png)

![The task list editor: name, description, and ordered tasks with an optional owner and a due offset in minutes](images/settings-task-list-editor.png)

- **Defined task lists** table: **Name** (with the description beneath it), **Tasks** (count), **Enabled** (a switch with the **Task lists** capability, an **Enabled** / **Disabled** badge for everyone else), **Updated** (relative time *by <user>*), and with the capability the **Edit** and **Delete** icons. Empty state: *No task lists defined. Create the first one with "New task list".*
- **New task list** opens the editor; it is disabled while another editor is open and once 200 task lists exist.
- Editor fields: **Name** (unique ignoring case, 1-120 characters), **Status** switch (**Enabled** / **Disabled**; a disabled list cannot be applied), **Description** (up to 2000 characters), and **Tasks** rows with **Task title** (1-200 characters), **Owner (optional)** (up to 256 characters) and **Due in (min)** (1-525600 minutes after the apply time, optional). Each row has **Move up**, **Move down** and **Remove task**; **Add task (n/50)** stops at 50 tasks. **Create task list** / **Save task list** submits, **Cancel** discards. Validation messages name the row (*Task 2 needs a title.*).
- **Delete** asks *Delete "<name>"?* with the note *Cases that already applied it keep their tasks. Automation rules that reference it stop applying a task list when they create a case.* Buttons: **Keep** / **Delete task list**.
- Caps: 200 task lists, 50 tasks per list. Applying a list to a case is attributed to the user who applied it; a second apply of the same list to the same case is a no-op (`applied: false, reason: already_applied`), and a closed case or a disabled list is refused.
- Every change writes an audit event (`task_list_created`, `task_list_updated`, `task_list_deleted`) on the subject `system/task_list:<id>`, with the name as `to` and the previous name as `from`; applying a list writes `task_list_applied` on the case.

Scripting: `GET /api/wazuh_alert_manager/task-lists` (optionally `?enabled=true`) and `GET /task-lists/{id}` are open to any signed-in user; `POST /task-lists`, `PUT /task-lists/{id}` and `DELETE /task-lists/{id}` need `settings.taskLists`. `PUT` replaces the whole document. A duplicate name answers 409 *A task list named "<x>" already exists.* and the cap answers 409 *There are already 200 task lists; delete one first.* `POST /cases/{id}/task-lists/{taskListId}/apply` needs the **Manage case tasks** capability (`cases.tasks`), which the analyst preset includes.

### Background sync

**Settings > Data > Background sync** has two panels and the **Discover and Reporting** card (see [[Reporting#discover-and-opensearch-reporting]]).

![Settings > Data > Background sync: the resolved native source, its state and the runtime health panel](images/settings-sync.png)

- **Sync schedule.** The help text reads *Native Wazuh storage (4.x `wazuh-alerts-*`, 5.0 `wazuh-findings-v5-*`) remains read only. Changes take effect after the current cycle without restarting Dashboards.* The two controls are **Enable background sync** and **Sync interval** (*Allowed range: 15 to 3,600 seconds. Leader locking scales automatically across dashboard replicas.*). **Save changes** stores them in the meta index (`sync_settings`) with the toast **Background sync settings saved** - *The new interval takes effect after the current sync cycle.* The saved values override the yml keys `sync.enabled` and `sync.intervalSeconds`. Saving needs the lifecycle-manager role (`all_access` or `index_management_full_access`); other users see **Sync settings are read only for your role**.
- **Runtime health.** Rows: **Last successful watermark** (time of the last completed cycle, or *Not available yet*), **Watermark age** (seconds), **Last state update**, **Cursor** (*<from> to <to> (N sort values)* while a window is being paged, otherwise *No continuation cursor*), **Failures** (*N item(s) in the sync DLQ; last failure time is not exposed* - the same count as the **Failed sync items** tile on Storage & lifecycle) and **Active leader** (always *Not exposed by the current server health contract*). The two "not exposed" limits are by design of the health route, not errors.
- Everything else about the source (`sync.sourceMode`, `sync.sourceIndexPattern`, the severity floors `sync.minSeverityLabel` on 5.0 / `sync.minRuleLevel` on 4.x, `sync.initialLookbackMinutes`, `sync.batchSize`, `sync.overlapSeconds`) is yml-only and needs a dashboard restart; see [[Architecture#configuration-keys-opensearch_dashboardsyml]]. Whether the source is **ready**, **waiting** or **blocked** is shown on **Storage & lifecycle**.

---

## Reporting

Reporting is a separate navigation child rather than a Workbench tab. All figures are exact over the selected live, unarchived cohort, and severity is bucketed by the same bands on both lines. See [[Reporting]] for cohort semantics, SLA targets, archive effects, backfill coverage and the analyst tabs.

### Export

![Reporting header with the Export menu open: HTML, Markdown, CSV and JSON downloads plus Print / Save as PDF](images/reporting-export-menu.png)

The **Export** menu in the Reporting header saves the selected window as a file rendered by the server over exactly the cohort the page shows:

- **Download HTML** — a self-contained page with the same sections as the page: alert volume by severity band (five bands including Informational, which only 5.0 findings populate) and per day, status breakdown, dispositions, SLA summary and enforcement, top rules and agents, cases and analyst workload.
- **Download Markdown** — the same document as a scheduled summary.
- **Download CSV** — one file with each section as a titled block of rows (UTF-8 with BOM; formula-looking cells are guarded).
- **Download JSON** — the raw metrics and extras with the window and `generated_at`.
- **Print / Save as PDF** — opens the HTML export in a new tab with a print stylesheet and calls the browser's Print dialog; pick *Save as PDF* as the destination.

Files are named `wam-report-<date>-<from>_<to>.<ext>`. The route (`GET /api/wazuh_alert_manager/reports/export`) is read-only and runs as the signed-in user, so an export never shows more than the page would.
