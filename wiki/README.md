# GitHub Wiki source

These Markdown files are the source for the project's GitHub **Wiki**. They are kept in the main repo for review; the wiki itself lives in a separate `*.wiki.git` repository.

The wiki documents plugin **3.0.1**: one plugin for **Wazuh 5.0** (OpenSearch Dashboards 3.6.0) and **Wazuh 4.12.0–4.14.12** (OpenSearch Dashboards 2.19.1–2.19.7). Every page reads for both lines; where they differ, a page shows **On Wazuh 5.0** / **On Wazuh 4.x** side by side (findings in `wazuh-findings-v5-*` data streams versus alerts in `wazuh-alerts-*` indices, label severities versus numeric `rule.level`, UUID versus numeric rule ids, and so on). Readers of the 2.0 line are pointed to the `2.0` branch at the top of `Home.md` and `Installation.md`.

## Pages

The order below matches `_Sidebar.md`.

### Start here

| File | Page |
|------|------|
| `Home.md` | Landing page: what the plugin does, what changes between Wazuh 5.0 and 4.x, the supported-version matrix, and where to go next |
| `Installation.md` | Install / upgrade with the one-line installer or by hand, exact OSD-version pinning, the installer-created service roles and the three access roles for people, Wazuh 5.0 specifics (bootstrap-write provisioning, `wazuh_alert_manager_store`), Wazuh 4.x specifics, environment variables, and Docker / Kubernetes |
| `User-Guide.md` | The Workbench: the work queue (**Findings** on 5.0, **Alerts** on 4.x) as a data grid with filters, grouping, bulk actions and CSV export; the record flyout and its section rail; closing with a disposition; cases and the case flyout (linked records, assets, timeline, attack graph, indicators, tasks, attachments, report); the Settings rail, including **Administration > Access**; how a missing capability disables a control |

### Guides

| File | Page |
|------|------|
| `Automation-Rules.md` | The rule engine: Match / Trigger / Actions / Safety editor, preview and activation gate, revisions and rollback, running a rule on existing records, the enrichment verdict condition, runtime card, queue settings and dead-letter queue; how a numeric level floor maps onto 5.0 severity labels |
| `SLA.md` | Severity bands, targets per band under **Settings > Workflow > SLA**, due dates and the **Breached** / **Due within 1h** chips, the escalation scanner, the close-time verdict, the API-only due-date backfill, and how SLA feeds Reporting |
| `Notifications.md` | Delivery channels (indexer Notifications channel or signed direct webhook), the eight events, the delivery outbox and dispatcher, webhook signing, the `wazuh_alert_manager_notify` role, and the egress allow-list |
| `Enrichment.md` | Threat-intelligence lookups: which indicators are extracted, native verdict hints on each line, configuring AbuseIPDB / MISP / generic HTTP sources, the built-in **Wazuh CTI catalog (local)** source on 5.0, automatic enrichment, caching, the queue badge and filter, and the case Indicators section |
| `Assets.md` | Asset criticality entries under **Settings > Intelligence > Assets** (stamped at sync time, used by the queue badge, filter, CSV column and automation floor) and the read-only asset context chips from `wazuh-states-*` via the `wazuh_alert_manager_native_read` role |
| `AI-Analysis.md` | Optional bring-your-own-key LLM analysis of a record or a case: providers, configuration, what is and is not sent, key storage |
| `Reporting.md` | The Reporting app: cohort picker, overview and per-analyst tabs, the ATT&CK coverage tab, severity on both lines, HTML / Markdown / CSV / JSON exports, scheduled summaries, and the Discover / OpenSearch Reporting bridge |
| `Lifecycle-Retention-and-RBAC.md` | Authorization matrix (capabilities and the lifecycle role check), the installer-created roles, internal users / SSO / LDAP, the retention safety model (rollover, retirement, restore, purge) and the storage boundary |
| `Case-Evidence-and-Case-Lifecycle.md` | Rollable cases, bounded evidence relationships, alert retirement, archive lookup, evidence holds, and the non-destructive migration |

### Reference

| File | Page |
|------|------|
| `Architecture.md` | How one source tree serves both lines: the source layer and adapters, plugin-owned storage, sync, automation execution, cases and evidence, lifecycle, reporting, background jobs, and the supported builds |
| `Security-Model.md` | Identity and attribution, data isolation, secrets at rest, outbound request policy, the AI egress boundary, automation blast radius, hardening, who can do what (the route-to-capability table), and the roles the plugin needs |
| `Custom-Roles.md` | Building a custom role: the two access layers (index permissions and plugin capabilities), the capability catalogue, preset roles and how roles combine, the index permissions each feature needs, recipes, and troubleshooting |
| `Troubleshooting.md` | Common issues by symptom, each with an **On Wazuh 5.0** / **On Wazuh 4.x** pair where the lines differ, plus the known issues; includes the blank page after a plugin upgrade and capability 403s |
| `FAQ.md` | Quick answers, including a section on the Wazuh 5.0 and 4.x differences and questions on custom roles |

### Releases

| File | Page |
|------|------|
| `Release-Notes-3.0.md` | Versions 3.0.0 and 3.0.1: the 3.0.1 changes, supported releases, what is new since the 2.0 line, upgrading from 2.x, and known issues |
| `Release-Notes-2.0.md` | Version 2.0.3 highlights, compatibility, upgrade behavior, and validation evidence (historical; the 2.0 line ended at 2.0.4) |
| `Roadmap.md` | Version 2.0.3 shipped scope and its limitations (historical record, not a future roadmap) |

### Other files

| File | Purpose |
|------|---------|
| `images/` | Browser screenshots captured from an installed release, referenced from the pages by relative path |
| `_Sidebar.md` / `_Footer.md` | Wiki chrome |

## Publish to the GitHub wiki

Enable the wiki on the repo (Settings → Features → Wikis) and create one page in the UI so the wiki repo exists, then:

```bash
git clone https://github.com/<owner>/<repo>.wiki.git
cp wiki/*.md <repo>.wiki/
cp -r wiki/images <repo>.wiki/
cd <repo>.wiki
git add .
git commit -m "Add Wazuh Alert Manager wiki"
git push
```

Page filenames map to titles (hyphens become spaces): `Automation-Rules.md` → **Automation Rules**. `_Sidebar.md` and `_Footer.md` are special and render as the wiki's sidebar/footer. `[[Wiki Links]]` resolve by page title.
