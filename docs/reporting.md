<!-- Reference page for the 3.0 line, split out of the project README so the README stays a landing page. -->

# Reporting, SLA metrics and attack paths

## Reporting & SLA metrics

The **Reports** tab (`server/routes/reports.ts`, `public/components/reports_view.tsx`)
computes, for a selected time period (last 24h/7d/30d/90d):

- **Mean time to assign (MTTA)**: average of (first assignment timestamp -
  alert timestamp), across alerts that were ever assigned in the period.
- **Mean time to resolve (MTTR)**: average of (last "closed" status-change
  timestamp - alert timestamp), across alerts closed in the period.
- **SLA compliance**: each closed alert is checked against a target
  resolution time based on its severity band. These are the **defaults**,
  editable under **Settings > SLA**:

  | Severity | Rule level (4.x) | Assign within | Resolve within |
  |---|---|---|---|
  | Critical | 12+ | 15 minutes | 1 hour |
  | High | 7-11 | 1 hour | 4 hours |
  | Medium | 4-6 | 6 hours | 24 hours |
  | Low | 0-3 | 18 hours | 3 days |

  Compliance % = alerts resolved within their tier's target / all resolved
  alerts with a tracked SLA in the period. The breakdown table shows this
  per severity tier so you can see e.g. "Critical: 8/10 within SLA" rather
  than just one blended number. On Wazuh 5.0 the severity label maps onto
  the same bands (`informational` counts as Low). Alerts and cases also
  carry due timestamps, and a background scanner stamps breaches and applies
  the policy's escalation rules — see `wiki/Reporting.md`.

Both MTTA and MTTR are derived from each alert's own `history` array (the
same audit trail the flyout shows you), not a separate metrics pipeline -
so what you see in Reports is always consistent with what you see on an
individual alert.

## ATT&CK coverage

The **ATT&CK coverage** tab of Reporting shows which MITRE ATT&CK techniques
the alerts (findings on 5.0) of the selected period were mapped to, as the
enterprise matrix: 14 tactic columns in kill-chain order, technique cells
shaded by record count, and a sortable table underneath. It shows detections
seen in the period, not rules installed.

- `GET /api/wazuh_alert_manager/reports/mitre?from=&to=` runs one bounded
  aggregation on the alert read alias over the same `@timestamp` cohort as
  `/reports/metrics` (`server/lib/mitre_coverage.ts`). Both source families
  project MITRE onto the same keyword fields, `rule.mitre.id`,
  `rule.mitre.technique` and `rule.mitre.tactic`, so no source index is read.
- At most 300 techniques are returned (busiest first); `truncated: true` and
  an estimated `totals.techniques` say when there are more.
- Tactic names are normalized through `normalizeTactic` /
  `ATTACK_TACTICS` in `common/attack_story.ts`.
- **Open in queue** on a technique links to the Workbench queue with
  `?q=rule.mitre.id:"<id>"&from=&to=`; the queue reads those parameters once
  on load.

See `wiki/Reporting.md` for the reading guide and the caveats.

## Attack path analysis

A case's **Attack Path** tab (`server/lib/attack_graph.ts`,
`server/routes/attack_path.ts`, `public/components/attack_path_view.tsx`)
turns the case's linked alerts into an entity graph and a kill-chain
narrative, entirely from data already on each alert - no new data
collection, no extra index:

1. **Entity extraction**: each alert contributes a `host` node
   (`agent.name`), zero or more `user` nodes (`data.srcuser`/`data.dstuser`),
   and zero or more `technique` nodes (`rule.mitre.id`/`rule.mitre.technique`,
   when Wazuh's MITRE mapping populated them). Entities that appear in
   multiple alerts are deduplicated and counted.
2. **Edges**: within a single alert, every entity present is connected to
   every other entity present - e.g. an alert with a host, a user, and a
   technique produces three edges. The Attack Graph view renders those
   relationships as an interactive node-link graph and lets the analyst move,
   focus, and inspect nodes without changing the underlying evidence.
3. **Kill-chain phases**: alerts are grouped by MITRE tactic and sorted
   into the standard ATT&CK kill-chain order (Reconnaissance -> ... ->
   Impact), independent of raw timestamp order - so a Discovery-phase
   alert that happened to log after an Impact-phase one still shows up in
   the right conceptual phase.
4. **Chronological hop list**: the same alerts, this time sorted by
   `@timestamp`, one "hop" per alert with its host/users/techniques/tactics
   - this is the actual sequence of what the system saw happen, as
   opposed to the phase grouping's conceptual ordering.

This first pass deliberately does *not* attempt path-finding (see [the roadmap](./limitations.md))
- it's descriptive, not predictive: it shows you what's in the case, not
what path an attacker most likely took between two points you didn't
already link together.
