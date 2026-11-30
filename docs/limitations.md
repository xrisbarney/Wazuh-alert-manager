<!-- Moved out of README.md so the README can stay a landing page.
     Content is unchanged except for the heading level and cross-links. -->

# Coming soon

Roughly in priority order:

- **Cross-case path-finding.** Right now the attack graph is scoped to
  one case's already-linked alerts. The natural next step is Dijkstra/A*
  search (the same well-understood graph-search family used in general
  pathfinding software, e.g. terrain/motion-planning tools like
  [MeshNav3D](https://openresearchsoftware.metajnl.com/articles/10.5334/jors.573))
  over the *entire* alert corpus in a time window, weighted by
  time-proximity and rule severity, to surface a probable lateral-movement
  chain between two entities that were never manually linked into the
  same case. The diffusion/geodesic techniques those tools use (Fast
  Marching, Heat Method) are specific to continuous mesh surfaces and
  don't transfer to a discrete alert graph - only the classical
  graph-search family does.
- **"Suggest related alerts."** A lighter-weight cousin of the above: given
  an open alert, suggest other open/unlinked alerts sharing a host, user,
  or technique within a recent window, as one-click candidates for the
  existing "Related Alerts" linking feature - no new search algorithm
  needed, just a scoped query against data that already exists.
- **Configurable SLA policy.** The severity -> resolution-time targets in
  `server/routes/reports.ts` are currently a source-level constant; making
  them editable from AI Settings-style UI (with sane defaults) is on the
  list once there's a real need for per-deployment targets.
- **Saved/scheduled reports.** Exporting or emailing the Reports tab's
  metrics on a schedule, rather than only viewing them live.

None of these are started - this section exists so the project's
direction is visible in the repo itself.

---

# Known limitations

- The sync job's per-cycle batch is capped (`sync.batchSize`, default
  10000). If a single window has more new alerts than that, the excess is
  picked up on the *next* cycle rather than dropped, but a warning is
  logged - lower `intervalSeconds` if you're consistently near the cap.
- User attribution (comments, history, "updated by") is best-effort: it
  reads the OpenSearch Security plugin's `/account` API for the logged in
  user, and falls back to a generic identity on clusters without it.
- The AI provider API key is encrypted at rest with a key you supply via
  the `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` environment variable (see
  **AI analysis integration**), but it still lives in the plugin's own
  OpenSearch index rather than a dedicated secrets manager (e.g. Vault,
  AWS Secrets Manager) - reasonable for a self-hosted/lab deployment,
  worth revisiting for a hardened multi-tenant one.
- The assignee picker's user list comes from the OpenSearch Security
  plugin's internal users API, which lists *authentication* accounts, not
  necessarily "people who use this dashboard" - on clusters using SSO/LDAP
  instead of internal users, that list will be empty and assignment falls
  back to free text (still fully functional, just not autocompleted).
- Reporting computes MTTA, MTTR, SLA, per-analyst resolution, and leaderboard
  figures exactly for the live, unarchived cohort. Timing and SLA are read from
  bounded write-time fields (materialized when an alert is assigned or closed)
  rather than a sampled document walk, and per-analyst buckets are paginated with
  composite aggregations instead of a top-N. Alerts that predate the write-time
  fields are materialized by a resumable background backfill; until that finishes
  the report shows an explicit "backfill pending" notice instead of a silent
  sample. See `wiki/Reporting.md`.
- The SLA policy (severity level -> resolution time target) is defined in
  `server/lib/reporting_fields.ts` - if you need different thresholds, that's
  currently a source edit + rebuild, not a UI setting.
