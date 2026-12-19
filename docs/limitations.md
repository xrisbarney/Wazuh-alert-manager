<!-- Reference page for the 3.0 line, split out of the project README so the README stays a landing page. -->

# Roadmap and known limitations

## Coming soon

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
- **Identity context.** An enrichment source kind asked only for `user`
  indicators, answering an allowlisted projection (display name, title,
  department, manager, account enabled, last sign-in, groups, risk level)
  through the existing cache, secrets and egress policy; Microsoft Entra ID
  and Okta over https, anything else through the generic HTTP source.
- **Disposition-driven detection tuning.** Feeding the false-positive rate per
  rule back into a silencing or tuning workflow. Today the plugin reports the
  rate but never silences a detection itself.

"Suggest related alerts" and scheduled/exported reports, which this section
used to list, are shipped: see the alert flyout's **Related alerts** section and
**Settings > Reports** / the Reporting **Export** menu.

None of the items above are started - this section exists so the project's
direction is visible in the repo itself.

---

## Known limitations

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
- The SLA policy (per-band assign and resolve targets, plus escalation rules)
  is edited under **Settings > SLA** and stored in the plugin's meta index;
  `server/lib/sla/policy.ts` only holds the defaults. A changed target applies
  to records closed from then on; existing due dates are recomputed by a
  throttled background backfill that the save schedules, and each dashboard
  replica picks a change up within 60 seconds.
- Scheduled summaries render in **UTC only** (no DST handling) and a missed
  slot is rendered once at the next tick rather than back-filled.
- An automation rule that matched but acted on nothing still shows
  "Last fired: Never": the per-rule execution companion is written only for
  the rules that applied an action in the batch.
- Entity-group edits to an automation rule still need the rule disabled (the
  server answers 409); other edits save as a new revision while it is enabled.
- On Wazuh 5.0, findings carry a severity label, not a number. The 4.x
  source floor `sync.minRuleLevel` is ignored there; use
  `sync.minSeverityLabel` instead. Numeric thresholds elsewhere (rule
  minimum level, level filters, SLA tiers) apply to 5.0 records through
  severity bands (0-3 low, 4-6 medium, 7-11 high, 12+ critical). Wazuh 5.0
  itself is prerelease; the 5.0 target is re-verified when 5.0 is final.
