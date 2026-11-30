<!-- Moved out of README.md so the README can stay a landing page.
     Content is unchanged except for the heading level and cross-links. -->

# What's new in v2.0

The original plugin (comment tracking, index rollover, audit trail,
dropdown filters, better Lucene handling) is now implemented, plus a fair
bit more:

- **No more manual Dev Tools / cron setup.** The plugin provisions its own
  indices and syncs alerts from `wazuh-alerts-*` on a background timer
  inside the dashboard server process - no ingest pipeline, no external
  cron job, no credentials in a shell script. (The old approach is still
  documented in [deployment](./deployment.md#legacy-external-cron-sync-optional) as a legacy/optional alternative.)
- **Comments** on both alerts and cases.
- **Full audit history** per alert/case: who changed what, and when -
  status changes, assignment changes, case links, comments, AI analysis
  runs, all as one timeline.
- **Dropdown filtering** by status, rule level range, rule ID, agent,
  alert type (`rule.groups`), and assignee - the free-text Lucene box is
  now an optional "advanced" fallback, not the primary way to filter.
- **Multi-select bulk actions**: select alerts in the table to bulk-close,
  bulk-set status, bulk-assign, or create a case from the selection in
  one action.
- **Assignment**: assign an alert or a case to a person, singly or in
  bulk. The picker prefers real dashboard users (via the OpenSearch
  Security plugin's internal users API) but always allows free text, for
  clusters without that API or assignees who aren't dashboard logins.
- **Case management**: a case links any number of alerts together, has
  its own status/severity/assignee/comments/history, and alerts show a
  link back to the case they belong to. Alerts can be added to an
  existing case from either direction: from an alert (a case picker in
  its Overview tab, searchable by title or a pasted case ID) or from a
  case (a search-and-select picker in its "Linked Alerts" tab, by rule
  description, agent, rule ID, or a pasted alert ID) - not just at case
  creation time. Cases also have their own **AI analysis** (summarizes the
  whole case - title, all linked alerts, all comments - not just one
  alert) and a **time-window filter** ("created in the last 24h/7d/...")
  alongside status/assignee/search in the Cases tab.
- **Cross-alert linking**: relate alerts to each other directly (not just
  through a case) from the alert flyout's "Related Alerts" tab.
- **Full-screen flyouts**: the alert and case detail panels have an
  expand toggle in the header (top-right) to go full width when you need
  the room - e.g. reading the raw JSON or a long AI analysis.
- **Reporting**: a "Reports" tab computes mean time to assign, mean time
  to resolve, and SLA compliance (by a severity-based target) for a
  selected time period, with a per-severity breakdown table - plus a
  cases section (created/open/closed counts, severity breakdown, mean
  time to close) for the same period. See [Reporting and SLA metrics](./reporting.md)
  for the methodology.
- **AI-assisted analysis**: configure an API key for OpenAI, DeepSeek,
  Gemini, or Anthropic Claude under the "AI Settings" tab, then generate
  a summary/severity assessment/next-steps writeup from an alert's
  "AI Analysis" tab. The key is encrypted at rest (AES-256-GCM) with a
  key you supply via an environment variable, and is never sent to the
  browser - see [AI analysis integration](./ai-analysis.md) before using this.
- **A nav icon**: the plugin has its own logo in the side navigation
  instead of the default generic icon (`public/assets/logo.svg`).
- **Attack Path (first pass)**: a case's "Attack Path" tab extracts the
  hosts/accounts/MITRE ATT&CK techniques involved across its linked
  alerts, groups them into kill-chain phases, and lays them out as a
  chronological timeline - turning a pile of individually-unremarkable
  alerts into a readable incident narrative. See [attack path analysis](./reporting.md#attack-path-analysis)
  for how it works and [the roadmap](./limitations.md) for where this is headed
  (interactive graph view, cross-case path-finding).
- Real server-side routes with request validation, replacing the
  original's direct browser -> `/api/console/proxy` calls (see [the security note](./architecture.md#security-note-on-the-original-design)).
