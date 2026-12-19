# GitHub Wiki source

These Markdown files are the source for the project's GitHub **Wiki**. They are kept in the main repo for review; the wiki itself lives in a separate `*.wiki.git` repository.

## Pages

| File | Page |
|------|------|
| `Home.md` | Landing page |
| `Installation.md` | Install / upgrade, incl. Docker & Kubernetes |
| `User-Guide.md` | Alerts, Cases, Settings |
| `Automation-Rules.md` | The rule engine |
| `Reporting.md` | Metrics, exports and scheduled summaries |
| `Notifications.md` | Delivery channels, events, outbox and webhook signing |
| `AI-Analysis.md` | Optional LLM analysis |
| `Security-Model.md` | Identity, egress, isolation |
| `Architecture.md` | Sync job & indices |
| `Lifecycle-Retention-and-RBAC.md` | Rollover, retention, retirement, restore, purge, and Wazuh RBAC |
| `Case-Evidence-and-Case-Lifecycle.md` | Rollable cases, bounded evidence relationships, archive lookup, holds, and migration |
| `Release-Notes-3.0.md` | Version 3.0.0: one plugin for Wazuh 4.12-4.14 and Wazuh 5.0, support matrix, upgrade behavior, and known issues |
| `Release-Notes-2.0.md` | Version 2.0.3 highlights, compatibility, upgrade behavior, and validation evidence (historical; the 2.0 line ended at 2.0.4) |
| `images/` | Browser screenshots captured from an installed release |
| `Roadmap.md` | Version 2.0.3 shipped scope and its limitations (historical record, not a future roadmap) |
| `Troubleshooting.md` | Common issues |
| `FAQ.md` | Quick answers |
| `_Sidebar.md` / `_Footer.md` | Wiki chrome |

## Publish to the GitHub wiki

Enable the wiki on the repo (Settings → Features → Wikis) and create one page in the UI so the wiki repo exists, then:

```bash
git clone https://github.com/<owner>/<repo>.wiki.git
cp wiki/*.md <repo>.wiki/
cd <repo>.wiki
git add .
git commit -m "Add Wazuh Alert Manager wiki"
git push
```

Page filenames map to titles (hyphens become spaces): `Automation-Rules.md` → **Automation Rules**. `_Sidebar.md` and `_Footer.md` are special and render as the wiki's sidebar/footer. `[[Wiki Links]]` resolve by page title.
