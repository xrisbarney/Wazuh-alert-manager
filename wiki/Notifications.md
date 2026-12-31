# Notifications

**Settings > Workflow > Notifications** binds workbench events (case changes, SLA breaches and escalations, automation rule actions, scheduled reports) to delivery channels. Nothing is sent until an administrator switches **Notifications enabled** on and binds at least one channel to at least one event. Every notification is queued in the plugin's **outbox** (the fixed index `wazuh-alert-manager-v2-notifications`) and delivered by a background dispatcher, so a slow or failing receiver never blocks the action that fired it.

The page works the same on Wazuh 5.0 and Wazuh 4.x: same channel kinds, same events, same outbox, same roles. The few places where the lines differ are marked **On Wazuh 5.0** / **On Wazuh 4.x** below.

![Settings > Notifications: the Channels table with the Delivery switch, the Test action per saved channel, and the Delivery outbox underneath](images/settings-notifications.png)

## Before you start

| Need | Why |
|------|-----|
| The **Notifications** capability (`settings.notifications`) | Needed to edit channels, save the settings, run **Test**, **Retry** an outbox entry and read full delivery errors. The `all_access` and `wazuh_alert_manager_admin` roles hold it, and an administrator can grant it to any other role under **Settings > Administration > Access** (see [[Building a custom role|Custom-Roles]]). Everyone else sees a read-only summary and the redacted outbox. SSO/LDAP group names do not count; the Security role mapping does. |
| The `wazuh_alert_manager_notify` role mapped to the dashboard's indexer user (default `kibanaserver`) | The dispatcher delivers to Notifications channels through an inline Alerting execution as that user. `install.sh` creates and maps the role on both lines (opt out with `--skip-notification-role`). Without it every Notifications-channel delivery records a 403 and stays queued. |
| `notifications_read_access` (reserved role) on the people who pick channels | The channel picker lists the indexer's Notifications channels **as you**. The installer does not grant this role. Without it you can still paste a channel's config id by hand. |
| `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` on the wazuh-dashboard service | Needed only for a direct webhook with a signing secret. The page shows a red **Encryption key not configured** callout (with `openssl rand -base64 32`) when a webhook channel exists and the key is missing. Never a yml value. How to set it: [[Installation#environment-variables-on-the-dashboard-service]]. |
| `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS` on the wazuh-dashboard service (optional) | Restricts which hosts a direct webhook may target and is the only way to reach a private receiver. See [Direct webhooks](#direct-webhooks). Never a yml value. |

- **On Wazuh 5.0:** the dashboard's indexer user is read-only on `wazuh-*` out of the box, so the installer also creates `wazuh_alert_manager_store` for the plugin's own indices (the outbox is one of them). Both roles are applied in the same `install.sh` run; on 5.0 the installer reads the indexer admin password from `/etc/wazuh-indexer/export/credentials.env` by default.
- **On Wazuh 4.x:** the dashboard user already writes the plugin's indices through `manage_wazuh_index`; only `wazuh_alert_manager_notify` is new. Pass `--indexer-admin-password` or set `WAZUH_INDEXER_ADMIN_PASSWORD` so the installer can create it, or run `install.sh --grant-roles` later.

## Channel kinds

| Kind (editor label) | What it is | When to use it |
|------|------------|----------------|
| **Notifications channel (Slack, Teams, email, webhook, SNS, chime)** — `indexer_channel` | A channel of the indexer **Notifications** plugin. Channel CRUD stays in the Notifications app (**Open the Notifications app** link; `/app/notifications-dashboards#/channels`); the plugin stores only the channel's `config_id`. Delivery runs an on-demand Alerting execution: an inline, never-persisted, disabled query-level monitor with one action that targets the channel. | The default. Reuses the channels, SMTP accounts and rate limits the operator already has. Email is text only, no attachments. |
| **Direct webhook (signed JSON)** — `webhook` | A JSON `POST` from the dashboard server to a URL you provide, signed with HMAC-SHA256 when a secret is set, with up to 10 extra headers. | Receivers that need a signature (SOAR, ticketing), sub-minute delivery, a private-network receiver that only the dashboard can reach, or an HTTPS endpoint the indexer cannot trust. |

Every channel has a **Name** (up to 120 characters), an **Id** (`^[a-z0-9][a-z0-9_-]{0,63}$`, unique, fixed after creation; this is what automation rules, SLA escalations and report schedules reference), an **Enabled** switch and the list of **Events** it receives. At most 50 channels can be configured. A channel with no events is kept but receives nothing.

## Bind a Notifications channel

1. In the Notifications app, create or pick the channel (Slack, Microsoft Teams, chime, email, SNS or webhook) and make sure it is enabled.
2. Open **Settings > Workflow > Notifications**. In the **Channels** panel footer choose **Notifications channel (Slack, Teams, email, webhook, SNS, chime)** in the **Channel kind to add** select and click **Add channel**.
3. In the editor flyout (**New notifications channel**) fill in **Name**; the **Id** is suggested from the name and cannot be changed after the first save.
4. Under **Notifications channel**, pick the channel from the list (entries read `<name> (<type>)`, or `<name> (<type>, disabled)`). If the callout **Cannot list Notifications channels** appears, your account lacks `notifications_read_access`: paste the channel's config id into **Notifications channel config id** instead. **Notifications plugin unavailable** means the indexer has no Notifications plugin at all.
5. Tick the **Events** this channel should receive (see [Events that notify](#events-that-notify)).
6. Leave **Enabled** on and click **Apply**. The channel appears in the table with the **Unsaved changes** badge.
7. Switch **Delivery** to **Notifications enabled** (the off position reads **Notifications disabled (bindings are kept, nothing is sent)**).
8. Click **Save notification settings**. The footer shows **Last saved by <user>**.
9. Click **Test** on the row (see [Test delivery](#test-delivery)).

Things the picker warns about (the row turns invalid and the help text names the problem):

- **Webhook channels and `Content-Type`.** The indexer sends a webhook channel's `header_params` verbatim. With an empty header map it sends `application/json`; with any header set and no explicit `Content-Type: application/json` it sends `text/plain`. The picker flags such channels on both lines; add the header in the Notifications app.
- **On Wazuh 5.0 — placeholder channels.** A 5.0 indexer ships disabled `default_*` channels (`default_slack_channel`, `default_jira_channel`, `default_pagerduty_channel`, `default_shuffle_channel`) with placeholder URLs. The picker marks them *Wazuh 5.0 placeholder channel: it is disabled and carries a placeholder URL. Configure and enable it in the Notifications app before binding it.* The indexer refuses delivery to a disabled channel. This hint never appears on a 4.x build.
- **On Wazuh 5.0 — `host_deny_list`.** The 5.0 Notifications plugin refuses loopback, RFC 1918, CGNAT, link-local and ULA receivers by default; the page says so in its help paragraph. A private receiver needs either a direct webhook (sent from the dashboard server) or an operator override of the indexer's `host_deny_list` (the override *replaces* the default list). **On Wazuh 4.x** the list ships empty.
- **TLS.** The indexer JVM truststore does not contain the Wazuh CA, so a Notifications webhook channel pointing at an HTTPS service signed by that CA fails with `certificate_unknown`; use a direct webhook or a publicly trusted certificate.

## Bind a direct webhook

1. Choose **Direct webhook (signed JSON)** in **Channel kind to add** and click **Add channel**.
2. Fill in **Name** and check the suggested **Id**.
3. **Receiver URL**: an `https://` URL with a public hostname by default (no `localhost`, no IP literals, no host that resolves to a private address, no embedded credentials). A private receiver is reachable only under a local-suffix name (`.internal`, `.local`, `.home.arpa`) listed in `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS`; the page header shows the current list as *currently: ...*.
4. **Signing secret**: paste the shared secret the receiver will use to verify `x-wam-signature`. The badge beside the label reads **Not set**, **Configured** or **Will be cleared**. Leave the field blank on a later edit to keep the saved secret; **Clear saved secret** removes it (deliveries become unsigned; **Keep saved secret** undoes that before saving). The secret is encrypted at rest with `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` and never sent back to the browser.
5. **Extra headers**: one per line as `Name: value`, at most 10 (for example `X-Tenant: soc`). `Content-Type`, `Content-Length`, `Host`, `Authorization` and the `x-wam-*` names are reserved and refused.
6. **Insecure transport (lab only)**: leave on **Verified HTTPS only** unless the receiver is a listed lab host. The switch is honoured only for hosts in `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS`: plain `http://` for any listed host, a self-signed certificate only for a listed local-suffix name. Every other receiver gets verified HTTPS.
7. Tick the **Events**, click **Apply**, enable **Delivery**, click **Save notification settings**, then **Test**.

The receiver URL is validated against the egress policy at save time (a bad URL is a 400 with the reason) and again by the sender at every delivery. If `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS` is narrowed after a save, the settings still load: the offending channel is shown with the badge **Blocked by egress policy** and the callout **<id>: disabled by the server**, is answered `enabled: false`, and the other channels keep delivering. Edit the URL or remove the channel before saving again (a save that still contains the blocked URL is refused). Pending outbox entries for that channel are dead-lettered with the policy reason.

## Test delivery

**Test** is enabled only on a channel that is saved and while there are no unsaved edits (tooltip: *Send a fixed test notification through the saved channel as yourself*, otherwise *Save first*).

1. Click **Test** on the channel's row.
2. Read the badge beside the button: **Delivered (HTTP n) in m ms** or **Failed (code): <error>**; a failure also appears as the callout **<id>: test failed**.

What the test sends: a fixed payload with `event: "test"`, no case or alert, `actor: settings:test` and the message *Test notification for channel "<name>" (<id>).* For a direct webhook the receiver's HTTP status decides; for a Notifications channel the inline Alerting execution's delivery status decides. The test runs **as you**, so a Notifications-channel test needs *your* account to hold the alerting `monitor/execute` permission (the `wazuh_alert_manager_notify` role, or `alerting_full_access`); the background dispatcher uses the dashboard service user instead. A failed test names the cause: egress policy, timeout, non-2xx answer, missing `monitor/execute` grant (*hint: map role wazuh_alert_manager_notify to the dashboard user*), the Alerting plugin missing (404), a disabled 5.0 placeholder channel, or a missing encryption key (409) on a webhook with a saved secret.

## Events that notify

The editor's **Events** checkboxes read `<label> (<event id>)`:

| Checkbox | Fired when | Delivered to | Event-specific payload |
|----------|------------|--------------|------------------------|
| **Case created** (`case.created`) | A case was created from the queue (**Create case from selected**, `POST /cases`) or opened by an automation rule. | Channels bound to the event. | `case`, `actor` (the creator, or `correlation-rule`). |
| **Case assigned** (`case.assigned`) | A case's assignee changed to a non-empty value: the case flyout, bulk assign, or an SLA escalation's **Assign to**. Repeating the current assignee or unassigning fires nothing. | Channels bound to the event. | `case`, `actor`, `from` (previous assignee or null), `to`. |
| **Case severity raised** (`case.severity_raised`) | A case's severity moved to a higher band (flyout **Severity** buttons or an SLA escalation's **Raise severity**). Lowering fires nothing. | Channels bound to the event. | `case` (new severity and recomputed `sla_due_at`), `actor`, `from`, `to`. |
| **Case closed** (`case.closed`) | **Close case** (`POST /cases/{id}/close`) closed the case, or an automation rule's case consolidation closed a duplicate case (disposition `duplicate`, actor `correlation-rule`). A re-close of an already closed case fires nothing. | Channels bound to the event. | `case` (with `closed_at` and `disposition`), `actor`, `to: closed`. |
| **SLA breached** (`sla.breached`) | The SLA scanner stamped `sla.breached_at` on an open or in-progress alert/finding or case whose resolve due date passed (once per record, never again after a reopen). Records whose due date passed more than `sla.escalation.breachNotifyGraceMinutes` (default 1440 = 24 h) before the stamp are stamped but **not** notified; the server logs *N alert(s) breached more than 1440 min ago stamped without an sla.breached notification*. Set the key to 0 to notify on every stamp. | Channels bound to the event. | `alert` **or** `case`, `actor: system:sla`, `message`. |
| **SLA escalated** (`sla.escalated`) | An SLA escalation applied its actions to a record (once per record and escalation). Case actions it applied also fire `case.assigned` / `case.severity_raised`. | The escalation's **Channel ids** when that list is not empty, **else** the channels bound to the event. | `alert` or `case` (post-action state), `actor: system:sla`, `escalation {id, name}`, `message` (for example `assigned to tier-2; severity raised medium -> high; comment added`). |
| **Automation rule notify action** (`rule.action`) | An automation rule with **Notify channels** acted on a newly ingested alert/finding. Enqueued after the rule's alert and case writes, so the payload names what was applied. | The rule's **Notify channels** (at most 20). | `alert`, `rule {id, name}`, `actions {status?, assignee?, caseId?}` (only what the rule applied; the text body reads `notification only` when none), `actor: correlation-rule`. |
| **Scheduled report** (`report.scheduled`) | A report schedule rendered successfully (its UTC slot, or an administrator's **Run now**). A failed render sends nothing. | The schedule's **Notification channels** (at most 20). | `report {id, name, slot, link, markdown}`: `markdown` is the rendered summary cut on a UTF-8 boundary at 24 KiB (with `_Truncated for delivery._` appended when cut), `link` the `last-run.md` download of the full report; `actor` is `scheduler` or the administrator. |

There are no alert-level events (no "alert created / assigned / status changed") and no events for comments, evidence links, tasks or attachments; alert-targeted notifications come only from `rule.action`, `sla.breached` and `sla.escalated`.

### Where channel ids are referenced

- **Settings > Automation rules**, Actions tab, **Notify channels**: a combo box of your channels (disabled ones read `<name> (disabled)`, unknown ids `<id> (missing)`); help text *Each alert this rule fires on is sent as a rule.action notification to these channels (at most 20)*. Saving a rule with an unknown id is refused (400 naming the ids).
- **Settings > SLA**, escalation editor, **Channel ids**: free text, one per line or comma-separated, at most 20. The field's current label says *delivered when notifications are enabled in phase 1* and its help text *nothing is sent yet*; that copy is stale: `sla.escalated` **is** delivered to those ids by the scanner (or to the event's bound channels when the list is empty) as soon as notifications are enabled.
- **Settings > Data > Reports**, schedule editor, **Notification channels**: comma-separated ids, at most 20, help text *Each run is delivered to them as a report.scheduled notification; unknown or disabled ids are skipped.*

Explicit channel ids bypass the event binding, but the channel must exist and be **Enabled**, and **Delivery** must be on; unknown or disabled ids are logged by the dashboard server (*unknown or disabled channel id(s) skipped*) and never an error for the action that fired. Every notification is enqueued under a deterministic outbox id (`case:<event>:<caseId>:<key>:<channelId>`, `sla:<event>:<alert|case>:<recordId>:<escalationId|dueDate>:<channelId>`, `notify:<ruleId>:<alertId>:<channelId>`, `report:<scheduleId>:<slot>:<channelId>`) written with `op_type: create`, so a retried write, a second dashboard replica or a **Run now** of an already delivered slot never produces a second delivery. Enqueueing never fails the action that fired it: a failure to reach the outbox is logged (`wazuh-alert-manager notifications: ...`) and the case update, scan or render completes.

### What a notification contains

Payloads are **allowlisted projections**, never a raw alert, finding or case document.

- `alert`: `id`, `title` (the rule description), `status`, `severity {band, level, label}`, `assigned_to`, `timestamp`, `updated_at`, `rule {id, description}`, `agent {id, name}`, `disposition`, `sla_due_at`, `case_id`, `link`.
- `case`: `id`, `case_uid`, `title`, `severity`, `status`, `assigned_to`, `created_by`, `created_at`, `updated_at`, `closed_at`, `disposition`, `sla_due_at`, `alert_count`, `link`.
- Common: `event`, `occurred_at`, `source`, plus the event extras from the table (`actor`, `from`, `to`, `escalation`, `rule`, `actions`, `report`, `message` up to 2000 characters).

**On Wazuh 5.0:** `alert.severity` is `{band, level: null, label}` with the finding's label kept verbatim (for example `high`), the text body reads `Severity: high`, and `alert.rule.id` is the finding's UUID. **On Wazuh 4.x:** `alert.severity` is `{band, level, label: null}` from `rule.level`, the text body reads `Severity: high (level 10)`, and `alert.rule.id` is the numeric rule id. The band is the same four-step model on both lines (see [[Home]]).

For Notifications channels the plugin renders a subject `[Wazuh Alert Manager] <Event title>[: <case title | alert title | report name | rule name>]` (cut at 200 characters; titles are *Case created*, *Case assigned*, *Case severity raised*, *Case closed*, *SLA breached*, *SLA escalated*, *Automation rule fired*, *Scheduled report*, *Test notification*) and a plain-text body: the subject, a blank line, the present lines among `Case` / `Severity` / `Status` / `Assigned to` / `Alerts` / `Disposition` / `SLA due`, `Alert` / `Rule` / `Severity` / `Agent` / `Status` / `Assigned to` / `SLA due`, `Change: <from> -> <to>`, `Escalation`, `Rule: <name> (<id>)`, `Actions`, `Report`, `By`, `Note`, `At`, then `Open: <deep link>` and, for a scheduled report, the Markdown body. There are no per-event templates and no HTML. A direct webhook receives the JSON payload itself.

The deep link is app-relative (`/app/wazuh-alert-manager?tab=cases&case=<id>` or `?tab=alerts&alert=<id>`) unless `wazuh_alert_manager.notifications.dashboardUrl` is set (see [Configuration](#configuration)).

## Delivery outbox

The **Delivery outbox** panel sits under the channels on the same page and is visible to every signed-in user; it refreshes every 15 seconds while the page is open and keeps the pages you added with **Load more**.

- Stats: **Pending**, **Sending**, **Sent**, **Failed**, **Dead**, **Last dispatcher tick** (a time, `disabled`, or `never`) and, with the **Notifications** capability, **Lease holder**.
- A warning callout appears when the dispatcher is disabled on this replica (`wazuh_alert_manager.notifications.dispatcher.enabled: false`), and **Last dispatcher errors (n)** lists the last recorded errors (with the **Notifications** capability only).
- **Filter by status** (All statuses or one of the five), then the table: **Event** (the subject in the tooltip), **Channel** (id plus *(direct webhook)* / *(Notifications channel)*), **Target** (`case: <id>` / `alert: <id>` / `report: <id>`, a link that opens the case or alert flyout, with a copy button), **Attempts**, **Status** (tooltip: *Sent <time>*, *Next attempt <time>*, *Claimed <time>*, or *Gave up; an administrator can retry it*), **Last error** (`HTTP <code>: <80-char preview>`, full text in the tooltip), **Created**, and with the **Notifications** capability **Actions** with **Retry** on failed and dead rows.
- Empty states: *Nothing has been queued yet.* / *No <status> entries.*

### Status lifecycle

| Status | Meaning |
|--------|---------|
| `pending` | Queued; due at `next_attempt_at` (immediately when created). |
| `sending` | Claimed by a dispatcher replica. A claim older than 10 minutes (crashed replica) is reclaimed. |
| `sent` | Delivered: a 2xx from the direct webhook receiver, or a successful delivery status from the Notifications channel (an action that reports neither a status nor an error, as email and SNS do, counts as delivered). |
| `failed` | The attempt failed; retried at `next_attempt_at` after **30 s, 2 min, 10 min, 30 min, 1 h** for attempts 1-4. A webhook whose secret cannot be decrypted (no or changed `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY`) is retried after 1 h instead and still consumes an attempt; a transient failure to *read* the secret consumes no attempt (the claim is left `sending` and reclaimed as stale). |
| `dead` | Given up after **5 attempts**, or dead-lettered at once because the channel no longer exists, is disabled, or is blocked by the egress policy (the reason is in `last_error`). |

A **403** from either transport is recorded verbatim in `last_error` with the hint *map role wazuh_alert_manager_notify to the dashboard user* and counts as an attempt.

### Retry an entry

1. Filter by **Failed** or **Dead** (or find the row).
2. Click **Retry** (needs the **Notifications** capability, `settings.notifications`). The entry goes back to `pending`, due now, with its attempt count kept, so a persistent failure is dead again after one more attempt. Repair the channel or the role first.
3. The toast reads **Notification queued for retry** (or **Retry failed** with the reason, for example `is sent; only failed or dead entries can be retried`). Each retry is audited as `notification_retried`.

### Dispatcher

The dispatcher runs on every dashboard replica, but only the holder of the `notification_dispatcher` lease (meta index, TTL = max(3 x tick, 30 s)) delivers; the tick is `wazuh_alert_manager.notifications.dispatcher.tickSeconds` (default 5 s). Each tick claims up to 50 due entries, resolves each channel from the cached settings (30 s cache; other replicas see a save within 30 s), sends through the direct webhook or the inline Alerting `_execute`, and records the outcome. While **Delivery** is off nothing is claimed: entries stay `pending` until an administrator enables notifications. The lease is renewed every 5 deliveries and whenever a third of the TTL has elapsed; if another replica has taken the lease meanwhile, the holder puts its undelivered claims back to `pending` (no attempt counted) and leaves the status doc to the new holder. The last tick's summary (`claimed`, `sent`, `failed`, `dead`, last ten errors) is in the meta doc `notification_dispatcher_status`; an idle tick rewrites it at most once a minute.

Users without the **Notifications** capability (`settings.notifications`) see the outbox without the lease holder and without error texts: each entry's `last_error` is reduced to *Delivery failed (HTTP <code>); an administrator can read the recorded error.* (plus the role hint on a 403), because the recorded text can name the receiver host, the egress-policy reason or up to 200 bytes of the receiver's answer.

## Direct webhooks

### Egress rules

The receiver URL follows the same egress policy as enrichment sources: HTTPS to a public hostname, no `localhost`, no IP literals, no host resolving to a private, loopback or link-local address, no embedded credentials, no redirects (a 3xx is a failure), a 10-second deadline and a 64 KiB response cap. Once `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS` is set, every receiver host must be listed; listing a local-suffix name (`.internal`, `.local`, `.home.arpa`) is the only way to reach a private receiver, and **Insecure transport (lab only)** is honoured only for listed hosts. The policy is identical on Wazuh 5.0 and 4.x.

### Request headers

Each delivery is a `POST` with `Content-Type: application/json` and these headers (operator headers cannot override them):

| Header | Value |
|--------|-------|
| `x-wam-event` | The event id (`case.created`, ..., or `test`). |
| `x-wam-delivery` | A fresh UUID per attempt (a retry gets a new one; the outbox id is not sent). |
| `x-wam-timestamp` | ISO-8601 time the request was signed. |
| `x-wam-signature` | `sha256=<hex>` where `<hex>` is HMAC-SHA256 over the string `"<x-wam-timestamp>.<raw request body>"` with the channel's secret. Absent when the channel has no secret (unsigned). |

### Verify the signature on the receiver

Recompute the HMAC over the **raw** body bytes (do not re-serialise the JSON), compare in constant time, and reject stale timestamps:

```python
import hmac, hashlib, time
from datetime import datetime, timezone

def verify(headers, raw_body: bytes, secret: str, max_skew_seconds=300) -> bool:
    ts = headers.get("x-wam-timestamp", "")
    sig = headers.get("x-wam-signature", "")
    if not sig.startswith("sha256="):
        return False
    signed_at = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    if abs(time.time() - signed_at) > max_skew_seconds:
        return False
    expected = hmac.new(secret.encode(), ts.encode() + b"." + raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig[len("sha256="):])
```

```js
// Node.js (Express with `express.raw({ type: 'application/json' })`)
const crypto = require('crypto');
function verify(req, secret, maxSkewSeconds = 300) {
  const ts = req.get('x-wam-timestamp') || '';
  const sig = req.get('x-wam-signature') || '';
  if (!sig.startsWith('sha256=')) return false;
  if (Math.abs(Date.now() - Date.parse(ts)) > maxSkewSeconds * 1000) return false;
  const expected = crypto.createHmac('sha256', secret).update(`${ts}.`).update(req.body).digest('hex');
  const given = Buffer.from(sig.slice('sha256='.length), 'hex');
  return given.length === 32 && crypto.timingSafeEqual(Buffer.from(expected, 'hex'), given);
}
```

Test vector: secret `secret`, timestamp `2026-01-01T00:00:00.000Z`, body `{"a":1}` signs as `sha256=` + hex of `HMAC-SHA256("secret", "2026-01-01T00:00:00.000Z.{\"a\":1}")`; the unit test `server/lib/notifications/transports.test.ts` pins it.

## Configuration

Everything about channels and bindings lives in the stored settings document (`notification_settings` in the meta index) edited from the page or `PUT /api/wazuh_alert_manager/notifications/settings`; there is no yml key to enable notifications or pre-seed channels. The yml keys that exist (all under the snake_case `wazuh_alert_manager` path in `opensearch_dashboards.yml`):

| Key | Default | Effect |
|-----|---------|--------|
| `wazuh_alert_manager.notifications.dashboardUrl` | unset | Public base URL of the dashboard (for example `https://soc.example.com`) that makes deep links absolute. Must be an absolute `http`/`https` URL (the dashboard refuses to start otherwise) and must include `server.basePath` when one is configured, because `/app/wazuh-alert-manager` is appended as given. Unset = app-relative links. |
| `wazuh_alert_manager.notifications.dispatcher.enabled` | `true` | `false` turns the outbox dispatcher off on this replica; the outbox panel shows the warning callout and entries stay pending unless another replica delivers them. |
| `wazuh_alert_manager.notifications.dispatcher.tickSeconds` | `5` (1-300) | Dispatcher tick; the lease TTL is max(3 x tick, 30 s). |
| `wazuh_alert_manager.sla.escalation.breachNotifyGraceMinutes` | `1440` (0-43200) | Records whose due date passed more than this many minutes before the stamping tick get no `sla.breached` notification; 0 = always notify. |

```yaml
wazuh_alert_manager.notifications.dashboardUrl: https://soc.example.com
wazuh_alert_manager.notifications.dispatcher.tickSeconds: 5
```

Environment variables on the wazuh-dashboard service (never yml): `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` (32+ characters; encrypts webhook secrets) and `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS` (comma-separated hostnames). Fixed, not configurable: 5 attempts, the backoff table, the 10-minute stale claim, the 10 s webhook timeout, the 64 KiB response cap, the 24 KiB report Markdown cap, the 50-entry claim per tick, the 30 s settings cache, and the outbox index name (a fixed index: `lifecycle.*` rollover and retention do not cover it, and there is no purge control).

## Roles

| Who | Needs |
|-----|-------|
| Editing bindings, running **Test**, retrying outbox entries, reading one outbox entry with its payload | The **Notifications** capability (`settings.notifications`): held by `all_access` and `wazuh_alert_manager_admin`, or granted to a custom role under **Settings > Administration > Access** (see [[Building a custom role|Custom-Roles]]). |
| Any signed-in user | May read the bindings (`GET /notifications/settings` answers `redacted: true` with each channel reduced to id, name, kind, enabled and events) and the outbox (redacted as above). Holders of `settings.notifications` get the full masked document; webhook secrets are never returned to anyone, only `secretConfigured`. |
| The channel picker (`GET /notifications/channels`) | Lists `GET /_plugins/_notifications/configs` **as the signed-in user**: needs `notifications_read_access`. Without it the picker shows the **Cannot list Notifications channels** callout and lets you paste a config id; a 403 is never an error toast. |
| Test send through a Notifications channel | Runs **as you**: your account needs `cluster:admin/opendistro/alerting/monitor/execute` (`wazuh_alert_manager_admin` carries the delivery permissions; otherwise `wazuh_alert_manager_notify` or `alerting_full_access`). |
| The dispatcher | Runs as the dashboard service user, which `install.sh` maps to `wazuh_alert_manager_notify`: cluster `cluster:admin/opendistro/alerting/monitor/execute`, `cluster:admin/opensearch/notifications/configs/get`, `cluster:admin/opensearch/notifications/feature/publish`, plus `read` on `wazuh-alert-manager-v2-notifications*`. The reserved `alerting_full_access` is deliberately not used. If the installer had no indexer admin credentials it prints the exact role and mapping JSON to create by hand. |

To create the role by hand (what the installer prints):

```
PUT _plugins/_security/api/roles/wazuh_alert_manager_notify
{
  "cluster_permissions": [
    "cluster:admin/opendistro/alerting/monitor/execute",
    "cluster:admin/opensearch/notifications/configs/get",
    "cluster:admin/opensearch/notifications/feature/publish"
  ],
  "index_permissions": [{
    "index_patterns": ["wazuh-alert-manager-v2-notifications*"],
    "allowed_actions": ["read"]
  }]
}
PUT _plugins/_security/api/rolesmapping/wazuh_alert_manager_notify
{ "users": ["kibanaserver"] }
```

## Audit

Every save writes an activity event `notification_settings_updated` on `system/notification_settings` with a compact `from` / `to` summary (`enabled=<bool>;channels=<n>;<id>:<kind>[(off)],...`). Every manual retry writes `notification_retried`.

## Routes for scripting

All under `/api/wazuh_alert_manager`: `GET` / `PUT /notifications/settings` (PUT is a full replace and needs `settings.notifications`), `GET /notifications/channels`, `POST /notifications/test/{channelId}` (`settings.notifications`; 404 *is not saved. Save the settings first.* for an unsaved id), `GET /notifications/outbox?status=&channelId=&event=&cursor=&limit=` (page 50, limit up to 200, newest first, payload not listed), `GET /notifications/outbox/{id}` (`settings.notifications`; includes the payload), `POST /notifications/outbox/{id}/retry` (`settings.notifications`), `GET /notifications/status` (dispatcher status; `holder` and error texts only with `settings.notifications`). On the wire a webhook `secret` of `""` or absent keeps the stored secret, a string replaces it and `null` clears it; `webhook.contentType` is fixed to `application/json`.

## Known issues

- On Wazuh 4.14.11 and 4.14.12 (OpenSearch Dashboards 2.19.7) the dashboard's own `@osd/config-schema` does not enforce bounded-string request checks, so a hand-crafted API request can pass an empty string or a non-string where a `string({ minLength, maxLength })` is declared. The UI never sends such a request; unknown keys, enums, number bounds and array sizes are still rejected, and authorization is unaffected. Worst case is an empty-titled record or a 500 on that one request. Platform bug, not fixed by the plugin; the matching unit assertions are skipped on that target only. (Applies to the string fields of the notifications routes: channel name, id, URL, headers, outbox cursor.)
- The critical severity band and real notification transports (Slack, Teams, email) are not yet exercised end to end in the lab; delivery is proven against a local receiver.

See also [[Automation Rules|Automation-Rules]] (the **Notify channels** action), [[Reporting]] (scheduled summaries), [[Security Model|Security-Model]] (egress policy and roles), [[Installation]] (`install.sh` grants) and [[Troubleshooting]] ("Notifications stay queued").
