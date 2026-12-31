# Enrichment

Threat-intelligence enrichment lets an analyst ask one or more **enrichment sources** what they know about an indicator (an IP address, domain, URL or file hash) that a record carries, and keeps the answer on that record. It is the same feature on Wazuh 5.0 (findings) and Wazuh 4.x (alerts); the lines differ in which native fields the indicators come from, which native verdict hints the record already carries, and in the built-in **Wazuh CTI catalog (local)** source that exists only on 5.0.

Three things to keep straight:

- **Indicators** are extracted from the projected record by the plugin itself, with no network call. They are listed on the alert flyout **Overview** (panel **Indicators**) and aggregated on the case flyout **Indicators** section.
- **Native verdicts** are hints the Wazuh pipeline already attached to the record (4.x VirusTotal / Maltiverse sibling alerts and CDB IOC rules; 5.0 engine enrichments). They need no configuration.
- **Lookups** are the queries against the sources configured under **Settings > Intelligence > Enrichment**. An analyst runs them from a record, and since 3.0.1 an optional background job can run them for new records (see [Automatic enrichment](#automatic-enrichment)). Automation rules never run one (see [Automation and verdicts](#automation-and-verdicts)).

Lookups run as the signed-in user and need the **Run enrichment lookups** capability (`enrichment.lookup`), which the analyst preset includes. The source configuration, the automatic enrichment settings and the **Test** button need **Enrichment sources** (`settings.enrichment`), which the `all_access` and `wazuh_alert_manager_admin` roles hold. See [[Building a custom role|Custom-Roles]] for other combinations.

## Which indicators are extracted

Extraction is one pure function (`common/indicators.ts`) shared by the browser and the server, applied to the operational record (the projection the sync job wrote, not the raw native document). `full_log` is never scraped. Values are canonicalised before anything else looks at them: IPs are normalised (a trailing port, bracketed IPv6 and IPv4-mapped IPv6 are reduced to the plain address), domains and hashes are lower-cased, a port is stripped from a hostname, and a hash must be a 32, 40, 64 or 128-character hex digest (MD5, SHA-1, SHA-256, SHA-512). Private, loopback, link-local, CGNAT and ULA addresses get a **private** tag.

| Type | Projected fields read |
|------|-----------------------|
| IP address | `data.srcip`, `data.dstip`, `data.win.eventdata.ipAddress`, `agent.ip`, `related.ip`, and `data.hostname` or the host of `data.url` when either is an IP literal |
| Domain | `data.hostname`, the host part of `data.url` |
| URL | `data.url` (plus its host as a separate IP or domain row) |
| File hash | `syscheck.md5_after`, `syscheck.sha1_after`, `syscheck.sha256_after`, `related.hash` |
| User | `data.srcuser`, `data.dstuser`, `related.user` |
| Process | `data.process.name`, `data.audit.exe` |
| Host | `agent.name`, `related.hosts` |

Only **ip**, **domain**, **url** and **hash** can be looked up; user, process and host rows show **n/a** in the Actions column with the tooltip "This indicator type has no lookup sources".

**On Wazuh 5.0.** The finding adapter maps the ECS-style fields onto the same projected names before extraction: `source.ip` / `destination.ip` become `data.srcip` / `data.dstip`, `url.full` (or `url.original`) becomes `data.url`, `dns.question.name` / `url.domain` / `destination.domain` become `data.hostname`, `file.hash.{md5,sha1,sha256}` become `syscheck.*_after`, `process.name` becomes `data.process.name`, and ECS `related.*` is carried over. `data.audit` and `data.win` are always empty on 5.0, so the `data.audit.exe` process row and the `data.win.eventdata.ipAddress` row never appear on a finding.

**On Wazuh 4.x.** The fields are the decoder output as Wazuh indexes it. Two 4.x specifics: the syscheck (FIM) hashes are the `*_after` values, and an auditd SYSCALL record's resolved binary (`data.audit.exe`, with the AVC-style surrounding quotes dropped) becomes a process indicator. A 4.x web-access decoder keeps only the request path in `data.url` (for example `/wp-login.php`); that value is kept verbatim as a URL row but cannot be looked up (tooltip "Path-only URL: no host to look up").

## Native verdicts (no configuration needed)

The **Native verdicts** column (alert Enrichment section, case Indicators section) and the verdict badges in the Overview **Indicators** panel show hints the record already carries. One badge shows the strongest verdict with the hint count; every hint, with its source and detail, is in the tooltip. A separate globe badge carries GeoIP hints ("GeoIP hints come from the native pipeline/engine database and may be stale."). Up to 20 threat matches and 4 GeoIP hints are kept per record.

**On Wazuh 5.0.** The engine's `wazuh.threat.enrichments[]` (ECS `indicator.{id,name,type,provider,feed.name,confidence,tags,software.name}` plus `matched.field`) is projected onto the finding as threat matches from source `wazuh5_engine`. The engine only stamps catalog hits, so every entry is a **malicious** hint from the named provider and feed, with the confidence kept verbatim. GeoIP comes from ECS `source` / `destination` / `client` / `server` / `host` `.geo` and `.as`.

**On Wazuh 4.x.** Three mechanisms:

- **VirusTotal and Maltiverse sibling alerts.** Both shipped integrations write a *separate* alert that references the enriched one. The plugin projects those alerts with `threat.sibling_of` = the original alert id, and when you open the original the flyout fetches their verdicts (`GET /api/wazuh_alert_manager/alerts/{id}/sibling-verdicts`, best effort) and merges them onto the matching indicators. VirusTotal: `positives > 0` or `malicious = 1` is malicious, `found = 0` is unknown, `found = 1` is clean. Maltiverse: the IoC classification maps to malicious / suspicious / clean (`whitelist` or `neutral`) / unknown, and the ECS `data.threat.indicator.*` block supplies the indicator, reference link, confidence and tags.
- **CDB IOC list rules (ids 99901-99920).** The rule id says an IOC list matched but not which field, so every *public* IP, domain, URL and hash of the record gets a malicious hint reading "CDB IOC list rule <id>: <description> (matched field not reported; public values only)". Private addresses and a row whose only field is `agent.ip` get no hint.
- **GeoIP** from the indexer pipeline's `GeoLocation.*` (unattributed; the last IP wins).

The sibling-verdict fetch runs on both lines but only ever finds something on 4.x.

## Configuring sources (Settings > Intelligence > Enrichment)

The page is titled **Enrichment sources**. Opening it and changing it both need the **Enrichment sources** capability (`settings.enrichment`); a user without it sees the callout **Enrichment sources are administered by Wazuh administrators** ("Analysts can still run lookups from alerts and cases with the sources an administrator has enabled."). Nothing about enrichment lives in `opensearch_dashboards.yml`; the whole configuration is the `enrichment_settings` document in the plugin's meta index, edited here or through `GET`/`PUT /api/wazuh_alert_manager/enrichment/settings`.

![Settings > Intelligence > Enrichment on a Wazuh 5.0 build: the built-in Wazuh CTI catalog (local) source and an AbuseIPDB source, each with its Test result](images/settings-enrichment.png)

Before you add a source that needs an API key, set `WAZUH_ALERT_MANAGER_ENCRYPTION_KEY` (32+ characters, for example `openssl rand -base64 32`) on the wazuh-dashboard service and restart it. Keys are encrypted at rest and never returned to the browser; without the env var the page shows the danger callout **Encryption key not configured** and a save that carries a key is refused. How to set it (systemd drop-in or container env): [[Installation#environment-variables-on-the-dashboard-service]].

### Source kinds

| Kind (label) | Indicator types | Credentials | Notes |
|--------------|-----------------|-------------|-------|
| **AbuseIPDB** (`abuseipdb`) | ip | API key required | `GET https://api.abuseipdb.com/api/v2/check?ipAddress=<ip>&maxAgeInDays=90` with the key in the `Key` header. The abuse confidence score is the result score: **>= 75 malicious, >= 25 suspicious, below that clean**. Tags: `country:<cc>`, the usage type, `isp:<name>`, `tor`, `whitelisted`. Link: `https://www.abuseipdb.com/check/<ip>`. |
| **MISP** (`misp`) | ip, domain, url, hash | API key required, plus **MISP base URL** | `POST <base>/attributes/restSearch` (limit 20) with the key as `Authorization`. Any attribute flagged `to_ids` is **malicious**; attributes without the IDS flag are **suspicious**; no attribute is **unknown**, never clean (absence from one MISP is not evidence). Tags are the attribute tag names; the link opens the first event (`<base>/events/view/<event_id>`). |
| **Generic HTTP (JSON)** (`generic_http`) | ip, domain, url, hash | API key optional (used only where a header contains `{apiKey}`) | A `GET` of your URL template with `Accept: application/json`, interpreted through RFC 6901 JSON pointers (details below). |
| **Wazuh CTI catalog (local)** (`wazuh_cti_local`) | ip, domain, url, hash | None | **Wazuh 5.0 only.** Built in: reads the locally synced CTI IoC catalog in `wazuh-threatintel-enrichments*` as the signed-in user. It cannot be added, re-identified or removed, only enabled, disabled and edited; it is enabled out of the box on a 5.0 build and is dropped from the list entirely on a 4.x build. |

At most 20 sources can be configured.

### Add a source

1. Open **Settings > Intelligence > Enrichment**.
2. Below the **Sources** table, pick the kind in the **Source kind to add** dropdown (**AbuseIPDB**, **MISP** or **Generic HTTP (JSON)**) and click **Add source**. The editor panel **New <Kind> source** opens; new sources start **Disabled**.
3. Fill in the fields (next section) and click **Apply**. The source is now in the table but not saved.
4. Click **Save enrichment settings**. The button is enabled only while there are unsaved changes and the editor is closed. The footer reminds you: "Changes apply after "Save enrichment settings". Lookup types available: ip, domain, url, hash."
5. Click **Test** on the row to confirm credentials and egress (see [Testing a source](#testing-a-source)), then switch **Enabled** on and save again if you created it disabled.

The **Sources** table columns are **Source** (name and id; the built-in source carries a **built in** badge), **Kind**, **Indicators**, **Credentials** (**Configured**, **Not set**, **None needed**, **New key pending save**, **Key cleared (pending save)**), **Enabled** (switch) and **Actions** (**Test**, pencil **Edit**, trash **Remove**; the built-in source has no Remove).

### Editor fields

| Field | Applies to | What it does |
|-------|-----------|--------------|
| **Name** | all | Display name, up to 120 characters; defaults to the kind label. |
| **Id** | all | 1-64 lower-case letters, digits, `-` or `_` ("Used in cache keys and lookups."). Unique and immutable once saved; `wazuh_cti_local` is reserved for the built-in source. |
| **Enabled** | all | Only enabled sources answer lookups. |
| **Indicator types** | all | Checkbox group limited to what the kind can answer (AbuseIPDB: ip only). At least one is required; defaults to the kind's full capability. |
| **MISP base URL** | MISP | The server root (trailing slashes are stripped); validated by the egress policy at save time. |
| **URL template** | Generic HTTP | The `GET` URL with the mandatory `{value}` placeholder and an optional `{type}` (both URL-encoded). Placeholders are allowed in the path and query only, never in the scheme or host; the template must be a valid HTTPS URL under the egress policy. Default: `https://intel.example.com/api/lookup?type={type}&q={value}`. |
| **Headers** | Generic HTTP | One per line, `Name: value`. A value may contain `{apiKey}` to insert the stored key (placeholder example `Authorization: Bearer {apiKey}`); if a header needs the key and none is stored, the lookup errors. Values are single-line, up to 2048 characters. |
| **Verdict pointer** | Generic HTTP | RFC 6901 pointer (for example `/data/verdict`) to the raw verdict value. |
| **Score pointer** | Generic HTTP | Pointer to a 0-100 score; it decides the verdict (75 / 25 thresholds) when no verdict pointer matches. At least one of verdict pointer or score pointer is required. |
| **Tags pointer** | Generic HTTP | Pointer to an array of strings (at most 25 kept). |
| **Link pointer** | Generic HTTP | Pointer to an http(s) URL shown to analysts as the report link; anything else is dropped. |
| **Verdict map** | Generic HTTP | One per line, `rawValue=verdict`, where verdict is `malicious`, `suspicious`, `clean` or `unknown`. The raw value is matched exactly, then lower-cased; a raw value that already is one of the four verdict words needs no mapping. |
| **Insecure transport (lab only)** | MISP, Generic HTTP | Switch between **Verified HTTPS only** and **Allow plain HTTP / self-signed certificate (lab only)**. Honoured only for hosts listed in `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS`: plain http for any listed host, a self-signed certificate only for a listed local-suffix name. |
| **API key** | AbuseIPDB, MISP, Generic HTTP | Write-only. Leave blank to keep the saved key (badge **Configured**); paste a value to replace it; **Clear saved key** removes it on the next save (badge **Will be cleared**; **Keep saved key** undoes that). Hidden for the built-in source. |
| **Cache verdicts for (seconds)** | all | 60 seconds to 30 days (2,592,000); default 3600. |
| **Timeout (ms)** | AbuseIPDB, MISP, Generic HTTP | 1000 to 30000; default 8000. Not shown for the built-in source. |

![The source editor open on the AbuseIPDB source](images/settings-enrichment-editor.png)

**Cancel** discards the editor; **Apply** puts the source in the table (still unsaved).

### Testing a source

**Test** is available only for a saved source (tooltip "Save first" otherwise). It looks up a fixed, benign value for the source's first supported type (`8.8.8.8`, `example.com`, `https://example.com/`, or the MD5 of the empty file `d41d8cd98f00b204e9800998ecf8427e`), regardless of the **Enabled** switch and bypassing the cache, so an administrator can verify credentials and the egress policy without storing anything. The result is a callout:

- **<name>: reachable** - "Looked up `<value>` (<type>):" with the verdict badge, **score N** when the source gave one, the source's summary line, and an **open** link to the source's report when it provided one. On a 5.0 build the built-in source shows **open CTI Explorer** instead.
- **<name>: test failed** with the error text (a policy refusal, an HTTP status, a timeout, a missing key, or for the built-in source the catalog or role message quoted below).

### Egress policy and `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS`

Every remote source (AbuseIPDB, MISP, Generic HTTP) is fetched through the plugin's bounded egress client, the same one direct webhooks use (see [[Security Model]]):

- HTTPS to a **public hostname** by default: `localhost`, IP literals, and any host that resolves to a private, loopback, link-local, CGNAT or multicast address are refused. The hostname is resolved before connecting and the resolved addresses are checked again.
- Redirects are never followed (a 3xx is an error), the per-source **Timeout (ms)** applies to the whole request, and the response body is capped at 512 KiB.
- `WAZUH_ALERT_MANAGER_EGRESS_ALLOWED_HOSTS` (comma-separated hostnames, an environment variable on the wazuh-dashboard service, never yml) narrows egress. **Once it is set, every source host must be listed, including `api.abuseipdb.com`.** The page header shows the current list as "Currently allowed hosts: ..." or "No allowlist is set, so every public HTTPS host is permitted."
- Listing a **local-suffix name** (`.internal`, `.local`, `.home.arpa`) is the one escape hatch for a private source such as an on-premises MISP: a listed local-suffix name may resolve to a private address, and with the source's **Insecure transport (lab only)** switch on it may use plain http or a self-signed certificate. `localhost` and IP literals stay refused even when listed; any other listed host keeps the public-address rule.

The policy is applied when the settings are saved (a bad URL is a 400 naming the source) and again at every lookup. The built-in CTI source makes no outbound request at all: it is an indexer search.

### The built-in Wazuh CTI catalog (local) source (Wazuh 5.0)

On a 5.0 build the row **Wazuh CTI catalog (local)** (`wazuh_cti_local`, badge **built in**) is present and enabled before anyone saves anything; it is only written to the settings document when an administrator toggles or edits it. It searches `wazuh-threatintel-enrichments*` with the CTI Explorer's own query shape: a case-insensitive exact match on `document.name`, plus for an IP a prefix match on `<ip>:` over `connection` records; the checksum document `__ioc_type_hashes__` is excluded. At most 20 hits are read.

- A hit is **malicious** with score = the highest confidence among the hits (`high` 90, `medium` 60, `low` 30, or a numeric 0-100), tags `feed:<name>`, the catalog tags and `software:<name>`, and the summary "N CTI catalog record(s) (<types>) from <providers>, confidence N".
- A miss is **unknown** ("Not in the local Wazuh CTI catalog"), never clean, and only when the catalog actually holds records. If it is empty or absent the source errors with "The local CTI catalog (wazuh-threatintel-enrichments*) is not available on this install (Wazuh 5.0 with a synced CTI catalog is required)." rather than caching an unknown for the TTL.
- A 403 errors with "No read access to wazuh-threatintel-enrichments*; map the wazuh_alert_manager_native_read role (install.sh) to this user." The search runs **as the signed-in analyst**, so the installer-created `wazuh_alert_manager_native_read` role (read on `wazuh-states-*` and `wazuh-threatintel-enrichments*`) must be mapped to every analyst who should get CTI verdicts, not only to the dashboard's indexer user (`install.sh` maps the latter and prints the `rolesmapping` call for the former; see [[Installation]]).
- The result carries no external link. Instead, on a 5.0 build every lookupable indicator row gets a **CTI Explorer** link ("Open the Wazuh CTI Explorer and search the local catalog for <value>") that opens `/app/cti-explorer`; paste the value there, the link does not pre-fill it.

**On Wazuh 4.x** none of this exists: the source is removed from the effective list (even a stored toggle), and no **CTI Explorer** link is rendered.

## Automatic enrichment

Off by default. Under **Settings > Intelligence > Enrichment**, the **Automatic enrichment** panel turns it on and sets:

| Setting | Default | Meaning |
|---------|---------|---------|
| **On / Off** | Off | Whether the job looks anything up. |
| **Minimum severity** | High or higher | Severity floor. Level bands on Wazuh 4.x (0-3 low, 4-6 medium, 7-11 high, 12+ critical), severity labels on 5.0. |
| **Indicator types** | ip, domain, url, hash | Which indicator types are looked up. A type is only looked up when an enabled source supports it. |
| **Lookups per run** | 20 (1-200) | Lookups that ask a source, per run. Answers served from the cache do not count. |
| **Maximum record age (minutes)** | 60 (5-10080) | Older records (event time) are left alone. |

The settings are saved with **Save enrichment settings** in the same `enrichment_settings` document as the sources. Next to the switch the page shows the last run: records, lookups, cache hits, records that got a verdict, an estimate of what is waiting, and recent errors (`GET /api/wazuh_alert_manager/enrichment/auto/status`, needs `settings.enrichment`).

How it works:

- One dashboard replica runs the job (a lease), every `wazuh_alert_manager.enrichment.auto.tickSeconds` (default 30). `wazuh_alert_manager.enrichment.auto.enabled: false` in `opensearch_dashboards.yml` switches the job off on that replica regardless of the setting.
- Each run takes recent records at or above the floor that carry no verdict yet (no stored verdict and no native one), oldest ingestion first, and looks up at most 5 indicators per record through the same path as the flyout: the cache, the per-source **Enabled** switches, the egress policy and the stored `enrichment` object are identical. Private and reserved addresses and path-only URLs are never sent.
- A record is attempted once. If every source failed, nothing is written to the record and it is retried on later runs, three attempts in all. A source that keeps failing shows under **Recent lookup errors**.
- Each lookup writes the same `enrichment_lookup` audit entry as a manual one, with `system:enrichment` as the user.
- Changing the floor, the types or the age applies to records still inside the age window.
- The job has its own timer and only reads the projection, so it does not slow down sync.

## Running a lookup from the alert flyout

1. Open the record from the queue and pick **Enrichment** in the section rail (group Investigation). The rail badge shows the number of stored verdicts once there are any.
2. The panel **Enrichment lookups** lists one row per lookupable indicator with columns **Type**, **Value** (copy button, **private** tag where applicable, tooltip "From <fields>"), **Native verdicts**, **Lookups** and **Actions**. The status line reads "Last updated <time> (N stored verdicts)." or "No lookups stored on this record yet.", followed by "Lookups run through the configured enrichment sources and are stored on the alert record." ("finding record" on 5.0).
3. Click **Lookup** on a row, or **Lookup all (N)** to run every lookupable row one after the other (serially, because each lookup writes the record).
4. Read the **Lookups** cell: one badge per source, `<source>: <verdict> <score>` coloured red (malicious), amber (suspicious), green (clean) or hollow (unknown), with a pop-out icon ("Open <source> report in a new tab") when the source returned a link. The tooltip lists the verdict and score, the summary, the tags, "checked <time>" (with "(cached)" when the answer came from the cache) and "stored on the record". A source that failed shows `<source>: error` with the reason in its tooltip, beside whatever was stored before. If no enabled source supports that type the cell shows the warning "No enrichment source is enabled for this type (Settings > Enrichment)." and nothing is written.
5. Use the refresh icon ("Bypass the cache and ask every source again") to force a fresh answer.

![The Enrichment section of a finding after Lookup all: one stored verdict per enabled source for the source address, native verdicts and the CTI Explorer link](images/alert-enrichment.png)

What happens server-side (`POST /api/wazuh_alert_manager/enrichment/alerts/{alertId}/lookup`): the value must be an indicator the record (or, on 4.x, its VirusTotal / Maltiverse siblings) actually carries, else the request is refused with `"<value>" is not a <type> indicator of alert <id>.`; every enabled source that supports the type runs in parallel, each with its own status so one failing source never fails the lookup; successful results are merged into the record's plugin-owned `enrichment` object (one item per source, type and value, newest first, at most 50 items, 10 tags each; an error leaves the previous item in place), `enrichment.worst_verdict` is recomputed (malicious > suspicious > clean > unknown), the write is a guarded partial update, and an `enrichment_lookup` audit entry (`<type>:<value>`) is appended to the record's **History** (and to the case **Timeline** as **Enrichment** when the record is linked to a case). The `enrichment` object is a plugin-owned field, so a background resync never overwrites stored verdicts.

If the stored API keys cannot be decrypted (the encryption key is missing or was rotated), the sources that need a key error individually while key-less sources, including the local CTI catalog, still answer. Re-save the affected keys under Settings > Enrichment.

The **Overview** section also shows the outcome in the Triage group: the row **Enrichment verdict** with the worst verdict badge and "N stored verdicts", or "Not looked up".

## What is cached and for how long

Every successful answer from a source is written to the fixed index `wazuh-alert-manager-v2-enrichment-cache`, one document per source id, source configuration fingerprint, indicator type and canonical value (the document id is a SHA-256 of that key). `expires_at` is the lookup time plus the source's **Cache verdicts for (seconds)**, so changing the TTL affects new entries only. A later lookup of the same value through the same source, from any record or any case, is served from the cache until it expires (the badge tooltip says "(cached)"). The refresh icon skips the cache and overwrites the entry; the **Test** button never reads or writes it.

The fingerprint covers the source kind, base URL, URL template, header *names*, the four pointers and the verdict map. Changing any of them means old answers are never served again under the new configuration; changing only the name, key, timeout, indicator types or enabled flag keeps the cache. A cache write failure (index not yet provisioned, write denied) is logged and does not fail the lookup. There is no cache management UI; entries age out or are overwritten.

## The queue badge and the Enrichment verdict filter

On the alert queue (**Alerts** on 4.x, **Findings** on 5.0) the **Rule** column shows a red **malicious** or amber **suspicious** badge under the rule description when the record's stored `enrichment.worst_verdict` is one of those (tooltip "Stored enrichment verdict: <verdict> (N lookup result(s))"). Clean and unknown records get no badge.

The filter panel row **Enrichment verdict** (**Any** / **Malicious** / **Suspicious** / **Clean**) filters on the stored worst verdict; apply it with **Apply** like any other filter. `unknown` is not a filter value. The queue CSV export carries the same value in its `enrichment.worst_verdict` column.

Only verdicts stored by a per-record lookup drive the badge and the filter. Native verdict hints and case-level session lookups do not.

## The case Indicators section

1. Open a case and pick **Indicators** in the section rail (group Evidence). The section is fetched when first opened and refetched only when the linked-record set changes.
2. The caption reads "N indicator(s) across M linked alerts" ("linked findings" on 5.0). The aggregation reads at most 5000 evidence relationships; beyond that the callout "Only the first 5000 linked alerts were aggregated." appears. Up to 20 record ids are kept per indicator row.
3. Columns: **Type**, **Value**, the record count (**Alerts** on 4.x, **Findings** on 5.0), **First seen** / **Last seen** (folded into one **Seen** column on a narrow flyout), **Native verdicts**, **Lookups** and **Actions** (**Lookup**, the refresh icon, and on 5.0 **CTI Explorer**).
4. Buttons: **Copy all** (one value per line), **Refresh**, and **Lookup all** ("Look up every IP, domain, URL and hash through the configured enrichment sources (results are shown here and cached, not stored on the case)"), which runs up to three lookups at a time.

![The Indicators section of a case: every indicator across the linked findings with counts, first/last seen and stored verdicts](images/case-indicators.png)

Case-level lookups go through `POST /api/wazuh_alert_manager/enrichment/lookup` and are **session-only**: they populate the cache and are shown while the flyout is open, but nothing is written to the case or to the linked records. The stored badges in the **Lookups** column come from the linked records' own `enrichment.items` (one per source, newest wins), so to persist a verdict open the record and run the lookup there. The case report (**Report > Download Markdown / HTML**) includes an **Indicators** section with the native hints and stored verdicts, and an **Enrichment verdicts** table (indicator, type, source, verdict, score, tags, checked time and the records that carry it).

## Automation and verdicts

Automation rules (**Settings > Workflow > Automation rules**) never perform a lookup: the evaluator imports nothing from the egress client, so a rule can never stall on a slow or failing intelligence source.

Since 3.0.1 a rule can read a verdict that is already on the record. The **Enrichment verdict** match condition compares the record's worst verdict (stored lookups and native matches). A record that has a verdict at ingestion is evaluated then; a record that gets one later, from an analyst's lookup or from automatic enrichment, is put back into the automation queue for the rules that carry the condition, and each rule acts on a record at most once. Use the rule's **Notify** action to be told about a malicious verdict. See [[Automation Rules]].

Entity predicates of kind hash, domain and URL use the same canonical forms as indicator extraction, so a predicate value matches the extracted indicator byte for byte, but that comparison is local to the record.

## Limits at a glance

| Limit | Value |
|-------|-------|
| Sources | 20 (ids 1-64 chars, names up to 120) |
| Lookup types | ip, domain, url, hash |
| Cache TTL per source | 60 s to 30 days, default 3600 s |
| Timeout per remote source | 1000-30000 ms, default 8000 ms |
| Response body per remote source | 512 KiB |
| Stored items per record | 50, 10 tags each; summary 2048 chars |
| Tags per lookup result | 25 |
| Native threat matches / GeoIP hints per record | 20 / 4 |
| Linked records aggregated per case | 5000 |
| Local CTI catalog hits read (5.0) | 20 |
| Automatic enrichment: lookups per run / indicators per record / attempts per record | 20 by default, up to 200 / 5 / 3 |

## Not available

- No dedicated notification event for a malicious verdict (use an automation rule with the **Enrichment verdict** condition and a **Notify** action), no verdict condition on correlated-burst rules, and no automatic re-check of a record that already has a verdict.
- No provider kinds other than AbuseIPDB, MISP, Generic HTTP (JSON) and the 5.0 local CTI catalog (no VirusTotal, Maltiverse, OTX, Shodan, GreyNoise or urlscan lookups; the 4.x VirusTotal / Maltiverse *native hints* are read, not queried). Generic HTTP is `GET` + JSON only.
- No lookups for user, process or host indicators, nor for path-only URLs.
- No clean verdict from MISP or the local CTI catalog; no `unknown` option in the queue filter.
- No bulk lookup from the queue, no CSV of per-indicator verdicts, no cache browser or clear-cache button, no per-source rate limiting, no key re-reveal, no proxy, no redirect following and no custom CA upload.
- On 4.x there is no local CTI source and no **CTI Explorer** link; on 5.0 the link does not pre-fill the searched value.
