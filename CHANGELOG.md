# Changelog

Versions follow the plugin's own `version_major/minor/patch` (shown in Zoraxy's plugin list).

## Unreleased
**Test Connection says when the WAF rule is in place, and no longer trusts Cloudflare's count of rules using a list.** *Why:* it reported only problems about the rule, so a working one left no line at all, next to a list "used by 0 rules". That 0 is Cloudflare's own counter, which can be 0 for a list an active rule uses.
- A line confirms the plugin's rule: switched on, its action, using the list. It warns if that rule is switched off, only logs, or has another expression.
- **Fixed: the warning that other rules use the list** relied on the same counter and could stay silent, for example for an allow rule. The zone's rules are now read directly and the rules named, also in the test of several zones. Rules in another zone are still known only from Cloudflare's counter.
- **Fixed: a ban is no longer recorded as `blocked` while the plugin's rule is switched off in Cloudflare.** *Why:* nothing is blocked then, so it was the same false report as a missing rule. The rule is still left off. The address goes on the list, the action is `error` (or `partial` if something else took the ban), the settings page says why, and waiting blocks complete within about half an hour of switching the rule on.

## 0.6.3-rc1 — 2026-12-30 (release candidate, not a stable release)

Includes the two changes below.

### Scanner file names and settings layout

**More scanner file names recognised, and a clearer settings page.** *Why:* the September and October 2026 Zoraxy logs (about 46,500 outside requests) showed probes for files that nothing recognised.
- **New names, in the existing families (no new switch, nothing to migrate):** `docker-compose*.yml`, `Dockerfile`, `serverless.yml`, `terraform.tfvars`, `rclone.conf` and `/config/aws.*` (app-config); `secrets.json/yml`, `credentials.ini/js`, `key.pem`, `server.key`, `master.key`, `gcp-key.json`, `firebase-adminsdk*.json`, `sa.json` (credential-file); `.git-credentials`, `.gitconfig`, `.gitmodules` (vcs); `.bashrc`, `.terraform.lock.hcl` (credential-dotfile); `.codex/`, `.windsurf/`, `claude_desktop_config.json` (agent-config); `wp-content/debug.log`, `laravel.log`, `/_environment`, `/_debugbar/` (panel-and-debug); an Exchange export-tool page and Jira `pom.properties` probes (edge-and-server-exploits). All at the site root, so a git forge showing a repository is not affected.
- **Checked on the two logs:** every new match was an outside address, none from the local network, and every one of the 163 addresses was already banned by an older rule. The new names only bring the ban earlier.
- **Left out on purpose** because real applications serve them: `config.json`, `config.js`, `env.js`, `settings.json`, `appsettings.json` (Blazor), `/graphql`, a bare `/credentials`.
- **Settings page:** *Scanner path detection* shows five groups (secrets and credentials; source code, developer and CI tooling; diagnostics and admin pages; known exploit paths; attack strings), one tick each, with the individual families under *Fine-tune*. Saved settings are unchanged.

### WAF rule failures reported honestly
**A WAF rule that is missing is no longer reported as a working block.** *Why:* after a server rebuild the WAF rule name was back at its default, so the plugin did not recognise its own rule. The zone was at its limit of custom rules, Cloudflare refused another one (error 50001) for a whole day, and every ban was still recorded as `blocked`. The bans worked only because the old rule still used the list.
- **Fixed: a rule failure counts.** If the rule cannot be added or checked, the address still goes on the list, but the action is `error` (or `partial` if another zone, account or Zoraxy took the ban), a notice stays on top of the settings page, and the block is retried until the zone has a working rule. **Expect `error` or `partial` where such bans used to say `blocked`.** Before, a failed read of the rules was also called `blocked`; it is now retried after a minute.
- **The rule is found again after a settings reset.** With no stored ID and no rule of the configured name, a rule whose whole expression is exactly `(ip.src in $<list>)` is used as it is. It is not renamed, its action is not changed and its ID is not stored, because the plugin cannot know that it created it. Set *WAF rule name* to its name to have it managed again. Rules with any other condition and `skip` rules are never considered; several matches, or one that is switched off or only logs, are reported and nothing is written.
- **Test Connection warns** when no rule does the job and the zone is at its rule limit. The limit is read from Cloudflare (optional token permission `Zone → Zone → Read`); without it the page warns from 5 rules on and says the limit is not known.
- **Skipped local addresses no longer flood the journal and the history.** *Why:* one local device made up nearly all of the plugin's log lines and pushed real bans out of `zoraxy_actions.jsonl` within a day. The first `skipped-invalid-ip` of an address is recorded at once, repeats are counted and recorded about once an hour (`N more since ...`), and at most 50 addresses are listed one by one. Counts not yet recorded are lost if the plugin stops.
- **Saving a changed block action** now says that Cloudflare gets it at the next real block.
- `testbench/fakecf` answers a full zone with the real error 50001 (it used 20120) and can report the zone's limit (`"zone_read": true`).

## 0.6.2 — 2026-12-28

**More known exploits recognised, and two weak spots fixed.** *Why:* the paths and strings the plugin recognises are a hand-kept list, and a review against public scanner lists (CISA's exploited vulnerabilities, nuclei's templates, the OWASP Core Rule Set) found whole kinds of well-known probes missing. Of the 557 exploited vulnerabilities that nuclei can test over HTTP, the plugin recognised a request for 77 before this change and 123 after it.
- **New family `edge-and-server-exploits`:** the exploit pages of F5, Cisco, Fortinet, Ivanti/Pulse and Citrix appliances, ColdFusion, WebLogic, JBoss, Confluence, vCenter, SharePoint, OFBiz, Liferay and ThinkPHP, home-router exploit pages (`/boaform/`, `/GponForm/`, `/cgi-bin/luci`, …), and `/web.config`, `/elmah.axd` and `/WEB-INF/` at the site root. A product's login page is not in it, because a real site may serve one. Own switch on the settings page.
- **New attack strings:** Shellshock, `php://` `phar://` `expect://`, `win.ini` and `boot.ini`, SQL delays (`sleep(`, `pg_sleep(`, `waitfor delay`), Spring4Shell and PHP-CGI argument injection (CVE-2024-4577). The `X-Middleware-Subrequest` header (Next.js, CVE-2025-29927) and Shellshock in a header are refused too.
- **New switch `attack-strings`** for all the attack strings, which had none: an application that legitimately sends one of them no longer has to live with the bans. 
- **Fixed:** `/.vscode/`, `/.idea/` and `/.config/` matched anywhere in a path and flagged people reading a repository through a git forge. They now match at the site root only.
- Not added on purpose, because real sites serve them: `/phpmyadmin`, `/adminer.php`, `/jolokia`, `/h2-console`, `/solr/`, `/manager/html`, `/owa`, `/autodiscover`, `/graphql`, `/metrics`, any `*.php` and `/.well-known/*.php`. Nothing to migrate: replace the binary and restart Zoraxy once.

### Also in 0.6.2: distinct missing pages
**A visitor who asks for ten different pages that do not exist is banned, with no list of paths to keep up.** *Why:* the plugin recognises scanners by lists of paths, and a list is always behind the newest scan. The older error rule (30 errors in 60 seconds) counts every error, so a small sweep stays under it and a client retrying one dead address can reach it.
- Counts different pages that answered 404 (host and path, query and letter case ignored) per client address over the same window as the error rule. The tenth is the trigger, so a sweep of 50 pages is stopped at the tenth instead of the thirtieth. Ban reason: `10 different missing pages (404) within 60s`.
- Not counted, so a page with broken links is not taken for a sweep: anything but 404, the same page asked again, images, scripts, styles, fonts and media, and `/`, `/favicon.ico`, `/robots.txt`, `/sitemap.xml`, `/ads.txt`, `/manifest.json`, `/apple-touch-icon*`, `/sw.js`.
- Works from the access log, so the request that makes the tenth is already answered. No new setting; the never-ban list does not apply to it, as for the error rule. The threshold is fixed at ten (what CrowdSec's http-probing uses).
- **Not tested:** against a real month of traffic. Watch for crawlers that follow many dead links on one site: they can now reach the limit with ten different pages instead of thirty errors.
- **New script `scripts/missing-pages-bans.sh`:** lists the bans made by the ten-different-missing-pages rule and, given Zoraxy's access log, the paths and commonest user agent behind each, with client addresses shown as letters. Use it after the install to spot a false ban (a crawler or an ordinary visitor with dead links).

## 0.6.1 — 2026-12-25
**Better recognition of SSRF and injection probes, and one false match fixed.** *Why:* since v0.6.0 a match refuses the visitor at once, so a loose pattern costs more than it did. A review of the exploit patterns with sample requests found one that was too loose and several well-known probes that were missed.
- **Fixed, a visitor could be banned for ordinary words:** the pattern `union.*select` matched `/student-union/selection`, a search for "trade union may select", and even a host name containing "union" with a path containing "select". It now needs the two words together, as SQL has them, and something to select.
- **Also fixed:** `file://` no longer matches inside a longer word such as `profile://`.
- **New probes recognised:** `metadata.google.internal` as a request target, `gopher://` and `dict://`, `${jndi:` and its common disguise, `/proc/self/environ` (also `cmdline` and `fd`), `/etc/shadow`, two or more encoded steps up (`..%2F..%2F`), and Interactsh and Burp Collaborator callback addresses.
- These patterns look at the decoded request (decoded twice), so other encodings of the same probe match too, and only at the request, not the host name or user agent. The ban reason names the pattern, for example `exploit-pattern-match in request line (jndi)`.
- **Headers are checked too**, on hosts the plugin is assigned to: `${jndi:`, callback addresses and `metadata.google.internal` in any request header (`Referer`, `User-Agent`, `X-Forwarded-Host`, ...). Cookies and authorization headers are skipped, and header content is never logged; the ban reason is `exploit-pattern-match in request header (...)`.
- **Left out on purpose:** private addresses, `localhost`, `;`, `|`, `$(`, `{{` and a single encoded `..%2F`. Ordinary requests contain them. A request's body stays out of reach: Zoraxy does not show it to plugins.

No settings change and nothing to migrate: replace the binary and restart Zoraxy once. Rollback is putting the old binary back.

## 0.6.0 — 2026-12-25
**Scanners can be refused before they are served.** *Why:* a ban made from the access log always comes after the request it is made for, and a short sweep is nearly over by then. In one month of a real log the recognised path also came late in a sweep, typically fifth, because the best-known ones are often answered or removed before they reach the log.
- Assign the plugin to a tag in Zoraxy (*Plugins*, *Plugin Map*) and Zoraxy asks it about each request on those hosts. A recognised path is answered `403` without reaching the application, everything after it from that address is refused, and the ban follows within milliseconds. Not assigned, nothing changes. The plugin's page shows whether it is in use. New action source: `inline`.
- Zoraxy waits for the plugin's answer without a time limit, so the plugin checks every 5 seconds that it still answers and stops itself if it does not. Requests then pass, and nothing is banned until it is started again.
- The plugin's type is now *Router* (it was *Utilities*), because only a router plugin can be assigned to a tag.
- **Stricter by default:** `/php.php`, `/i.php` and `/pi.php` at the site root join *PHP diagnostics pages*, and a new family, *application configuration and PHP backup copies* (`/config/database.yml`, `/sites/default/settings.php`, `/.my.cnf`, `config.php.bak`, ...), has its own switch. Nearly all of these were asked for only by addresses that were scanning.
- `testbench/scripts/sweep.py` assigns the plugin when the build supports it. On the bench, 0 of 130 requests of a sweep were served, against 16 with v0.5.0.
- `testbench/scripts/inline.py`: sends the requests of a real access log through a private Zoraxy, shows what a build refuses, and freezes, kills and hangs the plugin. With 20 real sweeps (1,510 requests), 34 requests were served, against 287 with v0.5.0.
- Not covered: a crawler that only downloads a site's own scripts to search them for keys asks for no recognisable path.

No settings change and nothing to migrate: replace the binary, restart Zoraxy once, then assign the plugin to a tag. Rollback is taking it off the tag and putting the old binary back.

## Unreleased (scripts only; no plugin change)
- `scripts/forensic-report.sh` v2.14.0. **Fixed:** the platform status counted only `action: blocked`, so bans that one layer took and the other did not (`action: partial`, for example every ban while the Cloudflare token fails) were missing; they are counted now and split by layer, so **expect a higher figure**. "Errors/warnings" also matched request paths containing words like "error"; failures are now grouped by message with a count and first and last time. The burst section follows `LAN_V4_REGEX` instead of assuming 192.168.x.x. **Added:** a **Rotating Clusters** section (addresses of one /16 active together, with the paths they asked for), the probe-like paths requested from outside, a warning when the journal does not cover the whole month, and `OFFLINE_EXPECTED_RE`. **Changed:** the log is streamed instead of copied to `/tmp` first, because `/tmp` is often held in memory and a copy of a 1 GB log could exhaust a small container that also runs Zoraxy (same numbers); up to 100 burst rows (was 30) and 100 blocked clients (was 40). `scripts/README.md` updated.
- `scripts/forensic-report.sh` v2.13.0: an optional **security response headers** check in the platform status (`HEADER_CHECK=1`; off by default, so nothing changes for existing installs). It lists proxied host names that do not send common security headers and those that show a `Server` or `X-Powered-By` banner, a version number apart from a product name. Its own requests carry a dedicated user agent and are left out of every report count. No new requirement: no jq or curl. Tested with Zoraxy 3.3.5 over HTTPS, plain HTTP only (port 80 and another port), IPv6 and in Docker. `scripts/README.md` updated.
- `scripts/forensic-report.sh` v2.12.1: platform status gains a **key** column under TLS certificates (RSA-2048, EC P-384, ...). From Zoraxy 3.3.6 the ACME default key type is ECDSA P-384 (upstream PR #1414) and older certificates switch at their next renewal; the column shows which have switched. "Release installed" now prefers `.zoraxy-release-tag` next to the Zoraxy binary (written by the proxy updater from setup-lxc-proxy 3.6.4), with the updater log as fallback.
- `scripts/forensic-report.sh` v2.12.0 (public edition): a new **Request Bursts from External Addresses** section, so a scripted sweep that Zoraxy served and proxied no longer disappears between the attack tables (it is one row: requests in the busiest window, proxied versus refused, probe-like paths, main target); plugin stops by Zoraxy are counted apart from plugin crashes; a target that was already offline at the start of the month gets its true start from the previous month's journal; the month, log and report directories and the recipient are configurable (`FORENSIC_MONTH`, `BURST_*`). The report is otherwise unchanged: run on the same real logs, the public and the maintainer's own editions give the same report apart from site-specific defaults. `scripts/README.md` updated.

## 0.5.0 — 2026-12-24
**Plugin: the ban in Zoraxy no longer waits for Cloudflare.** *Why:* sweeps had become as short as the ban was slow (3 to 5 s), so most of a sweep was served before the ban landed. The plugin made four or more Cloudflare calls, one after another, before it banned in Zoraxy, and did not read the log meanwhile.
- With *Also ban in Zoraxy* on, the address is banned in Zoraxy first and at once; the Cloudflare block follows in the background. A second scanner is noticed while the first is still on its way to Cloudflare. New journal line: `ban: <address> banned in N Zoraxy access rule(s) M ms after detection`.
- **A block Cloudflare did not take is retried** until it does (only at the account that failed), also across a restart, instead of being skipped until the re-block cooldown passed. When it succeeds a `synced` action is recorded. A waiting block is dropped if the plugin is switched off or to dry run, if the ban was lifted by hand in Zoraxy, or once it is older than the block expiry. New file next to the binary: `cloudflare_pending.json`. Older versions ignore it, so rollback is unchanged.
- The calls for one address at one Cloudflare account now share a 20 s limit (it was 20 s per call).
- Expiry no longer holds up new bans in Zoraxy.
- `testbench/scripts/sweep.py`: measures, on a private throwaway Zoraxy, how much of a sweep is served before the ban lands, for one or more plugin builds, and `replay.py` does it with sweeps from a real access log; `fakecf` can now answer slowly.

No settings change and nothing to migrate: replace the binary and restart Zoraxy once, as in `docs/UPGRADING-0.4.0.md`. Rollback to 0.4.0 is putting the old binary back.

## 0.4.0 — 2026-11-11 (tested as release candidate rc2; see `docs/UPGRADING-0.4.0.md`)
**Why:** two things in one release. Issue #5 asked for more than one Cloudflare account and domain. And seven months of real access logs showed where scanner detection could be both earlier and wider. Read `docs/UPGRADING-0.4.0.md` before upgrading: it covers install, **mitigation**, **rollback** and what was tested.

**Security**
- Closes two CodeQL "reflected cross-site scripting" alerts in the vendored Zoraxy plugin glue (`mod/zoraxy_plugin/embed_webserver.go`): the CSRF token Zoraxy passes in a request header was written into the settings page as received. It is now checked against a plain-token pattern first and replaced by the existing placeholder otherwise. The header normally comes from Zoraxy itself and a browser cannot be made to send it cross-site, so the practical risk was low; the scanner was right that the code did not check it.

**Improvements**
- **Several Cloudflare accounts and domains.** Up to three accounts (tabs *Cloudflare Account 1, 2, 3*), each with its own token, Account ID, IP list, rule name and block action, and up to five zones (a zone is one domain) per account: fifteen domains in all. One failing account never stops the others: new result **partial**, naming the account. Expiry runs per distinct list. A single-account setup behaves exactly as before and its settings file is not changed.
- **Three new families of scanner paths, each with its own switch:** known exploit endpoints (PHPUnit, Laravel Ignition, Yii debug, laravel-filemanager, a WordPress plugin hole, scanner "-notfound" canary paths), PHP diagnostics pages (`phpinfo` and friends) and hosting-panel and debug endpoints (cPanel proxy paths, `/server-status`, `/_profiler`, `/telescope/requests`, `/trace.axd`, `/@vite/env`). **`/phpinfo.php`, which earlier versions deliberately ignored, is now flagged.**
- **Two families from v0.3.5** (below) are included: AI-coding-agent configuration and CI definitions, matched at the site root only.
- **Operator control.** The settings page has a tick box per family and a **never-ban list** (exact paths, or a prefix such as `/myapp/*`), applied on Save without a restart. A family that is switched off is named in a WARNING line at start-up and on every save. Invalid entries are refused with a message.
- **Clearer settings page.** "How this works" now begins with Cloudflare's words in plain terms (a zone is a domain; where to find the IDs; how many Zone IDs to enter). It also says exactly when the heartbeat lines appear: `logtail: alive` every 30 minutes always, the hourly `expiry:` line only while live.

**Response time and coverage**
- **Reaction time:** the log is read every **0.5 s instead of 2 s**. A sweep of about 54 paths lasts about four seconds, so the old poll let most of it through before the first request was read. Measured on a test bench: a request written to the log became a detection in **0.03 to 0.48 s (median 0.23 s)**. The time for Cloudflare to add the address comes on top and was not part of that measurement.
- **Coverage: the quiet scanners.** Any detector that counts errors has a blind spot: a scanner that stays under the threshold, such as a short sweep of known exploit paths that never produces 30 errors in a minute. The new families close it by banning on the first request. They were chosen from seven months of real logs from one proxy (about 1,600 external addresses, roughly 270 of them scanners); the quiet sweeps they catch ran 8 to 101 requests each.
- **Cost:** replaying 143,000 real log lines showed no measurable extra work from the new settings (about 89 microseconds a line with them and 90 without).

**Compatibility (is it breaking?)**
- Settings, history files and Cloudflare objects: no. An existing `cloudflarewaf.json` loads unchanged; new keys are written only when you use a new feature (a second account or domain, a switch or a never-ban path). Older versions ignore the new keys.
- Detection is **stricter by default**. If an application you run legitimately serves one of the paths, its visitors would be banned: untick the family or add the path to the never-ban list (see *Mitigation* in the upgrade guide).

**How it was tested (no private data is used or published)**
- 116 automated tests with the race detector, `gofmt` and `go vet` clean; deliberately breaking the switch or never-ban code makes the new tests fail.
- 48,867 real external requests were replayed through the detector: 14 sweeps in that data are caught only by the new families, every one a multi-path sweep, and none looks like an ordinary visitor.
- A throwaway Zoraxy running the real plugin against a **simulated** Cloudflare with three accounts and four domains: all accounts blocked, a failing account (partial, then recovered), a same-named foreign rule left alone, the one-list limit reported by account, dry run (no calls made), expiry on every account's list, all new families reaching every account, switches and the never-ban list, upgrade from an old single-account settings file, and the **documented rollback** to v0.3.5 in both variants.
- The settings page's Save path: the multi-account settings, tokens and labels survive a Save; invalid entries are refused and change nothing; a switch takes effect on the next log line.
- **Upgraded in production on 11 November 2026:** the tested release candidate rc2 became v0.4.0 on the maintainer's own proxy (from v0.3.5, by the steps in the upgrade guide). All 35 proxied host names and aliases (10 of them aliases) returned the same status as before, none slower than a second; the 39 existing bans and 148 history entries were restored; the new families were seen detecting live in the journal; no errors.
- **Not tested:** real second and third Cloudflare accounts (the simulation follows the same API calls the plugin makes on a real account, but it is not Cloudflare), and arm64, ARMv7 and 386 on real hardware (cross-compiled only).

## 0.3.5 — 2026-11-11
**Why this release:** in November scripted sweeps were seen asking for about 54 secrets and configuration paths in roughly 4 seconds, including AI-coding-agent
settings (`/.claude/settings.json`, `/.cursor/mcp.json`) and CI definitions (`/.github/workflows/…`). The plugin already banned most of them on the first
request, but not these, so the sweep ran on until a path it did know arrived.
- New sensitive-path families, banned on the first request like the existing ones: **agent-config** (`/.claude…`, `/.cursor…`, `/.mcp.json`),
  **ci-config** (`/.github/`, `/.gitlab/`, `/.circleci/`, `/.gitlab-ci.yml`, `/.travis.yml`) and three more credential dotfiles (`.boto`, `.s3cfg`, `.amplifyrc`).
- The new families match **at the site root only** (`/.github/…`, not `/owner/repo/src/branch/main/.github/…`), so a git forge such as Gitea, Forgejo or GitLab showing a
  repository's own `.github`, `.claude` or `.gitlab-ci.yml` never gets its readers banned. Scanners ask at the root. Tests cover forge-style URLs.
- `/.github/workflows/ci.yml` at the root was listed as a path that must never be flagged. That was a precaution, not a requirement: no application served through the
  proxy asks for it there. It is now flagged, and the test list says so.
- Still deliberately not flagged: bare `.php`, `phpinfo`, `wp-*`, `config.json`, `.zip/.bak/.sql`, `Dockerfile` and `docker-compose.yml`.
- Detection, expiry and the Cloudflare/Zoraxy calls are otherwise unchanged. 17 new paths are tested at three response statuses; the tests fail without the change (51 failures).

## 0.3.4 — 2026-10-26
**Why this release:** the "How this works" help on the settings page had drifted from the code (it still said the Recent actions table empties on restart, described dry run as Cloudflare-only, and listed only some of the scanner paths). Page text and docs only; **no change to detection, bans, expiry or the Cloudflare/Zoraxy calls.**
- Settings page help corrected: history survives restarts (last 200 actions, `zoraxy_actions.jsonl`); dry run stops both layers; the re-block cooldown (default 24 h) is named and kept apart from expiry (default 14 days); Zoraxy-only mode; the full list of paths that count as a scanner probe; what is never blocked; hourly expiry (200 a run); list-name limit and defaults; never reuse an allow list; what a Zoraxy-side ban needs to work; one account and zone per instance (with the workaround); no unblock button.
- README, full pass: the enable-gate paragraph now states that Zoraxy-only mode can be enabled without Cloudflare credentials; the stale "no automatic pruning yet" sentence replaced (blocks expire automatically); the plugin is described as listed in the Zoraxy store; dry run described for both layers; the re-block cooldown named; the never-validated address kinds completed; "Verifying a release", Known limits and Status updated with the October figures and the 26 October checks; the stale known limit removed.
- `docs/TESTING.md`, `SECURITY.md` and `CONTRIBUTING.md` updated, the last with the release-candidate procedure (feature branch, pre-release, distinct asset names, never merged until tested).
- Docs only: the `logtail: alive` heartbeat is every 30 minutes (README and TESTING.md said hourly); Known limits now document the multi-zone
  workaround and the stale settings-page sentence about the in-memory history. No code change.
- `scripts/forensic-report.sh` v2.11.0: platform status gains per-certificate last-renewed dates and the last 30 days' renewals, a "Monitored-target outages" section from Zoraxy's uptime monitor, and uptime-checker gaps printed as ranges; fixes a stray "Broken pipe" line that could end the Exploit / Probe section. The forensic report is otherwise unchanged. No plugin code change.
- Added `scripts/forensic-report.sh` (v2.10.0, sanitised public edition of the weekly report script) with its README, `docs/forensic/` (the public six-month analysis, rev 1.7, and REPORT-GUIDE.md) and an "At a glance" section in the README.
- Public analysis expanded (about 4,500 words): banned-address origins, measured ban latency by detector, path families, two burst timelines, daily ban waves and an FAQ. README now states the measured latency (median 3 s from the triggering request) instead of "one to two seconds".
- Public analysis refreshed to 25 October 2026 (revision 1.8) and renamed to the monthly convention (`Zoraxy-Forensic-Network-Analysis-2026-October-PUBLIC.docx`): 107 banned addresses, re-measured ban latency (median 2 s; path probes 1 to 6 s), enforcement while banned (603 requests refused, none reached an application), a rotating-/24 actor and the steady sweeps since 21 October. Leak-checked.
- Compatibility: verified on Zoraxy 3.3.5-rc4 (25 October 2026): the plugin loaded, restored its history from disk (27 entries) and ran without errors after the self-update.
- Planned: multi-zone support (issue #5): see the issue for the design and the reporter's reply.

## 0.3.3 — 2026-10-21
**Why this release:** the Recent actions table was in memory, so every Zoraxy restart emptied it, and Zoraxy restarts weekly when it self-updates. Operators
and report writers lost the record of what the plugin had done (the journal kept it, but mixed with other output).
- **Persistent action history.** Every action is now appended to `zoraxy_actions.jsonl` next to the plugin binary (one JSON object per line: time,
  address, reason, source, result, detail), and the table is restored from it on start. Size-capped (5 MB, with one rotated copy, so about 10 MB at most),
  mode 0600, no credentials in it. A write failure is logged once and ignored: it can never stop a ban. `skipped-duplicate` entries are not
  written (the same rule the journal uses), and dedup state is not restored, so a restart never suppresses a block.
- Behaviour is otherwise identical to 0.3.2: detection, bans and expiry are unchanged.

## 0.3.2 — 2026-10-12
**Why this release:** a false positive found while reviewing a week of production logs. n8n's editor requests
`/types/credentials.json` on every page load and the credential-file pattern flagged it, so anyone using n8n through the proxy
from a public address would have been banned in both layers. Nobody was affected (it was only ever seen from a private address,
which the plugin skips). 0.3.2 adds an exact-path exception for that one file. **Everything else is unchanged.**
- **False positive fixed: n8n.** n8n's editor loads `/types/credentials.json` (a static list of credential *type* definitions,
  not credentials) on every page load, and the credential-file pattern matched it, so anyone using n8n through the proxy from a
  public address would have been banned in both layers. Seen in production only from a private address, where the plugin
  already skips banning, so no one was affected yet. The fix is an **exact-path exception** (whole raw path, query string
  ignored; never a prefix, never the decoded form). Lookalikes such as `/credentials.json`, `/x/types/credentials.json`,
  other extensions and encoded variants are still flagged; tests cover both directions. Detection is otherwise unchanged.

## 0.3.1 — 2026-10-07
**Why this release:** the first real expiry removals ran in production on 2026-10-06 and worked (Cloudflare and Zoraxy sides
removed together, hourly, no errors), which also exposed a cosmetic bug in the journal line. 0.3.1 fixes that line and
records the verification. **Behaviour is otherwise identical to 0.3.0**: detection, blocking and what expiry removes are
unchanged.
- **Expiry log line fixed:** an address removed from both Cloudflare and Zoraxy was listed twice and double-counted in the
  `expired` action (`ip=2 IP(s)` for one address). The action now lists and counts distinct addresses. Cosmetic only: the
  removals themselves were always correct, and the per-layer `expiry: removed N …` journal lines are unchanged.
- `build.sh release` builds every published architecture (amd64, arm64, ARMv7, 386) into `build/release/` with `SHA256SUMS`,
  named as the plugin store expects; `./build.sh <arch>…` builds a specific list.
- README: install from the release with checksum verification, requirements, and a Troubleshooting section (chief among them: the
  Recent actions table is in memory and a Zoraxy restart empties it).

## 0.3.0 — 2026-09-22
- **Automatic expiry** of blocks (default 14 days, `0` = never). Hourly pruner, live only; removes only Cloudflare list items
  whose comment starts `zoraxy/` and bans the plugin recorded itself; never acts on a failed read; capped at 200 per run.
  Hourly journal line proves it is running.
- **Optional second layer: ban in Zoraxy's own blacklist** ("Also ban blocked IPs in Zoraxy…", off by default). Independent of
  Cloudflare (results `blocked` / `partial` / `error`); can run without Cloudflare credentials. Access rules are read from
  Zoraxy live; the page warns when a rule's blacklist is off. Declares four Zoraxy plugin-API permissions.
- Documented that bans (and any country/IP access rule) only see real visitors behind a tunnel/proxy when the proxy's
  addresses are Zoraxy trusted proxies and **Trust proxy headers only** is on for the rule, including the Default rule.

## 0.2.1 — 2026-09-21
- Cloudflare error 10019 ("maximum number of lists") explained in plain words; Test Connection lists the account's lists and
  warns about quota, non-IP lists, and lists used by someone else's rules (the allow-list trap).

## 0.2.0 — 2026-09-21
- **Sensitive-path probes** (`/.git`, `/.env`, cloud/tool credential dirs and dotfiles, credential files, SSH keys) flag scanners
  whatever the response status — single-page apps answer such paths with 200, so error counts alone missed them.
- **Safer Cloudflare write path:** rules are added/edited with the single-rule API and never resent; a failed read writes nothing;
  a rule with the plugin's name that it did not create is never touched; list items are added with `POST …/items`.
- Journal logging of every decision, a heartbeat every 30 minutes, masked account/zone IDs, block-action dropdown, in-page help,
  IP-list-name validation, working Save inside Zoraxy's sandboxed frame, `X-CSRF-Token` fix.

## 0.1.0 — 2026-09-19
- First version: follows Zoraxy's access log and blacklist events, mirrors abusive IPs into a Cloudflare IP list referenced by one
  custom WAF rule; dry-run by default; setup gating and Test Connection.
