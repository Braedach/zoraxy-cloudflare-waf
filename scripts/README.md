# Weekly forensic report for Zoraxy

`forensic-report.sh` reads Zoraxy's current-month access log and writes a plain-text report of what reached your proxy and what was
refused. It is the **reporting** half of the setup: the plugin in this repository acts in seconds, and the report shows you, once a week,
what the proxy saw. Read-only: it never changes Zoraxy, the plugin or Cloudflare, and never reads the plugin's configuration file
(which holds an API token). It sends no request anywhere unless you turn on the optional header check (below).

Version 2.14.0. MIT licence, like the rest of the repository.

## What the report contains

| Section | Why you want it |
|---|---|
| By IP, split into LAN and outside | Internal traffic usually outnumbers outside traffic many times over; the split keeps the outside signal visible. |
| Suspicious user agents, status codes, errors by origin | Separates attacks from a misconfigured service. |
| Top 401 clients, top 500 and 502/521 origins | "Who is behind the 401s?" without a manual grep. A single browser tab retrying an expired session can produce thousands. |
| Requests on non-standard ports | Scanners sweep Cloudflare's alternate ports (2053, 2083, 2087, 2096, 8443 and others), and many of those requests reach your applications. |
| 429s by client | Rate-limit hits are invisible to per-host tables, so they are grouped by client. |
| Blocks by Zoraxy layer, per day | **Counts** of exploit-blocked, whitelist and blacklist refusals. The raw sections are filtered views and understate these. |
| Blocked clients | One row per refused client with its counts per layer, main target, first and last time. A 170-request scanner burst is one row, not 170 lines. |
| Exploit and probe attempts | The first and last 30 matching lines; the log has the rest. |
| Request bursts from external addresses | One row per outside address that sent 20 or more requests in 10 seconds, **whatever Zoraxy did with them**: requests in the busiest window, when, how many were proxied and how many refused, distinct paths, how many look like probes, main target and commonest status. A scripted sweep that Zoraxy served and proxied appears in no attack table above (those list only refused requests); here it is one row. Ordered by probe-like paths, then size; a browser loading a page is a burst with few probe-like paths. |
| Rotating clusters | An actor that changes address every few requests stays under every per-address table. Here outside addresses are grouped by network (IPv4 /16, IPv6 /48) and time: a network with 5 or more addresses active together is listed with its addresses and **the paths they asked for**. Visitors of one mobile carrier or a search engine can be a cluster too, with few or no probe-like paths. |
| Probe-like paths from outside | What scanners asked for: requests, distinct addresses and how many were proxied, per path. The general top 20 is mostly LAN dashboard polling. |

The script also writes `platform-status-<timestamp>.txt` for **you only**: TLS certificate expiry and key type (RSA-2048, EC P-384, ...), when each certificate was last renewed and the
last 30 days' successful renewals (with the last week's failures), Zoraxy restarts, the WAF plugin's health (process and binary hash, version, ban record,
bans this month by layer, source and detector, expiry actions, repeated failures grouped by message, last heartbeat, and how many times Zoraxy stopped the plugin, counted apart from real crashes: the weekly update and reboots log a "fatal error ... signal: terminated" line for each plugin, which is the shutdown signal and not a fault), gaps in the uptime checker (a long gap is printed as one range), and the
**monitored-target outages**: each period this month in which Zoraxy's uptime monitor saw a proxied target offline for ten minutes or more, with when it
went offline, when it came back and for how long. An outage that began before the first event of the month is traced back through the previous month's journal, so its start is true, not the start of the month. The outage list explains the checker gaps: the checker goes silent while monitored hosts are offline,
so a silent checker does not mean Zoraxy was down. It is a separate file on purpose, so the report can be shared without it.

### Reading the plugin's ban count

"Bans" counts every address that at least one layer took (`action: blocked` and `action: partial`), and the next line says how many are
complete, held by Zoraxy only, or held by Cloudflare only. Up to version 2.13.0 only complete bans were counted, so a month in which the
Cloudflare token failed showed far too few; expect a higher figure from 2.14.0. `action: synced`, written by plugin versions that retry
Cloudflare, completes an earlier partial ban and is not counted again. If the journal does not reach back to the start of the month,
the section starts with a warning, because the counts are then too low.

Failures are grouped by message, with a count and the first and last time, so one failing token is one row with a large number. Request
paths are not searched: a probe for `/error.log` is not a plugin failure.

### Optional: security response headers

With `HEADER_CHECK=1` the platform status also lists which proxied host names do not send common security response headers. Every
enabled proxy rule's host names (aliases included) get one `GET /` through your own Zoraxy, and each line shows:

- the baseline headers it does not send (`HEADER_BASELINE`; by default Strict-Transport-Security, X-Content-Type-Options,
  X-Frame-Options, Referrer-Policy and Permissions-Policy). HSTS only counts over HTTPS, and a Content-Security-Policy with
  `frame-ancestors` counts as X-Frame-Options;
- `Server` or `X-Powered-By` banners, a banner with a version number (`nginx/1.31.9`) apart from one that only names the product.

A missing header is reported, not judged: change `HEADER_BASELINE` to your own policy. Redirects are not followed, so the status code
is shown. Wildcard, address-only and path rules are skipped and counted; files in `conf/proxy` that are not rule files are listed.

**Off by default**, because it sends traffic: one request per host name, every run. Zoraxy logs those requests like any other, so they
carry their own user agent (`zoraxy-forensic-headercheck/<version>`) and the report drops them from every count, saying how many. It
needs no extra tools: rule files are read with awk and requests are made with `openssl s_client` (plain HTTP with bash if HTTPS does
not answer). If nothing answers, the section says so and names the settings to change.

- **Plain HTTP only:** no setting is needed when Zoraxy listens on port 80; on another port set `HEADER_CHECK_HTTP_PORT`. HSTS is not
  expected over plain HTTP, and those lines are marked `(http)`.
- **IPv6:** `HEADER_CHECK_ADDR=::1` (or any address Zoraxy listens on) works for HTTPS and plain HTTP.
- **Zoraxy in Docker:** run the script on the host with `ZORAXY_DIR` set to the folder mounted at `/opt/zoraxy/config/`, and the
  default address and ports when 80 and 443 are published. Zoraxy then logs the requests from the Docker bridge address rather than
  `127.0.0.1`; they are still left out, because they are recognised by their user agent.

## Install

```bash
install -m 700 -o root -g root scripts/forensic-report.sh /usr/local/bin/forensic-report.sh
mkdir -p /srv/zoraxy/reports && chmod 700 /srv/zoraxy/reports
# every Sunday at 23:00, mailed to you:
( crontab -l 2>/dev/null; echo '0 23 * * 0 EMAIL_TO=you@example.com /usr/local/bin/forensic-report.sh' ) | crontab -
```

Run it by hand first: `sudo /usr/local/bin/forensic-report.sh`. With `EMAIL_TO` unset nothing is mailed; the two files are left in the reports directory.
To re-run a past month without mailing it or touching your live reports: `FORENSIC_MONTH=2026-10 EMAIL_TO= REPORT_DIR=/tmp/fr /usr/local/bin/forensic-report.sh`.

Requirements: bash, GNU grep with `-P`, awk, sed and coreutils. Optional: `journalctl` and `openssl` for the platform status (and
`openssl` for the header check), and a sendmail-compatible mailer if you want it mailed. Debian and Ubuntu have all of these. No jq or
curl is needed.

## Configuration

Everything is an optional environment variable. Nothing is hard-coded to one site.

| Variable | Default | Meaning |
|---|---|---|
| `ZORAXY_DIR` | `/srv/zoraxy` | Zoraxy install directory |
| `LOGDIR` | `$ZORAXY_DIR/log` | Where `zr_YYYY-M.log` lives |
| `REPORT_DIR` | `$ZORAXY_DIR/reports` | Output directory (kept; never pruned) |
| `EMAIL_TO` | empty | Mail the report here; empty means do not mail |
| `EMAIL_FROM` | `zoraxy-forensics@<hostname>` | Sender |
| `SENDMAIL` | `/usr/sbin/sendmail` | Submission command (needs to accept `-t`) |
| `LAN_V4_REGEX` | `^192\.168\.` | Which client addresses count as LAN. For several ranges: `^(10\.\|192\.168\.\|172\.(1[6-9]\|2[0-9]\|3[01])\.)` |
| `IGNORE_UA_REGEX` | empty | User agents to count but not list (a regex), for a noisy application, for example `^Jellyfin\|^Plex` |
| `UPTIME_PER_DAY` | `576` | Uptime checks you expect per day, for the platform-status gap check |
| `PLUGIN_DIR` | `$ZORAXY_DIR/plugins/com.braedach.zoraxy.cloudflarewaf` | The plugin's folder |
| `OFFLINE_MIN_MINUTES` | `10` | Shortest target outage listed in the platform status's outage section |
| `FORENSIC_MONTH` | the current month | Month to report, `YYYY-MM`. A past month reads that month's log and limits every journal query to it, so it can be re-run safely |
| `BURST_MIN_REQUESTS` | `20` | Requests from one outside address that make a burst |
| `BURST_WINDOW_SECONDS` | `10` | The window they must fall in |
| `BURST_PROBE_RE` | built in | Extended regex for "probe-like" request paths (burst, cluster and path sections) |
| `BURST_ROWS`, `BLOCKED_ROWS` | `100`, `100` | Most rows printed in the burst and blocked-client tables |
| `CLUSTER_MIN_CLIENTS` | `5` | Addresses of one network that make a rotating cluster |
| `CLUSTER_GAP_MINUTES` | `30` | A cluster ends when its network is silent for longer than this |
| `CLUSTER_ROWS`, `CLUSTER_PATHS` | `15`, `25` | Most clusters printed, and most paths printed for each |
| `OFFLINE_EXPECTED_RE` | empty | Monitored targets you expect to be offline (a regex): named on one line instead of listed as outages |
| `HEADER_CHECK` | `0` | `1` turns on the security response header check (platform status) |
| `HEADER_CHECK_ADDR` | `127.0.0.1` | Address your Zoraxy answers on (an IPv6 address works too) |
| `HEADER_CHECK_PORT` | `443` | Zoraxy's HTTPS port |
| `HEADER_CHECK_HTTP_PORT` | `80` | Plain-HTTP port, tried when HTTPS does not answer |
| `HEADER_CHECK_TIMEOUT` | `5` | Seconds per request |
| `HEADER_BASELINE` | the five headers above | Headers every host should send, lower case, space separated |

## Reading it correctly

Short version; the full rules are in [docs/forensic/REPORT-GUIDE.md](../docs/forensic/REPORT-GUIDE.md).

- **Reports are cumulative month to date.** Compare reports from the same month, or a month's last report.
- **The exploit and whitelist sections are filtered views, not totals.** Use "Blocks by Zoraxy Layer" for totals.
- **A request Cloudflare blocks never appears in this log.** Cloudflare's own counts live in its dashboard only.
- **Check the client before calling a spike an attack.** Private addresses in 401s and 429s are usually your own devices.

## Treat the output as sensitive

The report lists client addresses and which of your hosts they asked for. Read it before sharing it. The platform status shows
certificate and plugin detail and should never leave you. If you publish an analysis, write it fresh from the facts rather than editing
the internal text, and run a leak check over the result; [docs/forensic/](../docs/forensic/) shows one done that way.

## How it was tested

The script is validated by running it against real monthly logs, comparing every section with the previous release, and checking the
mail path with the mailer stubbed, the missing-log failure (exit 1, no mail) and the unset-`EMAIL_TO` path. It is a shell script
with no unit tests; if you change a section, diff the report before and after on a copy of a real log.
