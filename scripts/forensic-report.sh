#!/bin/bash

################################################################################
# Zoraxy Forensic Report Generator (public edition)
# Version: 2.14.0
#
# Part of https://github.com/Braedach/zoraxy-cloudflare-waf  (scripts/forensic-report.sh)
# MIT licence, like the rest of the repository.
#
# What it does
#   Reads the CURRENT MONTH's Zoraxy access log and writes a plain-text forensic report: who is
#   hitting the proxy, which requests were refused and by which layer, error and authentication
#   failure sources, probe paths, user agents and alternate-port sweeps. It can also mail the report.
#   A second file, platform-status-<timestamp>.txt, is written for the operator only (certificate
#   expiry and renewal dates, Zoraxy restarts, the WAF plugin's health, uptime-checker gaps, and the
#   periods in which Zoraxy's uptime monitor saw a proxied target offline, and optionally which proxied
#   host names lack common security response headers).
#
# Read-only: it never changes Zoraxy, the plugin or Cloudflare, and never reads the plugin's
# configuration file (that holds an API token). It sends no request anywhere unless you turn on
# HEADER_CHECK, which sends one "GET /" per proxied host name to your own Zoraxy.
#
# Reports are CUMULATIVE month to date (one log file per month). Compare reports from the same
# month, or a month's last report. Do not subtract weeks without checking.
#
# Configuration (environment variables; every one is optional)
#   ZORAXY_DIR        Zoraxy install directory                      default /srv/zoraxy
#   LOGDIR            Zoraxy log directory                          default $ZORAXY_DIR/log
#   REPORT_DIR        where reports are written (kept, never pruned) default $ZORAXY_DIR/reports
#   EMAIL_TO          mail the report here; if empty, nothing is mailed
#   EMAIL_FROM        sender address                                default zoraxy-forensics@<hostname>
#   SENDMAIL          mail submission command                       default /usr/sbin/sendmail
#   LAN_V4_REGEX      which client addresses count as LAN           default ^192\.168\.
#   IGNORE_UA_REGEX   user agents to count but not list (a regex, e.g. '^Jellyfin|^Plex'); default none
#   UPTIME_PER_DAY    uptime checks you expect per day              default 576 (checker every 150 s)
#   OFFLINE_MIN_MINUTES  shortest target outage to list             default 10
#   FORENSIC_MONTH    month to report, YYYY-MM (re-run a past month)  default the current month
#   BURST_MIN_REQUESTS / BURST_WINDOW_SECONDS   what counts as a request burst  default 20 requests in 10 seconds
#   BURST_PROBE_RE    extended regex for probe-like request paths (burst, cluster and path sections)  default built in
#   BURST_ROWS / BLOCKED_ROWS   most rows printed in the burst and blocked-client tables      default 100 / 100
#   CLUSTER_MIN_CLIENTS / CLUSTER_GAP_MINUTES   what counts as a rotating cluster: this many addresses of one network,
#                     with no pause longer than this between their requests                   default 5 addresses, 30 minutes
#   CLUSTER_ROWS / CLUSTER_PATHS   most clusters printed, and most paths printed for each     default 15 / 25
#   OFFLINE_EXPECTED_RE   monitored targets you expect to be offline (a regex): named on one line, not in the outage table; default none
#   PLUGIN_DIR        the WAF plugin's folder (for platform status) default $ZORAXY_DIR/plugins/com.braedach.zoraxy.cloudflarewaf
#   HEADER_CHECK      1 = check security response headers (platform status); default 0 (off)
#   HEADER_CHECK_ADDR / HEADER_CHECK_PORT   where Zoraxy answers HTTPS   default 127.0.0.1 / 443
#   HEADER_CHECK_HTTP_PORT   plain-HTTP port, tried when HTTPS does not answer   default 80
#   HEADER_CHECK_TIMEOUT     seconds per request                          default 5
#   HEADER_BASELINE   headers every host should send (lower case, space separated)
#                     default: strict-transport-security x-content-type-options x-frame-options referrer-policy permissions-policy
#
# Install
#   install -m 700 -o root -g root forensic-report.sh /usr/local/bin/forensic-report.sh
#   mkdir -p /srv/zoraxy/reports && chmod 700 /srv/zoraxy/reports
#   crontab:   0 23 * * 0  EMAIL_TO=you@example.com /usr/local/bin/forensic-report.sh
#
# Requirements: bash, GNU grep (with -P), awk, sed, coreutils. Optional: journalctl and openssl
# (platform status; openssl also for the header check), sendmail-compatible mailer (mail).
# No jq or curl: rule files are read with awk, and requests are made with openssl or bash.
#
# Treat the report as sensitive until you have read it: it lists client addresses and the
# hosts they asked for. Share the forensic report only after review; never share platform-status.
#
# Key Changes in v2.14.0:
#   - Fixed (platform status): the ban count took in only "action: blocked" and left out "action: partial", the bans that one layer
#     took and the other did not (for example every ban while the Cloudflare token is failing). Both are counted now, with how many
#     are complete, held by Zoraxy only, or held by Cloudflare only. "action: synced" (written by plugin versions that retry
#     Cloudflare) completes an earlier partial ban and is not counted as another one. EXPECT A HIGHER FIGURE than in 2.13.0.
#   - Fixed (platform status): "Errors/warnings" also counted ban lines whose request path contained a word such as "error". Failures
#     now come from the plugin's own messages only, grouped by message with a count and first and last time. The figure by the old
#     rule is printed beside it so months can be compared.
#   - Added (platform status): a warning when the journal does not reach back to the start of the month (the counts are then too low).
#   - Added (platform status): OFFLINE_EXPECTED_RE keeps targets you expect to be offline out of the outage table.
#   - Added (report): "Rotating Clusters": addresses of one network (IPv4 /16, IPv6 /48) active together, with the paths they asked
#     for. Such an actor stays under every per-address table.
#   - Added (report): the probe-like paths that external addresses asked for. The older top 20 is mostly LAN dashboard polling.
#   - Changed: the log is streamed for each section instead of being copied to /tmp first. /tmp is often held in memory (tmpfs), and
#     the copy of a 1 GB log could exhaust a small container that also runs Zoraxy. The numbers are the same.
#   - Changed (report): the burst table prints up to 100 rows (was 30) and Blocked Clients up to 100 (was 40).
#   - Fixed (report): the burst section always treated 192.168.x.x as the LAN; it now follows LAN_V4_REGEX like the by-IP list.
#
# Key Changes in v2.13.0:
#   - Added (platform status, OFF by default): "Security response headers". With HEADER_CHECK=1 every enabled proxy rule's host
#     names (aliases included) get one "GET /" through your own Zoraxy (HEADER_CHECK_ADDR:HEADER_CHECK_PORT, default 127.0.0.1:443,
#     plain HTTP on HEADER_CHECK_HTTP_PORT if HTTPS does not answer). Listed per host name: baseline headers it does not send
#     (HEADER_BASELINE; HSTS only counts over HTTPS; a CSP with frame-ancestors counts as X-Frame-Options) and Server or X-Powered-By
#     banners, a banner with a version number apart from one that names only the product. Redirects are not followed; the status code
#     is shown. Wildcard, address-only and path rules are skipped and counted. Files in conf/proxy that are not rule files are listed.
#     Results go in the operator-only platform status, never in the shareable report.
#   - The check's requests carry their own user agent (zoraxy-forensic-headercheck/<version>). Zoraxy logs them like any request, so
#     the report drops them from every count and says how many it dropped; without this they would show next week as an outside
#     burst from 127.0.0.1.
#   - No new requirement: rule files are read with awk (no jq) and requests are made with openssl s_client (already optional, for
#     certificates) or bash for plain HTTP (no curl). Without openssl the section says so and the rest runs.
#   - Unchanged with HEADER_CHECK unset: every section, number and file name, the mail format and the cron line.
#
# Key Changes in v2.12.1:
#   - Added (platform status): a "key" column in TLS certificates: the public key type of each certificate (RSA-2048, EC P-384, ...).
#     Why: from Zoraxy 3.3.6 the ACME default is ECDSA P-384 instead of RSA-2048 (upstream PR #1414), and certificates issued
#     earlier switch at their next renewal. The column shows which certificates have switched.
#   - Changed: "Release installed" prefers $ZORAXY_DIR/.zoraxy-release-tag, which the proxy updater writes from setup-lxc-proxy 3.6.4
#     (zoraxy-update.sh 1.3.0); the updater log is still the fallback.
#   - Unchanged: every other section and number.
#
# Version history (short; the full history is in the repository's git log)
#   2.14.0  bans that only one layer took are counted; plugin failures grouped by message; new "Rotating Clusters" section and
#           external probe-like paths; longer burst and blocked-client tables; expected-offline targets.
#   2.13.0  optional security response header check in the platform status (off by default; no jq or curl); its own
#           requests are dropped from the report's counts.
#   2.12.1  platform status: TLS certificates gain a key type column (Zoraxy 3.3.6 moves ACME to ECDSA P-384);
#           "Release installed" reads the proxy updater's .zoraxy-release-tag first.
#   2.12.0  new "Request Bursts from External Addresses" section (scripted sweeps that Zoraxy served and proxied now show up);
#           plugin stops counted apart from plugin crashes; a target already offline at the start of the month is looked up
#           in the previous month's journal; the month, log and report directories and the recipient are configurable.
#   2.11.0  platform status: certificates show when each was last renewed and the last 30 days' successful renewals;
#           new "Monitored-target outages" section (when each target went offline, came back, and for how long; it
#           explains uptime-checker silences); uptime-checker gaps printed as ranges. Fixed a stray "Broken pipe"
#           line that could end the Exploit / Probe section. The forensic report itself is unchanged.
#   2.10.0  "Blocked Clients" table (one row per refused client, by layer); raw exploit section capped to the
#           first and last 30 lines; whitelist section shows counts per origin; version read from this header;
#           optional ignore-list for noisy application user agents; platform-status second file.
#   2.9.1   header shows the Zoraxy version and the installed release tag (the binary prints plain "3.3.5" for
#           a release candidate too).
#   2.9.0   "Blocks by Zoraxy Layer (per day)" counts; non-standard-port table with proxied/blocked and first/last seen.
#   2.8.0   Top 401 Clients, Top 500 Origins; origin ports folded into the hostname; uptime checker counted, not listed.
#   2.7.x   fixed 502/521 matching digits anywhere in a line; plugin-manager lines excluded from the exploit section.
#   2.7.0   LAN versus external split of the by-IP list; 429 section; whitelist rejections section.
#
################################################################################

ZORAXY_DIR="${ZORAXY_DIR:-/srv/zoraxy}"
LOGDIR="${LOGDIR:-$ZORAXY_DIR/log}"
REPORT_DIR="${REPORT_DIR:-$ZORAXY_DIR/reports}"
EMAIL_TO="${EMAIL_TO:-}"
SENDMAIL="${SENDMAIL:-/usr/sbin/sendmail}"
LAN_V4_REGEX="${LAN_V4_REGEX:-^192\.168\.}"
IGNORE_UA_REGEX="${IGNORE_UA_REGEX:-}"
UPTIME_PER_DAY="${UPTIME_PER_DAY:-576}"
OFFLINE_MIN_MINUTES="${OFFLINE_MIN_MINUTES:-10}"
PLUGIN_DIR="${PLUGIN_DIR:-$ZORAXY_DIR/plugins/com.braedach.zoraxy.cloudflarewaf}"
BURST_MIN_REQUESTS="${BURST_MIN_REQUESTS:-20}"
BURST_WINDOW_SECONDS="${BURST_WINDOW_SECONDS:-10}"
BURST_ROWS="${BURST_ROWS:-100}"
BLOCKED_ROWS="${BLOCKED_ROWS:-100}"
CLUSTER_MIN_CLIENTS="${CLUSTER_MIN_CLIENTS:-5}"
CLUSTER_GAP_MINUTES="${CLUSTER_GAP_MINUTES:-30}"
CLUSTER_ROWS="${CLUSTER_ROWS:-15}"
CLUSTER_PATHS="${CLUSTER_PATHS:-25}"
OFFLINE_EXPECTED_RE="${OFFLINE_EXPECTED_RE:-}"
HEADER_CHECK="${HEADER_CHECK:-0}"
HEADER_CHECK_ADDR="${HEADER_CHECK_ADDR:-127.0.0.1}"
HEADER_CHECK_PORT="${HEADER_CHECK_PORT:-443}"
HEADER_CHECK_HTTP_PORT="${HEADER_CHECK_HTTP_PORT:-80}"
HEADER_CHECK_TIMEOUT="${HEADER_CHECK_TIMEOUT:-5}"
HEADER_BASELINE="${HEADER_BASELINE:-strict-transport-security x-content-type-options x-frame-options referrer-policy permissions-policy}"
# Paths a legitimate visitor does not ask for: dotfiles and tool folders, secret and config files, framework disclosures, traversal.
BURST_PROBE_RE="${BURST_PROBE_RE:-(^/[.][A-Za-z]|[.](env|git|aws|npmrc|netrc|ssh)|[.](php|sql|bak|ini|ya?ml|toml|properties|log)([?]|\$)|credentials|secret|passwd|phpinfo|/proc/|[.][.]/|config)}"

# Month to report (YYYY-MM). Default: the current month. All date arithmetic is GNU date.
FORENSIC_MONTH="${FORENSIC_MONTH:-$(date '+%Y-%m')}"
case "$FORENSIC_MONTH" in
    [0-9][0-9][0-9][0-9]-0[1-9]|[0-9][0-9][0-9][0-9]-1[0-2]) ;;
    *) echo "Error: FORENSIC_MONTH must be YYYY-MM (got '$FORENSIC_MONTH')." >&2; exit 2 ;;
esac
MONTH_START="${FORENSIC_MONTH}-01"
MONTH_END="$(date -d "$MONTH_START 1 month" '+%Y-%m-%d')"
PREV_START="$(date -d "$MONTH_START 1 month ago" '+%Y-%m-%d')"
if [ "$FORENSIC_MONTH" = "$(date '+%Y-%m')" ]; then
    MONTH_IS_CURRENT=1
    REF_END="$(date '+%Y-%m-%d %H:%M:%S')"          # "last 7 / 30 days" windows end now
    OUT_END="$(date '+%Y-%m-%dT%H:%M:%S')"          # an outage still open runs to now
    STILL_LABEL="still offline"
else
    MONTH_IS_CURRENT=0
    REF_END="$MONTH_END 00:00:00"                   # ... or at the end of the month for a past month
    OUT_END="${MONTH_END}T00:00:00"
    STILL_LABEL="offline at month end"
fi
CERT_7D="$(date -d "$REF_END 7 days ago" '+%Y-%m-%d %H:%M:%S')"
CERT_30D="$(date -d "$REF_END 30 days ago" '+%Y-%m-%d %H:%M:%S')"

REPORT_TIMESTAMP="$(date '+%Y-%m-%d_%H-%M-%S')"
mkdir -p "$REPORT_DIR" && chmod 700 "$REPORT_DIR" 2>/dev/null
REPORT_FILE="$REPORT_DIR/forensic-report-${REPORT_TIMESTAMP}.txt"
REPORT_FILENAME="$(basename "$REPORT_FILE")"
PLATFORM_FILE="$REPORT_DIR/platform-status-${REPORT_TIMESTAMP}.txt"
PLATFORM_FILENAME="$(basename "$PLATFORM_FILE")"

# Safely fall back to the plain hostname if the FQDN (-f) is not configured
CURRENT_HOSTNAME=$(hostname -f 2>/dev/null || hostname)
EMAIL_FROM="${EMAIL_FROM:-zoraxy-forensics@${CURRENT_HOSTNAME}}"
EMAIL_SUBJECT="Zoraxy Forensic Report - ${REPORT_TIMESTAMP}"
[ "$MONTH_IS_CURRENT" -eq 1 ] || EMAIL_SUBJECT="Zoraxy Forensic Report - ${FORENSIC_MONTH} (re-run) - ${REPORT_TIMESTAMP}"


# Log file of the month being reported (Zoraxy naming format: zr_YYYY-M.log, no leading zero on the month)
CURRENT_LOG="$LOGDIR/zr_$(date -d "$MONTH_START" '+%Y-%-m').log"

# Zoraxy version for the report header. The flag needs its dashes ("zoraxy version" would start the server), and a timeout keeps
# a hang from blocking the report. The binary reports only the plain version for a release candidate, so the installed
# release tag is read from the updater log as well.
ZORAXY_BIN="${ZORAXY_BIN:-$(command -v zoraxy 2>/dev/null || echo /srv/zoraxy/zoraxy)}"
ZORAXY_VERSION_OUT="$(timeout 10 "$ZORAXY_BIN" --version 2>&1 | head -1)"
[ -n "$ZORAXY_VERSION_OUT" ] || ZORAXY_VERSION_OUT="unavailable ($ZORAXY_BIN --version gave no output)"
# Newer updaters also record the tag in .zoraxy-release-tag next to the binary; that file wins when present.
ZORAXY_TAG_FILE="$(dirname "$ZORAXY_BIN")/.zoraxy-release-tag"
ZORAXY_INSTALLED_TAG="$(head -1 "$ZORAXY_TAG_FILE" 2>/dev/null | grep -oE '^v[0-9][^ ]*')"
[ -n "$ZORAXY_INSTALLED_TAG" ] || ZORAXY_INSTALLED_TAG="$(grep -oP 'update to \Kv[0-9][^ ]*(?= complete)' /var/log/zoraxy-update.log 2>/dev/null | tail -1)"
[ -n "$ZORAXY_INSTALLED_TAG" ] || ZORAXY_INSTALLED_TAG="unknown (not found in $ZORAXY_TAG_FILE or /var/log/zoraxy-update.log)"

# Script version from this file's own header (single source of truth; a literal here had to be bumped by hand each release).
SCRIPT_VERSION="$(sed -n 's/^# Version: *//p' "$0" 2>/dev/null | head -1)"
[ -n "$SCRIPT_VERSION" ] || SCRIPT_VERSION="unknown"

# The log as every section reads it, streamed each time. It is not copied to a temp file: /tmp is often held in memory (tmpfs), and a
# copy of a 1 GB log can exhaust a small container that also runs Zoraxy. LOG_BYTES pins the size at the start of the run, so lines
# that arrive meanwhile do not make the sections disagree.
# No internal/LAN filtering: only known browser-UI/asset noise and this script's own header-check requests are dropped.
flog() {
    head -c "$LOG_BYTES" "$CURRENT_LOG" | grep -vF -e "netstatgraph" -e "summary?fast" -e "snippet" -e "script/" -e "darktheme" -e "useragent: zoraxy-forensic-headercheck/"
}

# Count equal lines, largest first: the output of "sort | uniq -c | sort -nr", without sorting (and holding) every line.
tally() { awk '{ n[$0]++ } END { for (k in n) printf "%7d %s\n", n[k], k }' | sort -nr; }

# Function to generate report
generate_report() {
    echo
    echo "==============================================="
    echo "        ZORAXY OFFLINE FORENSIC SUMMARY"
    echo "==============================================="
    echo "Generated: $(date '+%Y-%m-%d %H:%M:%S')"
    echo "Hostname: $(hostname)"
    echo "Log file: $CURRENT_LOG"
    if [ "$MONTH_IS_CURRENT" -eq 1 ]; then echo "Month: ${FORENSIC_MONTH} (to date)"; else echo "Month: ${FORENSIC_MONTH} (complete month, re-run)"; fi
    echo "Zoraxy script version: ${SCRIPT_VERSION}"
    echo "Zoraxy version: ${ZORAXY_VERSION_OUT}"
    echo "Zoraxy release installed (updater log): ${ZORAXY_INSTALLED_TAG}"

    echo

    # Abort if the log of the month being reported does not exist
    if [ ! -f "$CURRENT_LOG" ]; then
        echo "ERROR: No log found for ${FORENSIC_MONTH}: $CURRENT_LOG"
        echo "Aborting report generation."
        return 1
    fi

    echo "Log found:"
    echo "$CURRENT_LOG"
    echo

    # Temp file for the external requests only (see below), cleaned up on any exit
    EXTERNAL=$(mktemp)
    trap "rm -f '$EXTERNAL'" EXIT

    # The header check (platform status, HEADER_CHECK=1) is this script's own traffic: drop it everywhere, but say how much.
    LOG_BYTES=$(stat -c %s "$CURRENT_LOG")
    HC_SELF=$(grep -c "useragent: zoraxy-forensic-headercheck/" "$CURRENT_LOG")
    [ "$HC_SELF" -gt 0 ] && echo "This script's own header-check requests, left out of every count below: $HC_SELF" && echo

    # Detect this host's own LAN IPv6 /48 fresh on every run (not hardcoded) -
    # SLAAC gives LAN devices real globally-routable IPv6 addresses (no NAT),
    # and the delegated prefix can rotate on a router restart. Falls back to
    # "unclassified" if no global IPv6 address is present at run time rather
    # than guessing. This is a readability heuristic for the "by IP" split
    # below, not a security boundary - a /48 is deliberately wide enough to
    # also cover sibling VLANs sharing the same delegation.
    LAN_IPV6_PREFIX=$(ip -6 addr show scope global 2>/dev/null \
        | awk '/inet6/ {print $2}' \
        | grep -viE '^(fe80|fc|fd)' \
        | head -1 \
        | cut -d'/' -f1 \
        | awk -F: '{print $1":"$2":"$3}')

    # Requests from non-LAN addresses, one tab-separated row each, for the burst, cluster and probe-path sections:
    # epoch, date and time, router tag, origin (port removed), client, path, status. The LAN regex goes through the environment
    # because awk -v would eat its backslashes.
    flog | sed -nE 's/^.*\[([0-9]{4}-[0-9]{2}-[0-9]{2}) ([0-9]{2}:[0-9]{2}:[0-9]{2})[0-9.]*\] \[router:([a-z-]+)\] \[origin:([^]]*)\] \[client: ([^]]*)\].* (GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) ([^ ]+) ([0-9]{3})$/\1\t\2\t\3\t\4\t\5\t\7\t\8/p' \
        | LAN4="$LAN_V4_REGEX" awk -F'\t' -v OFS='\t' -v lan6="$LAN_IPV6_PREFIX" '
            function epoch(d, t,   a, b, y, m, dd) { split(d, a, "-"); split(t, b, ":"); y = a[1] + 0; m = a[2] + 0; dd = a[3] + 0
                if (m < 3) { y--; m += 12 }
                return (365 * y + int(y / 4) - int(y / 100) + int(y / 400) + int((153 * (m - 3) + 2) / 5) + dd) * 86400 + b[1] * 3600 + b[2] * 60 + b[3] }
            $5 ~ ENVIRON["LAN4"] || (lan6 != "" && index($5, lan6 ":") == 1) { next }
            { o = $4; sub(/:[0-9]+$/, "", o); printf "%.0f\t%s %s\t%s\t%s\t%s\t%s\t%s\n", epoch($1, $2), $1, $2, $3, o, $5, $6, $7 }' > "$EXTERNAL"

    echo "-----------------------------------------------"
    echo " External Requests by IP"
    echo "-----------------------------------------------"
    # Split into LAN and WAN/external rather than one commingled ranked list -
    # internal traffic outnumbers external roughly 30:1 in a typical month,
    # which buries the externally-relevant signal in an unfiltered report.
    # Nothing is dropped here, only grouped for readability.
    CLIENT_COUNTS=$(flog | grep -Eo "client: [^]]+" | awk '{print $2}' | tally)
    # $1 = lan or wan. The regexes are matched against the address, not the count in front of it.
    by_ip() {
        printf '%s\n' "$CLIENT_COUNTS" | LAN4="$LAN_V4_REGEX" awk -v want="$1" -v lan6="$LAN_IPV6_PREFIX" '
            NF { lan = ($2 ~ ENVIRON["LAN4"] || (lan6 != "" && index($2, lan6 ":") == 1)); if (lan == (want == "lan")) print }'
    }

    echo "  -- LAN (${LAN_V4_REGEX}$( [ -n "$LAN_IPV6_PREFIX" ] && echo ", ${LAN_IPV6_PREFIX}::/48" )) --"
    by_ip lan
    [ -n "$LAN_IPV6_PREFIX" ] || echo "  (no global IPv6 address on this host at run time - IPv6 LAN match skipped)"
    echo
    echo "  -- WAN / External --"
    by_ip wan
    echo

    echo "-----------------------------------------------"
    echo " Suspicious User Agents"
    echo "-----------------------------------------------"
    # The proxy's own uptime checker is counted, not listed (it is the top entry every week and is benign).
    echo "  (zoraxy-uptime checker requests excluded from this list: $(flog | grep -c 'useragent: zoraxy-uptime'))"
    if [ -n "$IGNORE_UA_REGEX" ]; then
        echo "  (user agents matching IGNORE_UA_REGEX counted, not listed: $(flog | grep -Eo 'useragent: [^]]+' | sed 's/^useragent: //' | grep -cE "$IGNORE_UA_REGEX"))"
    fi
    flog | grep -v "Mozilla/5.0" \
    | grep -Eo "useragent: [^]]+" \
    | awk -F'useragent: ' '{print $2}' \
    | grep -v '^zoraxy-uptime/' \
    | { if [ -n "$IGNORE_UA_REGEX" ]; then grep -vE "$IGNORE_UA_REGEX"; else cat; fi; } \
    | tally
    echo

    echo "-----------------------------------------------"
    echo " HTTP Status Code Distribution"
    echo "-----------------------------------------------"
    # Extracts the trailing status code from Zoraxy log lines.
    # Zoraxy format ends with: GET /path STATUS or POST /path STATUS
    flog | grep -Eo "(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) [^ ]+ [0-9]{3}" \
    | awk '{print $NF}' \
    | tally
    echo

    echo "-----------------------------------------------"
    echo " HTTP Errors (4xx / 5xx) by Origin"
    echo "-----------------------------------------------"
    # Groups error responses by proxied service (origin) — critical for
    # distinguishing attacks from service misconfigurations.
    flog | grep -E "(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) [^ ]+ [45][0-9]{2}$" \
    | grep -oP '\[origin:[^\]]+\]' \
    | sed -E 's/:[0-9]+\]$/]/' \
    | tally \
    | head -20
    echo

    echo "-----------------------------------------------"
    echo " Top 401 Origins (Authentication Failures)"
    echo "-----------------------------------------------"
    # High 401 counts from a single origin indicate either a credential attack
    # or a misconfigured service (e.g. lost API token polling in a loop).
    flog | grep -E "(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) [^ ]+ 401$" \
    | grep -oP '\[origin:[^\]]+\]' \
    | sed -E 's/:[0-9]+\]$/]/' \
    | tally \
    | head -10
    echo

    echo "-----------------------------------------------"
    echo " Top 401 Clients (who is behind the 401s)"
    echo "-----------------------------------------------"
    # Answers "which client?" for an authentication-failure spike (an open tab with an expired session, a mis-tokened agent,
    # or a real credential attack) without a manual grep.
    flog | grep -E "(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) [^ ]+ 401$" \
    | grep -oP '\[client: \K[^\]]+' \
    | tally \
    | head -10
    echo

    echo "-----------------------------------------------"
    echo " Top 502 / 521 Origins (Backend Failures)"
    echo "-----------------------------------------------"
    # Identifies which proxied services are generating backend connectivity
    # errors — distinguishes a single failing target from systemic issues.
    # Anchored on the trailing status code (same as the 401 section above). An unanchored match counted any line
    # containing "502"/"521" in a timestamp, container ID or path.
    flog | grep -E "(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) [^ ]+ (502|521)$" \
    | grep -oP '\[origin:[^\]]+\]' \
    | sed -E 's/:[0-9]+\]$/]/' \
    | tally \
    | head -10
    echo

    echo "-----------------------------------------------"
    echo " Top 500 Origins (Application Errors)"
    echo "-----------------------------------------------"
    # The application behind the proxy failed (as opposed to being unreachable, which is 502/521 above).
    flog | grep -E "(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) [^ ]+ 500$" \
    | grep -oP '\[origin:[^\]]+\]' \
    | sed -E 's/:[0-9]+\]$/]/' \
    | tally \
    | head -10
    echo

    echo "-----------------------------------------------"
    echo " Requests on Non-Standard Ports (per port)"
    echo "-----------------------------------------------"
    # The per-origin tables fold :8443/:20xx into the hostname; this keeps the alternate-port sweeps visible.
    # "proxied" = router:host-http (reached the application); "blocked" = any other router tag (whitelist, blacklist, exploit).
    # First/last are minute-resolution local times, so a one-day burst is distinguishable from a recurring sweep.
    printf '  %-6s %9s %9s %9s  %-16s  %-16s\n' "port" "requests" "proxied" "blocked" "first seen" "last seen"
    flog | grep -E '\[origin:[^]]*:[0-9]+\]' \
    | sed -E 's/^.*\[([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2})[^]]*\] \[router:([a-z-]+)\] \[origin:[^]:]*:([0-9]+)\].*$/\3 \1 \2/' \
    | grep -E '^[0-9]+ [0-9]{4}-' \
    | sort -k1,1n -k2,3 \
    | awk '{ p=$1; ts=$2" "$3; n[p]++; if ($4=="host-http") ok[p]++; else bl[p]++; if (!(p in f)) f[p]=ts; l[p]=ts }
           END { for (p in n) printf "  %-6s %9d %9d %9d  %-16s  %-16s\n", p, n[p], ok[p], bl[p], f[p], l[p] }' \
    | sort -k2,2nr \
    | head -10
    echo

    echo "-----------------------------------------------"
    echo " Rate-Limited Requests (429) by Client IP"
    echo "-----------------------------------------------"
    # router:ratelimit entries carry an empty [origin:] field (Zoraxy's rate
    # limiter is global, not per-host), so these are invisible to every
    # origin-grouped section above despite being a genuinely useful signal -
    # a single client hammering the rate limit is worth knowing about.
    # Grouped by client instead, matching Top Exploit Origins below.
    flog | grep "\[router:ratelimit\]" \
    | grep -oP '\[client: \K[^\]]+' \
    | tally \
    | head -10
    echo

    echo "-----------------------------------------------"
    echo " Blocks by Zoraxy Layer (per day)"
    echo "-----------------------------------------------"
    # Counts, not samples: the Exploit / Probe and Whitelist sections that follow are filtered views and under-represent these.
    #   exploit-blocked = Zoraxy's built-in exploit detection; whitelist = IP/country allowlist; blacklist = Zoraxy's access-rule
    #   blacklist (which the Cloudflare WAF plugin fills). A scanner burst produces many blacklist hits in the seconds after a ban.
    printf '  %-12s %14s %10s %10s\n' "date" "exploit-blocked" "whitelist" "blacklist"
    flog | sed -nE 's/^.*\[([0-9]{4}-[0-9]{2}-[0-9]{2}) [0-9:.]+\] \[router:(exploit-blocked|whitelist|blacklist)\].*$/\1 \2/p' \
    | sort \
    | awk '{ d[$1]=1; c[$1" "$2]++; t[$2]++ }
           END { n=0; for (k in d) keys[++n]=k
                 for (i=1;i<=n;i++) for (j=i+1;j<=n;j++) if (keys[j]<keys[i]) { x=keys[i]; keys[i]=keys[j]; keys[j]=x }
                 for (i=1;i<=n;i++) { k=keys[i]; printf "  %-12s %14d %10d %10d\n", k, c[k" exploit-blocked"], c[k" whitelist"], c[k" blacklist"] }
                 printf "  %-12s %14d %10d %10d\n", "TOTAL", t["exploit-blocked"], t["whitelist"], t["blacklist"] }'
    echo

    echo "-----------------------------------------------"
    echo " Blocked Clients (who Zoraxy refused, by layer)"
    echo "-----------------------------------------------"
    # One row per client Zoraxy refused (exploit-blocked, whitelist or blacklist), busiest first, top BLOCKED_ROWS. "Span" is last minus first
    # time in seconds, so a one-minute scanner burst is distinguishable from a client that keeps coming back. Counts, not samples.
    BLK=$(flog | sed -nE 's/^.*\[([0-9]{4}-[0-9]{2}-[0-9]{2}) ([0-9]{2}:[0-9]{2}:[0-9]{2})[0-9.]*\] \[router:(exploit-blocked|whitelist|blacklist)\] \[origin:([^]]*)\] \[client: ([^]]*)\].*$/\1|\2|\3|\4|\5/p' \
        | awk -F'|' '
            function epoch(d, t,   a, b, y, m, dd) { split(d, a, "-"); split(t, b, ":"); y = a[1] + 0; m = a[2] + 0; dd = a[3] + 0
                if (m < 3) { y--; m += 12 }
                return (365 * y + int(y / 4) - int(y / 100) + int(y / 400) + int((153 * (m - 3) + 2) / 5) + dd) * 86400 + b[1] * 3600 + b[2] * 60 + b[3] }
            { c = $5; o = $4; sub(/:[0-9]+$/, "", o); e = epoch($1, $2); n[c]++; k[c, $3]++; oc[c, o]++; seen[c, o] = 1; orig[c] = 1
              if (!(c in lo) || e < lo[c]) { lo[c] = e; fs[c] = $1 " " $2 }
              if (!(c in hi) || e > hi[c]) { hi[c] = e; ls[c] = $1 " " $2 } }
            END { for (key in seen) { split(key, p, SUBSEP); if (oc[key] > best[p[1]]) { best[p[1]] = oc[key]; top[p[1]] = p[2] } }
                  for (c in n) printf "%d|%s|%d|%d|%d|%s|%s|%s|%d\n", n[c], c, k[c, "exploit-blocked"], k[c, "whitelist"], k[c, "blacklist"], top[c], fs[c], ls[c], hi[c] - lo[c] }' \
        | sort -t'|' -k1,1nr -k2,2)
    if [ -z "$BLK" ]; then
        echo "None detected"
    else
        printf '  %-40s %7s %6s %6s %6s  %-30s %-19s %-19s %7s\n' "client" "events" "expl." "whitel" "blackl" "main target" "first" "last" "span(s)"
        echo "$BLK" | head -n "$BLOCKED_ROWS" | awk -F'|' '{ printf "  %-40s %7d %6d %6d %6d  %-30s %-19s %-19s %7d\n", $2, $1, $3, $4, $5, $6, $7, $8, $9 }'
        echo "  clients refused: $(echo "$BLK" | grep -c .), events: $(echo "$BLK" | awk -F'|' '{s += $1} END {print s}'); rows shown: $(echo "$BLK" | head -n "$BLOCKED_ROWS" | grep -c .)"
    fi
    echo

    echo "-----------------------------------------------"
    echo " Request Bursts from External Addresses"
    echo "-----------------------------------------------"
    # One row per non-LAN address that sent BURST_MIN_REQUESTS or more requests within BURST_WINDOW_SECONDS, whatever Zoraxy did with them.
    # Zoraxy PROXIES a scripted sweep of probe paths (nothing blocks it until the plugin bans the address after the sweep), so such a sweep is
    # in none of the tables about attacks above or below; it is only here. "peak" = requests in the busiest window; "proxied" reached the
    # application (router:host-http), "refused" did not; "paths" = distinct paths; "probe" = how many of those match BURST_PROBE_RE. A browser
    # loading a page is a burst with few probe-like paths. Counts, not samples. Ordered by probe-like paths, then peak.
    echo "  (${BURST_MIN_REQUESTS} or more requests within ${BURST_WINDOW_SECONDS} s from one non-LAN address)"
    BRS=$(BPRE="$BURST_PROBE_RE" awk -F'\t' -v W="$BURST_WINDOW_SECONDS" -v MIN="$BURST_MIN_REQUESTS" '
            BEGIN { re = ENVIRON["BPRE"] }
            { c = $5; k = ++n[c]; E[c, k] = $1; S[c, k] = $2; G[c, k] = $3; O[c, k] = $4; P[c, k] = $6; C[c, k] = $7 }
            END { for (c in n) {
                    i = 1; best = 0
                    for (j = 1; j <= n[c]; j++) { while (E[c, j] - E[c, i] > W) i++; if (j - i + 1 > best) { best = j - i + 1; bi = i; bj = j } }
                    if (best < MIN) continue
                    delete sp; delete oc; delete sc; px = 0; bl = 0; np = 0; pr = 0
                    for (k = bi; k <= bj; k++) { if (G[c, k] == "host-http") px++; else bl++
                        if (!(P[c, k] in sp)) { sp[P[c, k]] = 1; np++; if (P[c, k] ~ re) pr++ }
                        oc[O[c, k]]++; sc[C[c, k]]++ }
                    mo = ""; mx = 0; for (o in oc) if (oc[o] > mx) { mx = oc[o]; mo = o }
                    ms = ""; mx = 0; for (s in sc) if (sc[s] > mx) { mx = sc[s]; ms = s " x" mx }
                    printf "%s|%d|%s|%d|%d|%d|%d|%d|%s|%s\n", c, best, S[c, bi], E[c, bj] - E[c, bi], px, bl, np, pr, mo, ms } }' "$EXTERNAL" \
        | sort -t'|' -k8,8nr -k2,2nr -k1,1)
    if [ -z "$BRS" ]; then
        echo "None detected"
    else
        printf '  %-40s %5s %-19s %5s %8s %7s %5s %5s  %-30s %s\n' "client" "peak" "window start" "span" "proxied" "refused" "paths" "probe" "main target" "status"
        echo "$BRS" | head -n "$BURST_ROWS" | awk -F'|' '{ printf "  %-40s %5d %-19s %5d %8d %7d %5d %5d  %-30s %s\n", $1, $2, $3, $4, $5, $6, $7, $8, $9, $10 }'
        echo "  addresses with a burst: $(echo "$BRS" | grep -c .); with 5 or more probe-like paths: $(echo "$BRS" | awk -F'|' '$8 >= 5' | grep -c .); rows shown: $(echo "$BRS" | head -n "$BURST_ROWS" | grep -c .)"
    fi
    echo

    echo "-----------------------------------------------"
    echo " Rotating Clusters (many addresses of one network, active together)"
    echo "-----------------------------------------------"
    # An actor that changes address every few requests stays under every per-address table. Here external addresses are grouped by network
    # (IPv4 /16, IPv6 /48) and by time: a group ends when the network is silent for more than CLUSTER_GAP_MINUTES. A group with
    # CLUSTER_MIN_CLIENTS or more addresses is listed, those with the most probe-like paths first. Visitors of one mobile carrier or a
    # search engine can be a cluster too: they have few or no probe-like paths. A network is not proof of one actor; matching windows and
    # paths are the evidence. Columns as in the burst table. Under each row: its addresses, and its paths (probe-like first, marked *).
    echo "  (${CLUSTER_MIN_CLIENTS} or more addresses of one IPv4 /16 or IPv6 /48, pauses of at most ${CLUSTER_GAP_MINUTES} minutes)"
    CLU=$(awk -F'\t' -v OFS='\t' '
            { if (index($5, ":")) { split($5, a, ":"); for (i = 1; i <= 3; i++) if (a[i] == "") a[i] = "0"; net = a[1] ":" a[2] ":" a[3] "::/48" }
              else if (split($5, a, ".") == 4) net = a[1] "." a[2] ".0.0/16"; else next
              print net, $0 }' "$EXTERNAL" \
        | LC_ALL=C sort -t"$(printf '\t')" -k1,1 -k2,2n \
        | BPRE="$BURST_PROBE_RE" awk -F'\t' -v OFS='\t' -v GAP="$CLUSTER_GAP_MINUTES" -v MIN="$CLUSTER_MIN_CLIENTS" -v NP="$CLUSTER_PATHS" '
            function flush(   c, p, o, s, mo, ms, mx, id, i, best, np, pr, shown, list) {
                if (nc >= MIN) {
                    np = 0; pr = 0; for (p in pc) { np++; if (p ~ re) { pr++; isp[p] = 1 } }
                    mo = ""; mx = 0; for (o in oc) if (oc[o] > mx) { mx = oc[o]; mo = o }
                    ms = ""; mx = 0; for (s in sc) if (sc[s] > mx) { mx = sc[s]; ms = s " x" mx }
                    id = pr OFS nc OFS net OFS t0
                    print id, 0, sprintf("  %-22s %5d %8d  %-19s %-19s %7d %7d %5d %5d  %-30s %s", net, nc, nr, t0, t1, px, nr - px, np, pr, mo, ms)
                    list = ""; for (i = 1; i <= 40; i++) { best = ""; for (c in cc) if (best == "" || cc[c] > cc[best] || (cc[c] == cc[best] && c < best)) best = c
                        if (best == "") break
                        list = list " " best "(" cc[best] ")"; delete cc[best] }
                    print id, 1, "      addresses:" list (nc > 40 ? " and " nc - 40 " more" : "")
                    for (shown = 1; shown <= NP; shown++) { best = ""
                        for (p in pc) if (best == "" || isp[p] + 0 > isp[best] + 0 || (isp[p] + 0 == isp[best] + 0 && (pc[p] > pc[best] || (pc[p] == pc[best] && p < best)))) best = p
                        if (best == "") break
                        print id, shown + 1, sprintf("      %s %6d  %s", (isp[best] ? "*" : " "), pc[best], substr(best, 1, 160)); delete pc[best] }
                    if (np > NP) print id, NP + 2, "        (" np - NP " more paths not shown)"
                }
                split("", cc); split("", pc); split("", oc); split("", sc); split("", isp); nc = 0; nr = 0; px = 0 }
            BEGIN { re = ENVIRON["BPRE"] }
            { if ($1 != net || $2 - last > GAP * 60) { flush(); net = $1; t0 = $3 }
              last = $2; t1 = $3; nr++; if ($4 == "host-http") px++
              if (!($6 in cc)) nc++
              cc[$6]++; oc[$5]++; pc[$7]++; sc[$8]++ }
            END { flush() }' \
        | LC_ALL=C sort -t"$(printf '\t')" -k1,1nr -k2,2nr -k3,3 -k4,4 -k5,5n)
    if [ -z "$CLU" ]; then
        echo "None detected"
    else
        printf '  %-22s %5s %8s  %-19s %-19s %7s %7s %5s %5s  %-30s %s\n' "network" "addrs" "requests" "first" "last" "proxied" "refused" "paths" "probe" "main target" "status"
        printf '%s\n' "$CLU" | awk -F'\t' -v MAX="$CLUSTER_ROWS" '
            $5 == 0 { n++ }
            n <= MAX { print $6 }
            END { printf "  clusters: %d; shown: %d\n", n, (n < MAX ? n : MAX) }'
    fi
    echo

    echo "-----------------------------------------------"
    echo " Exploit / Probe Attempts"
    echo "-----------------------------------------------"
    # Matches common probe and injection patterns including:
    #   - Path traversal (../, encoded variants)
    #   - Shell/script/SQL injection
    #   - SSRF: cloud metadata endpoint, file:// protocol, Azure credential paths
    #   - Spring Boot actuator endpoint probing (/actuator/env)
    #   - Credential file paths (.env variants, .aws/credentials)
    # Plugin output ([plugin-manager] lines, e.g. the WAF plugin's startup message mentioning "exploit pattern") is not a
    # request and is excluded; the match below applies to request lines only.
    # Capped: the total, then the first and last 30 matching lines (the Blocked Clients table above has the per-client picture).
    flog | grep -vF "[plugin-manager]" \
        | grep -iE "(exploit|\.\./|%2e%2e|cmd=|exec=|eval\(|<script|union.*select|/etc/passwd|/bin/sh|wget |curl |169\.254\.169\.254|file%3a%2f%2f|file://|\.azure/credentials|\.azure/accessTokens|/actuator/env|/actuator/|\.env\.backup|\.env\.prod|dump\.sql|terraform\.tfstate)" \
        | awk '{ n++; if (n <= 30) first[n] = $0; else last[n % 30] = $0 }
            END { if (!n) { print "None detected"; exit }
                  if (n > 60) printf "  %d matching lines; showing the first 30 and the last 30 (the rest are in the Zoraxy log)\n", n
                  for (i = 1; i <= 30 && i <= n; i++) print first[i]
                  if (n > 60) printf "  ... %d lines omitted ...\n", n - 60
                  for (i = (n > 60 ? n - 29 : 31); i <= n; i++) print last[i % 30] }'
    echo

    echo "-----------------------------------------------"
    echo " Top Exploit Origins"
    echo "-----------------------------------------------"
    # Shows which external IPs are responsible for the most exploit attempts —
    # useful for WAF block prioritisation.
    flog | grep -iE "(exploit-blocked)" \
    | grep -oP '\[client: \K[^\]]+' \
    | tally \
    | head -10
    echo

    echo "-----------------------------------------------"
    echo " Blocked by IP/Geo Whitelist (rejections per origin)"
    echo "-----------------------------------------------"
    # Zoraxy's IP/geo allowlist rejections, counted per origin. Earlier versions listed every event, which grew to hundreds of lines
    # once outside scanners arrived; the per-client detail is in "Blocked Clients" above and the raw lines are in the Zoraxy log.
    flog | grep "\[router:whitelist\]" \
    | grep -oP '\[origin:[^\]]+\]' \
    | sed -E 's/:[0-9]+\]$/]/' \
    | tally \
    | head -15 \
    | grep . || echo "None detected"
    echo

    echo "-----------------------------------------------"
    echo " Suspicious Request Paths (top 20)"
    echo "-----------------------------------------------"
    # Extracts the request URI (path + query) from GET/POST lines.
    # Fixed from v2.5.x which incorrectly extracted the status code via $NF.
    flog | grep -E "(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)" \
    | grep -v 'useragent: zoraxy-uptime' \
    | grep -oP '(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) \K[^ ]+(?= [0-9]{3})' \
    | grep -v "^/$" \
    | tally \
    | head -20
    echo

    echo "-----------------------------------------------"
    echo " Probe-like Paths Requested by External Addresses (top 40)"
    echo "-----------------------------------------------"
    # The list above covers every client, so LAN dashboard polling fills it. This one takes only external addresses and only paths that
    # match BURST_PROBE_RE, whatever Zoraxy did with the request: how often, from how many addresses, and how many were proxied.
    PRB=$(BPRE="$BURST_PROBE_RE" awk -F'\t' '
            BEGIN { re = ENVIRON["BPRE"] }
            $6 ~ re { p = $6; n[p]++; if ($3 == "host-http") x[p]++; if (!((p, $5) in s)) { s[p, $5] = 1; a[p]++ } }
            END { for (p in n) printf "%8d %6d %8d  %s\n", n[p], a[p], x[p], substr(p, 1, 160) }' "$EXTERNAL" \
        | LC_ALL=C sort -k2,2nr -k1,1nr -k4,4)
    if [ -z "$PRB" ]; then
        echo "None detected"
    else
        printf '%8s %6s %8s  %s\n' "requests" "addrs" "proxied" "path"
        printf '%s\n' "$PRB" | head -40
        echo "  distinct probe-like paths: $(printf '%s\n' "$PRB" | grep -c .)"
    fi
    echo

    echo "-----------------------------------------------"
    echo " Summary Complete"
    echo "-----------------------------------------------"
    echo
}

# Rule host names, one per line: "host<TAB>file". Rule files are Zoraxy's indented JSON (one key per line); awk reads the domain,
# the alias list and the Disabled flag, so no jq is needed. Disabled rules are left out.
hc_rule_hosts() {
    local f
    for f in "$ZORAXY_DIR"/conf/proxy/*.config; do
        [ -f "$f" ] || continue
        awk -v file="$(basename "$f")" '
            function val(l) { sub(/^[^:]*:[ \t]*/, "", l); gsub(/[",\[\] \t\r]/, "", l); return l }
            /^ ? ?"Disabled"[ \t]*:/ { if (index($0, "true")) off = 1 }
            /"RootOrMatchingDomain"[ \t]*:/ { h[++n] = val($0) }
            /"MatchingDomainAlias"[ \t]*:/ { if ($0 ~ /\[[ \t]*$/) { inal = 1; next } if ($0 ~ /\[.*\]/) { x = $0; sub(/^[^\[]*\[/, "", x); sub(/\].*$/, "", x); gsub(/["  \t\r]/, "", x); m = split(x, a, ","); for (i = 1; i <= m; i++) if (a[i] != "") h[++n] = a[i] } next }
            inal { if ($0 ~ /\]/) { inal = 0 } x = val($0); if (x != "") h[++n] = x }
            END { if (off) exit; for (i = 1; i <= n; i++) print h[i] "\t" file }' "$f"
    done
}

# One request, response headers only (lower case, CR removed, status line first). $1 host, $2 https|http.
hc_fetch() {
    local host="$1" scheme="$2" ua="zoraxy-forensic-headercheck/${SCRIPT_VERSION}" addr="$HEADER_CHECK_ADDR"
    # The request is printed straight into the pipe: a $(...) copy would lose the final newline and the request would never end.
    if [ "$scheme" = https ]; then
        case "$addr" in *:*) addr="[$addr]" ;; esac
        printf 'GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n' "$host" "$ua" \
            | timeout "$HEADER_CHECK_TIMEOUT" openssl s_client -quiet -connect "$addr:$HEADER_CHECK_PORT" -servername "$host" 2>/dev/null
    else
        timeout "$HEADER_CHECK_TIMEOUT" bash -c 'exec 3<>"/dev/tcp/$1/$2" || exit 1
            printf "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n" "$3" "$4" >&3; cat <&3' \
            _ "$HEADER_CHECK_ADDR" "$HEADER_CHECK_HTTP_PORT" "$host" "$ua" 2>/dev/null
    fi 2>/dev/null | tr -d '\r' 2>/dev/null | sed '/^$/q' | tr 'A-Z' 'a-z'
}

header_check() {
    echo "-----------------------------------------------"
    echo " Security response headers (live, through this Zoraxy)"
    echo "-----------------------------------------------"
    if [ "$HEADER_CHECK" != "1" ]; then echo "  off (set HEADER_CHECK=1 to check every proxied host name; one GET / each)"; return 0; fi
    if [ ! -d "$ZORAXY_DIR/conf/proxy" ]; then echo "  no rule folder at $ZORAXY_DIR/conf/proxy (set ZORAXY_DIR)"; return 0; fi
    local HAVE_SSL=1; command -v openssl >/dev/null 2>&1 || HAVE_SSL=0
    [ "$HAVE_SSL" -eq 0 ] && echo "  openssl not found: HTTPS cannot be checked, trying plain HTTP only"
    local host hdrs scheme code miss b ver name n=0 nskip=0 ndead=0 nmiss=0 nver=0 nname=0 t0; t0=$(date +%s)
    while IFS=$'\t' read -r host _; do
        case "$host" in ""|*"*"*|*/*|*:*) nskip=$((nskip + 1)); continue ;; *.*) ;; *) nskip=$((nskip + 1)); continue ;; esac
        if echo "$host" | grep -qE '^[0-9.]+$'; then nskip=$((nskip + 1)); continue; fi
        n=$((n + 1)); scheme=https; hdrs=""
        [ "$HAVE_SSL" -eq 1 ] && hdrs=$(hc_fetch "$host" https)
        if ! echo "$hdrs" | head -1 | grep -q '^http/'; then scheme=http; hdrs=$(hc_fetch "$host" http); fi
        code=$(echo "$hdrs" | head -1 | awk '{print $2}')
        if [ -z "$code" ]; then printf '  %-40s no response\n' "$host"; ndead=$((ndead + 1)); continue; fi
        miss=""
        for b in $HEADER_BASELINE; do
            [ "$b" = strict-transport-security ] && [ "$scheme" = http ] && continue
            echo "$hdrs" | grep -q "^$b:" && continue
            [ "$b" = x-frame-options ] && echo "$hdrs" | grep -q '^content-security-policy:.*frame-ancestors' && continue
            miss="$miss $b"
        done
        # An empty Server or X-Powered-By value says nothing, so only headers with a value count as a banner.
        ver=$(echo "$hdrs" | grep -E '^(server|x-powered-by): *[^ ]' | grep '[0-9]' | sed 's/: */=/' | tr '\n' ' ')
        name=$(echo "$hdrs" | grep -E '^(server|x-powered-by): *[^ ]' | grep -v '[0-9]' | sed 's/: */=/' | tr '\n' ' ')
        [ -n "$miss" ] && nmiss=$((nmiss + 1)); [ -n "$ver" ] && nver=$((nver + 1)); [ -n "$name" ] && nname=$((nname + 1))
        if [ -n "$miss" ] || [ -n "$ver" ] || [ -n "$name" ]; then
            printf '  %-40s %s %s%s%s%s\n' "$host" "$code" "$( [ "$scheme" = http ] && echo '(http) ')" "${miss:+missing:$miss  }" "${ver:+version banner: $ver }" "${name:+name banner: $name}"
        fi
    done < <(hc_rule_hosts | sort -u)
    echo "  $n host names checked in $(( $(date +%s) - t0 )) s: $nmiss missing part of the baseline, $nver with a version banner, $nname with a name-only banner, $ndead no response"
    [ "$nskip" -gt 0 ] && echo "  $nskip skipped (wildcard, address-only or path rules)"
    if [ "$n" -gt 0 ] && [ "$ndead" -eq "$n" ]; then
        b="$HEADER_CHECK_ADDR"; case "$b" in *:*) b="[$b]" ;; esac
        echo "  nothing answered on ${b}:${HEADER_CHECK_PORT} (HTTPS) or ${b}:${HEADER_CHECK_HTTP_PORT} (plain HTTP):"
        echo "  set HEADER_CHECK_ADDR, and HEADER_CHECK_PORT or HEADER_CHECK_HTTP_PORT to the ports Zoraxy listens on"
    fi
    [ "$n" -gt 0 ] && [ "$nmiss" -eq 0 ] && [ "$nver" -eq 0 ] && [ "$nname" -eq 0 ] && [ "$ndead" -eq 0 ] && echo "  every host name sends the baseline and no banner"
    local stray; stray=$(find "$ZORAXY_DIR/conf/proxy" -maxdepth 1 -type f ! -name '*.config' -printf '%f\n' 2>/dev/null)
    if [ -n "$stray" ]; then echo "  files in conf/proxy that are not rule files (old copies?):"; echo "$stray" | sed 's/^/    /'; fi
    echo "  (the baseline is HEADER_BASELINE; a missing header is reported, not judged: some sites choose not to send one)"
}

# Bans this month, from the plugin's "action:" lines ($1: the plugin's journal lines, starting at their date).
#   blocked  every layer that is switched on took the ban
#   partial  one layer took it and another did not; the detail text says which. With several accounts, zones or access
#            rules it can also be a part of one layer that failed: those are "incomplete in part of a layer"
#   synced   a retry completed an earlier partial ban at Cloudflare (plugin versions with a retry queue): not another ban
#   error, skipped-list-full   no layer took it: not a ban; if a retry works later, a "blocked" line follows
plugin_bans() {
    awk -v month="$FORENSIC_MONTH" '
        function quoted(key,   r) { if (!match($0, " " key "=\"([^\"\\\\]|\\\\.)*\"")) return ""
            r = substr($0, RSTART + length(key) + 3, RLENGTH - length(key) - 4); $0 = substr($0, RSTART + RLENGTH); return r }
        $3 != "action:" { next }
        { res = $4; ip = $5; sub(/^ip=/, "", ip); src = $6; sub(/^source=/, "", src); reason = quoted("reason"); detail = quoted("detail")
          if (res == "expired" || res == "skipped-invalid-ip" || res == "skipped-disabled") next
          if (res == "synced") { nsync++; delete zonly[ip]; next }
          if (res != "blocked" && res != "partial") { other[res]++; next }
          bans++; if (!(ip in seen)) { seen[ip] = 1; addrs++; if (ip ~ /^3[45]\./) gcp++ }
          bysrc[src]++; sub(/[(:].*/, "", reason); sub(/ +$/, "", reason); bydet[reason]++
          delete zonly[ip]
          if (res == "blocked") full++
          else { # detail: "cloudflare: <ok, an error, or one entry per account>; zoraxy: <banned in N access rule(s), or an error>"
              cf = detail; zx = ""; if (match(detail, /(^|; )zoraxy: /)) { cf = substr(detail, 1, RSTART - 1); zx = substr(detail, RSTART + RLENGTH) }
              zgood = (zx ~ /^banned in/); cgood = (cf ~ /: ok(;|$)/); czone = (cf ~ /zone [^ ]+: /)
              if (zgood && !cgood && !czone) { zact++; zonly[ip] = 1 }
              else if (cgood && !zgood) conly++
              else some++ } }
        END { printf "Bans in %s: %d actions, %d distinct addresses, %d of them in 34.x/35.x\n", month, bans, addrs, gcp
              printf "  by layer:     complete=%d  Zoraxy only (Cloudflare failed)=%d  Cloudflare only (Zoraxy failed)=%d  incomplete in part of a layer=%d\n", full, zact, conly, some
              left = 0; for (i in zonly) left++
              if (zact) printf "  Zoraxy only, not completed at Cloudflare later this month: %d addresses (%d completed by a retry)\n", left, nsync
              printf "  by source:    "; for (k in bysrc) printf "%s=%d  ", k, bysrc[k]; printf "\n"
              printf "  by detector:  "; while (1) { b = ""; for (k in bydet) if (b == "" || bydet[k] > bydet[b]) b = k; if (b == "") break; printf "[%d] %s  ", bydet[b], b; delete bydet[b] } printf "\n"
              printf "  no layer took it (first attempt): "; b = 0; for (k in other) { printf "%s=%d  ", k, other[k]; b = 1 } print (b ? "" : "none") }' "$1"
}

# Repeated failures, one row per message ($1 as above). Two sources, kept apart: the plugin's own messages, and the reason a ban did
# not reach every layer. Request paths are never searched, so a probe for /error.log is not a failure. Addresses and long
# identifiers are replaced, so the same failure is one row.
plugin_failures() {
    local own ban tab words='error|fail|warn|panic|cannot|could not|not available|giving up|dropped the|is corrupt|unreadable'
    tab=$(printf '\t')
    own=$(grep -vE '^[^ ]+ [^ ]+ action: ' "$1" | grep -iE "$words")
    ban=$(grep -E '^[^ ]+ [^ ]+ action: (partial|error|skipped-list-full) ' "$1" | sed -nE 's/^([^ ]+ [^ ]+) action: .* reason="([^"\\]|\\.)*" detail="(([^"\\]|\\.)*)"$/\1 \3/p')
    echo "Failure messages from the plugin: $(printf '%s\n' "$own" | grep -c .)   Bans that missed a layer: $(printf '%s\n' "$ban" | grep -c .)"
    echo "  (figure by the rule used until 2.13.0, which also counted request paths containing \"error\": $(grep -ciE 'error|fail|warn|panic' "$1"))"
    { printf '%s\n' "$own" | sed 's/^/plugin /'; printf '%s\n' "$ban" | sed 's/^/ban /'; } \
        | awk -v OFS='\t' 'NF > 3 { kind = $1; ts = $2 " " substr($3, 1, 5); $1 = $2 = $3 = ""; sub(/^[ \t]+/, ""); gsub(/\t/, " ")
                gsub(/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/, "<ip>"); gsub(/[0-9a-fA-F]*:[0-9a-fA-F]*:[0-9a-fA-F:]+/, "<ip>"); gsub(/[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]+/, "<id>")
                k = kind ": " $0; n[k]++; if (!(k in f)) f[k] = ts; l[k] = ts }
            END { for (k in n) print n[k], f[k], l[k], k }' \
        | LC_ALL=C sort -t"$tab" -k1,1nr -k2,2 \
        | awk -F'\t' 'NR == 1 { printf "  %6s  %-16s  %-16s  %s\n", "times", "first", "last", "message" }
            NR <= 15 { printf "  %6d  %-16s  %-16s  %s\n", $1, $2, $3, substr($4, 1, 200) }
            END { if (NR > 15) printf "  (%d more messages not shown)\n", NR - 15 }'
}

# INTERNAL-ONLY platform status (second attachment). Facts the forensic report cannot show and that used to be gathered by hand:
# certificates, restarts, the WAF plugin and the uptime checker. Deliberately a separate file so the forensic report can be shared
# without it. It never reads the plugin's configuration file (that holds a credential): it uses the ban record, the journal and the
# plugin binary's own -introspect output only. Every probe tolerates a missing tool and says so instead of failing.
generate_platform_status() {
    local PLUG_DIR="$PLUGIN_DIR"
    local PLUG_BIN="$PLUG_DIR/com.braedach.zoraxy.cloudflarewaf"
    local HAVE_J=0; command -v journalctl >/dev/null 2>&1 && HAVE_J=1

    echo
    echo "==============================================="
    echo "   PLATFORM STATUS  -  INTERNAL ONLY"
    echo "==============================================="
    echo "Contains certificate, plugin and host status. Do not share outside the operator."
    if [ "$MONTH_IS_CURRENT" -eq 0 ]; then echo "Month: ${FORENSIC_MONTH} (re-run). Journal sections cover that month; certificate expiry and process state are the live state at run time."; fi
    echo "Generated: $(date '+%Y-%m-%d %H:%M:%S')   Hostname: $(hostname)   Script version: ${SCRIPT_VERSION}"
    echo

    echo "-----------------------------------------------"
    echo " Host and Zoraxy"
    echo "-----------------------------------------------"
    echo "Host booted:            $(uptime -s 2>/dev/null || echo unknown)"
    echo "Zoraxy service started: $(systemctl show zoraxy -p ActiveEnterTimestamp --value 2>/dev/null || echo unknown)"
    echo "Zoraxy version:         ${ZORAXY_VERSION_OUT}"
    echo "Release installed:      ${ZORAXY_INSTALLED_TAG}"
    echo "Updater runs (last 3):"
    grep -E 'update to .* complete' /var/log/zoraxy-update.log 2>/dev/null | awk '!seen[$0]++' | tail -3 | cut -c1-130 | sed 's/^/  /' | grep . || echo "  (no updater log)"
    if [ "$HAVE_J" -eq 1 ]; then
        echo "Zoraxy starts in ${FORENSIC_MONTH} (journal):"
        journalctl -u zoraxy --since "$MONTH_START" --until "$MONTH_END" --no-pager 2>/dev/null | grep 'Started zoraxy.service' | awk '{print "  " $1, $2, $3}' | tail -12 | grep . || echo "  none"
    fi
    echo

    echo "-----------------------------------------------"
    echo " TLS certificates (Zoraxy)"
    echo "-----------------------------------------------"
    printf '  %-34s %-10s %-26s %-10s %s\n' "certificate" "key" "expires" "days left" "file last changed (renewal time)"
    local f subj key end secs days now chg; now=$(date +%s)
    for f in $ZORAXY_DIR/conf/certs/*.pem; do
        [ -f "$f" ] || continue
        subj=$(openssl x509 -noout -subject -in "$f" 2>/dev/null | sed 's/.*CN *= *//')
        end=$(openssl x509 -noout -enddate -in "$f" 2>/dev/null | cut -d= -f2)
        [ -n "$end" ] || continue
        secs=$(date -d "$end" +%s 2>/dev/null || echo 0); days=$(( (secs - now) / 86400 ))
        chg=$(date -r "$f" '+%Y-%m-%d %H:%M' 2>/dev/null || echo unknown)
        # Public key type: RSA-<bits>, EC <curve>, or the algorithm name openssl prints (e.g. ML-DSA).
        key=$(openssl x509 -noout -text -in "$f" 2>/dev/null | awk '
            /Public Key Algorithm:/ && !a { a = $NF }
            /Public-Key: \(/ && !b { b = $2; gsub(/[()]/, "", b) }
            /NIST CURVE:/ && !c { c = $NF }
            END {
                if (a == "rsaEncryption") print "RSA-" b
                else if (a == "id-ecPublicKey") print "EC " (c != "" ? c : b "-bit")
                else if (a != "") print a
                else print "unknown"
            }')
        printf '  %-34s %-10s %-26s %-10s %s\n' "$subj" "$key" "$end" "$days" "$chg"
    done
    if [ "$HAVE_J" -eq 1 ]; then
        echo "Renewal results, 7 days to ${REF_END% *} (journal [cert-renew]):"
        journalctl -u zoraxy --since "$CERT_7D" --until "$REF_END" --no-pager 2>/dev/null | grep '\[cert-renew\]' > /tmp/.fr-cert.$$ 2>/dev/null
        grep -oE 'Successfully renewed _\.[^ ]+\.pem' /tmp/.fr-cert.$$ | sed -E 's/Successfully renewed _\.(.*)\.pem/\1/' | sort | uniq -c | awk '{printf "  succeeded: %s (%d)\n", $2, $1}'
        grep -oE 'Renew _\.[^ ]+\.pem\([^)]*\) failed: .*' /tmp/.fr-cert.$$ | sed -E 's/Renew _\.([^ ]+)\.pem\([^)]*\) failed: (.*)/\1|\2/' | awk -F'|' '{n[$1]++; m[$1]=substr($2,1,150)} END {for (k in n) printf "  FAILED:    %s (%d attempts) last error: %s\n", k, n[k], m[k]}'
        if ! grep -qE 'Successfully renewed|failed:' /tmp/.fr-cert.$$; then echo "  no renewal attempts in the last 7 days"; fi
        rm -f /tmp/.fr-cert.$$
        echo "Successful renewals, last 30 days (journal [cert-renew]; date and time, certificate):"
        journalctl -u zoraxy --since "$CERT_30D" --until "$REF_END" -o short-iso --no-pager 2>/dev/null | grep '\[cert-renew\]' | grep 'Successfully renewed' \
            | sed -nE 's/^([0-9]{4}-[0-9]{2}-[0-9]{2})T([0-9]{2}:[0-9]{2}).*Successfully renewed _\.(.*)\.pem.*/  \1 \2  \3/p' | sort | tail -12 | grep . || echo "  none"
    fi
    echo

    echo "-----------------------------------------------"
    echo " WAF plugin"
    echo "-----------------------------------------------"
    local PID; PID=$(pgrep -f "^${PLUG_BIN}" 2>/dev/null | head -1)
    if [ -n "$PID" ]; then echo "Process:        running (pid $PID), binary sha256 $(sha256sum "/proc/$PID/exe" 2>/dev/null | cut -c1-16)"; else echo "Process:        NOT RUNNING"; fi
    if [ -x "$PLUG_BIN" ]; then
        echo "Version:        $(timeout 10 "$PLUG_BIN" -introspect 2>/dev/null | grep -oE '"version_(major|minor|patch)": *[0-9]+' | grep -oE '[0-9]+$' | paste -sd. -)"
    fi
    echo "Ban record:     $(grep -o '"banned_at"' "$PLUG_DIR/zoraxy_bans.json" 2>/dev/null | wc -l) addresses tracked for expiry"
    if [ "$HAVE_J" -eq 1 ]; then
        local PLUG_LOG JSTART; PLUG_LOG=$(mktemp)
        # The plugin's own output only, from its date onwards: "2026/12/13 23:00:39 action: ...". Request lines ([client: ...]) are left out, so a
        # user agent cannot imitate one.
        journalctl -u zoraxy --since "$MONTH_START" --until "$MONTH_END" --no-pager 2>/dev/null \
            | grep -oP '^(?!.*\[client: ).*?Zoraxy Cloudflare WAF plugin:\d+\] \K\d{4}/\d\d/\d\d [\d:]{8} .*' > "$PLUG_LOG"
        JSTART=$(journalctl -u zoraxy -o short-iso --no-pager 2>/dev/null | grep -m1 -oE '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}')
        if [ -n "$JSTART" ] && [ "${JSTART%T*}" \> "$MONTH_START" ]; then
            echo "WARNING: the journal for zoraxy starts at ${JSTART/T/ }, after the start of the month: the plugin counts below are too low"
        fi
        plugin_bans "$PLUG_LOG"
        echo "Expiry actions: $(grep -cE '^[^ ]+ [^ ]+ action: expired ' "$PLUG_LOG")"
        plugin_failures "$PLUG_LOG"
        # Zoraxy's plugin manager logs "plugin X encounted a fatal error. Disabling plugin...: signal: terminated" for every plugin each time Zoraxy stops
        # (weekly update, host reboot). That is the shutdown signal, not a fault, and it is not in the failure figures above. Any OTHER fatal error is a crash.
        journalctl -u zoraxy --since "$MONTH_START" --until "$MONTH_END" --no-pager 2>/dev/null | grep -F '[plugin-manager]' | grep -F 'encounted a fatal error' > /tmp/.fr-pm.$$ 2>/dev/null
        echo "Plugin stops by Zoraxy (\"signal: terminated\", the shutdown signal, not faults): $(grep -c 'signal: terminated' /tmp/.fr-pm.$$) lines at $(grep 'signal: terminated' /tmp/.fr-pm.$$ | grep -oE '\[20[0-9]{2}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}' | sort -u | wc -l) Zoraxy stops"
        echo "Plugin crashes (any other plugin-manager fatal error): $(grep -vc 'signal: terminated' /tmp/.fr-pm.$$)"
        grep -v 'signal: terminated' /tmp/.fr-pm.$$ | tail -3 | cut -c1-160 | sed 's/^/  /'
        rm -f /tmp/.fr-pm.$$
        echo "Last heartbeat: $(grep 'logtail: alive' "$PLUG_LOG" | tail -1 | cut -c1-110)"
        rm -f "$PLUG_LOG"
    fi
    echo

    echo "-----------------------------------------------"
    echo " Uptime checker (expected ${UPTIME_PER_DAY} checks a day, $((UPTIME_PER_DAY / 24)) an hour)"
    echo "-----------------------------------------------"
    # A short day or an empty hour means Zoraxy or its host was down, or the checker stalled.
    # Today is skipped in the per-day check (it is still in progress); partial first and last hours are skipped in the hour check.
    flog | awk -v today="$(date +%F)" -v perday="$UPTIME_PER_DAY" '
        function dfc(y, m, d,   a, yy, mm) { a = int((14 - m) / 12); yy = y + 4800 - a; mm = m + 12 * a - 3; return d + int((153 * mm + 2) / 5) + 365 * yy + int(yy / 4) - int(yy / 100) + int(yy / 400) - 32045 }
        { if (match($0, /\[20[0-9][0-9]-[0-9][0-9]-[0-9][0-9] [0-9][0-9]/)) { dh = substr($0, RSTART + 1, 13); d = substr(dh, 1, 10); h = substr(dh, 12, 2) + 0
            all[d " " h] = 1; if (index($0, "useragent: zoraxy-uptime")) { cd[d]++; ch[d " " h]++ } } }
        END { nd = 0; for (k in all) { split(k, p, " "); if (!(p[1] in daysSeen)) { daysSeen[p[1]] = 1; days[++nd] = p[1] } }
              for (i = 1; i <= nd; i++) for (j = i + 1; j <= nd; j++) if (days[j] < days[i]) { x = days[i]; days[i] = days[j]; days[j] = x }
              for (h = 0; h < 24; h++) if ((days[1] " " h) in all) { firstH = h; break }
              for (h = 23; h >= 0; h--) if ((days[nd] " " h) in all) { lastH = h; break }
              short = 0; for (i = 1; i <= nd; i++) if (days[i] != today && cd[days[i]] < perday - 6) { printf "  day %s: %d checks\n", days[i], cd[days[i]]; short++ }
              if (short == 0) printf "  every day complete (%d or more checks)\n", perday - 6
              gaps = 0; nr = 0; prev = -99
              for (i = 1; i <= nd; i++) for (h = 0; h < 24; h++) { k = days[i] " " h
                  if ((k in all) && ch[k] < perday / 24 - 4 && !(i == nd && h == lastH) && !(i == 1 && h == firstH)) {
                      o = dfc(substr(days[i], 1, 4) + 0, substr(days[i], 6, 2) + 0, substr(days[i], 9, 2) + 0) * 24 + h
                      if (o == prev + 1) { rl[nr]++; rt[nr] += ch[k]; re[nr] = sprintf("%s %02d:00", days[i], h) }
                      else { nr++; rl[nr] = 1; rt[nr] = ch[k]; rs[nr] = sprintf("%s %02d:00", days[i], h); re[nr] = rs[nr] }
                      prev = o; gaps++ } }
              for (r = 1; r <= nr; r++) { if (rl[r] == 1) printf "  hour %s has %d checks\n", rs[r], rt[r]
                  else printf "  %s to %s (%d hours): %d checks (%d an hour expected)\n", rs[r], re[r], rl[r], rt[r], perday / 24 }
              if (gaps == 0) print "  no hour with fewer than " perday / 24 - 4 " checks" }' 2>/dev/null | head -40
    echo
    echo "-----------------------------------------------"
    echo " Monitored-target outages in ${FORENSIC_MONTH} (offline ${OFFLINE_MIN_MINUTES} minutes or more)"
    echo "-----------------------------------------------"
    # Zoraxy's uptime monitor logs "went offline" and "is back online" per target. It repeats "went offline" after every Zoraxy restart, so only the
    # first one of a run counts. A silent uptime checker (above) coincides with monitored targets being offline; it does not mean Zoraxy was down.
    if [ "$HAVE_J" -eq 1 ]; then
        journalctl -u zoraxy --since "$PREV_START" --until "$MONTH_END" -o short-iso --no-pager 2>/dev/null | grep '\[uptime-monitor\]' | grep -E 'went offline|is back online' > /tmp/.fr-mon.$$ 2>/dev/null
        if [ -s /tmp/.fr-mon.$$ ]; then
            printf '  %-46s %-17s %-17s %s\n' "target" "offline since" "back online" "duration"
            awk -v min="$OFFLINE_MIN_MINUTES" -v mstart="$MONTH_START" -v still="$STILL_LABEL" -v now="$OUT_END" -v expected="$(printf '%s' "$OFFLINE_EXPECTED_RE" | sed 's/\\/\\\\/g')" '
                function dfc(y, m, d,   a, yy, mm) { a = int((14 - m) / 12); yy = y + 4800 - a; mm = m + 12 * a - 3; return d + int((153 * mm + 2) / 5) + 365 * yy + int(yy / 4) - int(yy / 100) + int(yy / 400) - 32045 }
                function ep(ts,   y, m, d, H, M, S) { y = substr(ts, 1, 4) + 0; m = substr(ts, 6, 2) + 0; d = substr(ts, 9, 2) + 0; H = substr(ts, 12, 2) + 0; M = substr(ts, 15, 2) + 0; S = substr(ts, 18, 2) + 0; return dfc(y, m, d) * 86400 + H * 3600 + M * 60 + S }
                function fmt(sec,   d, h, m) { d = int(sec / 86400); h = int((sec % 86400) / 3600); m = int((sec % 3600) / 60); return (d > 0 ? d "d " : "") h "h " m "m" }
                function show(t, s, e, open,   dur) { if (expected != "" && t ~ expected) { if (!(t in exp1)) { exp1[t] = 1; expl = expl " " t } return } dur = ep(e) - ep(s); if (dur >= min * 60 && substr(e, 1, 10) >= mstart && (t in seen)) { if (substr(s, 1, 10) < mstart) early = 1; printf "  %-46s %s  %-17s %s%s\n", t, substr(s, 1, 10) " " substr(s, 12, 5), (open ? still : substr(e, 1, 10) " " substr(e, 12, 5)), fmt(dur), (open ? " so far" : "") } }
                { ts = substr($1, 1, 19)
                  if (!match($0, /Target [^ ]+ \(/)) next
                  t = substr($0, RSTART + 7, RLENGTH - 9)
                  if (substr(ts, 1, 10) >= mstart) seen[t] = 1
                  if (index($0, "went offline")) { if (!(t in st)) st[t] = ts }
                  else if (index($0, "is back online")) { if (t in st) { if (index(t, "/") == 0) show(t, st[t], ts, 0); delete st[t] } } }
                END { for (t in st) { if (!(t in seen)) continue; if (index(t, "/") > 0) pathopen++; else show(t, st[t], now, 1) }
                      if (pathopen > 0) printf "  (plus %d path-based targets, for example forwards to external services, offline throughout; not listed)\n", pathopen
                      if (expl != "") printf "  (expected to be offline, OFFLINE_EXPECTED_RE, not listed:%s)\n", expl
                      if (early) printf "  (a start date before %s comes from the journal of the previous month)\n", mstart }
            ' /tmp/.fr-mon.$$ > /tmp/.fr-out.$$
            grep -v '^  (' /tmp/.fr-out.$$ | sort -k1,1 -k2,3
            grep '^  (' /tmp/.fr-out.$$
            rm -f /tmp/.fr-out.$$
        else
            echo "  no monitor events in ${FORENSIC_MONTH}"
        fi
        rm -f /tmp/.fr-mon.$$
    else
        echo "  journalctl is not available"
    fi
    echo
    header_check
    echo
    echo "-----------------------------------------------"
    echo " End of platform status"
    echo "-----------------------------------------------"
}

# Generate report and save to file; abort cleanly if generation fails
generate_report > "$REPORT_FILE" 2>&1
if [ $? -ne 0 ]; then
    echo "Error: Report generation failed (check log path or permissions)."
    echo "Partial report (if any) saved to: $REPORT_FILE"
    exit 1
fi

# Internal-only platform status (second attachment). A failure here must never block the forensic report, so it is best-effort.
generate_platform_status > "$PLATFORM_FILE" 2>&1 || echo "Warning: platform status generation reported an error (see $PLATFORM_FILE)"
chmod 600 "$PLATFORM_FILE" 2>/dev/null

# Mail the report (and the operator-only platform status) if EMAIL_TO is set; otherwise the files stay in REPORT_DIR.
if [ -z "$EMAIL_TO" ]; then
    echo "Forensic report saved to: $REPORT_FILE"
    echo "Platform status saved to: $PLATFORM_FILE (operator only)"
    echo "EMAIL_TO is not set, so nothing was mailed."
    exit 0
fi

(
    echo "To: $EMAIL_TO"
    echo "From: $EMAIL_FROM"
    echo "Subject: $EMAIL_SUBJECT"
    echo "MIME-Version: 1.0"
    echo "Content-Type: multipart/mixed; boundary=\"BOUNDARY\""
    echo ""
    echo "--BOUNDARY"
    echo "Content-Type: text/plain; charset=UTF-8"
    echo ""
    echo "Zoraxy forensic report attached, and a separate OPERATOR-ONLY platform status (certificates, plugin, uptime checker)."
    echo "Share only the forensic report, and only after reading it; keep the platform status to yourself."
    echo "Generated on $(hostname) at $(date '+%Y-%m-%d %H:%M:%S')"
    echo ""
    echo "--BOUNDARY"
    echo "Content-Type: text/plain; charset=UTF-8"
    echo "Content-Disposition: attachment; filename=\"$REPORT_FILENAME\""
    echo ""
    cat "$REPORT_FILE"
    echo ""
    if [ -s "$PLATFORM_FILE" ]; then
        echo "--BOUNDARY"
        echo "Content-Type: text/plain; charset=UTF-8"
        echo "Content-Disposition: attachment; filename=\"$PLATFORM_FILENAME\""
        echo ""
        cat "$PLATFORM_FILE"
        echo ""
    fi
    echo "--BOUNDARY--"
) | "$SENDMAIL" -t

if [ $? -eq 0 ]; then
    echo "Forensic report generated and mailed to $EMAIL_TO"
    echo "Report saved to: $REPORT_FILE"
else
    echo "Error: failed to send mail via $SENDMAIL."
    echo "Report saved to: $REPORT_FILE"
    exit 1
fi

# End of script
