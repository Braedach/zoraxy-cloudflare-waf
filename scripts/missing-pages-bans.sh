#!/usr/bin/env bash
# missing-pages-bans.sh - lists the bans made by the "ten different missing pages" rule (v0.6.2), so a false ban is easy to spot.
#
#   scripts/missing-pages-bans.sh [ACCESS_LOG]
#
# Environment:  SINCE   how far back to read the journal (default "7 days ago")
#               UNIT    the systemd unit that runs Zoraxy (default "zoraxy")
#               JOURNAL a file of journal lines to read instead of journalctl (a saved copy, or a test)
#
# For every ban whose reason is "N different missing pages (404) within Ns" it prints the time, the source and the result.
# With ACCESS_LOG (Zoraxy's current-month log) it also prints, for each banned client, how many 404s it had, its commonest
# user agent and the first 12 different paths it asked for that were missing. A ban whose paths are ordinary pages of a site
# (not probes) and whose user agent is a crawler or a browser is a false ban: raise the threshold or add the agent to a skip list.
#
# Read-only. Client addresses are never printed: each is shown as a letter (A, B, C, ...), in order of first ban.
set -u
LOG="${1:-}"
SINCE="${SINCE:-7 days ago}"
UNIT="${UNIT:-zoraxy}"
[ -z "$LOG" ] || [ -r "$LOG" ] || { echo "cannot read $LOG" >&2; exit 2; }

if [ -n "${JOURNAL:-}" ]; then
    src() { cat "$JOURNAL"; }
else
    src() { journalctl -u "$UNIT" --since "$SINCE" -o short-iso --no-pager 2>/dev/null; }
fi

bans="$(src | grep -F 'action: ' | grep -F 'different missing pages' || true)"
if [ -z "$bans" ]; then
    echo "No bans by the missing-pages rule since $SINCE."
    exit 0
fi

printf '%s\n' "$bans" | while IFS= read -r line; do
    ip="$(printf '%s' "$line" | sed -n 's/.* ip=\([^ ]*\) .*/\1/p')"
    [ -n "$ip" ] || continue
    when="$(printf '%s' "$line" | awk '{print $1}')"
    result="$(printf '%s' "$line" | sed -n 's/.*action: \([^ ]*\) .*/\1/p')"
    source="$(printf '%s' "$line" | sed -n 's/.* source=\([^ ]*\) .*/\1/p')"
    reason="$(printf '%s' "$line" | sed -n 's/.* reason="\([^"]*\)".*/\1/p')"
    # letters are handed out in order of first ban; the subshell of the pipe keeps its own copy, so use a temp file
    map="${TMPDIR:-/tmp}/.mpb.$$"
    if ! grep -qxF -- "$ip" "$map" 2>/dev/null; then printf '%s\n' "$ip" >> "$map"; fi
    idx="$(grep -nxF -- "$ip" "$map" | head -1 | cut -d: -f1)"
    name="$(printf "\\$(printf '%03o' $((64 + idx)))")"
    [ "$idx" -le 26 ] || name="#$idx"
    printf '%s  client %s  %s (%s)  %s\n' "$when" "$name" "$result" "$source" "$reason"
    [ -n "$LOG" ] || continue
    LC_ALL=C awk -v key="[client: $ip]" '
        index($0, key) > 0 && $NF == 404 {
            total++
            ua = $0; sub(/^.*\[useragent: /, "", ua); sub(/\] (GET|HEAD|POST|PUT|OPTIONS|DELETE|PATCH) .*$/, "", ua)
            uas[ua]++
            p = $0; sub(/^.*\] (GET|HEAD|POST|PUT|OPTIONS|DELETE|PATCH) /, "", p); sub(/ [0-9][0-9][0-9][ ]*$/, "", p); sub(/\?.*$/, "", p)
            if (!(p in seen) && shown < 12) { seen[p] = 1; order[++shown] = p }
        }
        END {
            if (!total) { print "      (no 404 lines from this client in the log)"; exit }
            best = ""; for (u in uas) if (uas[u] > uas[best]) best = u
            printf "      %d missing-page request(s); commonest user agent: %.100s\n", total, best
            for (i = 1; i <= shown; i++) printf "      %s\n", order[i]
        }' "$LOG"
done
rm -f "${TMPDIR:-/tmp}/.mpb.$$"
