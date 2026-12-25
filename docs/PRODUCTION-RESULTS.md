# Production results

What the plugin has done on the author's own proxy, and how each release was checked. Entries were written at the time of the release they name.
The test suite and bench results are in [TESTING.md](TESTING.md).

**v0.5.0 — released 24 December 2026, and live on the author's production proxy the same day.** Zoraxy was restarted once (about 2 seconds of downtime); all 35 proxied
host names returned the same status as before, the 69 existing bans were kept and there were no errors. The faster ban has been measured on test benches only (figures in
[docs/TESTING.md](TESTING.md)); a real ban has not been timed in production yet, so the production times below are from earlier versions.

**v0.4.0 — released 11 November 2026, and live on the author's production proxy the same day: the tested release candidate rc2 became v0.4.0 on the maintainer's own proxy (from v0.3.5, by the steps in the upgrade guide). All 35 proxied host names and aliases (10 of them aliases) returned the same status as before, none slower than a second; the 39 existing bans and 148 history entries were restored; the new families were seen detecting live in the journal; no errors.** (adds several accounts and domains, three more scanner-path families, switches and a never-ban list, a 0.5 s poll; v0.3.5, 11 November 2026, added the agent-config and CI probe families, root-anchored; v0.3.4, 26 October 2026, corrected the settings-page help text only; the persistent action history, new in v0.3.3, was deployed on 21 October 2026; the results below are from v0.3.0 to v0.3.3 unless stated). Both layers have been running on a live proxy (Zoraxy behind a Cloudflare tunnel) since
2026-09-21, the Zoraxy-blacklist layer since 2026-09-22.

- *Production results to 26 October 2026 (v0.3.0 to v0.3.3, Zoraxy 3.3.5 release candidates 2 to 4):* in October to the 25th the plugin banned **107 distinct scanner addresses**
  (47 in Google ranges, 38 on DigitalOcean) from 111 ban actions: 94 by a sensitive-path probe, 10 by an error burst, 6 relayed from Zoraxy's own blacklist and 1 by an exploit
  pattern. From the triggering request to the ban the median was 2 seconds (1 to 6 seconds for the sensitive-path detector, which does most of the work; error bursts take about 30 seconds
  by design, because they must wait for the evidence). **While an address was banned, 603 of its requests reached Zoraxy and every one was refused by its blacklist; none reached an application.**
  Three addresses came back after the 14-day expiry and were banned again. A check of every outside address that asked for a sensitive path since 22 October found none that was not banned.
  On 26 October the Cloudflare list, the plugin's ban record and the blacklists of both selected Zoraxy rules all held the same 53 addresses, no private or loopback address was on the
  list, and the journal showed no errors, with the 30-minute heartbeat and hourly expiry lines throughout. Expiry has been removing aged bans from both layers (92 expiry actions since the
  first on 6 October) without error, and the persistent action history restored its entries after Zoraxy's self-update to 3.3.5-rc4. The v0.3.1 and v0.3.2 release binaries rebuild
  byte-for-byte identical from their tags (see [Verifying a release](REFERENCE.md#reproducible-builds)).
- *Earlier soak — 12.7 hours with both layers live (v0.3.1):* **15 blocks, every one a genuine scanner** (`.DS_Store` and `/.git/config`
  sweeps, Laravel `/.ENV` probes, `/.claude`/`/.codex` credential hunts, and two Metabase CVE probes that arrived through
  Zoraxy's own `blacklistedIpBlocked` event). **No false positives and no misses** — no public IP that hit a detection rule went
  unblocked. No errors, ~11 MB RSS, ~0 CPU. The three records agreed exactly: 15 tracked bans, 15 IPs in each of the two selected
  Zoraxy access rules, and the matching Cloudflare list items. Bans and the ban store survived two Zoraxy restarts.
  Enforcement was observed in the wild, not just in tests: a scanner banned at 23:43:46 had its next requests answered with `403`
  by Zoraxy eight seconds later.
- *Earlier, Cloudflare layer only:* within 17 hours of going live it blocked 9 scanner IPs and Cloudflare's counter showed **262
  hits** on the WAF rule; 6 of the 9 never came back and the other 3 stopped within 4–19 seconds (the list update propagating).
  It also survived a Zoraxy self-update (3.3.4 → 3.3.5) and a host reboot unattended.
- *Before that, a 38-hour dry run* (~170,000 log lines, 156 public IPs): 8 IPs flagged, all genuine — and it exposed the
  threshold rule missing scanners that hit single-page apps, which is why the path probes exist.
- *The Cloudflare write path* was reviewed against Cloudflare's documentation before going live, which found and fixed three
  defects a dry run cannot reveal (a whole-list `PUT` that would have resent the operator's own rules stripped of fields; a failed
  read treated as "no rules"; and a non-existent `PATCH …/items` call — items are added with `POST …/items`). The first live
  attempt then hit the account's **list quota** (Cloudflare error 10019) and stopped safely without writing anything else; that
  error is now explained in plain words, and Test Connection shows the account's lists up front.
- *Tests:* **141 tests in 7 packages, all passing, race detector clean, `gofmt` and `go vet` clean** (v0.6.1, 25 December 2026; v0.6.0 had 136; v0.5.0 had 129; v0.4.0 had 116; v0.3.5, v0.3.4 and v0.3.3 had 71; v0.3.2 had 63). The Cloudflare and
  Zoraxy clients are tested against fake servers that record every request — including that a failed read never leads to a write, that other rules are
  never resent, and that expiry only removes entries this plugin created. No network is needed. What each test proves is in [docs/TESTING.md](TESTING.md).

**Expiry removal is verified in production.** The first bans reached 14 days on 2026-10-06 and have been removed hourly since,
from the Cloudflare list and from Zoraxy's blacklist together, with no errors. Only entries this plugin created were touched.
(v0.3.0 logged an address removed from both layers twice and counted it twice, e.g. `ip=2 IP(s)` for one address; v0.3.1
reports each address once. The removals themselves were always correct.)
