# Testing

The suite needs no network and no Cloudflare or Zoraxy account: the Cloudflare and Zoraxy clients are tested against in-process fake servers that
record every request, so the tests can assert not only what the plugin sends but what it does **not** send.

```bash
gofmt -l .                          # must print nothing
go vet ./...
go test -race -count=1 ./...        # the race detector matters: detectors submit concurrently
go test -race -count=1 -v ./... | grep -c '^--- PASS'   # 141 at v0.6.1 (136 at v0.6.0; 129 at v0.5.0; 116 at v0.4.0; 71 at v0.3.3 to v0.3.5; 63 at v0.3.2)
```

**Result at v0.6.1 (25 December 2026, Go 1.24 and 1.27):** 141 passed, 0 failed, race detector clean. Of the new tests, three send SSRF and injection probes in several encodings, and ordinary requests that resemble them, through both the question before serving and the log line; all three fail without the change; the others cover probes in headers. One month's real access log (4.77 million requests, 90,122 of them from 762 public addresses) was then judged by v0.6.0 and by this version: nothing v0.6.0 matched was lost, and the only new matches from public addresses were 3 scanner requests from 2 addresses v0.6.0 already refused. `testbench/scripts/inline.py` gave the same 34 of 1,510 sweep requests served, and 648 of 742 other public addresses with nothing refused, as before; median 0.39 ms a request. The log held no request that only the JNDI, callback, metadata or `gopher://` patterns match, and records no header but the user agent, so those rest on the unit tests.

**Result at v0.6.0 (25 December 2026, Go 1.24):** 136 passed, 0 failed, race detector clean. `testbench/scripts/inline.py` then sent the requests of one month's real access log through a private Zoraxy 3.3.6 with a simulated Cloudflare. Of the 1,510 requests of 20 real sweeps, 34 were served, against 287 with v0.5.0. Of 742 other public addresses, 648 had nothing refused; the other 94 were scanning. A plugin frozen from outside keeps visitors of the assigned hosts waiting until it is taken off the tag; one that hangs inside stops itself after about 25 seconds and the waiting requests are served. It then stays off until it is switched off and on in Zoraxy.

**Result at v0.5.0 (24 December 2026, Go 1.24):** 129 passed, 0 failed, race detector clean. The new tests hold a Cloudflare call open and check that a second scanner is still banned in Zoraxy, and cover the retry queue: only the failed account is retried, a restart loses nothing, and a block is dropped rather than sent if the operator lifted the ban, switched the plugin off or to dry run, or the expiry passed. `testbench/scripts/sweep.py` was also run on a private Zoraxy 3.3.5 with a simulated Cloudflare at 0.75 s per call, 130 requests in 4 s per scanner. Requests served before the ban, v0.4.0 against this version: normal 112 and 16; two scanners at once 112 and 130, against 16 and 15; Cloudflare refusing 40 and 14; Cloudflare hanging 130 and 12. `replay.py` then replayed 20 real sweeps (1,510 requests) from one month's access log at their original speed on a second host with Zoraxy 3.3.6: 1,110 requests came before the ban with v0.4.0, 286 with this version. Most of what remains is requests a scanner makes before it first asks for a path the plugin recognises.

**Result at v0.4.0 (11 November 2026, Go 1.24):** 116 passed, 0 failed, race detector clean, `gofmt` and `go vet` clean. v0.4.0 adds the multi-account tests, tests for every probe family at three response statuses, the never-ban list and switches, settings-file compatibility, the settings page's text and the CSRF-token check. Beyond the unit tests it was run against a throwaway Zoraxy with a simulated Cloudflare (all accounts, a failing account, expiry, upgrade from an old settings file, rollback to v0.3.5); the full list is in [UPGRADING-0.4.0.md](UPGRADING-0.4.0.md).

**Result at v0.3.5 (11 November 2026, Go 1.24):** 71 passed, 0 failed, race detector clean, `gofmt` and `go vet` clean. The count is unchanged: v0.3.5 extends the existing probe tests (17 new flagged paths at three response statuses, and root-anchoring cases for forge-style URLs) without adding test functions; the new cases fail against the code without the change.

**Result at v0.3.4 (26 October 2026, Go 1.24, clean checkout):** 71 passed, 0 failed, race detector clean, `gofmt` and `go vet` clean. The count is unchanged from v0.3.3: v0.3.4 changes the settings-page help text and documentation only. (At v0.3.2: 63 passed; the 8 tests added in v0.3.3 cover the action history.)
Release binaries for v0.3.1 and v0.3.2 also rebuild byte-for-byte identical to the published files, and v0.3.3, v0.3.4, v0.3.5, v0.4.0, v0.5.0 and v0.6.0 were each built twice from clean checkouts with identical results (see [Reproducible builds](REFERENCE.md#reproducible-builds)).

## What the 164 tests prove

| Package | Tests | What they prove |
|---|---:|---|
| root (`config_test.go` and others) | 26 | Settings validation: list names and block actions are accepted or rejected as documented, the default configuration is valid, access-rule IDs are normalised, and the defaults give automatic expiry with the Zoraxy layer off. From v0.4.0: several accounts and domains are normalised and validated, an old settings file loads unchanged and gains no new keys, tokens are never shown, and the settings page's text matches what the code does. |
| `internal/logtail` | 34 | Detection. From v0.6.1: SSRF and injection probes are recognised in any encoding, and look-alike ordinary requests are not. Sensitive paths are flagged **whatever the response status**; ordinary paths (`/.well-known/`, `config.json`, `robots.txt` and others) never are; only the request path counts, not the user-agent or host; the reason text is informative and bounded; the original exploit-pattern and error-burst detectors still work; odd or private lines never panic. An exact-path exception exists for one application's own front-end file, and its lookalikes are still flagged. From v0.4.0: every probe family has its own switch, the never-ban list covers exact paths and prefixes, and a saved change applies to the next log line. |
| `internal/cloudflare` | 29 | The Cloudflare write path. A failed read **never** leads to a write; other rules are **never** resent; a rule with our name that we did not create is left untouched; rules are added with the single-rule call and edited by ID so a rename is a patch, not a duplicate; a paused rule stays paused; list items are added with the documented call; quota errors become a plain-language message; a non-IP list with our name is refused; pagination follows cursors and refuses runaway results rather than truncating; deletes refuse an empty set. After a settings reset the exact rule is used and never edited, and a rule with any other condition is never taken over; Test Connection reports a missing rule and the zone's real limit. |
| `internal/zoraxy` | 8 | The Zoraxy API client sends what Zoraxy reads, treats Zoraxy's HTTP-200-with-error replies as errors, explains a refused permission, parses the flags that decide whether a ban can work, never sends bad arguments, and sanitises comments. |
| `internal/inline` | 7 | Refusal before serving: the first probe and what follows it are refused, other visitors are not; the hold ends; a private address, an unreadable question, or a plugin that is off or in dry run lets the request through; a ban that hangs never delays an answer; memory is bounded. |
| `internal/blocker` | 58 | The decision layer. Both layers succeed, fail or half-succeed independently and report `blocked`, `partial` or `error` correctly; Cloudflare alone and Zoraxy alone both work; dry-run touches nothing; a rule with its blacklist switched off is flagged. Expiry removes **only** old entries this plugin created, does nothing after a failed read, never creates a list, is capped per run, retries a failed removal, keeps a record of each Zoraxy ban, survives a corrupt record file, and reports an address removed from both layers once. From v0.3.3 the action history is tested too: it round-trips in order, stays within its size cap and rotates correctly, skips unreadable lines (including a crash-torn last line, without losing the next entry), is private (mode 0600), is restored after a simulated restart without suppressing any block, and a failing disk can never stop a ban. From v0.4.0: one failing Cloudflare account never stops the others. From v0.5.0: the Zoraxy ban is made while a Cloudflare call hangs, and the retry queue retries only the account that failed, backs off to its cap, survives a restart or a corrupt file, and never blocks an address the operator has lifted or after the plugin is switched off. A zone without a working rule is never reported as blocked, and a local address that keeps probing cannot push real bans out of the history. |
| `mod/zoraxy_plugin` | 2 | The CSRF token Zoraxy passes to the settings page is checked before it is written into the page. |

## How the fakes work

`internal/blocker/blocker_test.go` and the client tests start `httptest` servers that stand in for Cloudflare and Zoraxy. Each fake records every request
(method, path, body). A test sets up the routes it needs, runs the code, then asserts on the recorded calls, for example "no `PUT` was sent",
"exactly one `DELETE` with these IDs". Unknown routes fail the test, so an unintended call cannot go unnoticed.

## Checking a running installation

The unit tests cannot see your live accounts. To confirm a real installation, use the checklist in the README, "How to tell it is working": the journal shows
the loaded settings and proof of life (a `logtail: alive` line every 30 minutes), and the Cloudflare list, the plugin's ban record and the selected Zoraxy blacklists agree.

## Adding a test

Put it next to the code it covers, use the existing fakes, and make it fail without your change (run it once with the change reverted). Anything that
touches the Cloudflare write path needs a test that proves what is **not** sent. See [CONTRIBUTING.md](../CONTRIBUTING.md).
