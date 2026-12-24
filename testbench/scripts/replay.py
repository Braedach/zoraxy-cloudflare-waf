#!/usr/bin/env python3
"""replay.py - replay sweeps from a real Zoraxy access log, at their real speed, and see when each plugin build bans them.

  python3 replay.py --log zr_2026-12.log --zoraxy ... --fakecf ... old=/path/to/bench-binary new=/path/to/bench-binary

It picks sweeps out of the log (a run of requests from one public address), writes their lines with the original spacing to a log
file the plugin follows, and watches the private Zoraxy's blacklist (see sweep.py, which it builds on). The figure is how many of a
sweep's requests came before its ban: those are the ones Zoraxy would have served.

The log stays where it is and is only read. The output has no client addresses, but keep the log itself out of the repository. The
Cloudflare side is simulated: with a real one, the addresses in the log would land on your live blocklist.
"""
import collections, datetime, http.client, ipaddress, json, os, re, tempfile, threading, time

import sweep

LINE = re.compile(r"^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\].*?\[client: ([0-9a-fA-F.:]+)\].* (?:GET|POST|HEAD|PUT|OPTIONS) (\S+) \d{3}\s*$")
# Only to choose sweeps worth replaying; the plugin under test decides for itself what it bans.
PROBE = re.compile(r"/\.(env|git|aws|azure|ssh|docker|kube|svn|npmrc|htpasswd|DS_Store)|terraform\.tfstate|dump\.sql|/actuator/|credentials|phpinfo|/id_rsa", re.I)
GAP = 10  # seconds of silence that end a sweep


def sweeps(path, a):
    """The first sweep of every public address: [(seconds from its start, line)]."""
    cur, done, public = {}, {}, {}
    probes = collections.Counter()

    def close(ip):
        lines = cur.pop(ip)
        if ip not in done and len(lines) >= a.min_requests and probes[ip] and lines[-1][0] - lines[0][0] <= a.max_seconds:
            done[ip] = lines
        probes[ip] = 0

    with open(path, errors="replace") as f:
        for line in f:
            m = LINE.match(line)
            if not m:
                continue
            ip = m.group(2)
            if ip not in public:
                try:
                    public[ip] = ipaddress.ip_address(ip).is_global or ip.startswith("203.0.113.")
                except ValueError:
                    public[ip] = False
            if not public[ip] or ip in done:
                continue
            t = datetime.datetime.fromisoformat(m.group(1)).timestamp()
            if ip in cur and t - cur[ip][-1][0] > GAP:
                close(ip)
                if ip in done:
                    continue
            cur.setdefault(ip, []).append((t, line))
            probes[ip] += bool(PROBE.search(m.group(3)))
    for ip in list(cur):
        close(ip)
    out = sorted(((ls[0][0], ip, [(t - ls[0][0], l) for t, l in ls]) for ip, ls in done.items()), key=lambda x: x[0])
    return [(ip, ls) for _, ip, ls in out[-a.count:]]


def replay(name, binary, found, a):
    with tempfile.TemporaryDirectory(prefix="waf-replay-log-") as logs:
        now = time.localtime()
        with open(os.path.join(logs, "zr_%d-%d.log" % (now.tm_year, now.tm_mon)), "w") as f, sweep.bench(binary, a, logs):
            sweep.cf({"delayms": a.cf_ms})
            banned, stop = {}, threading.Event()

            def watch():
                c = http.client.HTTPConnection("127.0.0.1", sweep.ADMIN, timeout=10)
                while not stop.is_set():
                    c.request("GET", "/api/blacklist/list?type=ip&id=default")
                    now = time.time()
                    for x in json.loads(c.getresponse().read()) or []:
                        banned.setdefault(x["IP"] if isinstance(x, dict) else x, now)
                    time.sleep(0.02)
            w = threading.Thread(target=watch, daemon=True)
            w.start()

            out = []
            for ip, lines in found:
                start = time.time()
                times = []
                for at, line in lines:
                    time.sleep(max(0, start + at - time.time()))
                    times.append(time.time())
                    f.write(line)
                    f.flush()
                end = time.time() + 15
                while ip not in banned and time.time() < end:
                    time.sleep(0.05)
                # let the Cloudflare calls finish, so one sweep does not slow down the next
                while not sweep.at_cloudflare(ip) and time.time() < end:
                    time.sleep(0.1)
                before = sum(t <= banned.get(ip, float("inf")) for t in times)
                out.append((before, banned[ip] - start if ip in banned else None))
            stop.set()
            w.join(5)
    return out


def main():
    p = sweep.arguments(__doc__)
    p.add_argument("--log", required=True)
    p.add_argument("--count", type=int, default=20, help="how many sweeps, the most recent ones (default 20)")
    p.add_argument("--min-requests", type=int, default=20)
    p.add_argument("--max-seconds", type=float, default=15, help="leave out longer sweeps (default 15)")
    a = sweep.parse(p)
    found = sweeps(a.log, a)
    print("%d sweeps, %d requests" % (len(found), sum(len(l) for _, l in found)), flush=True)
    if not found:
        return
    results = [(name, replay(name, path, found, a)) for name, path in a.binaries]
    print("%-26s" % "sweep" + "".join("%-24s" % name for name, _ in results))
    for i, (_, lines) in enumerate(found):
        cells = ["%d before ban%s" % (r[i][0], " (%.1f s)" % r[i][1] if r[i][1] is not None else " (never)") for _, r in results]
        print("%-26s" % ("%d requests in %.1f s" % (len(lines), lines[-1][0])) + "".join("%-24s" % c for c in cells))
    for name, r in results:
        print("%s: %d of %d requests before the ban" % (name, sum(x[0] for x in r), sum(len(l) for _, l in found)))


if __name__ == "__main__":
    main()
