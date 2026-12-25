#!/usr/bin/env python3
"""inline.py - real requests from an access log, sent through a private Zoraxy, to see what each plugin build refuses.

  python3 inline.py --log zr_2026-12.log --zoraxy ... --fakecf ... old=/path/to/bench-binary new=/path/to/bench-binary

replay.py writes log lines, which only tests the log tailer. This sends the requests themselves (sweep.py starts the Zoraxy), so it also
measures a build that refuses requests before they are served. The backend answers each one with the status in the log.

  sweeps    the sweeps replay.py picks, at their original speed: how many requests were served
  visitors  (last build) the other public addresses, and every distinct path asked from inside: what is refused, and on which path
  frozen    (last build) what a visitor sees while the plugin is frozen, and what ends it
  stuck     (--stuck BINARY) does a plugin that hangs by itself stop itself? Needs a build that is made to hang: the last build with
            `if req.RequestURI == "/hang-now" { hung = true }; if hung { select {} }` in ServeSniff, never one to install anywhere

The output has paths but no client addresses. Keep the log out of the repository.
"""
import collections, http.client, http.server, ipaddress, os, re, signal, statistics, subprocess, threading, time, urllib.parse

import replay, sweep

REQ = re.compile(r"\[client: ([0-9a-fA-F.:]+)\] \[useragent: (.*)\] (GET|HEAD|POST|PUT|OPTIONS) (/\S*) (\d{3})\s*$")
OTHER = "untagged.example.com"  # a host the plugin is not assigned to
PER_CLIENT, INSIDE_MAX = 2000, 40000
# A query is dropped before a path is counted, unless it could look like an attack to the plugin: those are tried whole.
SUSPECT = re.compile(r"(?i)cmd=|exec=|eval\(|script|select|passwd|/bin/|file(:|%3a)|\.\./|%2e%2e|169\.254|actuator|dump\.sql|tfstate|\.env|jndi|\$\{|%24%7b|oast|interact|burp|metadata|gopher|dict(:|%3a)|/etc|/proc|%2fetc|%2fproc|\.\.%|union")


class Backend(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(int(self.headers.get("X-Bench-Status") or 200))
        self.send_header("X-Bench-Served", "1")
        self.send_header("Content-Length", "0")
        self.end_headers()
    do_GET = do_HEAD = do_POST = do_PUT = do_OPTIONS = answer

    def log_message(self, *a):
        pass


class Client:
    def __init__(self, timeout=20):
        self.timeout, self.c = timeout, None

    def ask(self, ip, path, method="GET", agent="bench", status=200, host=sweep.HOST):
        """True if the backend served it, False if it was refused on the way."""
        if self.c is None:
            self.c = http.client.HTTPConnection("127.0.0.1", sweep.PROXY, timeout=self.timeout)
        # a refusal in the log says nothing about what the application would have answered
        path = urllib.parse.quote(path, safe="".join(map(chr, range(33, 127))))  # the log can hold characters a request cannot
        status = 200 if status in (403, 204, 304) or status < 200 else status
        try:
            self.c.request(method, path, headers={"Host": host, "X-Forwarded-For": ip, "CF-Connecting-IP": ip, "X-Bench-Status": str(status),
                                                  "User-Agent": agent.encode("latin-1", "replace").decode("latin-1")})
            r = self.c.getresponse()
            r.read()
            if r.will_close:
                self.c.close()
                self.c = None
            return r.getheader("X-Bench-Served") == "1"
        except Exception:
            self.c.close()
            self.c = None
            raise


def sweeps(name, found, a):
    out = []
    with sweep.bench(name[1], a):
        sweep.cf({"delayms": a.cf_ms})
        for ip, lines in found:
            c, start, served = Client(), time.time(), 0
            for at, line in lines:
                time.sleep(max(0, start + at - time.time()))
                m = REQ.search(line)
                served += c.ask(ip, m.group(4), m.group(3), m.group(2), int(m.group(5))) if m else 0
            out.append(served)
            time.sleep(1)
    return out


def read(path, skip):
    """The other public clients' requests in order, and how often each path was asked for by each address inside."""
    public, inside, kind = collections.defaultdict(list), collections.Counter(), {}
    with open(path, errors="replace") as f:
        for line in f:
            m = REQ.search(line)
            if not m:
                continue
            ip, agent, method, p, status = m.groups()
            if ip not in kind:
                try:
                    kind[ip] = ipaddress.ip_address(ip).is_global
                except ValueError:
                    kind[ip] = None
            if kind[ip] and ip not in skip and len(public[ip]) < PER_CLIENT:
                public[ip].append((method, p, agent, int(status)))
            elif kind[ip] is False:
                inside[ip, p if SUSPECT.search(p) else p.split("?")[0]] += 1
    return public, inside


def short(p):
    """For the output: a query can hold anything, so only say that there was one."""
    path, _, query = p.partition("?")
    return path[:70] + (" (with a query)" if query else "")


def visitors(binary, found, a):
    public, inside = read(a.log, {ip for ip, _ in found})
    with sweep.bench(binary, a) as (admin, text):
        c, first, refused, total, clean, took = Client(), collections.Counter(), 0, 0, 0, []
        for ip, reqs in public.items():
            hit = None
            for method, p, agent, status in reqs:
                t = time.time()
                ok = c.ask(ip, p, method, agent, status)
                took.append(time.time() - t)
                total += 1
                if not ok:
                    refused += 1
                    hit = hit or short(p)
            if hit:
                first[hit] += 1
            else:
                clean += 1
        print("\nother public addresses: %d, %d requests, %d refused; %d addresses had nothing refused; median %.2f ms" %
              (len(public), total, refused, clean, 1000 * statistics.median(took or [0])))
        print("  the first refused path of each other address:")
        for p, n in first.most_common(80):
            print("  %4d %s" % (n, p))

        # Paths used inside are what the applications really serve. Each is asked once, from a public address of its own.
        paths = collections.Counter()
        askers = collections.defaultdict(set)
        for (ip, p), n in inside.items():
            paths[p] += n
            askers[p].add(ip)
        chosen = [p for p, _ in paths.most_common(INSIDE_MAX)]
        base = int(ipaddress.ip_address("198.18.0.1"))
        bad = [p for i, p in enumerate(chosen) if not c.ask(str(ipaddress.ip_address(base + i)), p)]
        print("\npaths asked from inside: %d distinct, the %d most used tried, %d refused" % (len(paths), len(chosen), len(bad)))
        by = collections.Counter(frozenset(askers[p]) for p in bad)
        names = {ip: ip if a.show_inside else "device %d" % (i + 1) for i, ip in enumerate(sorted({x for s in by for x in s}))}
        for s, n in by.most_common(10):
            print("  %4d asked by %s" % (n, ", ".join(sorted(names[x] for x in s))))
        for p in bad[:80]:
            print("  %6d requests, %d device(s): %s" % (paths[p], len(askers[p]), short(p)))


def frozen(binary, a):
    with sweep.bench(binary, a) as (admin, text):
        admin.post("/api/proxy/add", type="host", rootname=OTHER, ep="127.0.0.1:%d" % sweep.BACKEND, tls="false", access="default")

        def visit(what, timeout=5, host=sweep.HOST):
            t = time.time()
            try:
                r = "served" if Client(timeout).ask("198.51.100.7", "/", host=host) else "refused"
            except Exception as e:
                r = "no answer (%s)" % type(e).__name__
            print("  %-58s %s after %.1f s" % (what, r, time.time() - t), flush=True)

        def pids():
            return [int(p) for p in subprocess.run(["pgrep", "-f", "/%s -configure" % sweep.PLUGIN], capture_output=True, text=True).stdout.split()]

        def freeze():
            for p in pids():
                os.kill(p, signal.SIGSTOP)

        def thaw():
            for p in pids():
                os.kill(p, signal.SIGCONT)

        print("\nfrozen plugin")
        visit("before")
        freeze()
        visit("frozen, waiting up to 40 s", 40)
        visit("frozen, a host without the tag", host=OTHER)
        thaw()
        visit("thawed")

        freeze()
        waiting = threading.Thread(target=visit, args=("a visitor who was waiting when the plugin was killed", 30))
        waiting.start()
        time.sleep(3)
        for p in pids():
            os.kill(p, signal.SIGKILL)
        waiting.join()
        visit("killed")
        time.sleep(10)
        print("  the plugin 10 s after being killed: %s" % ("running again" if pids() else "not running"))

        def step(what, path, **form):
            t = time.time()
            try:
                admin.post(path, **form)
                r = "done"
            except (Exception, SystemExit) as e:
                r = "failed (%s)" % (str(e)[:120] or type(e).__name__)
            print("  %-58s %s after %.1f s" % (what, r, time.time() - t), flush=True)

        step("switch the plugin off in Zoraxy", "/api/plugins/disable", plugin_id=sweep.PLUGIN)
        step("switch it on again", "/api/plugins/enable", plugin_id=sweep.PLUGIN)
        time.sleep(3)
        visit("after that")
        freeze()
        step("frozen again; remove it from the tag", "/api/plugins/groups/remove", tag=sweep.TAG, plugin_id=sweep.PLUGIN)
        visit("removed from the tag")
        step("add it to the tag again", "/api/plugins/groups/add", tag=sweep.TAG, plugin_id=sweep.PLUGIN)
        visit("frozen and on the tag")
        step("switch the frozen plugin off", "/api/plugins/disable", plugin_id=sweep.PLUGIN)
        visit("switched off")
        for p in pids():
            os.kill(p, signal.SIGKILL)


def stuck(binary, a):
    with sweep.bench(binary, a) as (admin, text):
        def pids():
            return subprocess.run(["pgrep", "-f", "/%s -configure" % sweep.PLUGIN], capture_output=True, text=True).stdout.split()

        def visit(what, path="/", ip="198.51.100.7"):
            t = time.time()
            try:
                r = "served" if Client(60).ask(ip, path) else "refused"
            except Exception as e:
                r = "no answer (%s)" % type(e).__name__
            print("  %-58s %s after %.1f s" % (what, r, time.time() - t), flush=True)

        print("\nplugin that hangs by itself")
        visit("a probe before", "/.env", "198.51.100.21")
        waiting = [threading.Thread(target=visit, args=("the request that hangs it", "/hang-now")),
                   threading.Thread(target=visit, args=("a visitor just after",))]
        for w in waiting:
            w.start()
            time.sleep(0.5)
        for w in waiting:
            w.join()
        time.sleep(2)
        print("  the plugin: %s; it %s why" % ("still running" if pids() else "stopped",
                                             "logged" if "no longer answers Zoraxy" in text() else "did NOT log"))
        visit("a visitor after it stopped")
        admin.post("/api/plugins/disable", plugin_id=sweep.PLUGIN)
        admin.post("/api/plugins/enable", plugin_id=sweep.PLUGIN)
        time.sleep(3)
        visit("switched off and on in Zoraxy: a visitor")
        visit("a probe", "/.env", "198.51.100.22")


def main():
    p = sweep.arguments(__doc__)
    p.add_argument("--log", required=True)
    p.add_argument("--no-sweeps", action="store_true", help="only the visitors and the frozen plugin")
    p.add_argument("--stuck", metavar="BINARY", help="also test this build, which is made to hang (see above)")
    p.add_argument("--show-inside", action="store_true", help="name the private addresses in the output")
    p.add_argument("--count", type=int, default=20)
    p.add_argument("--min-requests", type=int, default=20)
    p.add_argument("--max-seconds", type=float, default=15)
    a = sweep.parse(p)
    a.stuck = a.stuck and os.path.abspath(a.stuck)
    a.backend = http.server.ThreadingHTTPServer(("127.0.0.1", sweep.BACKEND), Backend)
    threading.Thread(target=a.backend.serve_forever, daemon=True).start()
    found = replay.sweeps(a.log, a)
    total = sum(len(l) for _, l in found)
    print("%d sweeps, %d requests; served:" % (len(found), total), flush=True)
    found_out = [] if a.no_sweeps else found
    results = [] if a.no_sweeps else [(b[0], sweeps(b, found, a)) for b in a.binaries]
    if results:
        print("%-28s" % "" + "".join("%-10s" % n for n, _ in results))
    for i, (_, lines) in enumerate(found_out):
        print("%-28s" % ("%d requests in %.1f s" % (len(lines), lines[-1][0])) + "".join("%-10d" % r[i] for _, r in results))
    if results:
        print("%-28s" % ("all %d" % total) + "".join("%-10d" % sum(r) for _, r in results), flush=True)
    visitors(a.binaries[-1][1], found, a)
    frozen(a.binaries[-1][1], a)
    if a.stuck:
        stuck(a.stuck, a)


if __name__ == "__main__":
    main()
