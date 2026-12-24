#!/usr/bin/env python3
"""sweep.py - how much of a scanner's sweep gets through before the ban lands, on a real Zoraxy.

  python3 sweep.py --zoraxy /path/to/zoraxy --fakecf /path/to/fakecf old=/path/to/bench-binary new=/path/to/bench-binary

Self-contained and unprivileged: for every plugin binary it starts a private Zoraxy in a temporary directory, with a
simulated Cloudflare and a small backend. Its admin page is on loopback; its proxy port (18080) may be reachable from the network
while the test runs. It does not touch an installed Zoraxy. The plugin binaries must be bench
builds (see testbench/README.md), never a release: a release would try to reach the real Cloudflare API.

Scenarios (130 requests in 4 s per scanner, a new address each, sent through Zoraxy with a forwarding header):
  normal       Cloudflare answers in --cf-ms per call
  two at once  two scanners at the same time
  cf refuses   the token is refused; once Cloudflare works again, is the address sent there after all?
  cf hangs     Cloudflare does not answer
"""
import argparse, contextlib, http.client, http.server, json, os, re, shutil, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request

PLUGIN = "com.braedach.zoraxy.cloudflarewaf"
ADMIN, PROXY, BACKEND, CF = 18000, 18080, 18081, 9100
ACCOUNT, ZONE, LIST = "aaaaaaaaaaaaaaaa1111", "zoneprimary000000001", "zoraxy_cf_waf_blocklist"
HOST = "bench.example.com"
TAG = "Bench"  # a build that can refuse requests inline is assigned to this tag; an older one cannot be and is measured without
N, SPAN = 130, 4.0

SETUP = [
    ("/api/cert/tls", {"set": "false"}),
    ("/api/proxy/setIncoming", {"incoming": PROXY}),
    ("/api/proxy/listenPort80", {"enable": "false"}),
    ("/api/trustedproxy/add", {"ip": "127.0.0.1", "desc": "bench"}),  # these two make Zoraxy believe the
    ("/api/whitelist/trustProxy", {"id": "default", "enable": "true"}),  # forwarding header
    ("/api/blacklist/enable", {"id": "default", "enable": "true"}),
    ("/api/proxy/add", {"type": "host", "rootname": HOST, "ep": "127.0.0.1:%d" % BACKEND, "tls": "false", "access": "default", "tags": TAG}),
]


class Backend(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


def cf(req=None):
    if req is None:
        return json.load(urllib.request.urlopen("http://127.0.0.1:%d/_state" % CF, timeout=5))
    urllib.request.urlopen("http://127.0.0.1:%d/_ctl" % CF, json.dumps(dict(req, account=ACCOUNT)).encode(), timeout=5).read()


def at_cloudflare(ip):
    return ip in ((cf()[ACCOUNT]["lists"].get(LIST) or {}).get("items") or [])


class Admin:
    """Zoraxy's management API, as its own web page uses it (CSRF token and cookie)."""

    def __init__(self):
        self.o = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        page = self.o.open("http://127.0.0.1:%d/" % ADMIN, timeout=5).read().decode()
        self.token = re.search(r'zoraxy.csrf.Token" content="([^"]+)"', page).group(1).replace("&#43;", "+")

    def post(self, path, **form):
        r = urllib.request.Request("http://127.0.0.1:%d%s" % (ADMIN, path), urllib.parse.urlencode(form).encode(),
                                   {"X-CSRF-Token": self.token, "Referer": "http://127.0.0.1:%d/" % ADMIN})
        body = self.o.open(r, timeout=10).read().decode()
        if '"error"' in body:
            sys.exit("Zoraxy %s: %s" % (path, body))
        return body


def wait_for(what, check, seconds=20):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if check():
                return
        except OSError:
            pass
        time.sleep(0.1)
    sys.exit("timed out waiting for " + what)


def sweep(ip, out):
    """One scanner: N requests over SPAN seconds, whatever the answers. Records how many were served and when it was first refused."""
    c = http.client.HTTPConnection("127.0.0.1", PROXY, timeout=10)
    start, served, refused = time.time(), 0, None
    for i in range(N):
        c.request("GET", "/.env.%d" % i, headers={"Host": HOST, "X-Forwarded-For": ip, "CF-Connecting-IP": ip, "User-Agent": "bench-scanner"})
        r = c.getresponse()
        r.read()
        if r.status == 200:
            served += 1
        elif refused is None:
            refused = time.time() - start
        time.sleep(max(0, start + SPAN * (i + 1) / N - time.time()))
    out[ip] = (served, refused)


@contextlib.contextmanager
def bench(binary, a, log_dir=None):
    """A private Zoraxy with the plugin, the simulated Cloudflare and one proxied host. Gives the Admin and a reader of the output."""
    if not getattr(a, "backend", None):
        a.backend = http.server.ThreadingHTTPServer(("127.0.0.1", BACKEND), Backend)
        threading.Thread(target=a.backend.serve_forever, daemon=True).start()
    d = tempfile.mkdtemp(prefix="waf-sweep-")
    procs = []
    try:
        pd = os.path.join(d, "plugins", PLUGIN)
        os.makedirs(pd)
        shutil.copy(binary, os.path.join(pd, PLUGIN))
        os.chmod(os.path.join(pd, PLUGIN), 0o755)
        with open(os.path.join(pd, "cloudflarewaf.json"), "w") as f:
            json.dump({"enabled": True, "dry_run": False, "cloudflare_api_token": "TOKEN-AAAA", "cloudflare_account_id": ACCOUNT,
                       "cloudflare_zone_id": ZONE, "ip_list_name": LIST, "rule_description": "bench", "block_action": "block",
                       "max_ip_list_items": 10000, "zoraxy_log_dir": log_dir or os.path.join(d, "log"), "ratelimit_window_seconds": 60,
                       "ratelimit_threshold": 30, "react_to_blacklist_event": True, "block_ttl_hours": 24, "block_expiry_days": 14,
                       "zoraxy_ban_enabled": True, "zoraxy_access_rules": ["default"]}, f)
        with open(os.path.join(d, "accounts.json"), "w") as f:
            json.dump({"accounts": {ACCOUNT: {"token": "TOKEN-AAAA", "zones": [ZONE], "list_quota": 1, "rule_slots": 5}}}, f)
        log = open(os.path.join(d, "out.log"), "w")
        procs.append(subprocess.Popen([a.fakecf, "-listen", "127.0.0.1:%d" % CF, "-config", os.path.join(d, "accounts.json")], stdout=log, stderr=log))
        procs.append(subprocess.Popen([a.zoraxy, "-noauth", "-port=127.0.0.1:%d" % ADMIN, "-default_inbound_port=%d" % PROXY, "-mdns=false",
                                       "-fastgeoip=false"], cwd=d, stdout=log, stderr=log))
        wait_for("the simulated Cloudflare", cf)
        wait_for("Zoraxy", lambda: urllib.request.urlopen("http://127.0.0.1:%d/" % ADMIN, timeout=2))
        admin = Admin()
        for path, form in SETUP:
            admin.post(path, **form)
        spec = json.loads(subprocess.run([binary, "-introspect"], capture_output=True, check=True).stdout)
        if spec["dynamic_capture_sniff"]:
            admin.post("/api/plugins/groups/add", tag=TAG, plugin_id=PLUGIN)

        def through():
            c = http.client.HTTPConnection("127.0.0.1", PROXY, timeout=3)
            c.request("GET", "/", headers={"Host": HOST})
            return c.getresponse().status == 200
        wait_for("the proxy", through)
        text = lambda: open(log.name).read()
        wait_for("the plugin", lambda: "logtail: following" in text())
        # One ban first: it makes the plugin create its Cloudflare list and rule, extra calls that a running installation has behind it.
        now = time.localtime()
        with open(os.path.join(log_dir or os.path.join(d, "log"), "zr_%d-%d.log" % (now.tm_year, now.tm_mon)), "a") as f:
            f.write("[%s] [router:host-http] [origin:%s] [client: 203.0.113.250] [useragent: warm-up] GET /.env 404\n"
                    % (time.strftime("%Y-%m-%d %H:%M:%S.000000"), HOST))
        wait_for("the warm-up ban", lambda: at_cloudflare("203.0.113.250"))
        yield admin, text
        if a.verbose:
            print("\n".join(l for l in text().splitlines() if "WAF plugin:" in l))
        if "panic" in text():
            print("PANIC in the log:", text()[-3000:])
    finally:
        for p in reversed(procs):
            p.terminate()
        for p in procs:
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
        if a.keep:
            print("kept", d)
        else:
            shutil.rmtree(d, ignore_errors=True)


def run(name, binary, a):
    with bench(binary, a):
        def go(label, *ips):
            out = {}
            ts = [threading.Thread(target=sweep, args=(ip, out)) for ip in ips]
            [t.start() for t in ts]
            [t.join() for t in ts]
            for ip in ips:
                served, refused = out[ip]
                print("%-6s %-12s %3d of %d served, first refusal %s" % (name, label, served, N, "never" if refused is None else "%.2f s" % refused), flush=True)

        cf({"delayms": a.cf_ms})
        go("normal", "203.0.113.11")
        wait_for("the Cloudflare block", lambda: at_cloudflare("203.0.113.11"))
        go("two at once", "203.0.113.21", "203.0.113.22")
        wait_for("both Cloudflare blocks", lambda: at_cloudflare("203.0.113.21") and at_cloudflare("203.0.113.22"))
        cf({"fail": "403"})
        go("cf refuses", "203.0.113.31")
        cf({"fail": "none"})
        end = time.time() + 75  # the first retry comes after a minute
        while time.time() < end and not at_cloudflare("203.0.113.31"):
            time.sleep(1)
        print("%-6s %-12s address %s Cloudflare after it recovered" % (name, "", "reached" if at_cloudflare("203.0.113.31") else "NEVER reached"), flush=True)
        cf({"delayms": 60000})
        go("cf hangs", "203.0.113.41")


def arguments(doc):
    p = argparse.ArgumentParser(description=doc, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--zoraxy", required=True)
    p.add_argument("--fakecf", required=True)
    p.add_argument("--cf-ms", type=int, default=750, help="simulated time per Cloudflare call (default 750)")
    p.add_argument("--verbose", action="store_true", help="also print the plugin's own log lines")
    p.add_argument("--keep", action="store_true", help="keep the temporary directory (configuration and logs)")
    p.add_argument("binaries", nargs="+", metavar="name=path")
    return p


def parse(p):
    a = p.parse_args()
    a.zoraxy, a.fakecf = os.path.abspath(a.zoraxy), os.path.abspath(a.fakecf)
    a.binaries = [b.split("=", 1) for b in a.binaries]
    return a


def main():
    a = parse(arguments(__doc__))
    for name, path in a.binaries:
        run(name, path, a)


if __name__ == "__main__":
    main()
