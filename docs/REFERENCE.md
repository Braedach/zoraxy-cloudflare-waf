# Reference

The detail behind the [README](../README.md): how detection works, what the plugin does in Cloudflare and in Zoraxy, and why.
To install or run it, the README is enough.

**Contents:** [Cloudflare limits](#cloudflare-limits-and-how-this-plugin-manages-them) · [How it works](#how-it-works) ·
[API token](#creating-a-correctly-scoped-api-token) · [Test Connection and the safety switches](#test-connection-and-the-safety-switches) ·
[Refusing scanners before they are served](#refusing-scanners-before-they-are-served) · [Names](#names-ip-list-vs-waf-rule) ·
[Journal and action log](#seeing-what-it-is-doing) · [Block action](#block-action) · [Automatic expiry](#automatic-expiry) ·
[Zoraxy's own blacklist](#zoraxys-own-blacklist-optional-second-layer) · [Checking that the layers agree](#checking-that-the-layers-agree) ·
[Known limits in detail](#known-limits-in-detail) · [Files and network access](#files-and-network-access) ·
[Reproducible builds](#reproducible-builds) · [Plugin UI constraints](#plugin-ui-constraints-zoraxy-33x)

## Cloudflare limits, and how this plugin manages them

These numbers are Cloudflare's own current documented limits (Free/Pro/Business — verify
against your actual plan, these can change):

| Limit | Value | Source |
|---|---|---|
| Custom rules per zone | 5 | [Cloudflare Community](https://community.cloudflare.com/t/number-of-waf-firewall-rules-allowed-on-free-accounts/593171) |
| Expression length per rule | 4,096 characters | [Cloudflare Community](https://community.cloudflare.com/t/number-of-waf-firewall-rules-allowed-on-free-accounts/593171) |
| IP list items, account-wide | 10,000 across all custom lists | [Lists API docs](https://developers.cloudflare.com/waf/tools/lists/lists-api/) |

**Why one IP List instead of a rule per IP, or IPs inline in a rule expression:** a rule
listing raw IPs (`ip.src eq 1.2.3.4 or ip.src eq 5.6.7.8 or ...`) hits the 4,096-character
expression cap after roughly 100-150 IPv4 addresses. This plugin instead maintains one
Cloudflare **IP List** and ensures exactly one persistent custom rule references it —
`(ip.src in $<your_list_name>)`, ~30-40 characters regardless of how many IPs the list
holds. That sidesteps the expression-length cap entirely and uses exactly one of your five
rule slots no matter how many IPs get blocked. It never touches any other rule you've
configured by hand, and the code is written so that it can't:

- **Your other rules are never re-sent.** The plugin adds its rule with Cloudflare's single-rule call
  (`POST /zones/{zone}/rulesets/{id}/rules`) and later edits only that rule (`PATCH …/rules/{rule id}`).
  The whole-list `PUT` — which Cloudflare documents as *replacing every rule in the phase* — is used only to
  create the phase's very first rule on a zone that verifiably has none (it lists the zone's rulesets first to
  confirm). Fields the plugin doesn't model on your rules (`action_parameters`, logging, disabled state…)
  therefore can't be lost.
- **A failed read writes nothing.** If reading the zone's current rules fails for any reason — timeout, rate
  limit, 5xx, 403 — the plugin stops. Only an explicit 404 ("no rules yet") is treated as an empty zone.
- **Your rules are never adopted by name.** The plugin recognises its own rule by the Cloudflare-assigned rule
  ID once it has created it. Before that (no ID stored yet) it adopts a rule with the same **WAF rule name**
  only if that rule already references the plugin's list; a same-named rule that doesn't is treated as yours,
  left untouched, and blocks are reported as `error` in the action log. **Test Connection warns you about such
  a clash in advance.**
- **After a settings reset the existing rule is used, not edited.** With neither the ID nor the name to go by, the plugin looks for a
  rule whose *whole* expression is exactly `(ip.src in $<list>)`. If there is one, switched on, with an action that acts against the
  visitor, it already does the job: the plugin uses it as it is and does not rename it, change its action or store its ID, because it
  cannot know that it created it. The settings page and Test Connection name the rule; set **WAF rule name** to exactly that name to let
  the plugin manage it. A rule with any other condition, or a `skip` rule, is never considered. If there are several such rules, or the
  only one is switched off or only logs, the plugin neither edits nor adds anything and reports it.
- **A rule you switch off stays off.** The plugin never switches its rule back on, but it does not call that a block either: addresses still
  go on the list, the action is `error` or `partial`, the settings page says so, and the waiting blocks complete after you switch it on.
- **A rule that cannot be made is never reported as a block.** If the rule cannot be added or checked (zone at its rule limit, a failed
  read, ...), the address still goes on the list, the action is `error` (or `partial` if another zone, account or Zoraxy took it), the
  settings page shows a notice on top, and the block is retried in the background until the zone has a working rule.

**A separate, easily-missed limit: how many *lists* an account may have.** This is not the same as the 5 custom
*rules* above. Cloudflare's quota for custom lists depends on your plan and is small on Free (check **Manage Account →
Configurations → Lists**); the plugin needs one. If the account is already at its quota, the first real block fails with
Cloudflare error 10019 ("maximum number of lists") — the plugin stops before creating a rule or touching any of yours, and
reports it in the action log with the names of the lists you do have. To fix it, either free a list (delete an unused one —
Cloudflare refuses while *any* rule in *any* zone of the account still uses it, so a parked domain's rule can be the culprit) or
set **IP list name** to an existing **IP** list that is only a block list. **Never reuse an allow list**: blocked IPs added to it
would be let through. Test Connection shows your lists and warns about all of this before you go live.

**The real ceiling is the list's 10,000-item cap**, not the rule. `Config.MaxIPListItems`
(default 10,000) is this plugin's own pre-flight guard — checked live before every add, so
a full list fails softly (`skipped-list-full` in the action log) instead of erroring
against the Cloudflare API. Blocks expire automatically (default 14 days, see [Automatic expiry](#automatic-expiry)), which keeps the list from
growing without limit; if it still fills inside that window, additions fail softly until older entries expire or you trim the list in the Cloudflare dashboard.

## How it works

Until you assign the plugin to a tag in Zoraxy it is never in the live request path: it follows Zoraxy's log and bans what it
finds there. Assigned to a tag, it is also asked about each request before that request is served, see
[Refusing scanners before they are served](#refusing-scanners-before-they-are-served). Its detectors all feed a single decision
funnel (`internal/blocker`):

1. **Log tailer** (`internal/logtail`) follows Zoraxy's current-month
   `zr_YYYY-M.log`, reading the `[client: ip]`, request-path and status-code fields Zoraxy
   writes on every line. A
   client becomes a block candidate by any of three routes:
   - an **exploit pattern** in the request line (path traversal, `/etc/passwd`, `/actuator/`, SQL `UNION SELECT`, `${jndi:`, and SSRF targets such as `169.254.169.254`, `metadata.google.internal` or `gopher://`, …). A request's body is not checked: Zoraxy does not show it to plugins;
   - a **sensitive-path probe** — asking for something only a scanner asks for, *whatever the response
     status*: VCS metadata (`/.git/…`, `/.svn/…`, `/.hg/…`), `/.env`, tool/cloud credential directories
     (`/.aws/`, `/.docker/`, `/.kube/`, `/.ssh/`, `/.azure/`, `/.gcloud/`, `/.config/`, `/.anthropic/`,
     `/.vscode/`, `/.idea/`), credential dotfiles (`.netrc`, `.npmrc`, `.pypirc`, `.htpasswd`, `.htaccess`,
     `.bash_history`, `.DS_Store`; at the site root only: `.boto`, `.s3cfg`, `.amplifyrc`), AI-coding-agent configuration (`/.claude…`, `/.cursor…`, `/.mcp.json`) and CI definitions
     (`/.github/`, `/.gitlab/`, `/.circleci/`, `/.gitlab-ci.yml`, `/.travis.yml`) — these last three groups match **at the site root only**, so a git forge showing a
     repository (`/owner/repo/src/branch/main/.github/…`) is never flagged — credential-named files (`credentials.json`, `client_secret.json`,
     `service-account.yaml`, …), SSH keys (`id_rsa`, `id_ed25519`, …) and, new in v0.4.0, **known exploit endpoints** (`/vendor/phpunit/…`, `/_ignition/`,
     `/debug/default/`, `/vendor/laravel-filemanager`, `/wp-json/gravitysmtp/`, `/Telerik.Web.UI.WebResource.axd`, scanner `…-notfound` canary paths), **PHP diagnostics pages** (`phpinfo.php`, `php-info.php`, `/phpinfo`,
     `/_profiler/phpinfo`, `/info.php`, `/php.php`, `/i.php` and `/pi.php` at the root), **application configuration and PHP backup copies** (`/config/database.yml`, `/sites/default/settings.php`, `/.my.cnf`, `config.php.bak`, …; at the root and in the frameworks' own folders only) and **hosting-panel and debug endpoints** at the site root (`/___proxy_subdomain_cpanel`, `/server-status`, `/_profiler`,
     `/telescope/requests`, `/trace.axd`, `/@vite/env`) and, new after v0.6.1, **exploit pages of appliances, application servers and routers** (`/mgmt/tm/`, `/+CSCOE+/`, `/remote/fgt_lang`, `/dana-na/`, `/CFIDE/adminapi/`, `/wls-wsat/`, `/invoker/JMXInvokerServlet`, `/boaform/`, `/web.config` and `/WEB-INF/` at the site root, ThinkPHP's `invokefunction`, …; only the exploit's own pages, never a product's login page). Each family has its own switch on the settings page, and a never-ban list covers anything else. Matching is on the request path only,
     case-insensitive, and also on the percent-decoded path;
   - more than the configured number of **4xx/5xx responses** in the configured window, or **ten different pages that answered 404** in that window (the same page, images, scripts, styles and the files every browser asks for are not counted).

   *Why the path probes exist:* single-page apps answer **any** path with `200` and their index page, so a
   scanner sweeping them never produces the errors the threshold counts. On a real 38-hour sample, the
   threshold rule flagged 8 scanner IPs and missed 9 more that the path rules catch (17 in total); none of the
   other ~140 public IPs in that sample was flagged by them. The set is deliberately narrow, because a false
   positive locks an operator out of their own site. `/.well-known/` (ACME, webfinger, nodeinfo) never
   matches. One exact-path exception exists, for an application's own front-end file that looks like a probe:
   n8n's `/types/credentials.json` (a static list of credential *types*). It matches the whole path only, so
   `/credentials.json` and lookalikes are still flagged.
2. **Event subscriber** listens for Zoraxy's own `blacklistedIpBlocked` event, so an IP
   your existing access-rule blacklist just blocked gets mirrored into Cloudflare
   immediately.

Every candidate is validated (`internal/ipfilter`) against Cloudflare's own published edge
ranges before it's ever sent to Cloudflare — a candidate IP that's private, loopback, link-local or unspecified, or
that's itself a Cloudflare edge IP (meaning something upstream read the wrong header), is
rejected rather than blocked. **Always trust `CF-Connecting-IP`, never
`X-Forwarded-For`**, on tunnel-relayed traffic — the latter is attacker-controlled.

## Creating a correctly scoped API token

**Never use the Global API Key.** At
[dash.cloudflare.com/profile/api-tokens](https://dash.cloudflare.com/profile/api-tokens) →
**Create Custom Token**, grant exactly these two permissions and nothing more:

| Scope | Permission | Why |
|---|---|---|
| Account | `Account Filter Lists` → **Edit** | create/update the IP list |
| Zone | `WAF` → **Edit** | create/update the one custom rule referencing that list |

Further down the same form:

- **Account Resources** → `Include` → your specific account by name, not "All accounts".
- **Zone Resources** → `Include` → the specific zone(s) this proxy serves, not "All zones".
- **Client IP Address Filtering** (optional) → leave blank for the first deploy. This
  restricts which source IP the API calls may come from - since the plugin runs *on* the
  Zoraxy host, that means that host's public egress IP, **not** whatever machine you're
  creating the token from (don't click "Use my IP" unless you're on the same connection the
  Zoraxy host egresses through). A locked-down IP filter is good extra hardening once you know that
  IP is stable, but a home ISP rotating it would fail every API call until you noticed
  and updated the token — not something to add before the plugin's proven itself.

Both the account "All accounts" would otherwise cover, and the specific zone, are the
minimum blast radius this token needs: even a fully leaked token can only touch this one
account's IP lists and this one zone's WAF rules, nothing else in your Cloudflare account.

Both the Account ID and Zone ID (for the plugin's own config, separate from the token
scoping above) are on the zone's **Overview** page in the Cloudflare dashboard, right-hand
column (scroll down to **API**). In Cloudflare a **zone is simply one domain** you have added
(for example `example.com`; its subdomains belong to the same zone), so each domain you protect has its own Zone ID.
An **account** is your Cloudflare login and can hold many domains.

Paste the token into the plugin's UI, then click **Test Connection** before doing anything
else — it checks the token is valid and that both scopes actually work (a live, read-only
## Test Connection and the safety switches

check: it does not create or modify anything), and reports exactly which one is missing if
either fails. It also reports how many custom rules the zone already has and
warns if the WAF rule name clashes with one of your existing rules, or if no rule does the plugin's job yet and the zone is at its rule
limit, so that the next ban could not add one. The limit is read from Cloudflare if the token also has the optional permission
`Zone → Zone → Read`; without it the page warns from 5 rules on (the Free limit, the smallest) and says that the limit is not known. It also lists the custom lists your account
already has (name, type, items, how many rules use each) and warns if creating the plugin's list would likely hit
the list quota, if the list you named is not an IP list, or if it is used by rules that aren't the plugin's
(read from the zone's own rules; for other zones only Cloudflare's count is known, which can be too low). It confirms the plugin's own rule when it is
in place and warns if that rule is switched off or blocks nothing.
Test Connection checks whatever is currently typed in the boxes and does **not** save it —
click **Save** afterwards. **The `Enabled` toggle stays locked until credentials are in place** (saved, or
a Test Connection has just succeeded), and the server refuses to save `enabled: true` unless the token,
account ID and zone ID are all set, or **Also ban in Zoraxy** is ticked (Zoraxy-layer-only mode) — so it can't be switched on unconfigured.

**Defaults are deliberately inert**: `enabled: false` and `dry_run: true` out of the box.
- **Enabled off** — nothing is acted on.
- **Enabled + Dry run** — every decision is recorded and logged, but **nothing is written to Cloudflare and nothing is banned in Zoraxy**
  (the only call the plugin makes to your Cloudflare account is Test Connection's read-only check; it also
  downloads Cloudflare's public edge IP ranges, used to avoid ever blocking Cloudflare itself).
- **Enabled, Dry run off** — live. The first real block creates the IP list and the WAF rule if they don't
  exist yet, then adds the IP. Until then Cloudflare shows nothing new; that is expected.

Review what it *would* have done ([journal and action log](#seeing-what-it-is-doing)) before turning Dry run off.

## Refusing scanners before they are served

By default a scanner is banned after its first recognised request has been answered. To refuse that request as well, **assign the
plugin to the tag of your public hosts**: in Zoraxy open **Plugins**, choose the tag under *Plugin Map*, select this plugin and move
it to the assigned list. It takes effect at once and removing it there undoes it. The plugin's page shows how many requests Zoraxy
has asked about and how many were refused.

- Zoraxy then asks the plugin about every request to hosts with that tag. A request for a recognised path gets `403` and never reaches
  your application, and the address is refused from then on, while the normal ban follows within milliseconds. The access log shows
  `[router:plugin-deny:com.braedach.zoraxy.cloudflarewaf:probe]`.
- The rules are the same as for the log: the same families, switches and never-ban list. In addition, `${jndi:`, callback addresses and
  `metadata.google.internal` in a request header count as a probe (cookies and authorization headers are not looked at, and nothing from a header is logged). It works only while the plugin is live (not
  in dry run), and private and Cloudflare addresses are never refused. The 4xx/5xx threshold still works from the log.
- **Zoraxy 3.3.6 or newer** refuses the request. Zoraxy 3.3.5 does not know that answer and serves the one recognised request, but the ban still
  follows at once instead of half a second later.
- **Cost:** about 0.2 ms a request on the test bench. **If the plugin stops, requests pass** as if it were not assigned. Zoraxy sets no
  time limit on the question, so a plugin that hung without exiting would hold up those hosts; the handler therefore never waits for
  a ban, Cloudflare or the disk, and a plugin that no longer answers itself stops within about 20 seconds, after which requests pass. (A
  process frozen from outside cannot do that.) Taking the plugin off the tag ends the wait at once; new requests are then served.

## Names: IP list vs WAF rule

Two different settings, easy to mix up:

- **IP list name** — the machine name Cloudflare uses inside the rule expression (`ip.src in $<name>`).
  Letters, digits and underscores only, max 50, no spaces (Save rejects anything else). Default
  `zoraxy_cf_waf_blocklist`.
- **WAF rule name** — free-text label shown in Cloudflare's Security Rules list; spaces and capitals are
  fine. **Make it unique** — see the caveat in [Cloudflare limits](#cloudflare-limits-and-how-this-plugin-manages-them).

## Seeing what it is doing

- The **Recent actions** table on the plugin's page, restored from `zoraxy_actions.jsonl` (next to the plugin binary) when the plugin
  starts, so a restart no longer empties it (from v0.3.3; earlier versions kept it in memory only).
- The Zoraxy journal, which keeps history (Zoraxy captures the plugin's output):

  ```bash
  journalctl -u zoraxy -f | grep -F "Zoraxy Cloudflare WAF plugin"
  ```

  You'll see the config summary at startup (never the credentials — only whether they're set),
  `logtail: following <file>`, one `action: <result> ip=… source=… reason=… detail=…` line per decision
  (the reason is `sensitive-path probe (vcs): /.git/config`, `exploit-pattern-match in request line` or
  `more than N 4xx/5xx responses within Ws`)
  (`blocked`, `partial`, `synced`, `dry-run`, `expired`, `error`, `skipped-invalid-ip`, `skipped-disabled`, `skipped-list-full`; repeat
  hits for an already-actioned IP are left out of the journal but still appear in the table), and a
  `logtail: alive` heartbeat every 30 minutes with lines-read / candidates-raised counters and, while live (not in dry run, expiry above 0), an `expiry:` line every hour. An address already actioned is
  skipped (`skipped-duplicate`) until the **re-block cooldown** (default 24 hours, a setting) passes; that is separate from block expiry (default 14 days).

  An address that can never be blocked (private, loopback or Cloudflare's own) is recorded as `skipped-invalid-ip` the first time;
  repeats are counted and recorded about once an hour as `N more since ...`, so a local device that keeps probing stays visible without
  pushing the real bans out of the history. At most 50 such addresses are listed one by one, the rest together as `other addresses`.

## Block action

The single managed WAF rule (`ip.src in $<list>`) uses the action chosen in the UI's **Block action**
dropdown; the server rejects anything else:

| Action | Effect |
|---|---|
| `block` | Hard block (default). |
| `managed_challenge` | Cloudflare picks the challenge — gentler on real users behind a shared/CGNAT IP. |
| `js_challenge` | Passive JavaScript check. |
| `challenge` | Interactive (CAPTCHA-style) challenge. |
| `log` | Records the match only, blocks nothing. **Enterprise plans only.** |

`skip` is deliberately not offered (it's an allow-list action and needs parameters this plugin doesn't
send). Changing the action updates the existing rule in place, but only at the next real block — saving the
setting doesn't call Cloudflare, and the page says so when you save. A rule the plugin only uses as it is (see
[Cloudflare limits](#cloudflare-limits-and-how-this-plugin-manages-them)) keeps its own action.

## Automatic expiry

Blocks this plugin created are removed automatically once they are older than **Remove blocks automatically after
(days)** — default **14**, `0` keeps them forever. Many scanners use rented cloud addresses that are later reused by
legitimate services, so a permanent block slowly becomes a false positive.

- Runs hourly (first pass two minutes after start) and **only while live** — never in dry run or while disabled.
- Only entries the plugin added are ever removed: Cloudflare list items whose comment starts `zoraxy/`, and bans it
  recorded in `zoraxy_bans.json` (below). Anything you added by hand, in either place, is never touched.
- An item's age is Cloudflare's own `modified_on` time (re-adding an IP refreshes it). An item whose age can't be read is
  left alone.
- Safety: if listing the items fails, nothing is deleted; a delete with no item IDs is refused outright; at most 200
  items are removed per run (the rest follow on later runs), in batches of 100.
- The action log shows one `expired` line per run; the journal says `expiry: removed N …`, or once an hour
  `expiry: checked N Cloudflare list item(s), M added by this plugin, none older than D days` so you can see it is running.

## Zoraxy's own blacklist (optional second layer)

Tick **Also ban blocked IPs in Zoraxy's own access-rule blacklist** and every blocked IP is also added to the blacklist of
the Zoraxy access rule(s) you choose (default: the `default` rule), **in addition to** Cloudflare. The layers are
independent. Zoraxy comes first: the address is banned there at once (journal line `ban: <address> banned in N Zoraxy access rule(s) M ms after detection`),
and the Cloudflare block follows in the background, so a slow or unreachable Cloudflare never delays a ban. If one layer fails and the
other works the action shows as `partial` with the failing layer's reason in the Detail column. A block Cloudflare did not take is **retried**
(after 1 minute, then at growing intervals up to 30 minutes, also after a restart) and shows as `synced` once Cloudflare has it. It is dropped instead if you
switch the plugin off or to dry run, if you lift the ban in Zoraxy by hand, or once it is older than the block expiry. With the box ticked the plugin can even run **without Cloudflare credentials** (Zoraxy layer only).

Zoraxy's Quick Ban tab is only a shortcut list (today's busiest client IPs) — it can't be edited. The blacklist behind it
accepts any IP or range, and Zoraxy provides no automatic detection of abusers; detecting them is what this plugin adds.

**What has to be true for a ban to actually block anything** (the page warns about the first; the rest is on you):

1. **The rule's blacklist must be switched on** in Zoraxy (per access rule). A ban added to a rule whose blacklist is off is
   accepted and silently does nothing — the picker and the action log say so.
2. **Zoraxy must see the visitor's real address.** An access rule judges the TCP peer's address unless *Trust proxy headers
   only* is on **and** the peer is in Zoraxy's trusted-proxy list, in which case it reads `CF-Connecting-IP` /
   `X-Real-IP` / `X-Forwarded-For`. Behind a Cloudflare tunnel the peer is the box running `cloudflared` — `127.0.0.1`/`::1`,
   or the box's **own LAN address** if the tunnel's service URL resolves to it — none of which are in Zoraxy's default
   trusted list (Cloudflare's public edge ranges only). Until they are, the rule sees the box's own address: a country
   whitelist with "allow local and loopback" waves everything through and no blacklist entry matches a real visitor.
   Add all of the box's own addresses to Zoraxy's trusted proxies and turn **Trust proxy headers only** on for **every
   rule that filters by IP or country — including the built-in Default rule**. With it off a rule *never* reads the
   real-IP header, even from a trusted peer: on the author's setup a request claiming a blocked country got `200` on a
   Default-rule host until the switch was turned on, and `403` afterwards. Then verify from the box itself (a fake client
   IP in the header must get `403` on a host whose rule blocks that country, for each address `cloudflared` may connect
   from):

   ```bash
   curl -sk -o /dev/null -w '%{http_code}\n' --resolve <host>:443:<this-box-LAN-IP> \
        -H 'CF-Connecting-IP: 8.8.8.8' https://<host>/
   ```

   Cloudflare-side blocking is unaffected by any of this, which is why a misconfigured Zoraxy goes unnoticed.
   The box's LAN address usually comes from DHCP: give it a router reservation, or the trusted entry silently goes stale
   when the lease changes.
3. **Permissions.** The plugin declares the few Zoraxy API calls it needs (`GET /plugin/api/access/list`,
   `POST /plugin/api/blacklist/ip/add`, `POST …/ip/remove`, `GET …/blacklist/list`); Zoraxy lists them in the plugin's
   info page and issues the plugin an API key for exactly those. **Restart Zoraxy once** after installing this version so the
   key is issued. Zoraxy grants permission per endpoint, not per rule, so the key could ban into any rule; the plugin only
   ever touches the rules you tick, and only calls these endpoints when the box is ticked (plus a read-only rule listing for
   the picker).

Zoraxy's list call returns bare IPs with no dates, so the plugin keeps its own record of what it banned and when —
`zoraxy_bans.json` next to its binary (mode 0600; a corrupt file is moved aside, never overwritten). That record is what
expiry uses, and it means bans an operator added by hand are never removed. Bans are single IPs (no ranges), and adding an IP
that is already banned is harmless.

Upstream note: Zoraxy has an open report that IP whitelist/blacklist checks can be bypassed by spoofing proxy headers
([tobychui/zoraxy#978](https://github.com/tobychui/zoraxy/issues/978)); Zoraxy-side bans are only as strong as your trusted-proxy
setup, whereas Cloudflare's edge decision uses the real connection. Keep Cloudflare as the primary layer.

## Checking that the layers agree

For the addresses the plugin banned, three counts should match: the Cloudflare IP list (Cloudflare
dashboard, Manage Account, Configurations, Lists), the plugin's ban record (`python3 -c 'import json; print(len(json.load(open("zoraxy_bans.json"))))'`),
and the blacklist of each Zoraxy access rule you selected (Zoraxy UI, Access Rules). No private or loopback address should be on the list.
From v0.5.0 the Cloudflare list can be briefly behind, because its block follows in the background. A longer mismatch means one layer failed: look
for `partial` in the journal line for that ban, and for blocks still waiting in `cloudflare_pending.json` (`[]`, or no file, means none).

## Known limits in detail

- **The plugin and the Cloudflare edge are separate.** The switches and the never-ban list on the settings page change this plugin only. A Cloudflare rule of yours that also blocks a path has to be changed in Cloudflare. If an
  application you run legitimately serves one of the families' paths, untick the family or add the path to the never-ban list. The `/.vscode/`, `/.idea/` and `/.config/` patterns match at the site root only (before the next release they matched anywhere in the path, which flagged someone reading a repository that contains those folders through a git forge); `.htaccess`, other credential dotfiles and credential-named files still match anywhere.
- **Attack strings have their own switch, `attack-strings`.** Path traversal, `/etc/passwd`, `/actuator/`, SQL `UNION SELECT` and delays, `${jndi:`, `php://`, Spring4Shell, Shellshock and SSRF targets in a request are banned unless that family is switched off on the settings page; the never-ban list does not apply to them. Switch it off only for an application that legitimately sends one of them. The checks of request headers stay on.
- **At most three Cloudflare accounts and five domains (zones) per account.** Each account uses one IP list (the Free plan allows one per account) and each domain needs one free custom-rule slot. Multi-account support has been
  tested against a simulated Cloudflare, not against real second and third accounts; please report how it goes (see [UPGRADING-0.4.0.md](UPGRADING-0.4.0.md)). If one account is down when an address is blocked, that account
  is retried in the background until it takes the block; the others hold it meanwhile.
- **What a scanner asks for before its first recognised path is served.** On hosts [assigned to the plugin](#refusing-scanners-before-they-are-served) the recognised request itself is refused; elsewhere it is served too, with whatever follows in the next half second, because the plugin learns of it from the access log.
- **Crawlers that only download a site's own files are not recognised.** Some fetch a page and then every script it names, looking for keys in them. They ask for nothing unusual, so no path rule catches them.
- **No manual "unblock this IP" button.** Remove the address from the Cloudflare list and from the Zoraxy access rules by hand (see [Troubleshooting](../README.md#troubleshooting)).
- **The Recent actions table shows the last 200 actions.** From v0.3.3 it is restored from `zoraxy_actions.jsonl` after a restart (on v0.3.2 and earlier it was in memory only and a restart emptied it). The journal remains the other durable record.
- **Detection is deliberately narrow** (see [How it works](#how-it-works)): a few path families, exploit patterns and error bursts. It is a reflex against scanners, not a full WAF.
- **A request Cloudflare itself blocks never reaches Zoraxy's log**, so the plugin cannot learn from it.

## Files and network access

- **What it talks to.** Outbound only: `api.cloudflare.com` (the API calls your token authorises: list and rule management) and
  `www.cloudflare.com/ips-v4` and `/ips-v6` (Cloudflare's published address ranges, so the plugin never bans Cloudflare itself). It sends nothing to
  the author or any third party, and has no telemetry. Its page is served on `127.0.0.1` only, through Zoraxy's plugin proxy.
- **What it asks Zoraxy for.** Four API permissions, shown by Zoraxy before you enable the plugin: list access rules, read a blacklist, and add or remove a
  blacklist entry. They are used only for the optional Zoraxy layer.
- **Your credentials.** The Cloudflare token lives in `cloudflarewaf.json` (mode 600) in the plugin folder, is masked in the page, and is never written to the journal.
  Give it only the two scopes listed under [Creating a correctly scoped API token](#creating-a-correctly-scoped-api-token).
- **What it changes in Cloudflare.** One account IP list and one custom WAF rule that references it. It never resends or edits your other rules (the tests prove
  that, including that a failed read never leads to a write).
- **Files it writes**, next to the binary: `cloudflarewaf.json`, `zoraxy_bans.json` (and a short-lived `zoraxy_bans.json.tmp`, or `zoraxy_bans.json.corrupt-<time>` if the file was ever unreadable), `cloudflare_pending.json` (blocks Cloudflare still has to take; same rules) and, from v0.3.3, the action history `zoraxy_actions.jsonl` (mode 600, at most about 10 MB with its one rotated copy `zoraxy_actions.jsonl.1`; it holds only what the journal already shows, no credentials).
- **Safe by default.** It ships disabled and in dry-run, so it does nothing until you turn it on and turn dry-run off.

## Reproducible builds

Every release has a `SHA256SUMS` file; check it as shown in [Setup](../README.md#setup). You can also rebuild a release yourself and compare, because the builds
are reproducible: with the Go 1.24 toolchain, `git checkout vX.Y.Z && ./build.sh release` produced binaries byte-for-byte identical to the published
`cloudflarewaf_linux_*` files for v0.3.1 and v0.3.2 on all four architectures (checked 21 October 2026). v0.3.3, v0.3.4, v0.3.5, v0.4.0, v0.5.0 and v0.6.0 were each built twice from clean checkouts
of the release commit before publishing, with identical results, and the published files are that build (the commit is embedded in each binary: `go version -m <binary>`).
v0.3.0 predates the release build recipe and will not match.

## Plugin UI constraints (Zoraxy 3.3.x)

Zoraxy embeds plugin pages in `<iframe sandbox="allow-scripts allow-same-origin">`. That means **no
`<form>` submission** (silently swallowed — no event, no request; use a button + `fetch`), no `alert()` /
`confirm()`, and no link navigation (`target=_top` / popups are blocked — show URLs as text). POSTs must send
the CSRF token (injected into the page as `{{.csrfToken}}`) back in an **`X-CSRF-Token`** header.

