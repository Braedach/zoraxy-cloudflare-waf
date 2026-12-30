# zoraxy-cloudflare-waf

A [Zoraxy](https://zoraxy.aroz.org) plugin that spots scanners in Zoraxy's own access log and blocks them at Cloudflare's edge,
and optionally in Zoraxy's own blacklist too. Blocks expire by themselves.

- **For** anyone publishing services through Zoraxy and Cloudflare. Cloudflare's Free plan is enough.
- **Safe to try:** it ships disabled and in dry run, so it changes nothing until you tell it to.
- **In production** on the author's own proxy since September 2026 ([results](docs/PRODUCTION-RESULTS.md)). What changed in each version is in the [changelog](CHANGELOG.md).

**More detail:** [Reference](docs/REFERENCE.md) · [Testing](docs/TESTING.md) · [Weekly report script](scripts/README.md) ·
[Analysis of six months of scanner traffic](docs/forensic/README.md) · [Contributing](CONTRIBUTING.md) ·
[The story behind it](https://www.braedach.com/zoraxy-reverse-proxy-2/)

## How it works

The plugin follows Zoraxy's access log and blocks an address that does any of these:

- **asks for something only a scanner asks for**, such as `/.git/config`, `/.env`, `/.aws/`, SSH keys, `phpinfo.php` or known exploit endpoints, whatever the response;
- **sends an exploit pattern**, such as path traversal, SQL `UNION SELECT`, `${jndi:` or a cloud metadata address;
- **causes too many errors**: more than 30 4xx/5xx responses in 60 seconds by default;
- **is refused by Zoraxy's own blacklist**, in which case the block is copied to Cloudflare.

Blocked addresses go into one Cloudflare IP list, used by one custom WAF rule. That takes one of the five rules the Free plan allows, however
many addresses are blocked, and your other rules are never edited. Private addresses and Cloudflare's own are never blocked.
Blocks are removed after 14 days by default.

The path families can be switched off one by one, and a never-ban list covers paths your own applications use.
The full list of paths and the reasoning are in the [reference](docs/REFERENCE.md#how-it-works).

## Setup

You need Linux, **Zoraxy 3.3.4 or newer** (3.3.6 for [refusing scanners before they are served](#refusing-scanners-before-they-are-served)) and a Cloudflare API token.

### 1. Install the plugin

The easy way is Zoraxy's own **plugin store**: install it from there and go to step 2.

To install by hand, download a [release](https://github.com/Braedach/zoraxy-cloudflare-waf/releases) and copy it into Zoraxy's plugin folder.
Take `icon.png` and `cloudflarewaf.example.json` from this repository, and change `/srv/zoraxy` to match your install:

```bash
ARCH=amd64        # amd64 | arm64 | arm | 386
curl -fLO https://github.com/Braedach/zoraxy-cloudflare-waf/releases/latest/download/cloudflarewaf_linux_$ARCH
curl -fLO https://github.com/Braedach/zoraxy-cloudflare-waf/releases/latest/download/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS      # must print: cloudflarewaf_linux_<arch>: OK

PLUGIN_DIR=/srv/zoraxy/plugins/com.braedach.zoraxy.cloudflarewaf
mkdir -p "$PLUGIN_DIR"
cp cloudflarewaf_linux_$ARCH "$PLUGIN_DIR/com.braedach.zoraxy.cloudflarewaf"   # must have the same name as its folder
cp icon.png "$PLUGIN_DIR/icon.png"
cp cloudflarewaf.example.json "$PLUGIN_DIR/cloudflarewaf.json"
chmod 755 "$PLUGIN_DIR/com.braedach.zoraxy.cloudflarewaf"; chmod 600 "$PLUGIN_DIR/cloudflarewaf.json"
```

Then restart Zoraxy. Only `amd64` is used in production; the ARM builds have not been run on real hardware by the author.
To build from source, run `./build.sh`.

### 2. Create a Cloudflare API token

At [dash.cloudflare.com/profile/api-tokens](https://dash.cloudflare.com/profile/api-tokens) choose **Create Custom Token** and grant only these two
permissions, limited to your own account and the domains this proxy serves. Never use the Global API Key.

| Scope | Permission |
|---|---|
| Account | `Account Filter Lists` → **Edit** |
| Zone | `WAF` → **Edit** |

The Account ID and Zone ID are on the domain's **Overview** page in Cloudflare. A zone is simply one domain.

### 3. Turn it on

1. In Zoraxy, enable the plugin and open its page. Enter the token, account ID and zone ID.
2. Click **Test Connection**. It changes nothing, and tells you if a permission is missing or an account limit would get in the way. Then **Save**.
3. Turn on **Enabled** and leave **Dry run** on for a while. *Recent actions* shows what would have been blocked.
4. Turn **Dry run** off to go live. The list and the rule appear in Cloudflare at the first real block, not before.

## Optional extras

### Refusing scanners before they are served

Normally a scanner's first recognised request is still answered, because the plugin learns of it from the log. To refuse that one too, open
**Plugins** in Zoraxy, choose the tag of your public hosts under *Plugin Map*, and assign this plugin to it. Recognised requests to
those hosts then get `403` and never reach your application. This needs Zoraxy 3.3.6 and works only when the plugin is live.
Removing the plugin from the tag undoes it. If the plugin stops, requests pass as normal. [More](docs/REFERENCE.md#refusing-scanners-before-they-are-served)

### Zoraxy's own blacklist

Tick **Also ban blocked IPs in Zoraxy's own access-rule blacklist** for a second layer, which takes effect before Cloudflare's. It also works
without Cloudflare credentials. Two things must be true, or the bans silently do nothing:

- the access rule's **blacklist is switched on** in Zoraxy;
- **Zoraxy sees the visitor's real address.** Behind a Cloudflare tunnel, add the tunnel machine's own addresses to Zoraxy's trusted proxies and turn on
  *Trust proxy headers only* for every rule that filters by address or country, including the Default rule.

[How to check this, and why](docs/REFERENCE.md#zoraxys-own-blacklist-optional-second-layer)

### Several accounts and domains

Up to three Cloudflare accounts with five domains each. This has been tested against a simulated Cloudflare only, not real second and third accounts.
See the [v0.4.0 guide](docs/UPGRADING-0.4.0.md).

## How to tell it is working

```bash
journalctl -u zoraxy -f | grep -F "Zoraxy Cloudflare WAF plugin"
```

- At startup, `loaded config` shows `enabled=true dry_run=false` once you are live.
- `logtail: alive` appears every 30 minutes, and an `expiry:` line every hour while live.
- Each block is an `action: blocked` line, with the address and the reason.

To test it end to end, request `/.git/config` from an address you don't mind blocking (not your own), then
[remove the block](#troubleshooting). Every line and result is explained in the [reference](docs/REFERENCE.md#seeing-what-it-is-doing).

## Troubleshooting

| Problem | What to do |
|---|---|
| A legitimate visitor was blocked | Remove the address from the Cloudflare list, and from each selected Zoraxy blacklist. If the Detail column names a sensitive path your application really uses, add it to the never-ban list. |
| Nothing appears in Cloudflare | Normal until the first real block. Check that **Dry run** is off, and use **Test Connection**. |
| "Maximum number of custom rules" (error 50001) | The zone has no free rule slot. If one of its rules is the plugin's under an older name, set **WAF rule name** to exactly that name; otherwise free a slot. Waiting blocks complete by themselves. |
| "Maximum number of lists" | Your Cloudflare account is at its list limit. Delete an unused list, or name an existing *block* list. Never reuse an allow list. |
| Zoraxy bans don't block anything | See the two conditions under [Zoraxy's own blacklist](#zoraxys-own-blacklist). |
| An action shows `partial` | One layer failed, and the Detail column says why. A failed Cloudflare block is retried by itself and shows `synced` when it works. |
| The plugin doesn't appear in Zoraxy | The program must have the same name as its folder. Restart Zoraxy after copying it in. |

## Upgrading

Your settings and bans are kept. Read the [changelog](CHANGELOG.md), then download and verify the new file as in [Setup](#setup) and swap it in:

```bash
PLUGIN_DIR=/srv/zoraxy/plugins/com.braedach.zoraxy.cloudflarewaf
cp "$PLUGIN_DIR/com.braedach.zoraxy.cloudflarewaf" /root/cloudflarewaf.previous       # keep a rollback copy
install -m 755 cloudflarewaf_linux_$ARCH "$PLUGIN_DIR/com.braedach.zoraxy.cloudflarewaf.new"
mv -f "$PLUGIN_DIR/com.braedach.zoraxy.cloudflarewaf.new" "$PLUGIN_DIR/com.braedach.zoraxy.cloudflarewaf"
```

Restart Zoraxy, which briefly interrupts proxying. To roll back, put the previous file back the same way.

## Uninstalling and cleaning up

The plugin does not delete what it created. In this order:

1. Disable the plugin in Zoraxy.
2. In Cloudflare, delete its rule (default name `Zoraxy CF WAF Sync - managed IP blocklist`), then its IP list (default `zoraxy_cf_waf_blocklist`).
3. If you used Zoraxy's blacklist, remove the plugin's addresses from it. They are the keys in `zoraxy_bans.json` in the plugin folder.
4. Revoke the API token and delete the plugin folder, which holds a copy of it.

## Security and privacy

- It connects only to Cloudflare, and to Zoraxy on the same machine. No telemetry.
- The token is stored in `cloudflarewaf.json` in the plugin folder (readable by its owner only) and is never written to the journal. It needs only the [two permissions above](#2-create-a-cloudflare-api-token).
- In Cloudflare it changes one IP list and one rule. It never touches your other rules, or list entries it did not add.
- Release builds are [reproducible](docs/REFERENCE.md#reproducible-builds).
- To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Known limits

The main ones are below, and the rest are in the [reference](docs/REFERENCE.md#known-limits-in-detail).

- It is a reflex against scanners, not a full WAF. Request bodies are not checked, because Zoraxy does not show them to plugins.
- Crawlers that only download a site's own files are not recognised.
- There is no unblock button; see [Troubleshooting](#troubleshooting).
- A git forge can trigger a false match, because `/.vscode/`, `/.idea/` and `/.config/` match anywhere in a path. Use the never-ban list for those.

## Licence

MIT (see [LICENSE](LICENSE)). `mod/zoraxy_plugin/` is copied unmodified from [tobychui/zoraxy](https://github.com/tobychui/zoraxy) (AGPL-3.0);
see `mod/zoraxy_plugin/VENDORED_FROM.txt`.
