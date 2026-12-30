// Command zoraxy-cloudflare-waf is a Zoraxy plugin (PluginType_Router: Zoraxy asks it about
// requests on the hosts it is assigned to, see internal/inline) that watches Zoraxy's own access log and blacklist events for
// abusive clients, and mirrors them into a Cloudflare IP List so Cloudflare's edge blocks
// them before they ever reach this reverse proxy again.
//
// See README.md for setup. See internal/blocker, internal/logtail and internal/cloudflare
// for the three pieces this wires together.
package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Braedach/zoraxy-cloudflare-waf/internal/blocker"
	"github.com/Braedach/zoraxy-cloudflare-waf/internal/cloudflare"
	"github.com/Braedach/zoraxy-cloudflare-waf/internal/inline"
	"github.com/Braedach/zoraxy-cloudflare-waf/internal/ipfilter"
	"github.com/Braedach/zoraxy-cloudflare-waf/internal/logtail"
	"github.com/Braedach/zoraxy-cloudflare-waf/internal/zoraxy"
	plugin "github.com/Braedach/zoraxy-cloudflare-waf/mod/zoraxy_plugin"
	"github.com/Braedach/zoraxy-cloudflare-waf/mod/zoraxy_plugin/events"
)

const (
	PLUGIN_ID    = "com.braedach.zoraxy.cloudflarewaf"
	UI_PATH      = "/ui"
	EVENT_PATH   = "/events"
	SNIFF_PATH   = "/sniff"   // Zoraxy asks here whether a request may pass (hosts whose tag the plugin is assigned to)
	CAPTURE_PATH = "/capture" // never used, but Zoraxy only asks a plugin that names one
	CONFIG_FILE  = "cloudflarewaf.json"
	BANS_FILE    = "zoraxy_bans.json"        // what the plugin banned in Zoraxy, and when (for expiry)
	PENDING_FILE = "cloudflare_pending.json" // blocks Cloudflare still has to take (sent in the background, retried)
	ACTIONS_FILE = "zoraxy_actions.jsonl"    // append-only action history (one JSON object per line), restored on start
)

//go:embed www/*
var wwwFS embed.FS

// buildLabel is empty in a stable release. A release candidate is built with -ldflags "-X main.buildLabel=rc1"; the settings page then
// shows a release-candidate banner and the start-up log line says so, so nobody runs one by mistake.
var buildLabel string

func main() {
	runtimeCfg, err := plugin.ServeAndRecvSpec(&plugin.IntroSpect{
		ID:            PLUGIN_ID,
		Name:          "Zoraxy Cloudflare WAF plugin",
		Author:        "Braedach",
		AuthorContact: "https://github.com/Braedach",
		Description:   pluginDescription(),
		URL:           "https://github.com/Braedach/zoraxy-cloudflare-waf",
		Type:          plugin.PluginType_Router, // only a router plugin can be assigned to a tag, which is what switches inline refusal on
		VersionMajor:  0,
		VersionMinor:  6,
		VersionPatch:  2,

		UIPath: UI_PATH,

		DynamicCaptureSniff:   SNIFF_PATH,
		DynamicCaptureIngress: CAPTURE_PATH,

		SubscriptionPath: EVENT_PATH,
		SubscriptionsEvents: map[string]string{
			string(events.EventBlacklistedIPBlocked): "Mirror an IP Zoraxy's own access-rule blacklist just blocked into the Cloudflare IP list immediately.",
		},

		// Zoraxy shows these to the operator and only issues the plugin an API key for exactly these calls.
		// They are used ONLY when "Also ban in Zoraxy" is enabled (bans + their expiry), plus the read-only rule
		// listing that fills the access-rule picker in the plugin's page.
		PermittedAPIEndpoints: []plugin.PermittedAPIEndpoint{
			{Method: http.MethodGet, Endpoint: zoraxy.PathAccessList,
				Reason: "List Zoraxy's access rules so you can choose which ones blocked IPs are banned in, and warn if a rule's blacklist is off."},
			{Method: http.MethodPost, Endpoint: zoraxy.PathBlacklistAdd,
				Reason: "Ban an abusive IP in the blacklist of the access rule(s) you selected (only when 'Also ban in Zoraxy' is enabled)."},
			{Method: http.MethodPost, Endpoint: zoraxy.PathBlacklistRemove,
				Reason: "Remove a ban this plugin added once it expires. Only IPs this plugin banned are ever removed."},
			{Method: http.MethodGet, Endpoint: zoraxy.PathBlacklistList,
				Reason: "Read an access rule's IP blacklist."},
		},
	})
	if err != nil {
		fmt.Println("This is a plugin for Zoraxy and should not be run standalone. Visit https://zoraxy.aroz.org to download Zoraxy.")
		panic(err)
	}

	cfgStore, err := loadConfigStore(CONFIG_FILE)
	if err != nil {
		panic(fmt.Errorf("loading %s: %w", CONFIG_FILE, err))
	}
	log.Printf("zoraxy-cloudflare-waf starting against Zoraxy %s (uuid %s)%s", runtimeCfg.RuntimeConst.ZoraxyVersion, runtimeCfg.RuntimeConst.ZoraxyUUID, buildSuffix())
	logConfigSummary("loaded config", cfgStore.get())

	checker := ipfilter.NewChecker()
	go refreshCloudflareRangesForever(checker)

	// Zoraxy API access (only present when Zoraxy issued the plugin a key for the permitted endpoints).
	newZoraxyClient := func() (*zoraxy.Client, bool) {
		if runtimeCfg.APIKey == "" || runtimeCfg.ZoraxyPort == 0 {
			return nil, false
		}
		return zoraxy.New(runtimeCfg.ZoraxyPort, runtimeCfg.APIKey), true
	}
	bans := blocker.LoadBanStore(BANS_FILE)
	if n := bans.Len(); n > 0 {
		log.Printf("bans: tracking %d IP(s) banned in Zoraxy for expiry", n)
	}

	deps := blocker.Deps{
		GetEnabled:         func() bool { return cfgStore.get().Enabled },
		GetDryRun:          func() bool { return cfgStore.get().DryRun },
		GetTTL:             func() time.Duration { return time.Duration(cfgStore.get().BlockTTLHours) * time.Hour },
		GetIPListName:      func() string { return cfgStore.get().IPListName },
		GetBlockAction:     func() string { return cfgStore.get().BlockAction },
		GetRuleDescription: func() string { return cfgStore.get().RuleDescription },
		GetManagedRuleID:   func() string { return cfgStore.get().ManagedRuleID },
		SetManagedRuleID: func(id string) {
			c := cfgStore.get()
			c.ManagedRuleID = id
			if err := cfgStore.set(c); err != nil {
				log.Printf("persisting managed_rule_id: %v", err)
			}
		},
		GetMaxListItems: func() int { return cfgStore.get().MaxIPListItems },
		NewCFClient: func() (*cloudflare.Client, bool) {
			c := cfgStore.get()
			if !c.Configured() {
				return nil, false
			}
			return cloudflare.New(c.CloudflareAccountID, c.CloudflareZoneID, c.CloudflareAPIToken), true
		},
		GetTargets:          func() []blocker.Target { return cloudflareTargets(cfgStore) },
		GetExpiryDays:       func() int { return cfgStore.get().BlockExpiryDays },
		GetZoraxyBanEnabled: func() bool { return cfgStore.get().ZoraxyBanEnabled },
		GetZoraxyRules:      func() []string { return cfgStore.get().ZoraxyAccessRules },
		NewZoraxyClient:     newZoraxyClient,
		Bans:                bans,
		History:             blocker.OpenHistoryStore(ACTIONS_FILE, 5<<20), // about 10 MB at most with its one rotated copy
		PendingFile:         PENDING_FILE,
	}
	blk := blocker.New(deps, checker)
	go blk.RunCloudflare(context.Background())
	go pruneExpiredForever(blk)
	go func() {
		for range time.Tick(5 * time.Minute) {
			blk.FlushSkipped(time.Now())
		}
	}()

	tailer := startLogTailer(cfgStore, blk)
	applyProbeSettings(tailer, cfgStore.get())
	registerEventSubscriber(cfgStore, blk)
	guard := registerInline(cfgStore, blk, checker, tailer)
	registerUI(cfgStore, blk, newZoraxyClient, tailer, guard)

	serverAddr := "127.0.0.1:" + strconv.Itoa(runtimeCfg.Port)
	log.Printf("zoraxy-cloudflare-waf listening on %s", serverAddr)
	go func() {
		time.Sleep(10 * time.Second)
		inline.Watch("http://"+serverAddr+SNIFF_PATH+"/", 5*time.Second, 2*time.Second, func(err error) {
			log.Fatalf("inline: this plugin no longer answers Zoraxy (%v); stopping, so that visitors are not kept waiting. "+
				"Nothing is banned until it is started again: switch it off and on under Plugins in Zoraxy", err)
		})
	}()
	if err := http.ListenAndServe(serverAddr, nil); err != nil {
		panic(err)
	}
}

// pruneExpiredForever removes blocks older than the configured expiry, hourly. The first pass waits a couple of
// minutes so startup (and the config summary) is never buried under it.
func pruneExpiredForever(blk *blocker.Blocker) {
	time.Sleep(2 * time.Minute)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		blk.PruneExpired(ctx, time.Now())
		cancel()
		time.Sleep(time.Hour)
	}
}

func refreshCloudflareRangesForever(checker *ipfilter.Checker) {
	// First refresh shortly after startup (give networking a moment to settle), then
	// daily - Cloudflare's published ranges change rarely, this is just hygiene against
	// staleness, not something latency-sensitive.
	time.Sleep(10 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if err := checker.Refresh(ctx); err != nil {
			log.Printf("ipfilter: refresh cloudflare ranges failed, keeping previous set: %v", err)
		}
		cancel()
		time.Sleep(24 * time.Hour)
	}
}

func startLogTailer(cfgStore *configStore, blk *blocker.Blocker) *logtail.Tailer {
	cfg := cfgStore.get()
	t := logtail.New(logtail.Config{
		LogDir:        cfg.ZoraxyLogDir,
		WindowSeconds: cfg.RateLimitWindowSeconds,
		Threshold:     cfg.RateLimitThreshold,
	}, func(c logtail.Candidate) {
		blk.Submit(context.Background(), blocker.Candidate{IP: c.IP, Reason: c.Reason, Source: "logtail"})
	})
	// Changing log directory / window / threshold in the UI takes effect on next plugin
	// restart (Zoraxy's plugin manager can restart a plugin without a full reboot) - v1
	// keeps the tailer's own config static after start rather than hot-reloading mid-file.
	go t.Run(nil)
	return t
}

// applyProbeSettings hands the operator's probe switches and never-ban paths to the running tailer. The config was
// validated on save; a stored value that no longer validates (a hand edit) is logged and ignored, never half-applied.
func applyProbeSettings(t *logtail.Tailer, c Config) {
	disabled, allow, err := logtail.NormaliseProbeSettings(c.ProbeDisabledCategories, c.ProbeAllowPaths)
	if err != nil {
		log.Printf("probe settings ignored (every category stays on, nothing is allowed): %v", err)
		t.SetProbeSettings(nil)
		return
	}
	t.SetProbeSettings(logtail.NewProbeSettings(disabled, allow))
}

// registerInline answers Zoraxy's question about each request on the hosts the plugin is assigned to. Nobody is asked, and nothing
// changes, until the operator assigns the plugin to a tag in Zoraxy.
func registerInline(cfgStore *configStore, blk *blocker.Blocker, checker *ipfilter.Checker, tailer *logtail.Tailer) *inline.Guard {
	g := inline.New(
		func() bool { c := cfgStore.get(); return c.Enabled && !c.DryRun },
		tailer.MatchURI,
		logtail.MatchHeaders,
		func(s string) (string, bool) {
			ip, ok := checker.IsValidBlockCandidate(s)
			if !ok {
				return "", false
			}
			return ip.String(), true
		},
		func(d inline.Detection) {
			blk.Submit(context.Background(), blocker.Candidate{IP: d.IP, Reason: d.Reason, Source: "inline"})
		})
	http.HandleFunc(SNIFF_PATH+"/", g.ServeSniff)
	http.HandleFunc(CAPTURE_PATH+"/", inline.ServeCapture)
	return g
}

func registerEventSubscriber(cfgStore *configStore, blk *blocker.Blocker) {
	http.HandleFunc(EVENT_PATH+"/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !cfgStore.get().ReactToBlacklistEvent {
			w.WriteHeader(http.StatusOK)
			return
		}

		defer r.Body.Close()
		buf := new(bytes.Buffer)
		if _, err := buf.ReadFrom(r.Body); err != nil {
			http.Error(w, "failed to read body", http.StatusBadRequest)
			return
		}

		var ev events.Event
		if err := events.ParseEvent(buf.Bytes(), &ev); err != nil {
			http.Error(w, "failed to parse event: "+err.Error(), http.StatusBadRequest)
			return
		}

		if data, ok := ev.Data.(*events.BlacklistedIPBlockedEvent); ok {
			reason := fmt.Sprintf("zoraxy blacklist blocked (%s %s)", data.Method, data.RequestedURL)
			blk.Submit(r.Context(), blocker.Candidate{IP: data.IP, Reason: reason, Source: "blacklist-event"})
		}

		w.WriteHeader(http.StatusOK)
	})
}

func registerUI(cfgStore *configStore, blk *blocker.Blocker, newZoraxyClient func() (*zoraxy.Client, bool), tailer *logtail.Tailer, guard *inline.Guard) {
	uiRouter := plugin.NewPluginEmbedUIRouter(PLUGIN_ID, &wwwFS, "/www", UI_PATH)
	uiRouter.RegisterTerminateHandler(func() {
		log.Println("zoraxy-cloudflare-waf terminating on Zoraxy's request")
	}, nil)

	uiRouter.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		asked, refused := guard.Counts()
		writeJSON(w, struct {
			Config        Config           `json:"config"`
			History       []blocker.Action `json:"history"`
			BuildLabel    string           `json:"build_label,omitempty"`
			InlineAsked   int64            `json:"inline_asked"`
			InlineRefused int64            `json:"inline_refused"`

			RuleStates []blocker.RuleState `json:"rule_states,omitempty"` // zones whose WAF rule needs attention
		}{Config: redactedConfig(cfgStore.get()), History: blk.History(), BuildLabel: buildLabel, InlineAsked: asked, InlineRefused: refused,
			RuleStates: blk.RuleStates()})
	}, nil)

	uiRouter.HandleFunc("/api/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var incoming Config
		if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil {
			http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
			return
		}
		current := cfgStore.get()
		// A blank token in the incoming payload means "leave the stored one alone" -
		// the redacted GET response never round-trips the real token back to the form.
		if incoming.CloudflareAPIToken == "" {
			incoming.CloudflareAPIToken = current.CloudflareAPIToken
		}
		// managed_rule_id is bookkeeping the blocker owns (see SetManagedRuleID) - the
		// form never sends it, so always carry the stored value forward rather than
		// letting a save silently wipe it and orphan the rule Cloudflare already has.
		incoming.ManagedRuleID = current.ManagedRuleID

		if incoming.IPListName == "" {
			incoming.IPListName = defaultConfig().IPListName
		}
		if !validIPListName(incoming.IPListName) {
			http.Error(w, fmt.Sprintf("invalid ip_list_name %q: Cloudflare list names may only contain letters, digits and underscores (max 50 characters, no spaces) - e.g. %s. Put a friendly display name in the WAF rule name field instead.", incoming.IPListName, defaultConfig().IPListName), http.StatusBadRequest)
			return
		}
		if incoming.BlockExpiryDays < 0 || incoming.BlockExpiryDays > 3650 {
			http.Error(w, "invalid block_expiry_days: use 0 (never) or 1-3650", http.StatusBadRequest)
			return
		}
		rules, err := normaliseAccessRules(incoming.ZoraxyAccessRules)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		incoming.ZoraxyAccessRules = rules
		if incoming.ZoraxyBanEnabled && len(rules) == 0 {
			http.Error(w, "\"Also ban in Zoraxy\" needs at least one Zoraxy access rule selected", http.StatusBadRequest)
			return
		}
		disabledCats, allowPaths, err := logtail.NormaliseProbeSettings(incoming.ProbeDisabledCategories, incoming.ProbeAllowPaths)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		incoming.ProbeDisabledCategories, incoming.ProbeAllowPaths = disabledCats, allowPaths
		if incoming.BlockAction == "" {
			incoming.BlockAction = defaultConfig().BlockAction
		}
		if !validBlockAction(incoming.BlockAction) {
			http.Error(w, fmt.Sprintf("invalid block_action %q: must be one of %s", incoming.BlockAction, strings.Join(validBlockActions, ", ")), http.StatusBadRequest)
			return
		}
		if err := normaliseTargets(&incoming, current); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// Server-side enforcement of "must be tested before it can run for real" -
		// mirrors the UI's own gating but doesn't rely on it, since the UI can be
		// bypassed by anyone hitting this endpoint directly.
		if incoming.Enabled && !incoming.AnyCloudflareConfigured() && !incoming.ZoraxyBanEnabled {
			http.Error(w, "cannot enable: cloudflare_api_token, cloudflare_account_id and cloudflare_zone_id must all be set first (or enable \"Also ban in Zoraxy\" to run without Cloudflare)", http.StatusBadRequest)
			return
		}

		if err := cfgStore.set(incoming); err != nil {
			http.Error(w, "failed to save: "+err.Error(), http.StatusInternalServerError)
			return
		}
		applyProbeSettings(tailer, incoming)
		logConfigSummary("config saved", incoming)
		writeJSON(w, redactedConfig(cfgStore.get()))
	}, nil)

	// Read-only: lists Zoraxy's access rules (and whether the plugin can reach Zoraxy's API at all) for the picker.
	uiRouter.HandleFunc("/api/zoraxy/rules", func(w http.ResponseWriter, r *http.Request) {
		type ruleView struct {
			ID                    string `json:"id"`
			Name                  string `json:"name"`
			BlacklistEnabled      bool   `json:"blacklist_enabled"`
			WhitelistEnabled      bool   `json:"whitelist_enabled"`
			AllowLocalAndLoopback bool   `json:"allow_local_and_loopback"`
			TrustProxyHeadersOnly bool   `json:"trust_proxy_headers_only"`
		}
		resp := struct {
			Available bool       `json:"available"`
			Error     string     `json:"error,omitempty"`
			Rules     []ruleView `json:"rules"`
		}{Rules: []ruleView{}}
		zc, ok := newZoraxyClient()
		if !ok {
			resp.Error = "The plugin has no Zoraxy API key yet. Zoraxy issues one when it starts the plugin with the API permissions " +
				"granted - restart Zoraxy once after installing this version."
			writeJSON(w, resp)
			return
		}
		rules, err := zc.ListAccessRules(r.Context())
		if err != nil {
			resp.Error = err.Error()
			writeJSON(w, resp)
			return
		}
		resp.Available = true
		for _, ar := range rules {
			resp.Rules = append(resp.Rules, ruleView{ID: ar.ID, Name: ar.Name, BlacklistEnabled: ar.BlacklistEnabled,
				WhitelistEnabled: ar.WhitelistEnabled, AllowLocalAndLoopback: ar.WhitelistAllowLocalAndLoopback,
				TrustProxyHeadersOnly: ar.TrustProxyHeadersOnly})
		}
		writeJSON(w, resp)
	}, nil)

	uiRouter.HandleFunc("/api/test", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// Accepts the same shape as /api/config so the UI can test credentials the user
		// just typed, before saving them - a blank token in the request means "test the
		// currently saved one" instead.
		var incoming struct {
			CloudflareAPIToken  string `json:"cloudflare_api_token"`
			CloudflareAccountID string `json:"cloudflare_account_id"`
			CloudflareZoneID    string `json:"cloudflare_zone_id"`
			IPListName          string `json:"ip_list_name"`     // optional: what is typed in the form, else the saved value
			RuleDescription     string `json:"rule_description"` // optional, same
		}
		if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil {
			http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
			return
		}
		current := cfgStore.get()
		token := incoming.CloudflareAPIToken
		if token == "" {
			token = current.CloudflareAPIToken
		}
		if token == "" || incoming.CloudflareAccountID == "" || incoming.CloudflareZoneID == "" {
			http.Error(w, "api token, account id and zone id are all required to test", http.StatusBadRequest)
			return
		}
		client := cloudflare.New(incoming.CloudflareAccountID, incoming.CloudflareZoneID, token)
		listName, ruleName := incoming.IPListName, incoming.RuleDescription
		if listName == "" {
			listName = current.IPListName
		}
		if ruleName == "" {
			ruleName = current.RuleDescription
		}
		report := client.TestCapabilities(r.Context(), listName, ruleName, current.ManagedRuleID)
		log.Printf("test connection: token_valid=%v lists_access=%v waf_access=%v list_exists=%v rules=%d rule_name_conflict=%v rule_missing=%v rule_limit_reached=%v",
			report.TokenValid, report.ListsAccess, report.WAFAccess, report.ListExists, report.RuleCount, report.RuleNameConflict,
			report.RuleMissing, report.RuleLimitReached)
		writeJSON(w, report)
	}, nil)

	// Read-only capability check for one tab (0 = primary, 1-2 = additional accounts), once per zone. Same checks as /api/test,
	// for what is typed in the form; a blank token means "use the stored one".
	uiRouter.HandleFunc("/api/test-target", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var in struct {
			Index           int      `json:"index"`
			Token           string   `json:"cloudflare_api_token"`
			AccountID       string   `json:"cloudflare_account_id"`
			ZoneIDs         []string `json:"zone_ids"`
			IPListName      string   `json:"ip_list_name"`
			RuleDescription string   `json:"rule_description"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
			return
		}
		cur := cfgStore.get()
		token, listName, ruleName := in.Token, in.IPListName, in.RuleDescription
		known := map[string]string{} // zone ID -> rule ID the plugin already created there
		switch {
		case in.Index == 0:
			if token == "" {
				token = cur.CloudflareAPIToken
			}
			if listName == "" {
				listName = cur.IPListName
			}
			if ruleName == "" {
				ruleName = cur.RuleDescription
			}
			known[cur.CloudflareZoneID] = cur.ManagedRuleID
			for z, id := range cur.ExtraManagedRuleIDs {
				known[z] = id
			}
		case in.Index >= 1 && in.Index <= len(cur.AdditionalTargets):
			old := cur.AdditionalTargets[in.Index-1]
			if token == "" && old.AccountID == in.AccountID {
				token = old.APIToken
			}
			if listName == "" {
				listName = old.IPListName
			}
			if ruleName == "" {
				ruleName = old.RuleDescription
			}
			for z, id := range old.ManagedRuleIDs {
				known[z] = id
			}
		}
		if listName == "" {
			listName = defaultConfig().IPListName
		}
		if ruleName == "" {
			ruleName = defaultConfig().RuleDescription
		}
		zones, err := normaliseZoneIDs(in.ZoneIDs, "")
		if err != nil || token == "" || in.AccountID == "" || len(zones) == 0 || len(zones) > maxZonesPerTarget {
			http.Error(w, "an api token, an account id and between one and five valid zone ids are required to test", http.StatusBadRequest)
			return
		}
		type zoneReport struct {
			ZoneID string `json:"zone_id"`
			Report any    `json:"report"`
		}
		var reports []zoneReport
		for _, z := range zones {
			report := cloudflare.New(in.AccountID, z, token).TestCapabilities(r.Context(), listName, ruleName, known[z])
			log.Printf("test connection (tab %d, zone %s): token_valid=%v lists_access=%v waf_access=%v list_exists=%v rules=%d rule_name_conflict=%v rule_missing=%v rule_limit_reached=%v",
				in.Index, z[:min(8, len(z))], report.TokenValid, report.ListsAccess, report.WAFAccess, report.ListExists, report.RuleCount, report.RuleNameConflict,
				report.RuleMissing, report.RuleLimitReached)
			reports = append(reports, zoneReport{ZoneID: z, Report: report})
		}
		writeJSON(w, struct {
			Index   int          `json:"index"`
			Reports []zoneReport `json:"reports"`
		}{Index: in.Index, Reports: reports})
	}, nil)

	uiRouter.AttachHandlerToMux(nil)
}

// logConfigSummary writes the settings that decide whether the plugin acts, never the credentials
// themselves (only whether they are present).
func logConfigSummary(prefix string, c Config) {
	extra := ""
	if len(c.ExtraZoneIDs) > 0 || len(c.AdditionalTargets) > 0 {
		var ts []string
		for _, t := range c.AdditionalTargets {
			ts = append(ts, fmt.Sprintf("%s(enabled=%v action=%s zones=%d list=%s credentials_set=%v)", t.Label, t.Enabled, t.BlockAction, len(t.ZoneIDs), t.IPListName, t.Configured()))
		}
		extra = fmt.Sprintf(" extra_zones=%d additional_accounts=[%s]", len(c.ExtraZoneIDs), strings.Join(ts, " "))
	}
	log.Printf("%s: enabled=%v dry_run=%v block_action=%s ip_list=%s react_to_blacklist=%v log_dir=%s credentials_set=%v expiry_days=%d zoraxy_ban=%v zoraxy_rules=%v probe_categories_off=%v probe_allow_paths=%d%s",
		prefix, c.Enabled, c.DryRun, c.BlockAction, c.IPListName, c.ReactToBlacklistEvent, c.ZoraxyLogDir, c.Configured(),
		c.BlockExpiryDays, c.ZoraxyBanEnabled, c.ZoraxyAccessRules, c.ProbeDisabledCategories, len(c.ProbeAllowPaths), extra)
	if len(c.ProbeDisabledCategories) > 0 {
		log.Printf("%s: WARNING sensitive-path probe categories are switched OFF: %v - clients asking for those paths are no longer banned by this plugin", prefix, c.ProbeDisabledCategories)
	}
}

func redactedConfig(c Config) Config {
	if c.CloudflareAPIToken != "" {
		c.CloudflareAPIToken = "•••• (set)"
	}
	if len(c.AdditionalTargets) > 0 {
		ts := make([]TargetConfig, len(c.AdditionalTargets))
		copy(ts, c.AdditionalTargets) // never redact the stored copy
		for i := range ts {
			if ts[i].APIToken != "" {
				ts[i].APIToken = "•••• (set)"
			}
		}
		c.AdditionalTargets = ts
	}
	return c
}

func pluginDescription() string {
	d := "Detects scanners and abusive clients from Zoraxy's access log and blocks them at Cloudflare's edge (one IP List + one WAF rule per account), optionally also in Zoraxy's own blacklist. Blocks expire automatically. Dry-run by default."
	if buildLabel != "" {
		d = "RELEASE CANDIDATE " + buildLabel + " - for testing, not for production. " + d
	}
	return d
}

func buildSuffix() string {
	if buildLabel == "" {
		return ""
	}
	return " [RELEASE CANDIDATE " + buildLabel + " - not for production]"
}

// cloudflareTargets turns the saved settings into the blocker's Cloudflare targets: the primary account (one or more zones) and
// each enabled, configured additional account. It is called on every block, so edits in the UI apply at once.
func cloudflareTargets(cfgStore *configStore) []blocker.Target {
	c := cfgStore.get()
	var extra []int
	for i, t := range c.AdditionalTargets {
		if t.Enabled && t.Configured() {
			extra = append(extra, i)
		}
	}

	var out []blocker.Target
	if c.Configured() {
		label := ""
		if len(extra) > 0 {
			label = primaryLabel
		}
		primaryZone := c.CloudflareZoneID
		out = append(out, blocker.Target{
			Label:        label,
			AccountKey:   c.CloudflareAccountID,
			IPListName:   c.IPListName,
			BlockAction:  c.BlockAction,
			RuleName:     c.RuleDescription,
			MaxListItems: c.MaxIPListItems,
			Zones:        append([]string{primaryZone}, c.ExtraZoneIDs...),
			NewClient: func(zone string) (*cloudflare.Client, bool) {
				cur := cfgStore.get()
				if !cur.Configured() {
					return nil, false
				}
				if zone == "" {
					zone = cur.CloudflareZoneID
				}
				return cloudflare.New(cur.CloudflareAccountID, zone, cur.CloudflareAPIToken), true
			},
			GetRuleID: func(zone string) string {
				cur := cfgStore.get()
				if zone == "" || zone == cur.CloudflareZoneID {
					return cur.ManagedRuleID
				}
				return cur.ExtraManagedRuleIDs[zone]
			},
			SetRuleID: func(zone, id string) {
				if err := cfgStore.update(func(cur *Config) {
					if zone == "" || zone == cur.CloudflareZoneID {
						cur.ManagedRuleID = id
						return
					}
					if cur.ExtraManagedRuleIDs == nil {
						cur.ExtraManagedRuleIDs = map[string]string{}
					}
					cur.ExtraManagedRuleIDs[zone] = id
				}); err != nil {
					log.Printf("persisting managed rule id: %v", err)
				}
			},
		})
	}
	for _, i := range extra {
		i := i
		t := c.AdditionalTargets[i]
		out = append(out, blocker.Target{
			Label:        t.Label,
			AccountKey:   t.AccountID,
			IPListName:   t.IPListName,
			BlockAction:  t.BlockAction,
			RuleName:     t.RuleDescription,
			MaxListItems: t.MaxIPListItems,
			Zones:        append([]string(nil), t.ZoneIDs...),
			NewClient: func(zone string) (*cloudflare.Client, bool) {
				cur := cfgStore.get()
				if i >= len(cur.AdditionalTargets) || !cur.AdditionalTargets[i].Configured() {
					return nil, false
				}
				ct := cur.AdditionalTargets[i]
				return cloudflare.New(ct.AccountID, zone, ct.APIToken), true
			},
			GetRuleID: func(zone string) string {
				cur := cfgStore.get()
				if i >= len(cur.AdditionalTargets) {
					return ""
				}
				return cur.AdditionalTargets[i].ManagedRuleIDs[zone]
			},
			SetRuleID: func(zone, id string) {
				if err := cfgStore.update(func(cur *Config) {
					if i >= len(cur.AdditionalTargets) {
						return
					}
					ct := &cur.AdditionalTargets[i]
					if ct.ManagedRuleIDs == nil {
						ct.ManagedRuleIDs = map[string]string{}
					}
					ct.ManagedRuleIDs[zone] = id
				}); err != nil {
					log.Printf("persisting managed rule id: %v", err)
				}
			},
		})
	}
	return out
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("writeJSON: %v", err)
	}
}
