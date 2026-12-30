// Package blocker is the single funnel every detection source (log tailer, Zoraxy
// blacklist event subscription, future fail2ban integration) feeds into. It owns the
// only logic allowed to decide "does this IP actually get sent to Cloudflare" - so that
// logic exists in exactly one place, not duplicated per detection source.
package blocker

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/Braedach/zoraxy-cloudflare-waf/internal/cloudflare"
	"github.com/Braedach/zoraxy-cloudflare-waf/internal/ipfilter"
	"github.com/Braedach/zoraxy-cloudflare-waf/internal/zoraxy"
)

// Candidate is a proposed block, from whichever detector noticed it.
type Candidate struct {
	IP     string
	Reason string
	Source string // e.g. "logtail", "blacklist-event"
}

// Action is a completed (or deliberately skipped) decision, kept for the UI's
// recent-actions view.
type Action struct {
	Time   time.Time `json:"time"`
	IP     string    `json:"ip"`
	Reason string    `json:"reason"`
	Source string    `json:"source"`
	Result string    `json:"result"` // "blocked" | "partial" | "synced" | "dry-run" | "expired" | "skipped-disabled" | "skipped-duplicate" | "skipped-invalid-ip" | "skipped-list-full" | "error"
	Detail string    `json:"detail,omitempty"`
}

// Deps is read fresh on every candidate so config changes made in the UI take effect
// immediately, without restarting the plugin.
type Deps struct {
	GetEnabled         func() bool
	GetDryRun          func() bool
	GetTTL             func() time.Duration
	GetIPListName      func() string
	GetBlockAction     func() string
	GetRuleDescription func() string
	GetManagedRuleID   func() string
	SetManagedRuleID   func(id string) // persists the rule ID EnsureBlockRule returns, so future syncs match by ID
	GetMaxListItems    func() int
	NewCFClient        func() (*cloudflare.Client, bool) // ok=false if credentials aren't configured yet

	// GetTargets, when set, replaces the single-target dependencies above with several Cloudflare targets (accounts and zones).
	// Unset, the plugin behaves exactly as a single-account install always has.
	GetTargets func() []Target

	// Optional layers (nil = behave as if off): block expiry, and bans in Zoraxy's own blacklist.
	GetExpiryDays       func() int
	GetZoraxyBanEnabled func() bool
	GetZoraxyRules      func() []string
	NewZoraxyClient     func() (*zoraxy.Client, bool) // ok=false if the plugin has no Zoraxy API key
	Bans                *BanStore                     // what the plugin banned in Zoraxy, and when (for expiry)
	History             *HistoryStore                 // optional: persists the action history so it survives a restart
	PendingFile         string                        // where blocks waiting for Cloudflare are kept ("" = memory only)
}

type Blocker struct {
	deps    Deps
	checker *ipfilter.Checker

	mu      sync.Mutex
	seen    map[string]time.Time // ip -> last actioned time, for dedup
	history []Action             // ring buffer, newest last
	skips   map[string]*skipped  // addresses that can never be blocked, seen lately (see skips.go)
	rules   map[string]RuleState // zones whose WAF rule needs the operator's attention (see rulestate.go)

	// cfMu serialises the live Cloudflare section (ensure list -> ensure rule -> add IP) between the queue's worker and expiry;
	// without it two first-ever blocks could both create the WAF rule. zxMu does the same for Zoraxy's blacklist. They are
	// separate on purpose, and nothing may wait for Cloudflare while holding zxMu: that is what keeps a Zoraxy ban fast.
	cfMu sync.Mutex
	zxMu sync.Mutex

	queue *cfQueue // blocks on their way to Cloudflare
}

const historyLimit = 200

func New(deps Deps, checker *ipfilter.Checker) *Blocker {
	b := &Blocker{
		deps:    deps,
		checker: checker,
		seen:    make(map[string]time.Time),
		skips:   make(map[string]*skipped),
		rules:   make(map[string]RuleState),
		queue:   loadCFQueue(deps.PendingFile),
	}
	if deps.History != nil {
		// Restore the recent history from disk. Only the display buffer is restored: dedup state (seen) starts empty, so a
		// restart never suppresses a block.
		b.history = deps.History.Load(historyLimit)
		if n := len(b.history); n > 0 {
			log.Printf("history: restored %d recent action(s) from disk", n)
		}
	}
	return b
}

func (b *Blocker) History() []Action {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Action, len(b.history))
	copy(out, b.history)
	return out
}

func (b *Blocker) record(a Action) {
	b.mu.Lock()
	b.history = append(b.history, a)
	if len(b.history) > historyLimit {
		b.history = b.history[len(b.history)-historyLimit:]
	}
	b.mu.Unlock()

	// Persist to the history file (best effort: a disk problem must never stop a ban). skipped-duplicate is left out for the same
	// reason as the journal below: one hammering scanner would flood the file.
	if b.deps.History != nil && a.Result != "skipped-duplicate" {
		b.deps.History.noteResult(b.deps.History.Append(a))
	}

	// Every outcome goes to the journal too (Zoraxy captures plugin stdout), so `journalctl -u zoraxy`
	// shows what the plugin is doing and it survives a restart.
	// skipped-duplicate is left out: a scanner hammering one IP would flood the journal, and the first
	// hit for that IP already has its line (the UI table still lists every one).
	if a.Result != "skipped-duplicate" {
		detail := ""
		if a.Detail != "" {
			detail = fmt.Sprintf(" detail=%q", a.Detail)
		}
		log.Printf("action: %s ip=%s source=%s reason=%q%s", a.Result, a.IP, a.Source, a.Reason, detail)
	}
}

// layerState is the outcome of one blocking layer (Cloudflare, or Zoraxy's own blacklist).
type layerState int

const (
	layerOff      layerState = iota // not configured / not enabled - the layer is simply absent
	layerOK                         // done
	layerFailed                     // tried and failed
	layerListFull                   // Cloudflare list at the plugin's own cap (Cloudflare layer only)
	layerPartial                    // Cloudflare layer worked for some targets or zones and not for others
)

type layerResult struct {
	state  layerState
	detail string
	retry  bool // Cloudflare layer: try this target again later even though the state alone would not ask for it
}

// dryRunTargets names the list(s) a dry run would have added to.
func (b *Blocker) dryRunTargets() string {
	ts := b.targets()
	names := make([]string, 0, len(ts))
	for _, t := range ts {
		names = append(names, targetName(t))
	}
	return strings.Join(names, ", ")
}

func (b *Blocker) zoraxyEnabled() bool {
	return b.deps.GetZoraxyBanEnabled != nil && b.deps.GetZoraxyBanEnabled()
}

func (b *Blocker) zoraxyRules() []string {
	if b.deps.GetZoraxyRules == nil {
		return nil
	}
	return b.deps.GetZoraxyRules()
}

func (b *Blocker) expiryDays() int {
	if b.deps.GetExpiryDays == nil {
		return 0
	}
	return b.deps.GetExpiryDays()
}

// Submit evaluates one candidate and, if warranted, bans it in Zoraxy at once and queues the Cloudflare block, which
// RunCloudflare makes in the background. The action is recorded when Cloudflare has answered. Safe to call concurrently
// from multiple detectors.
func (b *Blocker) Submit(ctx context.Context, c Candidate) {
	now := time.Now()
	action := Action{Time: now, IP: c.IP, Reason: c.Reason, Source: c.Source}

	ip, ok := b.checker.IsValidBlockCandidate(c.IP)
	if !ok {
		b.skipInvalid(action)
		return
	}
	normalizedIP := ip.String()
	action.IP = normalizedIP

	if !b.deps.GetEnabled() {
		action.Result = "skipped-disabled"
		b.record(action)
		return
	}

	b.mu.Lock()
	if last, dup := b.seen[normalizedIP]; dup && now.Sub(last) < b.deps.GetTTL() {
		b.mu.Unlock()
		action.Result = "skipped-duplicate"
		action.Detail = fmt.Sprintf("already actioned %s ago", now.Sub(last).Round(time.Second))
		b.record(action)
		return
	}
	b.seen[normalizedIP] = now
	b.mu.Unlock()

	if b.deps.GetDryRun() {
		action.Result = "dry-run"
		action.Detail = "would have added to " + b.dryRunTargets()
		if b.zoraxyEnabled() {
			action.Detail += "; would ban in Zoraxy access rule(s): " + strings.Join(b.zoraxyRules(), ", ")
		}
		b.record(action)
		return
	}

	job := &cfJob{IP: normalizedIP, Reason: c.Reason, Source: c.Source, Time: now, ZoraxyState: layerOff}
	if b.zoraxyEnabled() {
		// Not the caller's context: Zoraxy's event call ends as soon as it is answered, and that must not cancel a ban.
		zx, rules := b.banInZoraxy(context.WithoutCancel(ctx), normalizedIP, c, now)
		job.ZoraxyState, job.ZoraxyDetail, job.ZoraxyRules = zx.state, zx.detail, rules
	}
	b.queue.add(job)
}

// combine turns the two layers' outcomes into one action result. With Zoraxy banning off it reproduces the
// Cloudflare-only results exactly (blocked / skipped-list-full / error).
func combine(cf, zx layerResult) (result, detail string) {
	if zx.state == layerOff {
		switch cf.state {
		case layerOK:
			return "blocked", cf.detail
		case layerListFull:
			return "skipped-list-full", cf.detail
		case layerPartial:
			return "partial", cf.detail
		default:
			return "error", cf.detail
		}
	}

	var parts []string
	if cf.state != layerOff {
		parts = append(parts, "cloudflare: "+orOK(cf.detail))
	}
	parts = append(parts, "zoraxy: "+orOK(zx.detail))
	detail = strings.Join(parts, "; ")

	cfGood := cf.state == layerOK
	cfSome := cf.state == layerPartial
	cfAbsent := cf.state == layerOff
	zxGood := zx.state == layerOK
	switch {
	case zxGood && (cfGood || cfAbsent):
		return "blocked", detail
	case zxGood || cfGood || cfSome:
		return "partial", detail
	default:
		return "error", detail
	}
}

func orOK(s string) string {
	if s == "" {
		return "ok"
	}
	return s
}

// banInZoraxy adds the IP to the blacklist of every selected Zoraxy access rule and remembers it for expiry.
// It also returns the rules that now hold the ban.
func (b *Blocker) banInZoraxy(ctx context.Context, ip string, c Candidate, now time.Time) (layerResult, []string) {
	b.zxMu.Lock()
	defer b.zxMu.Unlock()
	if b.deps.NewZoraxyClient == nil {
		return layerResult{state: layerFailed, detail: "Zoraxy API not available"}, nil
	}
	zc, ok := b.deps.NewZoraxyClient()
	if !ok {
		return layerResult{state: layerFailed, detail: "Zoraxy API not available (the plugin has no API key - restart Zoraxy so it issues one after the permissions are granted)"}, nil
	}
	rules := b.zoraxyRules()
	if len(rules) == 0 {
		return layerResult{state: layerFailed, detail: "no Zoraxy access rule selected"}, nil
	}

	comment := "zoraxy-cloudflare-waf: " + c.Reason
	var okRules []string
	errs := map[string]error{}
	for _, id := range rules {
		if err := zc.BanIP(ctx, id, ip, comment); err != nil {
			errs[id] = err
			continue
		}
		okRules = append(okRules, id)
	}
	if len(okRules) > 0 {
		log.Printf("ban: %s banned in %d Zoraxy access rule(s) %d ms after detection", ip, len(okRules), time.Since(now).Milliseconds())
	}

	if len(okRules) > 0 && b.deps.Bans != nil {
		if err := b.deps.Bans.Record(ip, okRules, now); err != nil {
			log.Printf("block %s: could not record the Zoraxy ban for expiry: %v", ip, err)
		}
	}

	// Only now, with the ban in place, look up the rules for their names and for a blacklist that is switched off.
	names := map[string]zoraxy.AccessRule{}
	if all, err := zc.ListAccessRules(ctx); err != nil {
		log.Printf("block %s: could not list Zoraxy access rules: %v", ip, err)
	} else {
		for _, r := range all {
			names[r.ID] = r
		}
	}

	var failures, notes []string
	for _, id := range rules {
		label := id
		r, known := names[id]
		if known && r.Name != "" {
			label = r.Name
		}
		if err := errs[id]; err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", label, err))
		} else if known && !r.BlacklistEnabled {
			notes = append(notes, fmt.Sprintf("rule %q has its blacklist switched OFF - the ban has no effect until you enable it", label))
		}
	}

	var detail []string
	if len(okRules) > 0 {
		detail = append(detail, fmt.Sprintf("banned in %d access rule(s)", len(okRules)))
	}
	detail = append(detail, notes...)
	detail = append(detail, failures...)
	if len(failures) > 0 {
		return layerResult{state: layerFailed, detail: strings.Join(detail, "; ")}, okRules
	}
	return layerResult{state: layerOK, detail: strings.Join(detail, "; ")}, okRules
}

// Pruning removes what this plugin blocked long enough ago. Bounded per run so a surprise (say, a mis-set expiry)
// can never empty a list in one go: the rest follows on later runs.
const (
	maxPrunePerRun = 200
	pruneBatch     = 100
	ownedPrefix    = "zoraxy/" // comment prefix of Cloudflare list items this plugin added
)

// PruneExpired removes blocks older than the configured expiry, in every layer that holds them. It only runs live
// (enabled, not dry-run), only touches entries the plugin created, and does nothing on any read failure.
func (b *Blocker) PruneExpired(ctx context.Context, now time.Time) {
	days := b.expiryDays()
	if days <= 0 || !b.deps.GetEnabled() || b.deps.GetDryRun() {
		return
	}
	cutoff := now.Add(-time.Duration(days) * 24 * time.Hour)

	var removed []string
	b.cfMu.Lock()
	removed = append(removed, b.pruneCloudflare(ctx, cutoff, days)...)
	b.cfMu.Unlock()
	removed = append(removed, b.pruneZoraxy(ctx, cutoff, days)...)
	// An address held in both layers is reported once: the action counts and lists distinct addresses.
	removed = uniqueInOrder(removed)

	if len(removed) > 0 {
		shown := removed
		if len(shown) > 10 {
			shown = append(append([]string(nil), shown[:10]...), fmt.Sprintf("+%d more", len(removed)-10))
		}
		b.record(Action{Time: now, IP: fmt.Sprintf("%d IP(s)", len(removed)), Source: "expiry", Result: "expired",
			Reason: fmt.Sprintf("blocked more than %d days ago", days), Detail: strings.Join(shown, ", ")})
	}
}

// uniqueInOrder drops repeated strings, keeping the first occurrence of each.
func uniqueInOrder(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := in[:0:0]
	for _, s := range in {
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// pruneTarget is the expiry pass for one Cloudflare target's list.
func (b *Blocker) pruneTarget(ctx context.Context, t Target, cutoff time.Time, days int) []string {
	client, ok := t.NewClient(t.Zones[0])
	if !ok {
		return nil
	}
	listID, found, err := client.FindIPList(ctx, t.IPListName)
	if err != nil {
		log.Printf("expiry: cloudflare: %v (nothing removed)", err)
		return nil
	}
	if !found {
		return nil
	}
	items, err := client.ListItems(ctx, listID)
	if err != nil {
		log.Printf("expiry: cloudflare: %v (nothing removed)", err)
		return nil
	}

	type due struct{ id, ip string }
	var dueItems []due
	owned := 0
	for _, it := range items {
		if !strings.HasPrefix(it.Comment, ownedPrefix) {
			continue // not ours - never touch entries an operator added
		}
		owned++
		ts, err := time.Parse(time.RFC3339, firstNonEmpty(it.ModifiedOn, it.CreatedOn))
		if err != nil {
			continue // can't tell how old it is - leave it
		}
		if ts.Before(cutoff) {
			dueItems = append(dueItems, due{id: it.ID, ip: it.IP})
		}
	}
	if len(dueItems) == 0 {
		// Say so: a silent pruner can't be told apart from one that never ran.
		log.Printf("expiry: checked %d Cloudflare list item(s), %d added by this plugin, none older than %d days", len(items), owned, days)
		return nil
	}
	if len(dueItems) > maxPrunePerRun {
		log.Printf("expiry: cloudflare: %d item(s) are due, removing %d now and the rest on later runs", len(dueItems), maxPrunePerRun)
		dueItems = dueItems[:maxPrunePerRun]
	}

	var removed []string
	for start := 0; start < len(dueItems); start += pruneBatch {
		end := start + pruneBatch
		if end > len(dueItems) {
			end = len(dueItems)
		}
		ids := make([]string, 0, end-start)
		for _, d := range dueItems[start:end] {
			ids = append(ids, d.id)
		}
		if err := client.DeleteItems(ctx, listID, ids); err != nil {
			log.Printf("expiry: cloudflare: %v (stopping)", err)
			break
		}
		for _, d := range dueItems[start:end] {
			removed = append(removed, d.ip)
		}
	}
	if len(removed) > 0 {
		log.Printf("expiry: removed %d Cloudflare list item(s) not renewed for %d days from %s", len(removed), days, targetName(t))
	}
	return removed
}

func (b *Blocker) pruneZoraxy(ctx context.Context, cutoff time.Time, days int) []string {
	if b.deps.Bans == nil || b.deps.NewZoraxyClient == nil {
		return nil
	}
	ips, recs := b.deps.Bans.Older(cutoff)
	if len(ips) == 0 {
		if n := b.deps.Bans.Len(); n > 0 {
			log.Printf("expiry: tracking %d Zoraxy ban(s), none older than %d days", n, days)
		}
		return nil
	}
	zc, ok := b.deps.NewZoraxyClient()
	if !ok {
		log.Printf("expiry: zoraxy: %d ban(s) are due for removal but the Zoraxy API is not available (kept)", len(ips))
		return nil
	}
	if len(ips) > maxPrunePerRun {
		ips = ips[:maxPrunePerRun]
	}
	var removed []string
	for _, ip := range ips {
		if b.unbanExpired(ctx, zc, ip, recs[ip], cutoff) {
			removed = append(removed, ip)
		}
	}
	if len(removed) > 0 {
		log.Printf("expiry: removed %d Zoraxy ban(s) older than %d days", len(removed), days)
	}
	return removed
}

// unbanExpired lifts one expired ban and reports whether every rule let go of it. It holds zxMu for this one address only, so a
// new ban never waits for a whole expiry run.
func (b *Blocker) unbanExpired(ctx context.Context, zc *zoraxy.Client, ip string, rec BanRecord, cutoff time.Time) bool {
	b.zxMu.Lock()
	defer b.zxMu.Unlock()
	if !b.deps.Bans.StillOlder(ip, cutoff) {
		return false // banned again since the list of expired bans was made
	}
	var done []string
	for _, rule := range rec.Rules {
		if err := zc.UnbanIP(ctx, rule, ip); err != nil {
			log.Printf("expiry: zoraxy: unban %s in %q: %v (kept, will retry)", ip, rule, err)
			continue
		}
		done = append(done, rule)
	}
	if len(done) > 0 {
		if err := b.deps.Bans.Resolve(ip, done); err != nil {
			log.Printf("expiry: zoraxy: recording removal of %s: %v", ip, err)
		}
	}
	return len(done) == len(rec.Rules)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
