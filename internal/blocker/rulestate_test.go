package blocker

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

const rulesPost = "/zones/z1/rulesets/RS-z1/rules"

func ruleLimit(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(400)
	_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":50001,"message":"exceeded the maximum number of rules"}],"result":null}`))
}

// noRule makes a zone's ruleset hold no rule of ours and Cloudflare refuse a new one.
func noRule(r map[string]http.HandlerFunc, zone string) {
	r["GET "+entry(zone)] = cfOK(`{"id":"RS-` + zone + `","phase":"http_request_firewall_custom","rules":[{"id":"T","description":"Theirs","expression":"(x)","action":"block"}]}`)
	r["POST /zones/"+zone+"/rulesets/RS-"+zone+"/rules"] = ruleLimit
}

func TestRuleFailure_IsNotReportedAsBlocked_AndIsRetriedUntilTheRuleExists(t *testing.T) {
	r := acctRoutes("a", "z1")
	healthy := r["GET "+entry("z1")]
	noRule(r, "z1")
	m := buildMulti(t, live(), tspec{account: "a", zones: []string{"z1"}, routes: r})
	a := m.submit("203.0.113.9")
	if a.Result != "error" || !strings.Contains(a.Detail, "50001") || !strings.Contains(a.Detail, "added to the list mylist") {
		t.Fatalf("a list no rule uses blocks nothing, so this is not a block: %+v", a)
	}
	f := m.fakes["a"]
	if n := f.count("POST", "/accounts/a/rules/lists/L1/items"); n != 1 {
		t.Errorf("the address must still go on the list, got %d adds", n)
	}
	st := m.b.RuleStates()
	if len(st) != 1 || !st[0].Problem || st[0].Where != "zone z1" || !strings.Contains(st[0].Message, "50001") {
		t.Fatalf("the settings page must be told: %+v", st)
	}

	// The operator puts the rule right: the waiting address completes by itself and the notice goes away.
	f.mu.Lock()
	f.routes["GET "+entry("z1")] = healthy
	f.mu.Unlock()
	drainAt(m.b, time.Now().Add(2*time.Minute))
	h := m.b.History()
	if len(h) != 2 || h[1].Result != "blocked" || h[1].IP != "203.0.113.9" {
		t.Fatalf("got %+v", h)
	}
	if st := m.b.RuleStates(); len(st) != 0 {
		t.Errorf("got %+v", st)
	}
}

func TestRuleFailure_AFailedReadOfTheRulesIsNotABlockEither(t *testing.T) {
	r := acctRoutes("a", "z1")
	r["GET "+entry("z1")] = cfFail(500, 1)
	m := buildMulti(t, live(), tspec{account: "a", zones: []string{"z1"}, routes: r})
	if a := m.submit("203.0.113.9"); a.Result != "error" || !strings.Contains(a.Detail, "not writing anything") {
		t.Fatalf("got %+v", a)
	}
}

func TestRuleFailure_InOneZone_IsPartialAndRetried(t *testing.T) {
	r := acctRoutes("a", "z1", "z2")
	noRule(r, "z1")
	m := buildMulti(t, live(), tspec{account: "a", zones: []string{"z1", "z2"}, routes: r})
	a := m.submit("203.0.113.9")
	if a.Result != "partial" || !strings.Contains(a.Detail, "zone z1: ") || strings.Contains(a.Detail, "zone z2") || !strings.Contains(a.Detail, "will be retried") {
		t.Fatalf("got %+v", a)
	}
	if n := m.b.queue.len(); n != 1 {
		t.Errorf("the block must stay queued, got %d", n)
	}
}

func TestRuleFailure_WithZoraxyBanning_IsPartial(t *testing.T) {
	s := live()
	s.zoraxyOn = true
	cf := happyCF()
	cf["GET "+entrypoint] = cfOK(`{"id":"RS1","rules":[]}`)
	cf["POST /zones/z/rulesets/RS1/rules"] = ruleLimit
	h := build(t, cf, zxRoutes(defaultRule, `"OK"`), s)
	a := h.submit("203.0.113.9")
	if a.Result != "partial" || !strings.Contains(a.Detail, "50001") || !strings.Contains(a.Detail, "zoraxy: banned in 1") {
		t.Fatalf("got %+v", a)
	}
}

func TestRuleAsIs_IsABlock_StoresNoRuleID_AndIsShown(t *testing.T) {
	r := acctRoutes("a", "z1")
	r["GET "+entry("z1")] = cfOK(`{"id":"RS-z1","rules":[{"id":"OLD","description":"Old name","expression":"(ip.src in $mylist)","action":"managed_challenge","enabled":true}]}`)
	m := buildMulti(t, live(), tspec{account: "a", zones: []string{"z1"}, routes: r})
	m.rules["/z1"] = ""
	for _, ip := range []string{"203.0.113.9", "203.0.113.10"} { // the second ban must not edit the rule either
		if a := m.submit(ip); a.Result != "blocked" {
			t.Fatalf("got %+v", a)
		}
	}
	if id := m.rules["/z1"]; id != "" {
		t.Errorf("rule ID %q was stored; the next ban would then edit a rule we cannot prove is ours", id)
	}
	if st := m.b.RuleStates(); len(st) != 1 || st[0].Problem || !strings.Contains(st[0].Message, `"Old name" (action managed_challenge)`) {
		t.Errorf("got %+v", st)
	}
}

func TestRulePaused_IsNotReportedAsBlocked_IsLeftOff_AndCompletesWhenSwitchedOn(t *testing.T) {
	r := acctRoutes("a", "z1")
	on := r["GET "+entry("z1")]
	r["GET "+entry("z1")] = cfOK(`{"id":"RS-z1","rules":[` + strings.Replace(ourRule, `"enabled":true`, `"enabled":false`, 1) + `]}`)
	m := buildMulti(t, live(), tspec{account: "a", zones: []string{"z1"}, routes: r})
	m.rules["/z1"] = "" // found by name: its ID must be remembered although it is off
	if a := m.submit("203.0.113.9"); a.Result != "error" || !strings.Contains(a.Detail, "switched off in Cloudflare") {
		t.Fatalf("got %+v", a)
	}
	if id := m.rules["/z1"]; id != "OURS" {
		t.Errorf("stored rule ID %q, want OURS", id)
	}
	if st := m.b.RuleStates(); len(st) != 1 || !st[0].Problem {
		t.Errorf("the settings page must be told: %+v", st)
	}
	f := m.fakes["a"]
	if n := f.count("POST", "/accounts/a/rules/lists/L1/items"); n != 1 {
		t.Errorf("the address must still go on the list, got %d adds", n)
	}
	for _, rq := range f.reqs {
		if strings.HasPrefix(rq.Path, "/zones/") && rq.Method != "GET" {
			t.Errorf("a rule the operator switched off must not be touched: %s %s", rq.Method, rq.Path)
		}
	}
	f.mu.Lock()
	f.routes["GET "+entry("z1")] = on
	f.mu.Unlock()
	drainAt(m.b, time.Now().Add(2*time.Minute))
	if h := m.b.History(); h[len(h)-1].Result != "blocked" || len(m.b.RuleStates()) != 0 {
		t.Fatalf("got %+v, notices %+v", h[len(h)-1], m.b.RuleStates())
	}
}
