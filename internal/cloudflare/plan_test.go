package cloudflare

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

const oursRenamed = `{"id":"OLD","description":"My old name","expression":"(ip.src in $mylist)","action":"managed_challenge","enabled":true}`

func with(rules ...string) string {
	return rulesetJSON(`[` + strings.Trim(strings.TrimSpace(operatorRules), "[]") + `,` + strings.Join(rules, ",") + `]`)
}

// The incident: the settings were reset, so neither the stored ID nor the name matches, and the zone is full.
func TestEnsureBlockRule_AfterASettingsReset_UsesTheExactRuleAsItIs(t *testing.T) {
	for _, stored := range []string{"", "GONE"} {
		c, f := newFake(t, map[string]http.HandlerFunc{"GET " + entrypoint: ok(with(oursRenamed))})
		id, asIs, err := c.EnsureBlockRule(context.Background(), "mylist", "block", "Zoraxy WAF", stored)
		if err != nil || asIs == nil || asIs.ID != "OLD" || asIs.Name != "My old name" || asIs.Action != "managed_challenge" {
			t.Fatalf("got %+v err=%v", asIs, err)
		}
		// Storing the ID would make the next call edit a rule we cannot prove is ours.
		if id != stored {
			t.Errorf("the stored rule ID must stay %q, got %q", stored, id)
		}
		if w := f.writes(); len(w) != 0 {
			t.Fatalf("nothing may be written, got %+v", w)
		}
	}
}

// Anything but the exact expression with a blocking action is somebody else's rule: ours is added next to it, theirs is not touched.
func TestEnsureBlockRule_NeverUsesARuleWithOtherConditions(t *testing.T) {
	for name, theirs := range map[string]string{
		"extra condition": `{"id":"X","description":"Mine","expression":"(ip.src in $mylist and http.host eq \"a.example\")","action":"block","enabled":true}`,
		"or condition":    `{"id":"X","description":"Mine","expression":"(ip.src in $mylist) or (cf.client.bot)","action":"block","enabled":true}`,
		"negated":         `{"id":"X","description":"Mine","expression":"(not ip.src in $mylist)","action":"block","enabled":true}`,
		"other list":      `{"id":"X","description":"Mine","expression":"(ip.src in $mylist_v2)","action":"block","enabled":true}`,
		"allow rule":      `{"id":"X","description":"Mine","expression":"(ip.src in $mylist)","action":"skip","enabled":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			added := `{"id":"NEW","description":"Zoraxy WAF","expression":"(ip.src in $mylist)","action":"block","enabled":true}`
			c, f := newFake(t, map[string]http.HandlerFunc{
				"GET " + entrypoint: ok(rulesetJSON(`[` + theirs + `]`)),
				"POST " + rulesPath: ok(rulesetJSON(`[` + theirs + `,` + added + `]`)),
			})
			id, asIs, err := c.EnsureBlockRule(context.Background(), "mylist", "block", "Zoraxy WAF", "")
			if err != nil || id != "NEW" || asIs != nil {
				t.Fatalf("id=%q asIs=%+v err=%v", id, asIs, err)
			}
			if w := f.writes(); len(w) != 1 || w[0].Method != http.MethodPost {
				t.Fatalf("only our own rule may be added, got %+v", w)
			}
		})
	}
}

func TestEnsureBlockRule_AnUnclearOrIdleExactRuleIsReportedAndNothingIsWritten(t *testing.T) {
	second := strings.NewReplacer("OLD", "OLD2", "My old name", "Another").Replace(oursRenamed)
	for name, tc := range map[string]struct{ rules, want string }{
		"two of them":  {oursRenamed + "," + second, `"My old name", "Another"`},
		"switched off": {strings.Replace(oursRenamed, `"enabled":true`, `"enabled":false`, 1), "switched off"},
		"only logs":    {strings.Replace(oursRenamed, "managed_challenge", "log", 1), "blocks nothing"},
	} {
		t.Run(name, func(t *testing.T) {
			c, f := newFake(t, map[string]http.HandlerFunc{"GET " + entrypoint: ok(rulesetJSON(`[` + tc.rules + `]`))})
			_, _, err := c.EnsureBlockRule(context.Background(), "mylist", "block", "Zoraxy WAF", "")
			var unusable *RuleNotUsableError
			if !errors.As(err, &unusable) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v", err)
			}
			if w := f.writes(); len(w) != 0 {
				t.Fatalf("nothing may be written, got %+v", w)
			}
		})
	}
}

func TestEnsureBlockRule_RuleLimitIsExplained(t *testing.T) {
	run := func(code int, msg string) error {
		c, _ := newFake(t, map[string]http.HandlerFunc{
			"GET " + entrypoint: ok(rulesetJSON(operatorRules)),
			"POST " + rulesPath: failCode(400, code, msg),
		})
		_, _, err := c.EnsureBlockRule(context.Background(), "mylist", "block", "Zoraxy WAF", "")
		return err
	}
	var quota *RuleQuotaError
	if err := run(50001, "exceeded the maximum number of rules"); !errors.As(err, &quota) || !strings.Contains(err.Error(), "50001") || !strings.Contains(err.Error(), "4 custom rule(s)") {
		t.Errorf("got %v", err)
	}
	if err := run(50001, "something else"); err == nil || errors.As(err, &quota) {
		t.Errorf("another error with the same code is not the rule limit: %v", err)
	}
}

func TestTestCapabilities_SaysWhatTheNextBanWouldDoAboutTheRule(t *testing.T) {
	five := with(`{"id":"A5","description":"Fifth","expression":"(y)","action":"block"}`)
	entitled := func(n string) http.HandlerFunc {
		return ok(`[{"id":"page_rules","allocation":{"type":"bool","value":true}},{"id":"rulesets.firewall_custom_max_rules","allocation":{"type":"max_count","value":` + n + `}}]`)
	}
	run := func(t *testing.T, entry, limits http.HandlerFunc) CapabilityReport {
		routes := map[string]http.HandlerFunc{
			"GET /user/tokens/verify":        ok(`{}`),
			"GET /accounts/acct/rules/lists": ok(`[{"id":"L1","name":"mylist","kind":"ip","num_items":7,"num_referencing_filters":1}]`),
			"GET " + entrypoint:              entry,
		}
		if limits != nil { // without it, asking for the limit fails the test
			routes["GET /zones/zone/entitlements"] = limits
		}
		c, f := newFake(t, routes)
		r := c.TestCapabilities(context.Background(), "mylist", "Zoraxy WAF", "")
		if len(f.writes()) != 0 {
			t.Errorf("Test Connection must not write: %+v", f.writes())
		}
		return r
	}
	t.Run("full zone", func(t *testing.T) {
		if r := run(t, ok(five), entitled("5")); !r.RuleMissing || !r.RuleLimitReached || r.RuleLimit != 5 || r.RuleLimitUnknown {
			t.Errorf("%+v", r)
		}
	})
	t.Run("same count on a larger plan", func(t *testing.T) {
		if r := run(t, ok(five), entitled("20")); !r.RuleMissing || r.RuleLimitReached || r.RuleLimit != 20 {
			t.Errorf("%+v", r)
		}
	})
	for name, h := range map[string]http.HandlerFunc{"not allowed": fail(403), "not listed": ok(`[]`), "odd value": entitled(`{"max":5}`)} {
		t.Run("limit "+name, func(t *testing.T) {
			if r := run(t, ok(five), h); !r.RuleMissing || !r.RuleLimitUnknown || r.RuleLimitReached || !r.WAFAccess {
				t.Errorf("%+v", r)
			}
		})
	}
	t.Run("room left, limit not asked for", func(t *testing.T) {
		if r := run(t, ok(rulesetJSON(operatorRules)), nil); !r.RuleMissing || r.RuleLimitUnknown || r.RuleLimitReached {
			t.Errorf("%+v", r)
		}
	})
	t.Run("fresh zone", func(t *testing.T) {
		if r := run(t, fail(404), nil); !r.RuleMissing {
			t.Errorf("%+v", r)
		}
	})
	t.Run("full zone with the exact rule under another name", func(t *testing.T) {
		r := run(t, ok(with(oursRenamed)), nil)
		if r.RuleMissing || r.RuleAsIs == nil || r.RuleAsIs.Name != "My old name" || r.ListUsedByOtherRules {
			t.Errorf("%+v", r)
		}
	})
	t.Run("exact rule switched off", func(t *testing.T) {
		if r := run(t, ok(with(strings.Replace(oursRenamed, `"enabled":true`, `"enabled":false`, 1))), nil); !strings.Contains(r.RuleProblem, "switched off") || r.RuleMissing {
			t.Errorf("%+v", r)
		}
	})
}

// Cloudflare reported "used by 0 rules" for a list that an active rule used, so its count alone must never decide anything.
func TestTestCapabilities_ReadsTheRulesItself_WhenCloudflareCountsZero(t *testing.T) {
	const own = `{"id":"OURS","description":"Zoraxy WAF","expression":"(ip.src in $mylist)","action":"block","enabled":true}`
	const allow = `{"id":"AL","description":"Let my friends in","expression":"(ip.src in $mylist and http.host eq \"a.example\")","action":"skip","enabled":true}`
	run := func(rules string) CapabilityReport {
		c, _ := newFake(t, map[string]http.HandlerFunc{
			"GET /user/tokens/verify":        ok(`{}`),
			"GET /accounts/acct/rules/lists": ok(`[{"id":"L1","name":"mylist","kind":"ip","num_items":81,"num_referencing_filters":0}]`),
			"GET " + entrypoint:              ok(rulesetJSON(`[` + rules + `]`)),
		})
		return c.TestCapabilities(context.Background(), "mylist", "Zoraxy WAF", "OURS")
	}
	r := run(own)
	if r.RuleManaged == nil || *r.RuleManaged != (ManagedRule{Name: "Zoraxy WAF", Action: "block", Enabled: true, Blocks: true, UsesList: true}) {
		t.Errorf("a working rule must be confirmed: %+v", r.RuleManaged)
	}
	if r.ListReferencedBy != 1 || r.Lists[0].ReferencedBy != 1 || r.ListUsedByOtherRules || r.RuleMissing {
		t.Errorf("our own rule uses the list, and nothing else does: %+v", r)
	}
	if r := run(own + "," + allow); !r.ListUsedByOtherRules || len(r.ListOtherRules) != 1 || r.ListOtherRules[0] != "Let my friends in" || r.ListReferencedBy != 2 {
		t.Errorf("another rule on the list must be named: %+v", r)
	}
	if m := run(strings.Replace(own, `"enabled":true`, `"enabled":false`, 1)).RuleManaged; m == nil || m.Enabled {
		t.Errorf("a switched-off rule must not look fine: %+v", m)
	}
	if m := run(strings.Replace(own, `"block"`, `"log"`, 1)).RuleManaged; m == nil || m.Blocks {
		t.Errorf("a rule that only logs must not look fine: %+v", m)
	}
	if m := run(strings.Replace(own, "$mylist)", "$other)", 1)).RuleManaged; m == nil || m.UsesList {
		t.Errorf("a rule on another list must not look fine: %+v", m)
	}
}
