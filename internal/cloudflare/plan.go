package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// blockingActions are the rule actions that act against a visitor, so a rule on the plugin's list with one of them protects the
// zone. "log" only records, and "skip" lets the visitor through.
var blockingActions = map[string]bool{"block": true, "managed_challenge": true, "js_challenge": true, "challenge": true}

// ExistingRule is a rule that already does the plugin's job but that the plugin cannot prove it created. It is used as it stands:
// never renamed, never given another action.
type ExistingRule struct {
	ID     string `json:"-"`
	Name   string `json:"name"`
	Action string `json:"action"`
}

// ManagedRule is the plugin's own rule as Cloudflare has it now.
type ManagedRule struct {
	Name     string `json:"name"`
	Action   string `json:"action"`
	Enabled  bool   `json:"enabled"`
	Blocks   bool   `json:"blocks"`    // the action acts against the visitor ("log" does not)
	UsesList bool   `json:"uses_list"` // its expression is exactly the plugin's; if not, the next ban puts it right
}

// RuleNotUsableError means the zone has a rule for exactly the plugin's list which the plugin neither uses nor duplicates, because
// what to do with it is the operator's decision.
type RuleNotUsableError struct {
	ListName string
	Reason   string
}

func (e *RuleNotUsableError) Error() string {
	return fmt.Sprintf("this zone already has a rule for exactly the list $%s, but %s - not changing it and not adding another one", e.ListName, e.Reason)
}

// RulePausedError means the plugin's own rule is switched off in Cloudflare. That is the operator's choice and is left alone, but
// nothing is blocked meanwhile. It is the one error EnsureBlockRule returns together with the rule's ID.
type RulePausedError struct{ Description string }

func (e *RulePausedError) Error() string {
	return fmt.Sprintf("the plugin's rule %q is switched off in Cloudflare, so it blocks nothing. The plugin leaves it off: switch it on in Cloudflare", e.Description)
}

// RuleQuotaError means Cloudflare refused the plugin's rule because the zone is at its maximum number of custom rules.
type RuleQuotaError struct {
	Description string
	Existing    int
	Err         error // Cloudflare's answer
}

func (e *RuleQuotaError) Error() string {
	return fmt.Sprintf("cannot add the WAF rule %q: this zone already has %d custom rule(s) and is at its plan's maximum (Cloudflare error %d). "+
		"Free a rule slot, or, if one of those rules is this plugin's under an older name, set WAF rule name to exactly that name",
		e.Description, e.Existing, codeRuleQuota)
}

func (e *RuleQuotaError) Unwrap() error { return e.Err }

// codeRuleQuota is the code Cloudflare gives with "exceeded the maximum number of rules". The message is checked too, because
// nothing documents that the code is used for this alone.
const codeRuleQuota = 50001

func isRuleQuota(err error) bool {
	return hasAPICode(err, codeRuleQuota) && strings.Contains(strings.ToLower(err.Error()), "maximum number of rules")
}

func blockExpression(listName string) string { return fmt.Sprintf("(ip.src in $%s)", listName) }

// rulePlan is what the plugin should do about its rule, given the rules a zone has. Exactly one field is set, or none: then no rule
// does the job and one has to be added.
type rulePlan struct {
	managed *rule // the plugin's own rule: keep it in line with the settings
	asIs    *rule // somebody's rule that does the same: use it, never edit it
	err     error // stop, and tell the operator why
}

func (p rulePlan) missing() bool { return p.managed == nil && p.asIs == nil && p.err == nil }

// planRule decides which rule is the plugin's. EnsureBlockRule acts on the answer and Test Connection reports it, so the two
// cannot disagree. In order: the stored rule ID; the exact WAF rule name, provided the rule uses our list; and last a rule whose
// whole expression is exactly ours, which is how a rule is found again after the settings were reset.
func planRule(rules []rule, listName, description, existingRuleID string) rulePlan {
	if existingRuleID != "" {
		for i := range rules {
			if rules[i].ID == existingRuleID {
				return rulePlan{managed: &rules[i]}
			}
		}
	}
	for i := range rules {
		if rules[i].Description != description {
			continue
		}
		if !referencesList(rules[i].Expression, listName) {
			return rulePlan{err: &RuleConflictError{Description: description, RuleID: rules[i].ID, ListName: listName}}
		}
		return rulePlan{managed: &rules[i]}
	}

	// The comparison is with the whole expression: a rule with any other condition is the operator's own and is never considered.
	// A "skip" rule on our list is an allow rule, the opposite of ours, and is not considered either.
	var same []*rule
	for i := range rules {
		if rules[i].Expression == blockExpression(listName) && (blockingActions[rules[i].Action] || rules[i].Action == "log") {
			same = append(same, &rules[i])
		}
	}
	unusable := func(format string, args ...any) rulePlan {
		return rulePlan{err: &RuleNotUsableError{ListName: listName, Reason: fmt.Sprintf(format, args...)}}
	}
	switch {
	case len(same) == 0:
		return rulePlan{}
	case len(same) > 1:
		var names []string
		for _, r := range same {
			names = append(names, fmt.Sprintf("%q", r.Description))
		}
		return unusable("there are %d of them (%s) and the plugin cannot tell which to use; delete all but one, or set WAF rule name to the name of the right one",
			len(same), strings.Join(names, ", "))
	case same[0].Enabled != nil && !*same[0].Enabled:
		return unusable("it (%q) is switched off, so it blocks nothing; switch it on in Cloudflare or delete it", same[0].Description)
	case !blockingActions[same[0].Action]:
		return unusable("its action (%q, %s) blocks nothing; change its action in Cloudflare, or set WAF rule name to exactly its name so that the plugin manages it",
			same[0].Description, same[0].Action)
	}
	return rulePlan{asIs: same[0]}
}

// minRuleLimit is the smallest number of custom rules any Cloudflare plan allows (Free). Below it a zone cannot be full, so the
// real limit is only asked for from here on.
const minRuleLimit = 5

// entitlementCustomRules is Cloudflare's name for "how many custom rules may this zone have".
const entitlementCustomRules = "rulesets.firewall_custom_max_rules"

// customRuleLimit reads how many custom rules the zone may have. It needs Zone > Zone > Read, which the plugin does not otherwise
// ask for, so an error is normal and means "unknown".
func (c *Client) customRuleLimit(ctx context.Context) (int, error) {
	var ents []struct {
		ID         string `json:"id"`
		Allocation struct {
			Value json.RawMessage `json:"value"` // a number, bool, string, list or object, depending on the entitlement
		} `json:"allocation"`
	}
	if err := c.do(ctx, http.MethodGet, fmt.Sprintf("%s/zones/%s/entitlements", c.base(), c.ZoneID), nil, &ents); err != nil {
		return 0, err
	}
	for _, e := range ents {
		if e.ID != entitlementCustomRules {
			continue
		}
		var n int
		if err := json.Unmarshal(e.Allocation.Value, &n); err != nil || n <= 0 {
			return 0, fmt.Errorf("unexpected value for %s: %s", entitlementCustomRules, e.Allocation.Value)
		}
		return n, nil
	}
	return 0, errors.New("Cloudflare did not report a custom rule limit")
}

// reportRule fills in what the next ban would do about the WAF rule in this zone.
func (c *Client) reportRule(ctx context.Context, report *CapabilityReport, listName string, plan rulePlan) {
	var conflict *RuleConflictError
	switch {
	case plan.managed != nil:
		m := plan.managed
		report.RuleManaged = &ManagedRule{Name: m.Description, Action: m.Action, Enabled: m.Enabled == nil || *m.Enabled,
			Blocks: blockingActions[m.Action], UsesList: m.Expression == blockExpression(listName)}
	case plan.asIs != nil:
		report.RuleAsIs = &ExistingRule{ID: plan.asIs.ID, Name: plan.asIs.Description, Action: plan.asIs.Action}
	case errors.As(plan.err, &conflict): // reported as RuleNameConflict
	case plan.err != nil:
		report.RuleProblem = plan.err.Error()
	case plan.missing():
		report.RuleMissing = true
		if report.RuleCount < minRuleLimit {
			return
		}
		if limit, err := c.customRuleLimit(ctx); err != nil {
			report.RuleLimitUnknown = true
		} else {
			report.RuleLimit = limit
			report.RuleLimitReached = report.RuleCount >= limit
		}
	}
}

// countListUse works out from the zone's own rules which of them use each list. Cloudflare's own count can be 0 for a list that is in
// use, so it can only add to what is seen here (rules in other zones), never take away from it.
func (report *CapabilityReport) countListUse(rules []rule, listName string, plan rulePlan) {
	for i := range report.Lists {
		seen := 0
		for _, r := range rules {
			if referencesList(r.Expression, report.Lists[i].Name) {
				seen++
			}
		}
		report.Lists[i].ReferencedBy = max(report.Lists[i].ReferencedBy, seen)
		if report.Lists[i].Name == listName {
			report.ListReferencedBy = report.Lists[i].ReferencedBy
		}
	}
	if !report.ListExists {
		return
	}
	ours := plan.managed
	if ours == nil {
		ours = plan.asIs
	}
	expected := 0
	for i := range rules {
		if !referencesList(rules[i].Expression, listName) {
			continue
		}
		if ours != nil && rules[i].ID == ours.ID {
			expected = 1
			continue
		}
		report.ListOtherRules = append(report.ListOtherRules, rules[i].Description)
	}
	report.ListUsedByOtherRules = len(report.ListOtherRules) > 0 || report.ListReferencedBy > expected
}
