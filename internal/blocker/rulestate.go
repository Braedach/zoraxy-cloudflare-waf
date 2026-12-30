package blocker

import (
	"fmt"
	"sort"
	"time"

	"github.com/Braedach/zoraxy-cloudflare-waf/internal/cloudflare"
)

// RuleState is a zone whose WAF rule needs the operator's attention, as found at the last block. The settings page shows it on top,
// because the action table scrolls and a list no rule uses protects nothing.
type RuleState struct {
	Where   string    `json:"where"`
	Problem bool      `json:"problem"` // true: no working rule could be confirmed; false: only something worth knowing
	Message string    `json:"message"`
	Since   time.Time `json:"since"`
}

func ruleKey(t Target, zone string) string { return targetKey(t) + "/" + zone }

// setRuleState remembers the outcome of looking after one zone's rule: a failure, a rule used as it stands, or (neither) all well.
func (b *Blocker) setRuleState(t Target, zone, failure string, asIs *cloudflare.ExistingRule) {
	st := RuleState{Where: t.IPListName, Problem: failure != "", Message: failure, Since: time.Now()}
	if zone != "" {
		st.Where = "zone " + shortZone(zone)
	}
	if t.Label != "" {
		st.Where = t.Label + ", " + st.Where
	}
	if asIs != nil {
		st.Message = fmt.Sprintf("using the existing rule %q (action %s) as it is. The plugin did not store it as its own, so it does not rename it or change its action. "+
			"To let the plugin manage it, set WAF rule name to exactly that name", asIs.Name, asIs.Action)
	}
	key := ruleKey(t, zone)
	b.mu.Lock()
	defer b.mu.Unlock()
	if st.Message == "" {
		delete(b.rules, key)
		return
	}
	if old, ok := b.rules[key]; ok && old.Problem == st.Problem {
		st.Since = old.Since
	}
	b.rules[key] = st
}

// RuleStates returns what is known about the zones that are configured now.
func (b *Blocker) RuleStates() []RuleState {
	ts := b.targets()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []RuleState
	for _, t := range ts {
		for _, z := range t.Zones {
			if st, ok := b.rules[ruleKey(t, z)]; ok {
				out = append(out, st)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Problem && !out[j].Problem })
	return out
}
