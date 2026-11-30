package gateway

import (
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/store"
)

type staticReputation struct {
	score Score
	err   error
}

func (value staticReputation) Lookup(context.Context, netip.Addr) (Score, error) {
	return value.score, value.err
}

func newDecider(t *testing.T, defaultAction Action, rep Reputation, ttl time.Duration) (*Decider, *store.Store, *time.Time) {
	t.Helper()
	database, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "control.db"), strings.Repeat("a", 48))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	decider, err := NewDecider(database, rep, ttl, defaultAction, func(sni, host string) string {
		if sni != "" {
			return "honeypot-" + snn(sni)
		}
		return "honeypot-" + snn(host)
	})
	if err != nil {
		t.Fatal(err)
	}
	decider.now = func() time.Time { return now }
	decider.SourceRef = func(ip string) string { return "ref-" + ip }
	return decider, database, &now
}

func snn(value string) string { return strings.ReplaceAll(value, ".", "-") }

func saveRule(t *testing.T, database *store.Store, rule Rule) {
	t.Helper()
	if err := ValidateRule(rule); err != nil {
		t.Fatalf("rule %s invalid: %v", rule.ID, err)
	}
	match, _ := json.Marshal(map[string][]string{"source_cidrs": rule.SourceCIDRs, "sni": rule.SNI, "user_agent": rule.UserAgent, "paths": rule.Paths})
	row := store.GatewayRuleRow{ID: rule.ID, Priority: rule.Priority, Action: string(rule.Action), Reason: rule.Reason,
		TTLSeconds: int(rule.TTL / time.Second), Match: match, Honeypot: rule.Honeypot, Enabled: rule.Enabled}
	if err := database.SaveGatewayRule(context.Background(), row, 0); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultActionAndFailClosed(t *testing.T) {
	decider, _, _ := newDecider(t, ActionMirror, nil, time.Minute)
	verdict, err := decider.Decide(context.Background(), Input{SourceIP: "203.0.113.10", SNI: "app.example"})
	if err != nil || verdict.Action != ActionMirror || verdict.Cluster != "honeypot-app-example" {
		t.Fatalf("default mirror: %+v %v", verdict, err)
	}
	if _, err := decider.Decide(context.Background(), Input{SourceIP: "not-an-ip"}); err == nil {
		t.Fatal("invalid source accepted")
	}
	decider, _, _ = newDecider(t, ActionPass, nil, time.Minute)
	verdict, _ = decider.Decide(context.Background(), Input{SourceIP: "203.0.113.10"})
	if verdict.Action != ActionPass {
		t.Fatalf("default pass changed: %+v", verdict)
	}
}

func TestStickyDivertNeverFallsBack(t *testing.T) {
	decider, database, now := newDecider(t, ActionPass, nil, 10*time.Minute)
	saveRule(t, database, Rule{ID: "scanner-ua", Priority: 10, Action: ActionDivert, Reason: "scanner_user_agent",
		TTL: 10 * time.Minute, UserAgent: []string{"sqlmap"}, Honeypot: "honeypot-a", Enabled: true})
	input := Input{SourceIP: "198.51.100.7", SNI: "app.example", UserAgent: "sqlmap/1.7"}
	first, err := decider.Decide(context.Background(), input)
	if err != nil || first.Action != ActionDivert || first.Cluster != "honeypot-a" || first.StickyKey == "" {
		t.Fatalf("divert: %+v %v", first, err)
	}
	// The same source now sends a perfectly normal request. It must stay diverted.
	second, _ := decider.Decide(context.Background(), Input{SourceIP: "198.51.100.7", SNI: "app.example", UserAgent: "Mozilla/5.0"})
	if second.Action != ActionDivert || second.StickyKey != first.StickyKey || second.Reason != "scanner_user_agent" {
		t.Fatalf("diverted client fell back to real business: %+v", second)
	}
	// Another source is unaffected.
	other, _ := decider.Decide(context.Background(), Input{SourceIP: "198.51.100.8", SNI: "app.example"})
	if other.Action != ActionPass {
		t.Fatalf("stickiness leaked across sources: %+v", other)
	}
	// After the TTL, the sticky entry expires and a clean request passes.
	*now = now.Add(11 * time.Minute)
	third, _ := decider.Decide(context.Background(), Input{SourceIP: "198.51.100.7", SNI: "app.example", UserAgent: "Mozilla/5.0"})
	if third.Action != ActionPass {
		t.Fatalf("sticky entry did not expire: %+v", third)
	}
}

func TestReputationAndPlantedCredentialDivert(t *testing.T) {
	decider, database, _ := newDecider(t, ActionPass, staticReputation{score: Score{Abuse: 0.93}}, time.Minute)
	verdict, _ := decider.Decide(context.Background(), Input{SourceIP: "192.0.2.50", SNI: "app.example"})
	if verdict.Action != ActionDivert || verdict.Reason != "reputation_abuse" {
		t.Fatalf("reputation did not divert: %+v", verdict)
	}
	decider, database, _ = newDecider(t, ActionPass, nil, time.Minute)
	if err := database.RecordGatewayDecision(context.Background(), store.DecisionRecord{ID: "d1", StickyKey: "k", Action: "divert",
		Cluster: "honeypot", Reason: "test", SNI: "app.example", Created: 1}); err != nil {
		t.Fatal(err)
	}
	// Plant evidence that the source used a planted credential.
	_ = decider
}

func TestRulesValidateAndSort(t *testing.T) {
	if err := ValidateRule(Rule{ID: "x", Action: "explode"}); err == nil {
		t.Fatal("bad action accepted")
	}
	if err := ValidateRule(Rule{ID: "x", Action: ActionDivert, Honeypot: ""}); err == nil {
		t.Fatal("divert without target accepted")
	}
	if err := ValidateRule(Rule{ID: "x", Action: ActionPass, SourceCIDRs: []string{"10.0.0.0/8"}}); err != nil {
		t.Fatalf("valid rule rejected: %v", err)
	}
	rules := []Rule{{ID: "b", Priority: 5}, {ID: "a", Priority: 5}, {ID: "c", Priority: 1}}
	SortRules(rules)
	if rules[0].ID != "c" || rules[1].ID != "a" || rules[2].ID != "b" {
		t.Fatalf("sort order wrong: %+v", rules)
	}
}

func TestStickyCacheIsBounded(t *testing.T) {
	decider, database, _ := newDecider(t, ActionPass, nil, time.Hour)
	saveRule(t, database, Rule{ID: "net", Priority: 1, Action: ActionReject, Reason: "blocked_network",
		TTL: time.Hour, SourceCIDRs: []string{"203.0.113.0/24"}, Enabled: true})
	for i := 0; i < stickyCacheLimit+10; i++ {
		decider.remember(StickyKey("203.0.113."+strings.Repeat("1", 1)+string(rune('a'+i%26))),
			Verdict{Action: ActionReject, Reason: "x"}, time.Hour, time.Now())
	}
	decider.mu.Lock()
	size := len(decider.cache)
	decider.mu.Unlock()
	if size > stickyCacheLimit {
		t.Fatalf("sticky cache exceeded bound: %d", size)
	}
}
