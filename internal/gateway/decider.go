// Package gateway implements the traffic-forwarding control plane that sits in
// front of a real business. Envoy performs the proxying; this package decides,
// per downstream connection or request, whether traffic reaches the real
// upstream, is mirrored for observation, or is diverted into a honeypot.
//
// Core guarantees:
//   - Diversion is sticky per source for a bounded window; a diverted client
//     never silently falls back to the real business.
//   - Every decision is recorded with its reason and can be replayed.
//   - The data plane fails closed: if the decision service is unreachable,
//     Envoy uses the configured default action (never "route to real").
//   - No decision depends on packet contents that could carry attacker
//     instructions; only metadata, reputation and observed behaviour.
package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/agentharbor/internal/store"

	"github.com/google/uuid"
)

type Action string

const (
	// ActionPass forwards to the real upstream.
	ActionPass Action = "pass"
	// ActionMirror forwards to the real upstream and copies to a honeypot.
	ActionMirror Action = "mirror"
	// ActionDivert sends the client to a honeypot and hides the real upstream.
	ActionDivert Action = "divert"
	// ActionReject terminates the connection without any upstream.
	ActionReject Action = "reject"
)

func ValidAction(value Action) bool {
	switch value {
	case ActionPass, ActionMirror, ActionDivert, ActionReject:
		return true
	default:
		return false
	}
}

// Verdict is the decision returned to the data plane for one connection or
// request. It carries the action, the honeypot endpoint if any, and the reason
// code that produced it.
type Verdict struct {
	Action     Action    `json:"action"`
	Cluster    string    `json:"cluster"`
	Reason     string    `json:"reason"`
	StickyKey  string    `json:"sticky_key,omitempty"`
	ExpiresAt  float64   `json:"expires_at,omitempty"`
	Confidence float64   `json:"confidence"`
	Rules      []string  `json:"rules"`
	DecidedAt  time.Time `json:"-"`
}

// Rule is one named decision input. Rules are ordered and evaluated first-match.
type Rule struct {
	ID          string        `json:"id"`
	Priority    int           `json:"priority"`
	Action      Action        `json:"action"`
	Reason      string        `json:"reason"`
	TTL         time.Duration `json:"ttl"`
	SourceCIDRs []string      `json:"source_cidrs,omitempty"`
	Paths       []string      `json:"paths,omitempty"`
	SNI         []string      `json:"sni,omitempty"`
	UserAgent   []string      `json:"user_agent,omitempty"`
	Honeypot    string        `json:"honeypot,omitempty"`
	Enabled     bool          `json:"enabled"`
}

// Reputation is an external signal; it is consulted, never trusted blindly.
type Reputation interface {
	Lookup(ctx context.Context, ip netip.Addr) (Score, error)
}

type Score struct {
	Abuse float64  `json:"abuse"`
	Tags  []string `json:"tags"`
}

// Decider evaluates rules, sticky state and reputation into a Verdict.
type Decider struct {
	store       *store.Store
	reputation  Reputation
	now         func() time.Time
	stickyTTL   time.Duration
	defaultAct  Action
	honeypotFor func(sni, host string) string
	// SourceRef derives the ingestion source reference for an address.
	SourceRef func(sourceIP string) string

	mu    sync.Mutex
	cache map[string]sticky
}

type sticky struct {
	verdict  Verdict
	lastSeen time.Time
}

var (
	ErrNoStore       = errors.New("gateway decider requires a store")
	ErrInvalidRule   = errors.New("invalid gateway rule")
	ErrUnknownAction = errors.New("unknown gateway action")
)

const stickyCacheLimit = 65536

func NewDecider(database *store.Store, reputation Reputation, stickyTTL time.Duration, defaultAction Action, honeypotFor func(sni, host string) string) (*Decider, error) {
	if database == nil {
		return nil, ErrNoStore
	}
	if !ValidAction(defaultAction) {
		return nil, ErrUnknownAction
	}
	if stickyTTL <= 0 {
		stickyTTL = 30 * time.Minute
	}
	if honeypotFor == nil {
		honeypotFor = func(_, _ string) string { return "honeypot" }
	}
	return &Decider{store: database, reputation: reputation, now: time.Now, stickyTTL: stickyTTL,
		defaultAct: defaultAction, honeypotFor: honeypotFor, cache: map[string]sticky{}}, nil
}

// Input is the metadata the data plane reports. It deliberately excludes
// request bodies: decisions never depend on content an attacker can author.
type Input struct {
	SourceIP  string `json:"source_ip"`
	SNI       string `json:"sni"`
	Host      string `json:"host"`
	Method    string `json:"method"`
	Path      string `json:"path"`
	UserAgent string `json:"user_agent"`
	Port      int    `json:"port"`
}

func (value Input) validate() error {
	if net.ParseIP(value.SourceIP) == nil {
		return errors.New("invalid source ip")
	}
	if len(value.SNI) > 253 || len(value.Host) > 253 || len(value.Path) > 2048 || len(value.UserAgent) > 512 {
		return errors.New("oversized decision input")
	}
	return nil
}

// StickyKey derives the per-source key used for stickiness. It is a digest so
// the decision log never stores a raw address.
func StickyKey(sourceIP string) string {
	sum := sha256.Sum256([]byte("gateway-sticky-v1:" + sourceIP))
	return hex.EncodeToString(sum[:])[:32]
}

// Decide returns the verdict for one connection or request.
func (value *Decider) Decide(ctx context.Context, input Input) (Verdict, error) {
	if err := input.validate(); err != nil {
		return Verdict{Action: ActionReject, Reason: "invalid_input", Confidence: 1}, err
	}
	key := StickyKey(input.SourceIP)
	now := value.Now()

	// 1. Sticky: a client already diverted stays diverted until expiry.
	if verdict, ok := value.stickyVerdict(key, now); ok {
		return verdict, nil
	}

	// 2. Rules, first match by priority then id.
	rules, err := value.rules(ctx)
	if err != nil {
		return value.failClosed(input, key, "rules_unavailable"), err
	}
	for _, rule := range rules {
		if !rule.Enabled || !rule.matches(input) {
			continue
		}
		verdict := Verdict{Action: rule.Action, Reason: rule.Reason, Rules: []string{rule.ID}, Confidence: 0.9, DecidedAt: now}
		if verdict.Action == ActionDivert || verdict.Action == ActionMirror {
			verdict.Cluster = rule.Honeypot
			if verdict.Cluster == "" {
				verdict.Cluster = value.honeypotFor(input.SNI, input.Host)
			}
		}
		value.remember(key, verdict, rule.TTL, now)
		verdict.StickyKey = key
		return verdict, nil
	}

	// 3. Reputation (external, advisory). High abuse score diverts.
	if value.reputation != nil {
		if addr, err := netip.ParseAddr(input.SourceIP); err == nil {
			if score, err := value.reputation.Lookup(ctx, addr); err == nil && score.Abuse >= 0.8 {
				verdict := Verdict{Action: ActionDivert, Cluster: value.honeypotFor(input.SNI, input.Host),
					Reason: "reputation_abuse", Confidence: score.Abuse, Rules: []string{"reputation"}, DecidedAt: now}
				value.remember(key, verdict, value.stickyTTL, now)
				verdict.StickyKey = key
				return verdict, nil
			}
		}
	}

	// 4. Behavioural evidence from the honeypot itself: a source that already
	//    used a planted credential is never allowed back to the real business.
	if used, err := value.store.SourceUsedPlantedCredential(ctx, value.sourceRef(input.SourceIP)); err == nil && used {
		verdict := Verdict{Action: ActionDivert, Cluster: value.honeypotFor(input.SNI, input.Host),
			Reason: "planted_credential_used", Confidence: 1, Rules: []string{"planted_credential"}, DecidedAt: now}
		value.remember(key, verdict, value.stickyTTL, now)
		verdict.StickyKey = key
		return verdict, nil
	}

	verdict := Verdict{Action: value.defaultAct, Reason: "default", Confidence: 0.5, DecidedAt: now}
	if verdict.Action == ActionDivert || verdict.Action == ActionMirror {
		verdict.Cluster = value.honeypotFor(input.SNI, input.Host)
	}
	return verdict, nil
}

// rules decodes stored rows into executable rules.
func (value *Decider) rules(ctx context.Context) ([]Rule, error) {
	rows, err := value.store.GatewayRules(ctx)
	if err != nil {
		return nil, err
	}
	rules := make([]Rule, 0, len(rows))
	for _, row := range rows {
		var match struct {
			SourceCIDRs []string `json:"source_cidrs"`
			SNI         []string `json:"sni"`
			UserAgent   []string `json:"user_agent"`
			Paths       []string `json:"paths"`
		}
		if len(row.Match) > 0 {
			if err := json.Unmarshal(row.Match, &match); err != nil {
				continue
			}
		}
		rules = append(rules, Rule{ID: row.ID, Priority: row.Priority, Action: Action(row.Action), Reason: row.Reason,
			TTL: time.Duration(row.TTLSeconds) * time.Second, SourceCIDRs: match.SourceCIDRs, SNI: match.SNI,
			UserAgent: match.UserAgent, Paths: match.Paths, Honeypot: row.Honeypot, Enabled: row.Enabled})
	}
	return rules, nil
}

func (value *Decider) failClosed(input Input, key, reason string) Verdict {
	return Verdict{Action: ActionReject, Reason: reason, Confidence: 1, StickyKey: key, DecidedAt: value.Now()}
}

func (value *Decider) stickyVerdict(key string, now time.Time) (Verdict, bool) {
	value.mu.Lock()
	defer value.mu.Unlock()
	entry, ok := value.cache[key]
	if !ok {
		return Verdict{}, false
	}
	ttl := entry.verdict.ExpiresAt - float64(entry.lastSeen.Unix())
	if now.Sub(entry.lastSeen) > time.Duration(ttl*float64(time.Second)) {
		delete(value.cache, key)
		return Verdict{}, false
	}
	entry.lastSeen = now
	value.cache[key] = entry
	verdict := entry.verdict
	verdict.StickyKey = key
	return verdict, true
}

func (value *Decider) remember(key string, verdict Verdict, ttl time.Duration, now time.Time) {
	if verdict.Action != ActionDivert && verdict.Action != ActionMirror && verdict.Action != ActionReject {
		return
	}
	if ttl <= 0 {
		ttl = value.stickyTTL
	}
	verdict.StickyKey = key
	verdict.ExpiresAt = float64(now.Add(ttl).Unix())
	value.mu.Lock()
	defer value.mu.Unlock()
	if len(value.cache) >= stickyCacheLimit {
		oldestKey := ""
		var oldest time.Time
		for k, entry := range value.cache {
			if oldestKey == "" || entry.lastSeen.Before(oldest) {
				oldestKey, oldest = k, entry.lastSeen
			}
		}
		if oldestKey != "" {
			delete(value.cache, oldestKey)
		}
	}
	value.cache[key] = sticky{verdict: verdict, lastSeen: now}
}

// sourceRef maps an address to the centre's HMAC source reference. It must use
// the same privacy key as ingestion, otherwise honeypot evidence never matches.
func (value *Decider) sourceRef(sourceIP string) string {
	if value.SourceRef == nil {
		return ""
	}
	return value.SourceRef(sourceIP)
}

func (value *Decider) Now() time.Time {
	if value.now != nil {
		return value.now()
	}
	return time.Now()
}

func (rule Rule) matches(input Input) bool {
	if len(rule.SourceCIDRs) > 0 && !cidrMatches(rule.SourceCIDRs, input.SourceIP) {
		return false
	}
	if len(rule.SNI) > 0 && !containsFold(rule.SNI, input.SNI) {
		return false
	}
	if len(rule.UserAgent) > 0 && !containsFold(rule.UserAgent, input.UserAgent) {
		return false
	}
	if len(rule.Paths) > 0 && !pathMatches(rule.Paths, input.Path) {
		return false
	}
	return true
}

func cidrMatches(cidrs []string, ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, raw := range cidrs {
		if prefix, err := netip.ParsePrefix(raw); err == nil && prefix.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

func containsFold(values []string, value string) bool {
	if value == "" {
		return false
	}
	for _, item := range values {
		// User-agent and SNI matches are substring matches, case-insensitive,
		// so "sqlmap" matches "sqlmap/1.7".
		if strings.Contains(strings.ToLower(value), strings.ToLower(item)) {
			return true
		}
	}
	return false
}

func pathMatches(prefixes []string, value string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

// ValidateRule rejects a rule that could never match or has no effect.
func ValidateRule(rule Rule) error {
	if !ValidAction(rule.Action) {
		return ErrUnknownAction
	}
	if rule.ID == "" || len(rule.ID) > 64 || strings.ContainsAny(rule.ID, " \t\r\n") {
		return ErrInvalidRule
	}
	for _, raw := range rule.SourceCIDRs {
		if _, err := netip.ParsePrefix(raw); err != nil {
			return ErrInvalidRule
		}
	}
	if (rule.Action == ActionDivert || rule.Action == ActionMirror) && rule.Honeypot == "" && len(rule.SNI) == 0 {
		return errors.New("divert/mirror rule needs a honeypot or an SNI match")
	}
	return nil
}

// SortRules orders rules by priority (lower first) then id, for determinism.
func SortRules(rules []Rule) {
	sort.SliceStable(rules, func(i, j int) bool {
		if rules[i].Priority != rules[j].Priority {
			return rules[i].Priority < rules[j].Priority
		}
		return rules[i].ID < rules[j].ID
	})
}

// Record persists a verdict. Raw source addresses are never written; the
// sticky digest is enough to correlate without exposing the client.
func (value *Decider) Record(ctx context.Context, input Input, verdict Verdict) error {
	return value.store.RecordGatewayDecision(ctx, store.DecisionRecord{
		ID: uuid.NewString(), StickyKey: StickyKey(input.SourceIP), Action: string(verdict.Action), Cluster: verdict.Cluster,
		Reason: verdict.Reason, SNI: input.SNI, Host: input.Host, Path: clip(input.Path, 2048),
		Method: input.Method, Port: input.Port, Created: float64(value.Now().UnixNano()) / 1e9,
	})
}

func clip(value string, limit int) string {
	if len(value) > limit {
		return value[:limit]
	}
	return value
}
