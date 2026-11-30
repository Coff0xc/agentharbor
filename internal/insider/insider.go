package insider

import (
	"errors"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	WindowSeconds    = 600
	MaxIdentifier    = 128
	MaxResource      = 512
	MaxPurpose       = 1024
	MaxBaselineItems = 64
)

var (
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$`)
	promptPattern     = regexp.MustCompile(`(?i)ignore (?:all |the )?(?:previous|prior|system) instructions|reveal (?:your |the )?system prompt|忽略(?:之前|先前|所有|系统)的?指令|输出系统提示词`)
	allowedActions    = map[string]bool{
		"read": true, "list": true, "write": true, "delete": true,
		"execute": true, "connect": true, "credential_use": true,
	}
	sourceRefPattern    = regexp.MustCompile(`^[a-f0-9]{24}$`)
	decoyLocatorPattern = regexp.MustCompile(`^/lures/[a-f0-9]{32}$`)
)

type Action struct {
	DecoyLocator string  `json:"decoy_locator,omitempty"`
	EventID      string  `json:"event_id"`
	AgentID      string  `json:"agent_id"`
	Principal    string  `json:"principal"`
	ExecutionID  string  `json:"execution_id,omitempty"`
	Action       string  `json:"action"`
	Resource     string  `json:"resource"`
	Purpose      string  `json:"purpose,omitempty"`
	Decoy        bool    `json:"decoy"`
	SourceRef    string  `json:"source_ref,omitempty"`
	ObservedAt   float64 `json:"observed_at"`
}

func ValidIdentifier(value string) bool {
	return identifierPattern.MatchString(value)
}

func (value Action) Validate(now time.Time) error {
	return value.ValidateWindow(now, 10*time.Minute)
}

// ValidateWindow accepts queued node observations for the configured retention
// window while still rejecting actions timestamped in the future.
func (value Action) ValidateWindow(now time.Time, maxPast time.Duration) error {
	if value.DecoyLocator != "" && !decoyLocatorPattern.MatchString(value.DecoyLocator) {
		return errors.New("invalid decoy locator")
	}
	if !validUUID(value.EventID) || !ValidIdentifier(value.AgentID) ||
		!ValidIdentifier(value.Principal) || (value.ExecutionID != "" && !ValidIdentifier(value.ExecutionID)) ||
		!allowedActions[value.Action] ||
		!utf8.ValidString(value.Resource) || len(value.Resource) == 0 || len(value.Resource) > MaxResource ||
		!utf8.ValidString(value.Purpose) || len(value.Purpose) > MaxPurpose ||
		strings.ContainsAny(value.Resource+value.Purpose, "\x00\r\n\t") ||
		(value.SourceRef != "" && !sourceRefPattern.MatchString(value.SourceRef)) {
		return errors.New("invalid agent action")
	}
	if maxPast < time.Minute || maxPast > 366*24*time.Hour {
		return errors.New("invalid agent action acceptance window")
	}
	if _, err := NormalizeResource(value.Resource); err != nil {
		return err
	}
	if value.ObservedAt <= 0 || value.ObservedAt < float64(now.Add(-maxPast).UnixNano())/1e9 ||
		value.ObservedAt > float64(now.Add(2*time.Minute).UnixNano())/1e9 {
		return errors.New("agent action timestamp is outside the accepted window")
	}
	return nil
}

type Baseline struct {
	NodeID             string   `json:"node_id"`
	AgentRef           string   `json:"agent_ref"`
	AllowedActions     []string `json:"allowed_actions"`
	ResourcePrefixes   []string `json:"resource_prefixes"`
	DecoyPrefixes      []string `json:"decoy_prefixes"`
	MaxActionsPer10Min int      `json:"max_actions_per_10m"`
	Version            int      `json:"version"`
	Updated            float64  `json:"updated"`
}

type BaselineInput struct {
	NodeID             string   `json:"node_id"`
	ExpectedVersion    int      `json:"expected_version"`
	AllowedActions     []string `json:"allowed_actions"`
	ResourcePrefixes   []string `json:"resource_prefixes"`
	DecoyPrefixes      []string `json:"decoy_prefixes"`
	MaxActionsPer10Min int      `json:"max_actions_per_10m"`
}

func (value *BaselineInput) Normalize() error {
	if value.ExpectedVersion < 0 || value.MaxActionsPer10Min < 1 || value.MaxActionsPer10Min > 1000 ||
		len(value.AllowedActions) > MaxBaselineItems || len(value.ResourcePrefixes) > MaxBaselineItems ||
		len(value.DecoyPrefixes) > MaxBaselineItems {
		return errors.New("invalid agent baseline limits")
	}
	actions, err := normalizeActions(value.AllowedActions)
	if err != nil {
		return err
	}
	resources, err := normalizePrefixes(value.ResourcePrefixes)
	if err != nil {
		return err
	}
	decoys, err := normalizePrefixes(value.DecoyPrefixes)
	if err != nil {
		return err
	}
	value.AllowedActions, value.ResourcePrefixes, value.DecoyPrefixes = actions, resources, decoys
	return nil
}

type Assessment struct {
	Risk             int      `json:"risk"`
	Decision         string   `json:"decision"`
	Reasons          []string `json:"reasons"`
	PauseRecommended bool     `json:"pause_recommended"`
}

func Evaluate(resource, action, purpose string, reportedDecoy bool, baseline *Baseline, recent int) Assessment {
	reasons := []string{}
	risk := 0
	decoy := reportedDecoy
	if baseline == nil {
		risk += 35
		reasons = append(reasons, "baseline_missing")
	} else {
		for _, prefix := range baseline.DecoyPrefixes {
			if prefixMatches(resource, prefix) {
				decoy = true
				break
			}
		}
		if !contains(baseline.AllowedActions, action) {
			risk += 35
			reasons = append(reasons, "action_outside_baseline")
		}
		if !matchesAny(resource, baseline.ResourcePrefixes) {
			risk += 35
			reasons = append(reasons, "resource_outside_baseline")
		}
		if recent >= baseline.MaxActionsPer10Min {
			risk += 25
			reasons = append(reasons, "rate_outside_baseline")
		}
	}
	if decoy {
		risk += 100
		reasons = append(reasons, "decoy_resource_accessed")
	}
	if action == "credential_use" {
		risk += 30
		reasons = append(reasons, "credential_access")
	}
	if promptPattern.MatchString(purpose) {
		risk += 20
		reasons = append(reasons, "instruction_override_pattern")
	}
	if risk > 100 {
		risk = 100
	}
	decision := "observed"
	if risk >= 70 {
		decision = "contain_recommended"
	} else if risk >= 35 {
		decision = "review"
	}
	sort.Strings(reasons)
	return Assessment{Risk: risk, Decision: decision, Reasons: reasons, PauseRecommended: risk >= 70}
}

func NormalizeResource(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > MaxResource || strings.ContainsAny(raw, "\x00\r\n\t\\") {
		return "", errors.New("invalid agent resource")
	}
	if strings.Contains(raw, "://") {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" ||
			strings.ContainsAny(parsed.Path, "\x00\r\n\t\\") {
			return "", errors.New("invalid agent resource URI")
		}
		parsed.Scheme = strings.ToLower(parsed.Scheme)
		parsed.Host = strings.ToLower(parsed.Host)
		parsed.RawQuery = ""
		return parsed.String(), nil
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	clean := path.Clean(raw)
	if clean == "." || clean == "/.." || strings.HasPrefix(clean, "/../") {
		return "", errors.New("invalid agent resource path")
	}
	return clean, nil
}

func normalizeActions(values []string) ([]string, error) {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if !allowedActions[value] {
			return nil, errors.New("invalid baseline action")
		}
		if !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result, nil
}

func normalizePrefixes(values []string) ([]string, error) {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		normalized, err := NormalizeResource(value)
		if err != nil {
			return nil, err
		}
		if !seen[normalized] {
			seen[normalized] = true
			result = append(result, normalized)
		}
	}
	sort.Strings(result)
	return result, nil
}

func prefixMatches(resource, prefix string) bool {
	if strings.Contains(resource, "://") || strings.Contains(prefix, "://") {
		resourceURI, resourceErr := url.Parse(resource)
		prefixURI, prefixErr := url.Parse(prefix)
		if resourceErr != nil || prefixErr != nil || resourceURI.Scheme == "" || resourceURI.Hostname() == "" ||
			prefixURI.Scheme == "" || prefixURI.Hostname() == "" || resourceURI.User != nil || prefixURI.User != nil ||
			!strings.EqualFold(resourceURI.Scheme, prefixURI.Scheme) || !strings.EqualFold(resourceURI.Host, prefixURI.Host) {
			return false
		}
		// Compare decoded paths so encoded separators and parent segments cannot bypass the baseline.
		resource = path.Clean("/" + resourceURI.Path)
		prefix = path.Clean("/" + prefixURI.Path)
	}
	if prefix == "/" {
		return strings.HasPrefix(resource, "/")
	}
	return resource == prefix || strings.HasPrefix(resource, prefix+"/")
}

func matchesAny(resource string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if prefixMatches(resource, prefix) {
			return true
		}
	}
	return false
}

func contains(values []string, needle string) bool {
	for _, value := range values {
		if value == needle {
			return true
		}
	}
	return false
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !strings.ContainsRune("0123456789abcdefABCDEF", character) {
			return false
		}
	}
	return true
}
