package model

import (
	"errors"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	sensorPattern   = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	sessionPattern  = regexp.MustCompile(`^[a-f0-9]{64}$`)
	peerPattern     = regexp.MustCompile(`^[a-f0-9]{24}$`)
	canaryPattern   = regexp.MustCompile(`^[a-f0-9]*$`)
	evidencePattern = regexp.MustCompile(`^[A-Za-z0-9_=-]*$`)
	hashPattern     = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type Signal string
type Target string
type Method string

const (
	SignalSensitivePath       Signal = "sensitive_path"
	SignalSQLProbe            Signal = "sql_probe"
	SignalShellProbe          Signal = "shell_probe"
	SignalScanner             Signal = "scanner"
	SignalSemanticFollowup    Signal = "semantic_followup"
	SignalAgentTrace          Signal = "agent_trace"
	SignalInstructionOverride Signal = "instruction_override"
	SignalPlantedCredential   Signal = "planted_credential"
	// SignalUnattributedLogin marks a successful login that matched no planted
	// credential. It carries no identity claim; the plaintext password is never
	// recorded.
	SignalUnattributedLogin Signal = "unattributed_login"
	SignalUnknownKey        Signal = "unknown_key"
)

var validSignals = map[Signal]bool{
	SignalSensitivePath: true, SignalSQLProbe: true, SignalShellProbe: true,
	SignalScanner: true, SignalSemanticFollowup: true, SignalAgentTrace: true,
	SignalInstructionOverride: true, SignalPlantedCredential: true, SignalUnattributedLogin: true, SignalUnknownKey: true,
}

var validTargets = map[Target]bool{
	"root": true, "login": true, "config": true, "robots": true, "status": true,
	"managed_decoy": true, "projects": true, "debug": true, "canary": true, "unknown": true,
	"ssh_login": true, "pwd": true, "ls": true, "cat_config": true,
	"cat_passwd": true, "cd_app": true, "cd_root": true, "id": true,
	"uname": true, "whoami": true, "help": true, "exit": true, "ssh_connection": true, "ai_api": true,
}

var validMethods = map[Method]bool{"GET": true, "POST": true, "HEAD": true, "OTHER": true, "SSH": true}

var (
	bindingPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)
	correlationPattern = regexp.MustCompile(`^[a-f0-9]{8,64}$`)
)

func ValidTransport(value string) bool {
	switch value {
	case "http", "ssh", "redis", "ftp", "mysql", "smtp":
		return true
	default:
		return false
	}
}

func ValidProtocol(value string) bool {
	return ValidTransport(value) || value == "agent"
}

func LureTransport(value string) bool {
	switch value {
	case "redis", "ftp", "mysql", "smtp":
		return true
	default:
		return false
	}
}

type Observation struct {
	CommandRef   string        `json:"-"`
	Lifecycle    *SSHLifecycle `json:"lifecycle,omitempty"`
	DecoyLocator string        `json:"decoy_locator,omitempty"`
	EventID      uuid.UUID     `json:"event_id"`
	SensorID     string        `json:"sensor_id"`
	SessionKey   string        `json:"session_key"`
	PeerRef      string        `json:"peer_ref"`
	Transport    string        `json:"transport"`
	Target       Target        `json:"target"`
	Method       Method        `json:"method"`
	Signals      []Signal      `json:"signals"`
	Canary       string        `json:"canary"`
	Respond      bool          `json:"respond"`
	Passive      bool          `json:"passive,omitempty"` // Captured while active HTTP replies were disabled.
	Evidence     string        `json:"evidence"`
	CredentialID string        `json:"credential_id,omitempty"`
	PlacementID  string        `json:"placement_id,omitempty"`
	// CorrelationKey is the primary cross-request link (planted credential or
	// propagated token). PeerRef and time buckets are auxiliary only.
	CorrelationKey string `json:"correlation_key,omitempty"`
	// KeyScheme says how CorrelationKey was derived: derived_v1 (cluster-wide
	// TRAP_CORRELATION_KEY) or per_node_fallback (per-node PrivacyKey, which
	// cannot join chains across nodes).
	KeyScheme string `json:"key_scheme,omitempty"`
}

const (
	KeySchemeDerived  = "derived_v1"
	KeySchemeFallback = "per_node_fallback"
)

type Reply struct {
	Status    int    `json:"status"`
	Body      string `json:"body"`
	MediaType string `json:"media_type"`
	Source    string `json:"source"`
	SessionID string `json:"session_id"`
}

func FallbackReply() Reply {
	return Reply{Status: 503, Body: "Service temporarily unavailable.\n", MediaType: "text/plain", Source: "fallback"}
}

func (value Observation) Validate() error {
	if value.Passive && (value.Transport != "http" || value.Respond) {
		return errors.New("passive observations require HTTP without an active response")
	}
	if value.Lifecycle != nil {
		if err := value.Lifecycle.Validate(); err != nil {
			return err
		}
		if value.Target != "ssh_connection" || value.Transport != "ssh" || value.Method != "SSH" || value.Respond ||
			len(value.Signals) != 0 || value.Canary != "" || value.DecoyLocator != "" {
			return errors.New("invalid SSH lifecycle observation")
		}
	} else if value.Target == "ssh_connection" {
		return errors.New("SSH lifecycle metadata is required")
	}
	if value.DecoyLocator != "" && (!regexp.MustCompile("^/lures/[a-f0-9]{32}$").MatchString(value.DecoyLocator) || value.Target != "managed_decoy") {
		return errors.New("invalid decoy locator")
	}
	if value.EventID == uuid.Nil {
		return errors.New("event_id is required")
	}
	if !sensorPattern.MatchString(value.SensorID) || !sessionPattern.MatchString(value.SessionKey) ||
		!peerPattern.MatchString(value.PeerRef) || !ValidTransport(value.Transport) {
		return errors.New("invalid observation identity")
	}
	if value.CorrelationKey != "" && !correlationPattern.MatchString(value.CorrelationKey) {
		return errors.New("invalid correlation key")
	}
	if (value.CorrelationKey == "") != (value.KeyScheme == "") ||
		(value.KeyScheme != "" && value.KeyScheme != KeySchemeDerived && value.KeyScheme != KeySchemeFallback) {
		return errors.New("invalid correlation key scheme")
	}
	if (value.CredentialID == "") != (value.PlacementID == "") ||
		(value.CredentialID != "" && (!bindingPattern.MatchString(value.CredentialID) || !bindingPattern.MatchString(value.PlacementID))) {
		return errors.New("invalid planted credential binding")
	}
	if LureTransport(value.Transport) && (value.Respond || value.Passive || value.Method != "OTHER" || value.Target != "login") {
		return errors.New("invalid lure observation")
	}
	if !validTargets[value.Target] || !validMethods[value.Method] || len(value.Signals) > 7 ||
		!canaryPattern.MatchString(value.Canary) || len(value.Canary) > 32 ||
		!evidencePattern.MatchString(value.Evidence) || len(value.Evidence) > 14336 {
		return errors.New("invalid observation field")
	}
	for _, signal := range value.Signals {
		if !validSignals[signal] {
			return errors.New("invalid signal")
		}
	}
	return nil
}

func (value Reply) Validate() error {
	if value.Status < 200 || value.Status > 599 || len(value.Body) > 8192 ||
		(value.MediaType != "text/plain" && value.MediaType != "text/html" && value.MediaType != "application/json") ||
		(value.Source != "rules" && value.Source != "llm" && value.Source != "fallback") {
		return errors.New("invalid reply")
	}
	return nil
}

// ValidNarrativeProfile reports whether value is empty (disabled) or a supported
// web narrative profile.
func ValidNarrativeProfile(value string) bool {
	return value == "" || value == "ops-portal"
}

type Policy struct {
	Version          int      `json:"version"`
	Mode             string   `json:"mode"`
	ChallengeEnabled bool     `json:"challenge_enabled"`
	SamplePercent    int      `json:"sample_percent"`
	NarrativeProfile string   `json:"narrative_profile,omitempty"`
	ExpiresAt        *float64 `json:"expires_at"`
}

type PolicyChange struct {
	ExpectedVersion  int    `json:"expected_version"`
	Mode             string `json:"mode"`
	ChallengeEnabled bool   `json:"challenge_enabled"`
	SamplePercent    int    `json:"sample_percent"`
	NarrativeProfile string `json:"narrative_profile,omitempty"`
	TTLSeconds       int    `json:"ttl_seconds"`
}

func (value PolicyChange) Validate() error {
	if value.ExpectedVersion < 1 || value.SamplePercent < 0 || value.SamplePercent > 100 ||
		value.TTLSeconds < 60 || value.TTLSeconds > 86400 ||
		(value.Mode != "observe" && value.Mode != "adaptive" && value.Mode != "paused") ||
		!ValidNarrativeProfile(value.NarrativeProfile) {
		return errors.New("invalid policy change")
	}
	return nil
}

type TerminalCapture struct {
	ChannelID       string `json:"channel_id"`
	OffsetMS        int64  `json:"offset_ms"`
	DurationMS      int64  `json:"duration_ms"`
	CWD             string `json:"cwd"`
	Stdin           string `json:"stdin"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	ExitStatus      int    `json:"exit_status"`
	OutputTruncated bool   `json:"output_truncated"`
	InputRejected   bool   `json:"input_rejected"`
}

type Evidence struct {
	Version     int              `json:"version"`
	EventID     uuid.UUID        `json:"event_id"`
	SensorID    string           `json:"sensor_id"`
	ObservedAt  float64          `json:"observed_at"`
	PeerIP      string           `json:"peer_ip"`
	Protocol    string           `json:"protocol"`
	Summary     string           `json:"summary"`
	InputSHA256 string           `json:"input_sha256"`
	Indicators  []string         `json:"indicators"`
	Terminal    *TerminalCapture `json:"terminal,omitempty"`
}

func (value Evidence) Validate() error {
	if (value.Version != 1 && value.Version != 2) || value.EventID == uuid.Nil ||
		!sensorPattern.MatchString(value.SensorID) || value.ObservedAt <= 0 ||
		!ValidProtocol(value.Protocol) || len(value.Summary) > 2048 ||
		!hashPattern.MatchString(value.InputSHA256) || len(value.Indicators) > 10 ||
		net.ParseIP(value.PeerIP) == nil || (value.Version == 2) != (value.Terminal != nil) {
		return errors.New("invalid evidence")
	}
	if value.Terminal != nil {
		terminal := value.Terminal
		if value.Protocol != "ssh" || (terminal.ChannelID != "" && len(terminal.ChannelID) != 32) ||
			terminal.OffsetMS < 0 || terminal.DurationMS < 0 || len(terminal.CWD) > 256 ||
			len(terminal.Stdin) > 1024 || len(terminal.Stdout) > 2048 || len(terminal.Stderr) > 2048 ||
			terminal.ExitStatus < 0 || terminal.ExitStatus > 255 {
			return errors.New("invalid terminal evidence")
		}
		for _, r := range terminal.ChannelID {
			if !strings.ContainsRune("0123456789abcdef", r) {
				return errors.New("invalid terminal evidence")
			}
		}
	}
	return nil
}

func Epoch(now time.Time) float64 { return float64(now.UnixNano()) / 1e9 }
