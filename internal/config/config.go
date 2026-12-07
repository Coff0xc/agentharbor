package config

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/narrative"
)

var (
	sensorPattern = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	nodePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	seedPattern   = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type Config struct {
	StateDir            string
	ApproverToken       string
	WebhookAllowedCIDRs string
	AdminToken          string
	SensorToken         string
	PrivacyKey          string
	// CorrelationKey links one planted credential across nodes and protocols.
	// It must be identical on every node; PrivacyKey is per-node and must not
	// silently stand in for it on multi-node deployments.
	CorrelationKey               string
	AuditKey                     string
	SensorID                     string
	NodeID                       string
	PersonaSeed                  string
	EvidenceKey                  string
	AllowLegacy                  bool
	MaxNodes                     int
	ControlURL                   string
	ControlCA                    string
	ControlAllowHTTP             bool
	ControlTLSCert               string
	ControlTLSKey                string
	RetentionDays                int
	MaxEvents                    int
	SSHLifecycleMaxEvents        int
	SSHLifecycleMaxEventsPerNode int
	SpoolLimit                   int
	RequestsPerMinute            int
	MCPEnabled                   bool
	NarrativeProfile             string
	SSHConnections               int
	SSHIdleSeconds               int
	SSHSessionSeconds            int
	SSHRecording                 bool
	SSHLifecycle                 bool
	SSHPort                      int
	HTTPPort                     int
	AgentPort                    int
	RedisPort                    int
	FTPPort                      int
	MySQLPort                    int
	SMTPPort                     int
	PublicAILatencyMS            int
	AgentEnabled                 bool
	LLMURL                       string
	LLMModel                     string
	LLMKey                       string
	LLMAllowHTTP                 bool
	LLMDailyCalls                int
	LLMSessionCalls              int
	LLMTimeout                   time.Duration
	MinimumDiskMB                int
}

func Defaults() Config {
	return Config{
		StateDir:                     "data",
		SensorID:                     "edge-01",
		AllowLegacy:                  false,
		MaxNodes:                     20,
		ControlURL:                   "http://127.0.0.1:9000",
		RetentionDays:                7,
		MaxEvents:                    100000,
		SSHLifecycleMaxEvents:        100000,
		SSHLifecycleMaxEventsPerNode: 100000,
		SpoolLimit:                   10000,
		RequestsPerMinute:            120,
		SSHConnections:               64,
		SSHIdleSeconds:               300,
		SSHSessionSeconds:            1800,
		SSHRecording:                 true,
		SSHLifecycle:                 true,
		SSHPort:                      2222,
		HTTPPort:                     8080,
		AgentPort:                    9090,
		AgentEnabled:                 true,
		LLMDailyCalls:                200,
		LLMSessionCalls:              3,
		LLMTimeout:                   3 * time.Second,
		MinimumDiskMB:                64,
	}
}

func Load(stateDirOverride string) (Config, error) {
	value := Defaults()
	environment := make(map[string]string)
	for _, entry := range os.Environ() {
		key, raw, found := strings.Cut(entry, "=")
		if runtime.GOOS == "windows" {
			key = strings.ToUpper(key)
		}
		if found && strings.HasPrefix(key, "TRAP_") {
			environment[key] = raw
		}
	}
	if directory, ok := environment["TRAP_STATE_DIR"]; ok {
		value.StateDir = directory
	}
	if stateDirOverride != "" {
		value.StateDir = stateDirOverride
	}
	if err := loadEnvFile(value.StateDir, environment); err != nil {
		return Config{}, err
	}
	if err := loadEnvFile(".", environment); err != nil {
		return Config{}, err
	}
	if err := applyEnvironment(&value, environment); err != nil {
		return Config{}, err
	}
	if stateDirOverride != "" {
		value.StateDir = stateDirOverride
	}
	if err := value.Validate(); err != nil {
		return Config{}, err
	}
	return value, nil
}

func applyEnvironment(value *Config, environment map[string]string) error {
	stringsMap := map[string]*string{
		"TRAP_STATE_DIR": &value.StateDir, "TRAP_ADMIN_TOKEN": &value.AdminToken, "TRAP_APPROVER_TOKEN": &value.ApproverToken, "TRAP_WEBHOOK_ALLOWED_CIDRS": &value.WebhookAllowedCIDRs,
		"TRAP_SENSOR_TOKEN": &value.SensorToken, "TRAP_PRIVACY_KEY": &value.PrivacyKey,
		"TRAP_CORRELATION_KEY": &value.CorrelationKey,
		"TRAP_AUDIT_KEY":       &value.AuditKey, "TRAP_SENSOR_ID": &value.SensorID,
		"TRAP_NODE_ID": &value.NodeID, "TRAP_PERSONA_SEED": &value.PersonaSeed,
		"TRAP_NARRATIVE_PROFILE": &value.NarrativeProfile,
		"TRAP_EVIDENCE_KEY":      &value.EvidenceKey, "TRAP_CONTROL_URL": &value.ControlURL,
		"TRAP_CONTROL_CA": &value.ControlCA, "TRAP_CONTROL_TLS_CERT": &value.ControlTLSCert,
		"TRAP_CONTROL_TLS_KEY": &value.ControlTLSKey, "TRAP_LLM_URL": &value.LLMURL,
		"TRAP_LLM_MODEL": &value.LLMModel, "TRAP_LLM_KEY": &value.LLMKey,
	}
	for name, target := range stringsMap {
		if raw, ok := environment[name]; ok {
			*target = raw
		}
	}
	bools := map[string]*bool{
		"TRAP_ALLOW_LEGACY_SENSORS": &value.AllowLegacy,
		"TRAP_CONTROL_ALLOW_HTTP":   &value.ControlAllowHTTP,
		"TRAP_MCP_ENABLED":          &value.MCPEnabled, "TRAP_SSH_RECORDING": &value.SSHRecording,
		"TRAP_SSH_LIFECYCLE": &value.SSHLifecycle,
		"TRAP_AGENT_ENABLED": &value.AgentEnabled, "TRAP_LLM_ALLOW_HTTP": &value.LLMAllowHTTP,
	}
	for name, target := range bools {
		if raw, ok := environment[name]; ok {
			parsed, err := strconv.ParseBool(raw)
			if err != nil {
				return fmt.Errorf("%s must be a boolean", name)
			}
			*target = parsed
		}
	}
	ints := map[string]*int{
		"TRAP_MAX_NODES": &value.MaxNodes, "TRAP_RETENTION_DAYS": &value.RetentionDays,
		"TRAP_MAX_EVENTS": &value.MaxEvents, "TRAP_SPOOL_LIMIT": &value.SpoolLimit,
		"TRAP_SSH_LIFECYCLE_MAX_EVENTS":          &value.SSHLifecycleMaxEvents,
		"TRAP_SSH_LIFECYCLE_MAX_EVENTS_PER_NODE": &value.SSHLifecycleMaxEventsPerNode,
		"TRAP_REQUESTS_PER_MINUTE":               &value.RequestsPerMinute,
		"TRAP_SSH_CONNECTIONS":                   &value.SSHConnections, "TRAP_SSH_IDLE_SECONDS": &value.SSHIdleSeconds,
		"TRAP_SSH_SESSION_SECONDS": &value.SSHSessionSeconds, "TRAP_SSH_PORT": &value.SSHPort,
		"TRAP_HTTP_PORT": &value.HTTPPort, "TRAP_AGENT_PORT": &value.AgentPort,
		"TRAP_REDIS_PORT": &value.RedisPort, "TRAP_FTP_PORT": &value.FTPPort,
		"TRAP_MYSQL_PORT": &value.MySQLPort, "TRAP_SMTP_PORT": &value.SMTPPort,
		"TRAP_PUBLICAI_LATENCY_MS": &value.PublicAILatencyMS,
		"TRAP_LLM_DAILY_CALLS":     &value.LLMDailyCalls,
		"TRAP_LLM_SESSION_CALLS":   &value.LLMSessionCalls, "TRAP_MINIMUM_DISK_MB": &value.MinimumDiskMB,
	}
	for name, target := range ints {
		if raw, ok := environment[name]; ok {
			parsed, err := strconv.Atoi(raw)
			if err != nil {
				return fmt.Errorf("%s must be an integer", name)
			}
			*target = parsed
		}
	}
	if raw, ok := environment["TRAP_LLM_TIMEOUT"]; ok {
		seconds, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return errors.New("TRAP_LLM_TIMEOUT must be numeric")
		}
		value.LLMTimeout = time.Duration(seconds * float64(time.Second))
	}
	return nil
}

func loadEnvFile(directory string, environment map[string]string) error {
	path := filepath.Join(directory, ".env")
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 1024), 64*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, raw, found := strings.Cut(line, "=")
		if !found || !strings.HasPrefix(key, "TRAP_") {
			continue
		}
		if runtime.GOOS == "windows" {
			key = strings.ToUpper(key)
		}
		if _, exists := environment[key]; exists {
			continue
		}
		raw = strings.Trim(strings.TrimSpace(raw), `"'`)
		environment[key] = raw
	}
	return scanner.Err()
}

func (value Config) Validate() error {
	if value.ApproverToken != "" && (len(value.ApproverToken) < 32 || value.ApproverToken == value.AdminToken || value.ApproverToken == value.SensorToken) {
		return errors.New("approver token must be distinct and at least 32 characters")
	}
	if value.MaxNodes < 1 || value.MaxNodes > 20 {
		return errors.New("TRAP_MAX_NODES must be between 1 and 20")
	}
	if value.SSHLifecycleMaxEvents < 3 || value.SSHLifecycleMaxEvents > 10000000 ||
		value.SSHLifecycleMaxEventsPerNode < 3 || value.SSHLifecycleMaxEventsPerNode > value.SSHLifecycleMaxEvents {
		return errors.New("SSH lifecycle capacities must be between 3 and 10000000; per-node capacity must not exceed global capacity")
	}
	if value.RetentionDays < 1 || value.RetentionDays > 365 ||
		value.MaxEvents < 100 || value.MaxEvents > 10000000 ||
		value.SpoolLimit < 10 || value.SpoolLimit > 100000 ||
		value.RequestsPerMinute < 1 || value.RequestsPerMinute > 10000 {
		return errors.New("configured capacity or rate limit is outside its supported range")
	}
	if value.SSHPort < 1 || value.SSHPort > 65535 || value.HTTPPort < 1 || value.HTTPPort > 65535 ||
		value.AgentPort < 1 || value.AgentPort > 65535 {
		return errors.New("invalid listener port")
	}
	usedPorts := map[int]int{value.HTTPPort: 1, value.SSHPort: 1, value.AgentPort: 1}
	for _, port := range []int{value.RedisPort, value.FTPPort, value.MySQLPort, value.SMTPPort} {
		if port == 0 {
			continue
		}
		if port < 1 || port > 65535 {
			return errors.New("invalid lure listener port")
		}
		if usedPorts[port] > 0 {
			return errors.New("sensor listener ports must be distinct")
		}
		usedPorts[port] = 1
	}
	if len(usedPorts) < 3 || value.HTTPPort == value.SSHPort || value.HTTPPort == value.AgentPort || value.SSHPort == value.AgentPort {
		return errors.New("sensor listener ports must be distinct")
	}
	if value.SSHConnections < 1 || value.SSHConnections > 1024 ||
		value.SSHIdleSeconds < 1 || value.SSHSessionSeconds < 1 {
		return errors.New("invalid SSH resource limit")
	}
	if value.NodeID != "" && !nodePattern.MatchString(value.NodeID) {
		return errors.New("TRAP_NODE_ID is invalid")
	}
	if !sensorPattern.MatchString(value.SensorID) {
		return errors.New("TRAP_SENSOR_ID is invalid")
	}
	if value.CorrelationKey != "" && len(value.CorrelationKey) < 32 {
		return errors.New("TRAP_CORRELATION_KEY must be at least 32 characters")
	}
	if value.PersonaSeed != "" && !seedPattern.MatchString(value.PersonaSeed) {
		return errors.New("TRAP_PERSONA_SEED must be 64 lowercase hexadecimal characters")
	}
	if !narrative.ValidProfile(value.NarrativeProfile) {
		return errors.New("TRAP_NARRATIVE_PROFILE must be empty or ops-portal")
	}
	if value.PublicAILatencyMS < 0 || value.PublicAILatencyMS > 30000 {
		return errors.New("TRAP_PUBLICAI_LATENCY_MS must be between 0 and 30000")
	}
	if value.EvidenceKey != "" {
		if _, err := fernet.ParseKey(value.EvidenceKey); err != nil {
			return fmt.Errorf("TRAP_EVIDENCE_KEY: %w", err)
		}
	}
	for _, endpoint := range []struct{ name, raw string }{{"TRAP_CONTROL_URL", value.ControlURL}, {"TRAP_LLM_URL", value.LLMURL}} {
		if endpoint.raw == "" {
			continue
		}
		parsed, err := url.Parse(endpoint.raw)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
			parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || strings.ContainsAny(endpoint.raw, " \t\r\n") {
			return fmt.Errorf("%s must be an absolute HTTP(S) URL without credentials, query, or fragment", endpoint.name)
		}
	}
	if value.LLMURL != "" {
		parsed, _ := url.Parse(value.LLMURL)
		if value.LLMModel == "" {
			return errors.New("TRAP_LLM_MODEL is required with TRAP_LLM_URL")
		}
		if parsed.Scheme != "https" && !value.LLMAllowHTTP {
			return errors.New("HTTP model endpoints require TRAP_LLM_ALLOW_HTTP=true")
		}
	}
	if (value.ControlTLSCert == "") != (value.ControlTLSKey == "") {
		return errors.New("TRAP_CONTROL_TLS_CERT and TRAP_CONTROL_TLS_KEY must be set together")
	}
	if control, _ := url.Parse(value.ControlURL); control != nil &&
		control.Scheme != "https" && !isLoopbackHost(control.Hostname()) && !value.ControlAllowHTTP {
		return errors.New("remote control connections require HTTPS")
	}
	if value.NodeID != "" {
		if value.PersonaSeed == "" {
			return errors.New("registered nodes require TRAP_PERSONA_SEED")
		}
		if value.SensorID != value.NodeID+"-http" && value.SensorID != value.NodeID+"-ssh" &&
			value.SensorID != value.NodeID+"-agent" {
			return errors.New("sensor identity does not belong to this node")
		}
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (value Config) RequireSecrets(role string) error {
	keys := []string{value.SensorToken, value.PrivacyKey}
	if role == "control" {
		keys = append(keys, value.AdminToken, value.AuditKey)
	}
	if role == "sensor" || role == "terminal" || role == "agent" {
		keys = append(keys, value.EvidenceKey)
	}
	seen := map[string]bool{}
	for _, key := range keys {
		if len(key) < 32 {
			return errors.New("distinct secrets of at least 32 characters required; run init")
		}
		if seen[key] {
			return errors.New("secrets must be distinct")
		}
		seen[key] = true
	}
	if value.AllowLegacy && value.SensorToken == value.AdminToken {
		return errors.New("legacy sensor and administrator tokens must differ")
	}
	return nil
}

func ValidNodeID(value string) bool { return nodePattern.MatchString(value) }
