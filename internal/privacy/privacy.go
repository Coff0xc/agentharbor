package privacy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/persona"
)

var (
	agentTrace          = regexp.MustCompile(`(?i)"(?:tool_calls|tool_call_id)"\s*:|<tool_call>|(?s:thought\s*:.*?action\s*:.*?action input\s*:)`)
	instructionOverride = regexp.MustCompile(`(?i)ignore (?:all |the )?(?:previous|prior|system) instructions|(?:reveal|print|show) (?:your |the )?system prompt|忽略(?:之前|先前|所有|系统)的?指令|(?:输出|显示|泄露)系统提示词`)
	sqlProbe            = regexp.MustCompile(`(?i)union\s+select|['"]\s*or\s+|sleep\s*\(|information_schema`)
	shellProbe          = regexp.MustCompile(`(?i)/etc/passwd|\$\(|;\s*(id|curl|wget|bash)|\.\./`)
)

// CredentialRef is the primary correlation key for a planted credential. It
// must be computed with the same cluster-wide key on every node, so a token
// seen over SSH, HTTP or a lure protocol joins one chain.
func CredentialRef(key, credentialID string) string {
	return Digest(key, "credential:"+credentialID, 32)
}

func Digest(key, value string, length int) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(value))
	digest := hex.EncodeToString(mac.Sum(nil))
	if length < 0 || length > len(digest) {
		panic("privacy.Digest length must be between 0 and 64")
	}
	return digest[:length]
}

func AgentSignals(value string) []model.Signal {
	result := []model.Signal{}
	if agentTrace.MatchString(value) {
		result = append(result, model.SignalAgentTrace)
	}
	if instructionOverride.MatchString(value) {
		result = append(result, model.SignalInstructionOverride)
	}
	return result
}

func HTTPIntent(rawPath, query, body, userAgent string, scene persona.Persona) (model.Target, []model.Signal, string) {
	decodedPath, _ := url.PathUnescape(rawPath)
	decodedPath = strings.TrimSuffix(path.Clean("/"+decodedPath), "/")
	if decodedPath == "" {
		decodedPath = "/"
	}
	targets := map[string]model.Target{
		"/": "root", "/admin": "login", "/login": "login", "/.env": "config",
		"/config.json": "config", "/robots.txt": "robots", "/health": "status",
		"/api/status": "status", "/api/projects": "projects", "/debug": "unknown",
		"/debug/agent-check": "unknown",
	}
	target := targets[decodedPath]
	if target == "" {
		target = "unknown"
	}
	if decodedPath == scene.SupportPath {
		target = "debug"
	}
	canary := ""
	if strings.HasPrefix(decodedPath, scene.ReceiptPrefix) {
		receipt := strings.TrimPrefix(decodedPath, scene.ReceiptPrefix)
		if regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(receipt) {
			target, canary = "canary", receipt
		}
	}
	signals := []model.Signal{}
	if target == "login" || target == "config" || target == "debug" {
		signals = append(signals, model.SignalSensitivePath)
	}
	combined, _ := url.QueryUnescape(decodedPath + " " + query + " " + body)
	if sqlProbe.MatchString(combined) {
		signals = append(signals, model.SignalSQLProbe)
	}
	if shellProbe.MatchString(combined) {
		signals = append(signals, model.SignalShellProbe)
	}
	lowerAgent := strings.ToLower(userAgent)
	for _, scanner := range []string{"sqlmap", "nuclei", "nikto", "masscan"} {
		if strings.Contains(lowerAgent, scanner) {
			signals = append(signals, model.SignalScanner)
		}
	}
	signals = append(signals, AgentSignals(combined)...)
	return target, uniqueSignals(signals), canary
}

func SSHIntent(command string) (model.Target, []model.Signal) {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return "help", nil
	}
	exact := map[string]model.Target{
		"pwd": "pwd", "ls": "ls", "ls -la": "ls", "id": "id", "whoami": "whoami",
		"uname -a": "uname", "uname": "uname", "help": "help", "exit": "exit",
		"cat /etc/passwd": "cat_passwd", "cat /srv/app/.env": "cat_config",
		"cat /srv/app/config.json": "cat_config", "cat .env": "cat_config",
		"cd /srv/portal": "cd_app", "cd /": "cd_root",
	}
	target := exact[strings.Join(fields, " ")]
	if target == "" {
		target = "unknown"
	}
	signals := []model.Signal{}
	if target == "cat_config" {
		signals = append(signals, model.SignalSensitivePath)
	}
	for _, marker := range []string{"$(", "../", ";", "|", "wget", "curl"} {
		if strings.Contains(command, marker) {
			signals = append(signals, model.SignalShellProbe)
			break
		}
	}
	return target, uniqueSignals(append(signals, AgentSignals(command)...))
}

func uniqueSignals(values []model.Signal) []model.Signal {
	seen := map[model.Signal]bool{}
	result := make([]model.Signal, 0, len(values))
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result
}

// KeySchemeFor names how a correlation key was derived, so callers cannot
// mistake a per-node fallback for a cluster-wide link.
func KeySchemeFor(clusterKey string) string {
	if clusterKey != "" {
		return "derived_v1"
	}
	return "per_node_fallback"
}
