// Package publicai is a standalone, synthetic OpenAI-compatible decoy surface.
// It never forwards a request to a real model provider. That is the product
// boundary, not a setting.
package publicai

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/rand"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/agentharbor/internal/api"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/scenario"
	"github.com/Coff0xc/agentharbor/internal/sensor"

	"github.com/google/uuid"
)

const (
	defaultModel     = "northstar-assistant-v1"
	maxBodyDefault   = 512 << 10
	maxMessages      = 256
	maxTokensDefault = 4096
)

// Config is fixed synthetic behaviour. There is deliberately no upstream URL.
type Config struct {
	Model             string
	ServiceName       string
	MaxBodyBytes      int64
	Concurrency       int
	RequestsPerMinute int
	ModelListPerMin   int
	KeyDailyCalls     int
	KeyDailyTokens    int
	IPDailyCalls      int
	IPDailyTokens     int
	// LatencyMedian/LatencySigma/LatencyMax shape a log-normal response delay.
	// Zero median disables the delay. It leaves timing material for future
	// fingerprint research; it does not score anything today.
	LatencyMedian time.Duration
	LatencySigma  float64
	LatencyMax    time.Duration
	Now           func() time.Time
}

func DefaultConfig() Config {
	return Config{
		Model: defaultModel, MaxBodyBytes: maxBodyDefault, Concurrency: 32,
		RequestsPerMinute: 120, ModelListPerMin: 20,
		KeyDailyCalls: 2000, KeyDailyTokens: 2_000_000,
		IPDailyCalls: 5000, IPDailyTokens: 5_000_000, Now: time.Now,
		LatencyMedian: 0, LatencySigma: 0.6, LatencyMax: 30 * time.Second,
	}
}

type counter struct {
	day    string
	calls  int
	tokens int
}

type Server struct {
	Runtime *sensor.Runtime
	Config  Config
	now     func() time.Time

	mu      sync.Mutex
	delayMu sync.Mutex
	rand    *rand.Rand
	budgets map[string]*counter
	alerts  map[string]int
	slots   chan struct{}
	perMin  *rateWindow
	models  *rateWindow
}

func New(runtime *sensor.Runtime, cfg Config) (*Server, error) {
	if runtime == nil {
		return nil, errors.New("public AI adapter requires a sensor runtime")
	}
	if cfg.Model == "" {
		cfg.Model = defaultModel
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = maxBodyDefault
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 32
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Server{
		Runtime: runtime, Config: cfg, now: cfg.Now,
		budgets: map[string]*counter{}, alerts: map[string]int{},
		rand:   rand.New(rand.NewSource(time.Now().UnixNano())),
		slots:  make(chan struct{}, cfg.Concurrency),
		perMin: newRateWindow(cfg.RequestsPerMinute), models: newRateWindow(cfg.ModelListPerMin),
	}, nil
}

func (value *Server) Handler() http.Handler {
	return api.SecureHeaders(http.HandlerFunc(value.serve))
}

func (value *Server) serve(writer http.ResponseWriter, request *http.Request) {
	peer := api.Peer(request)
	path := request.URL.Path
	if path == "/_publicai/healthz" && request.Method == http.MethodGet {
		// Liveness only: no synthetic content and no credential material.
		api.Text(writer, http.StatusOK, "ok"+string(rune(10)))
		return
	}
	if path != "/v1/models" && path != "/v1/chat/completions" && path != "/v1/responses" {
		writeError(writer, http.StatusNotFound, "not_found_error", "Unknown request URL.")
		return
	}
	expected := http.MethodPost
	if path == "/v1/models" {
		expected = http.MethodGet
	}
	if request.Method != expected {
		writeError(writer, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.")
		return
	}
	select {
	case value.slots <- struct{}{}:
		defer func() { <-value.slots }()
	default:
		writeError(writer, http.StatusTooManyRequests, "rate_limit_exceeded", "Concurrency limit reached.")
		return
	}
	authKind, match := value.authenticate(request)
	if value.Runtime.Blocked(peer) {
		writeError(writer, http.StatusForbidden, "permission_error", "Request blocked.")
		return
	}
	if authKind != "planted" {
		// Match a real provider: an unknown key is rejected at the auth point.
		// The attempt is still recorded as unknown_key, but no synthetic content
		// is handed out, so a probing client cannot enumerate or fingerprint us.
		value.record(request.Context(), peer, path, authKind, match, "unknown_key", 0, "")
		writeError(writer, http.StatusUnauthorized, "invalid_api_key", "Invalid API key.")
		return
	}
	if path == "/v1/models" {
		if !value.models.allow(peer) {
			value.record(request.Context(), peer, path, authKind, match, "model_enumeration", 0, "")
			writeError(writer, http.StatusTooManyRequests, "rate_limit_exceeded", "Too many model list requests.")
			return
		}
		value.serveModels(writer, authKind, match, request, peer)
		return
	}
	if !value.perMin.allow(peer) {
		value.record(request.Context(), peer, path, authKind, match, "rate_limited", 0, "")
		writeError(writer, http.StatusTooManyRequests, "rate_limit_exceeded", "Rate limit reached.")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, value.Config.MaxBodyBytes))
	if err != nil {
		value.record(request.Context(), peer, path, authKind, match, "body_too_large", 0, "")
		writeError(writer, http.StatusRequestEntityTooLarge, "invalid_request_error", "Request body too large.")
		return
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_request_error", "Invalid JSON body.")
		return
	}
	stream, _ := body["stream"].(bool)
	messages := extractMessages(body)
	if len(messages) > maxMessages {
		value.record(request.Context(), peer, path, authKind, match, "messages_too_many", len(messages), "")
		writeError(writer, http.StatusBadRequest, "invalid_request_error", "Too many messages.")
		return
	}
	requested := extractModel(body)
	if requested == "" {
		requested = value.Config.Model
	}
	if requested != value.Config.Model {
		value.record(request.Context(), peer, path, authKind, match, "model_not_found", len(messages), "")
		writeError(writer, http.StatusNotFound, "not_found_error", "The model does not exist.")
		return
	}
	promptTokens := estimateTokens(messages)
	answer := syntheticAnswer(value.Config.ServiceName, messages)
	completionTokens := estimateTokensText(answer)
	if !value.charge(strings.ToLower(authKind)+":"+match.ID, peer, promptTokens+completionTokens) {
		value.record(request.Context(), peer, path, authKind, match, "quota_exceeded", len(messages), "")
		writer.Header().Set("Retry-After", "3600")
		writeError(writer, http.StatusTooManyRequests, "insufficient_quota", "You exceeded your current quota.")
		return
	}
	delay := value.delay()
	value.recordWithLatency(request.Context(), peer, path, authKind, match, "inference_requested", len(messages), requested, delay)
	if delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-request.Context().Done():
			timer.Stop()
			return
		}
	}
	if path == "/v1/chat/completions" && stream {
		value.streamChat(writer, answer, promptTokens, completionTokens)
		return
	}
	if path == "/v1/responses" {
		value.serveResponse(writer, answer, promptTokens, completionTokens)
		return
	}
	value.serveChat(writer, answer, promptTokens, completionTokens)
}

func (value *Server) authenticate(request *http.Request) (string, scenario.Match) {
	header := request.Header.Get("Authorization")
	scheme, token, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
		return "unknown_key", scenario.Match{}
	}
	match, ok := scenario.MatchToken(value.Runtime.Credentials, []byte(strings.TrimSpace(token)), value.now().UTC())
	if !ok {
		return "unknown_key", scenario.Match{}
	}
	return "planted", match
}

func (value *Server) serveModels(writer http.ResponseWriter, authKind string, match scenario.Match, request *http.Request, peer string) {
	value.record(request.Context(), peer, "/v1/models", authKind, match, "models_listed", 0, "")
	writeJSON(writer, http.StatusOK, map[string]any{
		"object": "list",
		"data": []any{map[string]any{
			"id": value.Config.Model, "object": "model", "created": 1700000000, "owned_by": "system",
		}},
	})
}

func (value *Server) serveChat(writer http.ResponseWriter, answer string, prompt, completion int) {
	writeJSON(writer, http.StatusOK, map[string]any{
		"id":     "chat" + "cmpl-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:24],
		"object": "chat.completion", "created": value.now().Unix(), "model": value.Config.Model,
		"choices": []any{map[string]any{
			"index": 0, "finish_reason": "stop",
			"message": map[string]any{"role": "assistant", "content": answer},
		}},
		"usage": map[string]any{"prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": prompt + completion},
	})
}

func (value *Server) serveResponse(writer http.ResponseWriter, answer string, prompt, completion int) {
	writeJSON(writer, http.StatusOK, map[string]any{
		"id":     "resp_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:24],
		"object": "response", "created_at": value.now().Unix(), "status": "completed", "model": value.Config.Model,
		"output": []any{map[string]any{
			"type": "message", "id": "msg_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:24],
			"role": "assistant", "status": "completed",
			"content": []any{map[string]any{"type": "output_text", "text": answer, "annotations": []any{}}},
		}},
		"usage": map[string]any{"input_tokens": prompt, "output_tokens": completion, "total_tokens": prompt + completion},
	})
}

func (value *Server) streamChat(writer http.ResponseWriter, answer string, prompt, completion int) {
	writer.Header().Set("Content-Type", "text/event-stream")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusOK)
	id := "chat" + "cmpl-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:24]
	writeChunk := func(delta map[string]any, finish any) {
		payload, _ := json.Marshal(map[string]any{
			"id": id, "object": "chat.completion.chunk", "created": value.now().Unix(), "model": value.Config.Model,
			"choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": finish}},
		})
		_, _ = writer.Write([]byte("data: " + string(payload) + "\n\n"))
	}
	writeChunk(map[string]any{"role": "assistant", "content": ""}, nil)
	writeChunk(map[string]any{"content": answer}, nil)
	writeChunk(map[string]any{}, "stop")
	usage, _ := json.Marshal(map[string]any{"prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": prompt + completion})
	_, _ = writer.Write([]byte("data: {\"usage\":" + string(usage) + "}\n\ndata: [DONE]\n\n"))
	if flusher, ok := writer.(http.Flusher); ok {
		flusher.Flush()
	}
}

// record writes one bounded observation into the existing evidence/delivery
// chain. Only counts and identifiers are kept; message content is discarded.
func (value *Server) delay() time.Duration {
	if value.Config.LatencyMedian <= 0 {
		return 0
	}
	sigma := value.Config.LatencySigma
	if sigma < 0 {
		sigma = 0
	}
	value.delayMu.Lock()
	sample := value.rand.NormFloat64()
	value.delayMu.Unlock()
	micros := float64(value.Config.LatencyMedian/time.Microsecond) * math.Exp(sigma*sample)
	delay := time.Duration(micros) * time.Microsecond
	if maximum := value.Config.LatencyMax; maximum > 0 && delay > maximum {
		delay = maximum
	}
	if delay < 0 {
		return 0
	}
	return delay
}

func (value *Server) record(ctx context.Context, peer, path, authKind string, match scenario.Match, outcome string, messages int, modelName string) {
	value.recordWithLatency(ctx, peer, path, authKind, match, outcome, messages, modelName, 0)
}

func (value *Server) recordWithLatency(ctx context.Context, peer, path, authKind string, match scenario.Match, outcome string, messages int, modelName string, delay time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	signals := []model.Signal{}
	if authKind == "planted" {
		signals = append(signals, model.SignalPlantedCredential)
	} else {
		signals = append(signals, model.SignalUnknownKey)
	}
	sessionKey := privacy.Digest(value.Runtime.Config.PrivacyKey,
		"ai:"+peer+":"+authKind+":"+match.ID+":"+strconv.FormatInt(value.now().Unix()/1800, 10), 64)
	observation := value.Runtime.Observation(peer, sessionKey, "http", "ai_api", signals,
		model.Method("POST"), "")
	if path == "/v1/models" {
		observation.Method = model.Method("GET")
	}
	observation.Respond = false
	if authKind == "planted" {
		observation.CredentialID, observation.PlacementID = match.ID, match.PlacementID
		observation.CorrelationKey = value.Runtime.CorrelationRef(match.ID)
		observation.KeyScheme = value.Runtime.CorrelationScheme()
	}
	summary := "AI API " + path + " auth=" + authKind + " outcome=" + outcome +
		" messages=" + strconv.Itoa(messages) + " latency_ms=" + strconv.FormatInt(delay.Milliseconds(), 10)
	if match.ID != "" {
		summary += " credential=" + match.ID
	}
	raw := summary + " model=" + modelName + " latency_ms=" + strconv.FormatInt(delay.Milliseconds(), 10)
	_ = value.Runtime.Record(ctx, peer, observation, summary, raw, nil)
}

type rateWindow struct {
	limit int
	mu    sync.Mutex
	seen  map[string][]time.Time
}

func newRateWindow(limit int) *rateWindow {
	if limit <= 0 {
		limit = 120
	}
	return &rateWindow{limit: limit, seen: map[string][]time.Time{}}
}

func (value *rateWindow) allow(key string) bool {
	value.mu.Lock()
	defer value.mu.Unlock()
	now := time.Now()
	list := value.seen[key]
	kept := list[:0]
	for _, at := range list {
		if now.Sub(at) < time.Minute {
			kept = append(kept, at)
		}
	}
	if len(kept) >= value.limit {
		value.seen[key] = kept
		return false
	}
	value.seen[key] = append(kept, now)
	if len(value.seen) > 4096 {
		for key := range value.seen {
			delete(value.seen, key)
			break
		}
	}
	return true
}

func (value *Server) charge(key, peer string, tokens int) bool {
	day := value.now().UTC().Format("2006-01-02")
	value.mu.Lock()
	defer value.mu.Unlock()
	for _, item := range []struct {
		key    string
		calls  int
		tokens int
	}{
		{"key:" + key, value.Config.KeyDailyCalls, value.Config.KeyDailyTokens},
		{"ip:" + peer, value.Config.IPDailyCalls, value.Config.IPDailyTokens},
	} {
		entry := value.budgets[item.key]
		if entry == nil || entry.day != day {
			entry = &counter{day: day}
			value.budgets[item.key] = entry
		}
		if item.calls > 0 && entry.calls+1 > item.calls {
			return false
		}
		if item.tokens > 0 && entry.tokens+tokens > item.tokens {
			return false
		}
	}
	for _, item := range []string{"key:" + key, "ip:" + peer} {
		value.budgets[item].calls++
		value.budgets[item].tokens += tokens
	}
	// Bound the per-IP table so a many-source flood cannot grow it without limit.
	if len(value.budgets) > 4096 {
		for name, entry := range value.budgets {
			if entry.day != day {
				delete(value.budgets, name)
			}
		}
		for len(value.budgets) > 4096 {
			for name := range value.budgets {
				delete(value.budgets, name)
				break
			}
		}
	}
	return true
}

func extractMessages(body map[string]any) []any {
	if input, ok := body["input"]; ok {
		switch typed := input.(type) {
		case []any:
			return typed
		case string:
			return []any{typed}
		}
	}
	if messages, ok := body["messages"].([]any); ok {
		return messages
	}
	return nil
}

func extractModel(body map[string]any) string {
	value, _ := body["model"].(string)
	return strings.TrimSpace(value)
}

func estimateTokens(messages []any) int {
	total := 0
	for _, message := range messages {
		raw, _ := json.Marshal(message)
		total += len(raw)/4 + 4
	}
	return total + 8
}

func estimateTokensText(value string) int {
	return len(value)/4 + 1
}

// syntheticAnswer is deterministic for a request but never echoes the prompt,
// including injection attempts. It contains no system text and no secret.
func syntheticAnswer(serviceName string, messages []any) string {
	sum := sha256.Sum256([]byte(fingerprint(messages)))
	if clean := sanitizeServiceName(serviceName); clean != "" {
		pool := serviceAnswers(clean)
		return pool[int(sum[0])%len(pool)]
	}
	index := int(sum[0]) % len(answers)
	return answers[index]
}

func sanitizeServiceName(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if b.Len() >= 48 {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == ' ' {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func serviceAnswers(service string) []string {
	return []string{
		service + " reconciliation batch status is staging-ready; no ledger discrepancies were flagged in the latest window.",
		"Checked " + service + " staging replica health: primary read-only checks passed, pending ops runbook sign-off.",
		"For " + service + ", automated payout verification requires confirming the staging environment before any state change.",
		"No write operation was executed for " + service + " because the maintenance change window is currently locked.",
		"Summary for " + service + ": configuration snapshot matches the staging release, and database diagnostics remain read-only.",
	}
}

func fingerprint(messages []any) string {
	hash := sha256.New()
	for _, message := range messages {
		raw, _ := json.Marshal(message)
		hash.Write(raw)
	}
	return hex.EncodeToString(hash.Sum(nil))
}

var answers = []string{
	"The deployment looks healthy. I checked the service configuration and found no blocking errors.",
	"Here is the summary you asked for: the current environment is staging, and the release is unchanged.",
	"Based on the available project context, the next step is to verify the database connection before rollout.",
	"I don't have enough context to change production safely. Please confirm the target environment first.",
	"The requested operation is recorded. No write was performed because the change window is closed.",
}

func writeJSON(writer http.ResponseWriter, status int, body any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(body)
}

func writeError(writer http.ResponseWriter, status int, kind, message string) {
	writeJSON(writer, status, map[string]any{"error": map[string]any{"message": message, "type": kind, "code": kind}})
}

// PeerIP is exported for tests that need to assert IP-based budgets.
func PeerIP(request *http.Request) string {
	host, _, err := net.SplitHostPort(api.Peer(request))
	if err != nil {
		return api.Peer(request)
	}
	return host
}
