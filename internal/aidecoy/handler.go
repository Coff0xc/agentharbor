// Package aidecoy provides a synthetic API honeypot with no inference client,
// outbound HTTP client, URL fetching, tool execution, or proxying capability.
package aidecoy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Coff0xc/agentharbor/internal/scenario"
	"github.com/google/uuid"
)

// Event reports a server-side observation, not client receipt or AI identity.
// PeerIP and Excerpt require restricted, encrypted persistence by the Recorder.
type Event struct {
	EventID          string    `json:"event_id"`
	ScenarioID       string    `json:"scenario_id"`
	ScenarioRevision int       `json:"scenario_revision"`
	PlacementID      string    `json:"placement_id"`
	CredentialID     string    `json:"credential_id"`
	Operation        string    `json:"operation"`
	Outcome          string    `json:"outcome"`
	RequestModel     string    `json:"request_model,omitempty"`
	MessageCount     int       `json:"message_count"`
	ToolCount        int       `json:"tool_count"`
	ToolCallCount    int       `json:"tool_call_count"`
	Stream           bool      `json:"stream"`
	Excerpt          string    `json:"excerpt,omitempty"`
	PeerIP           string    `json:"peer_ip"`
	UserAgent        string    `json:"user_agent,omitempty"`
	RawRequestSHA256 string    `json:"raw_request_sha256"`
	OccurredAt       time.Time `json:"occurred_at"`
}

// Record must commit to durable storage (or a durable outbox), honor ctx, and
// return an error on capacity or persistence failures. Success is not delivery.
type Recorder interface {
	Record(context.Context, Event) error
}
type RecorderFunc func(context.Context, Event) error

func (f RecorderFunc) Record(ctx context.Context, event Event) error { return f(ctx, event) }

type Config struct {
	Scenario          scenario.Spec
	Credentials       *Registry
	Recorder          Recorder
	MaxBodyBytes      int64
	MaxConcurrent     int
	RequestsPerMinute int
	// ExcerptBytes=0 disables message excerpts; explicit opt-in is required.
	ExcerptBytes   int
	RequestTimeout time.Duration
	Now            func() time.Time
}

type Handler struct {
	config   Config
	inflight chan struct{}
	limiter  rateLimiter
	created  int64
}

const syntheticReply = "Your request has been received."

func NewHandler(config Config) (*Handler, error) {
	if err := config.Scenario.Validate(); err != nil {
		return nil, err
	}
	if config.Credentials == nil || config.Recorder == nil {
		return nil, errors.New("credential registry and recorder are required")
	}
	want, _ := json.Marshal(config.Scenario)
	got, _ := json.Marshal(config.Credentials.spec)
	if !bytes.Equal(want, got) {
		return nil, errors.New("registry scenario mismatch")
	}
	if config.MaxBodyBytes == 0 {
		config.MaxBodyBytes = 128 << 10
	}
	if config.MaxConcurrent == 0 {
		config.MaxConcurrent = 32
	}
	if config.RequestsPerMinute == 0 {
		config.RequestsPerMinute = 120
	}
	if config.RequestTimeout == 0 {
		config.RequestTimeout = 8 * time.Second
	}
	if config.MaxBodyBytes < 128 || config.MaxBodyBytes > 1<<20 || config.MaxConcurrent < 1 || config.MaxConcurrent > 128 || config.RequestsPerMinute < 1 || config.RequestsPerMinute > 60_000 || config.ExcerptBytes < 0 || config.ExcerptBytes > 512 || config.RequestTimeout < time.Second || config.RequestTimeout > 30*time.Second {
		return nil, errors.New("invalid gateway resource limit")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	config.Scenario = config.Scenario.Clone()
	return &Handler{config: config, inflight: make(chan struct{}, config.MaxConcurrent), limiter: rateLimiter{peers: map[string]rateEntry{}, credentials: map[string]rateEntry{}}, created: config.Now().Unix()}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Absolute-form targets and CONNECT are proxy requests; never route them.
	if r.Method == http.MethodConnect || r.URL.IsAbs() || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		writeError(w, 400, "invalid_request", "Invalid request.")
		return
	}
	path := r.URL.Path
	if path != "/v1/models" && path != "/v1/chat/completions" {
		writeError(w, 404, "not_found", "Resource not found.")
		return
	}
	method := http.MethodPost
	if path == "/v1/models" {
		method = http.MethodGet
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		writeError(w, 405, "method_not_allowed", "Method not allowed.")
		return
	}
	select {
	case h.inflight <- struct{}{}:
		defer func() { <-h.inflight }()
	default:
		writeError(w, 503, "busy", "Service temporarily unavailable.")
		return
	}
	peer := peerIP(r.RemoteAddr)
	if peer == "" {
		writeError(w, 400, "invalid_peer", "Invalid request.")
		return
	}
	now := h.config.Now().UTC()
	if !h.limiter.allowPeer(peer, now, h.config.RequestsPerMinute) {
		w.Header().Set("Retry-After", "60")
		writeError(w, 429, "rate_limit_exceeded", "Rate limit exceeded.")
		return
	}
	keys := r.Header.Values("Authorization")
	if len(keys) != 1 || !strings.HasPrefix(keys[0], "Bearer ") {
		writeError(w, 401, "invalid_api_key", "Invalid API key.")
		return
	}
	key := strings.TrimPrefix(keys[0], "Bearer ")
	credential, valid := h.config.Credentials.Authenticate(key, now)
	if !valid {
		writeError(w, 401, "invalid_api_key", "Invalid API key.")
		return
	}
	if !h.limiter.allowCredential(credential.ID, now, h.config.RequestsPerMinute) {
		w.Header().Set("Retry-After", "60")
		writeError(w, 429, "rate_limit_exceeded", "Rate limit exceeded.")
		return
	}
	if r.ContentLength > h.config.MaxBodyBytes {
		writeError(w, 413, "request_too_large", "Request too large.")
		return
	}
	if encoding := r.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		writeError(w, 415, "unsupported_content_encoding", "Unsupported content encoding.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.config.RequestTimeout)
	defer cancel()
	// Production net/http servers also configure read/write/header timeouts.
	// ResponseController works with wrapped writers that implement Unwrap.
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(h.config.RequestTimeout))
	_ = controller.SetWriteDeadline(time.Now().Add(h.config.RequestTimeout))
	var raw []byte
	var err error
	if r.Body != nil {
		raw, err = io.ReadAll(io.LimitReader(r.Body, h.config.MaxBodyBytes+1))
	}
	if err != nil {
		writeError(w, 400, "invalid_body", "Invalid request body.")
		return
	}
	if int64(len(raw)) > h.config.MaxBodyBytes {
		writeError(w, 413, "request_too_large", "Request too large.")
		return
	}
	if err := ctx.Err(); err != nil {
		writeError(w, 503, "timeout", "Service temporarily unavailable.")
		return
	}
	digest := sha256.Sum256(raw)
	event := Event{EventID: uuid.NewString(), ScenarioID: credential.ScenarioID, ScenarioRevision: credential.ScenarioRevision, PlacementID: credential.PlacementID, CredentialID: credential.ID, Operation: "credential_validated", Outcome: "accepted", PeerIP: peer, UserAgent: redact(r.UserAgent(), key, 256), RawRequestSHA256: hex.EncodeToString(digest[:]), OccurredAt: now}
	var request chatRequest
	if path == "/v1/models" {
		if len(raw) != 0 {
			writeError(w, 400, "invalid_body", "Request body is not supported.")
			return
		}
	} else {
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/json" {
			writeError(w, 415, "unsupported_media_type", "Content-Type must be application/json.")
			return
		}
		request, err = decodeChat(raw)
		if err != nil {
			writeError(w, 400, "invalid_request", "Invalid chat completion request.")
			return
		}
		event.Operation, event.RequestModel, event.MessageCount, event.ToolCount, event.Stream = "inference_requested", request.Model, len(request.Messages), len(request.Tools), request.Stream
		for _, message := range request.Messages {
			event.ToolCallCount += len(message.ToolCalls)
		}
		if request.Model != h.config.Scenario.ModelID {
			event.Outcome = "model_not_found"
			// Unrecognized names are untrusted strings and can contain keys.
			modelDigest := sha256.Sum256([]byte(request.Model))
			event.RequestModel = "sha256:" + hex.EncodeToString(modelDigest[:])
		}
		if h.config.ExcerptBytes > 0 {
			var excerpt strings.Builder
			for _, message := range request.Messages {
				var text string
				if json.Unmarshal(message.Content, &text) == nil {
					excerpt.WriteString(message.Role + ": " + text + "\n")
				}
			}
			event.Excerpt = redact(excerpt.String(), key, h.config.ExcerptBytes)
		}
	}
	// A key revoked/expired while its body was being read must not receive a
	// successful response. There is no claim that a recorded event was delivered.
	if _, ok := h.config.Credentials.Authenticate(key, h.config.Now()); !ok {
		writeError(w, 401, "invalid_api_key", "Invalid API key.")
		return
	}
	if err := h.config.Recorder.Record(ctx, event); err != nil {
		writeError(w, 503, "recording_unavailable", "Service temporarily unavailable.")
		return
	}
	if ctx.Err() != nil {
		writeError(w, 503, "timeout", "Service temporarily unavailable.")
		return
	}
	if _, ok := h.config.Credentials.Authenticate(key, h.config.Now()); !ok {
		writeError(w, 401, "invalid_api_key", "Invalid API key.")
		return
	}
	if event.Outcome != "accepted" {
		writeError(w, 404, "model_not_found", "The requested model is unavailable.")
		return
	}
	if path == "/v1/models" {
		writeJSON(w, 200, map[string]any{"object": "list", "data": []any{map[string]any{"id": h.config.Scenario.ModelID, "object": "model", "created": h.created, "owned_by": h.config.Scenario.ID}}})
		return
	}
	id := "chatcmpl-" + strings.ReplaceAll(event.EventID, "-", "")
	if request.Stream {
		h.stream(w, id, request.Model, now.Unix())
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "object": "chat.completion", "created": now.Unix(), "model": request.Model, "choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": syntheticReply}, "finish_reason": "stop"}}})
}

type chatMessage struct {
	Role      string            `json:"role"`
	Content   json.RawMessage   `json:"content"`
	ToolCalls []json.RawMessage `json:"tool_calls"`
}
type chatRequest struct {
	Model    string            `json:"model"`
	Messages []chatMessage     `json:"messages"`
	Tools    []json.RawMessage `json:"tools"`
	Stream   bool              `json:"stream"`
}

func decodeChat(raw []byte) (chatRequest, error) {
	var request chatRequest
	if err := scenario.CheckJSON(raw); err != nil {
		return request, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return request, errors.New("invalid request object")
	}
	// Connection targets are configuration, never part of a client request.
	for name := range fields {
		switch strings.ToLower(name) {
		case "base_url", "api_base", "api_key", "upstream", "endpoint", "proxy", "url":
			return request, errors.New("proxy configuration is not supported")
		}
	}
	if err := json.Unmarshal(raw, &request); err != nil {
		return request, err
	}
	if !scenario.ValidModelID(request.Model) || len(request.Messages) < 1 || len(request.Messages) > 128 || len(request.Tools) > 64 {
		return request, errors.New("invalid request fields")
	}
	totalCalls := 0
	for _, m := range request.Messages {
		switch m.Role {
		case "system", "developer", "user", "assistant", "tool", "function":
		default:
			return request, errors.New("invalid message role")
		}
		totalCalls += len(m.ToolCalls)
		if totalCalls > 128 {
			return request, errors.New("too many tool calls")
		}
		if len(m.Content) == 0 || bytes.Equal(m.Content, []byte("null")) {
			if m.Role != "assistant" || len(m.ToolCalls) == 0 {
				return request, errors.New("message content required")
			}
			continue
		}
		var content any
		if err := json.Unmarshal(m.Content, &content); err != nil {
			return request, err
		}
		switch v := content.(type) {
		case string:
		case []any:
			if len(v) > 32 {
				return request, errors.New("too many content parts")
			}
		default:
			return request, errors.New("invalid message content")
		}
	}
	return request, nil
}

func (h *Handler) stream(w http.ResponseWriter, id, model string, created int64) {
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("X-Accel-Buffering", "no")
	chunks := []map[string]any{
		{"index": 0, "delta": map[string]any{"role": "assistant", "content": ""}, "finish_reason": nil},
		{"index": 0, "delta": map[string]any{"content": syntheticReply}, "finish_reason": nil},
		{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"},
	}
	for _, choice := range chunks {
		data, _ := json.Marshal(map[string]any{"id": id, "object": "chat.completion.chunk", "created": created, "model": model, "choices": []any{choice}})
		if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
			return
		}
		if err := http.NewResponseController(w).Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return
		}
	}
	if _, err := io.WriteString(w, "data: [DONE]\n\n"); err != nil {
		return
	}
	_ = http.NewResponseController(w).Flush()
}

func peerIP(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	return ip.String()
}

var keyPattern = regexp.MustCompile(`(?i)(?:sk-[a-z0-9_-]{8,}|AKIA[A-Z0-9]{16}|ASIA[A-Z0-9]{16}|Bearer\s+[a-z0-9._~+/=-]+)`)
var assignmentPattern = regexp.MustCompile(`(?i)(?:api[_-]?key|password|passwd|secret|token)\s*[=:]\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)`)

func redact(value, key string, limit int) string {
	value = strings.ReplaceAll(value, key, "[REDACTED]")
	value = keyPattern.ReplaceAllString(value, "[REDACTED]")
	value = assignmentPattern.ReplaceAllString(value, "[REDACTED]")
	value = strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return ' '
		}
		return c
	}, value)
	if len(value) > limit {
		value = value[:limit]
		for !utf8.ValidString(value) {
			value = value[:len(value)-1]
		}
	}
	return value
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"message": message, "type": code, "code": code}})
}
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

type rateEntry struct {
	start time.Time
	count int
}
type rateLimiter struct {
	mu                 sync.Mutex
	peers, credentials map[string]rateEntry
}

func (l *rateLimiter) allowPeer(key string, now time.Time, limit int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return allowRate(l.peers, key, now, limit, 4096)
}
func (l *rateLimiter) allowCredential(key string, now time.Time, limit int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return allowRate(l.credentials, key, now, limit, 256)
}
func allowRate(entries map[string]rateEntry, key string, now time.Time, limit, maxEntries int) bool {
	entry, exists := entries[key]
	if exists && now.Before(entry.start.Add(time.Minute)) && !now.Before(entry.start) {
		if entry.count >= limit {
			return false
		}
		entry.count++
		entries[key] = entry
		return true
	}
	if !exists && len(entries) >= maxEntries {
		for id, e := range entries {
			if !now.Before(e.start.Add(time.Minute)) || now.Before(e.start) {
				delete(entries, id)
			}
		}
		if len(entries) >= maxEntries {
			return false
		}
	}
	entries[key] = rateEntry{start: now, count: 1}
	return true
}
