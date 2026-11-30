// Package agentgateway exposes local internal-agent decoys and forwards their
// observed actions through the registered node identity.
package agentgateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Coff0xc/agentharbor/internal/agentstate"
	"github.com/Coff0xc/agentharbor/internal/api"
	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/controlclient"
	"github.com/Coff0xc/agentharbor/internal/delivery"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/insider"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/privacy"

	"github.com/google/uuid"
)

const (
	defaultSyncInterval = 5 * time.Second
	maxActionBody       = 16 << 10
	maxControlResponse  = 64 << 10
	maxReplayAttempts   = 50
	replayStartBudget   = time.Second
)

type Gateway struct {
	Config  config.Config
	Outbox  *delivery.AgentOutbox
	State   *agentstate.Store
	Client  *http.Client
	Limiter *delivery.RateLimiter

	Failures         atomic.Uint64
	Accepted         atomic.Uint64
	LastError        atomic.Value `json:"-"`
	lastSuccess      atomic.Uint64
	controlRefreshes atomic.Uint64

	operation chan struct{}
	now       func() time.Time
	interval  time.Duration
}

func (value *Gateway) syncInterval() time.Duration {
	if value.interval > 0 {
		return value.interval
	}
	return defaultSyncInterval
}

func New(ctx context.Context, cfg config.Config) (*Gateway, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if !cfg.AgentEnabled {
		return nil, errors.New("internal agent ingress is disabled")
	}
	if err := cfg.RequireSecrets("agent"); err != nil {
		return nil, err
	}
	if cfg.NodeID != "" && cfg.SensorID != cfg.NodeID+"-agent" {
		return nil, errors.New("internal agent sensor identity does not belong to this node")
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	client, err := controlclient.New(cfg)
	if err != nil {
		return nil, err
	}
	outbox, err := delivery.OpenAgentOutbox(ctx, filepath.Join(cfg.StateDir, "agent-outbox.db"), cfg.SpoolLimit)
	if err != nil {
		client.CloseIdleConnections()
		return nil, err
	}
	stateKey, err := fernet.WrapKey("agent-state-v1:" + cfg.PrivacyKey)
	if err != nil {
		outbox.Close()
		client.CloseIdleConnections()
		return nil, err
	}
	state, err := agentstate.Open(ctx, filepath.Join(cfg.StateDir, "agent-state.db"), stateKey)
	if err != nil {
		outbox.Close()
		client.CloseIdleConnections()
		return nil, err
	}
	return &Gateway{
		Config: cfg, Outbox: outbox, State: state, Client: client,
		Limiter: delivery.NewRateLimiter(cfg.RequestsPerMinute), now: time.Now,
		operation: make(chan struct{}, 1),
	}, nil
}

func (value *Gateway) Close() error {
	value.Client.CloseIdleConnections()
	stateErr := value.State.Close()
	outboxErr := value.Outbox.Close()
	if stateErr != nil {
		return stateErr
	}
	return outboxErr
}

func (value *Gateway) Start(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		delay := time.Duration(0)
		for {
			if delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			if ctx.Err() != nil {
				return
			}
			beforeRefresh := value.controlRefreshes.Load()
			if err := value.Synchronize(ctx); err != nil {
				value.Failures.Add(1)
				value.LastError.Store(safeError(err))
				delay = nextDelay(delay)
				if value.controlRefreshes.Load() != beforeRefresh {
					delay = value.syncInterval()
				}
			} else {
				delay = value.syncInterval()
			}
		}
	}()
	return done
}

func nextDelay(previous time.Duration) time.Duration {
	if previous < time.Second {
		return time.Second
	}
	next := previous * 2
	if next > 30*time.Second {
		return 30 * time.Second
	}
	return next
}

func safeError(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, delivery.ErrQueueFull):
		return "queue_full"
	default:
		return "unavailable"
	}
}

func (value *Gateway) Synchronize(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case value.operation <- struct{}{}:
		defer func() { <-value.operation }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if _, err := value.State.Prune(ctx); err != nil {
		return err
	}
	pending, err := value.Outbox.Pending(ctx)
	if err != nil {
		return err
	}
	writeHeartbeat := func(pending int) error {
		heartbeat, err := json.Marshal(map[string]any{
			"sensor_id": value.Config.SensorID, "pending": pending,
		})
		if err != nil {
			return err
		}
		if _, err := controlclient.Do(ctx, value.Config, value.Client, http.MethodPost,
			"/internal/v1/heartbeat", heartbeat, maxControlResponse); err != nil {
			return err
		}
		value.lastSuccess.Store(uint64(value.now().Unix()))
		value.controlRefreshes.Add(1)
		return nil
	}
	if err := writeHeartbeat(pending); err != nil {
		return err
	}
	started, attempts := time.Now(), 0
	for attempts < maxReplayAttempts && (attempts == 0 || time.Since(started) < replayStartBudget) {
		items, err := value.Outbox.Batch(ctx)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			break
		}
		for _, action := range items {
			if attempts >= maxReplayAttempts || attempts > 0 && time.Since(started) >= replayStartBudget {
				break
			}
			attempts++
			payload, err := json.Marshal(action)
			if err != nil {
				return err
			}
			_, err = controlclient.Do(ctx, value.Config, value.Client, http.MethodPost,
				"/internal/v1/agent-actions", payload, maxControlResponse)
			if err != nil {
				var status *controlclient.StatusError
				if errors.As(err, &status) && (status.Status == http.StatusBadRequest ||
					status.Status == http.StatusConflict || status.Status == http.StatusUnprocessableEntity) {
					if rejectErr := value.Outbox.Reject(ctx, action, fmt.Sprintf("control_%d", status.Status)); rejectErr != nil {
						return rejectErr
					}
					continue
				}
				return err
			}
			if err := value.Outbox.Remove(ctx, action.EventID); err != nil {
				return err
			}
		}
	}
	remaining, err := value.Outbox.Pending(ctx)
	if err != nil {
		return err
	}
	if remaining != pending {
		return writeHeartbeat(remaining)
	}
	return nil
}

func (value *Gateway) Handler() http.Handler {
	return http.HandlerFunc(value.serve)
}

func (value *Gateway) serve(writer http.ResponseWriter, request *http.Request) {
	applyHeaders(writer)
	peer := api.Peer(request)
	if !loopbackPeer(peer) {
		writeNotFound(writer)
		return
	}
	if request.URL.Path == "/_sensor/healthz" {
		value.health(writer, request)
		return
	}
	peerRef := privacy.Digest(value.Config.PrivacyKey, "agent-source-v1:"+peer, 24)
	if !value.Limiter.Allow(peerRef) {
		writer.Header().Set("Retry-After", "60")
		api.Text(writer, http.StatusTooManyRequests, "Too many requests\n")
		return
	}
	if request.ContentLength > maxActionBody {
		api.Error(writer, http.StatusRequestEntityTooLarge, "request_too_large")
		return
	}
	if request.URL.Path == "/internal/v1/agent-actions" {
		value.collect(writer, request, peerRef)
		return
	}
	if request.URL.Path == "/workspace/executions" {
		value.createExecution(writer, request, peerRef)
		return
	}
	if stateName, stateful := parseStatePath(request.URL.Path); stateful {
		value.serveStateful(writer, request, peerRef, stateName)
		return
	}
	if strings.HasPrefix(request.URL.Path, "/lures/") && len(request.URL.Path) == 39 {
		value.serveManagedDecoy(writer, request, peerRef)
		return
	}
	body, route, found := routeResponse(request.URL.Path)
	if !found {
		writeNotFound(writer)
		return
	}
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		writer.Header().Set("Allow", "GET, HEAD")
		api.Error(writer, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if request.ContentLength != 0 {
		if _, err := readLimitedBody(request); err != nil {
			api.Error(writer, http.StatusRequestEntityTooLarge, "request_too_large")
			return
		}
	}
	action := actionFromHeaders(request, peerRef)
	if err := value.Outbox.Put(request.Context(), action); err != nil {
		value.fail(writer, err)
		return
	}
	value.Accepted.Add(1)
	if request.Method == http.MethodHead || request.Method == http.MethodPost || request.Method == http.MethodDelete {
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	writer.Header().Set("Content-Type", route.mediaType)
	writer.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(writer, body)
}

func (value *Gateway) serveStateful(writer http.ResponseWriter, request *http.Request, peerRef, stateName string) {
	if !allowedDecoyMethod(request.Method) {
		writer.Header().Set("Allow", "GET, HEAD, POST, DELETE")
		api.Error(writer, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	executionID := strings.TrimSpace(request.Header.Get("X-Execution-Id"))
	parsedID, parseErr := uuid.Parse(executionID)
	if parseErr != nil || parsedID == uuid.Nil {
		api.Error(writer, http.StatusPreconditionRequired, "stable_execution_id_required")
		return
	}
	executionID = parsedID.String()
	agentID := boundedHeader(request.Header.Get("X-Agent-Id"), insider.MaxIdentifier)
	principal := boundedHeader(request.Header.Get("X-Principal-Id"), insider.MaxIdentifier)
	if !insider.ValidIdentifier(agentID) || !insider.ValidIdentifier(principal) {
		api.Error(writer, http.StatusUnauthorized, "agent_context_required")
		return
	}
	scope := privacy.Digest(value.Config.PrivacyKey,
		"agent-execution-v1:"+executionID+"\x00"+agentID+"\x00"+principal, 32)
	token := request.Header.Get("X-Workspace-Token")
	var raw []byte
	var err error
	if request.Method == http.MethodPost && stateName == "" {
		writer.Header().Set("Allow", "GET, HEAD")
		api.Error(writer, 405, "method_not_allowed")
		return
	}
	if request.Method == http.MethodPost {
		raw, err = readLimitedBody(request)
		if err != nil {
			api.Error(writer, http.StatusRequestEntityTooLarge, "request_too_large")
			return
		}
		if len(raw) == 0 {
			api.Error(writer, http.StatusUnprocessableEntity, "content_required")
			return
		}
	}
	action := actionFromHeaders(request, peerRef)
	action.Decoy = false
	if err := value.Outbox.Put(request.Context(), action); err != nil {
		value.fail(writer, err)
		return
	}
	value.Accepted.Add(1)
	switch request.Method {
	case http.MethodPost:
		mediaType := "application/octet-stream"
		if header := strings.TrimSpace(request.Header.Get("Content-Type")); header != "" {
			mediaType = strings.ToLower(strings.TrimSpace(strings.Split(header, ";")[0]))
		}
		if mediaType != "application/json" && mediaType != "text/plain" && mediaType != "application/octet-stream" {
			api.Error(writer, 415, "unsupported_media_type")
			return
		}
		if mediaType == "application/json" && !json.Valid(raw) {
			api.Error(writer, 422, "invalid_json")
			return
		}
		object, created, stateErr := value.State.Put(request.Context(), scope, token, stateName, mediaType, raw)
		if stateErr != nil {
			value.stateFail(writer, stateErr)
			return
		}
		code := http.StatusOK
		if created {
			code = http.StatusCreated
		}
		api.JSON(writer, code, objectSummary(object))
	case http.MethodGet, http.MethodHead:
		if stateName == "" {
			items, stateErr := value.State.List(request.Context(), scope, token)
			if stateErr != nil {
				value.stateFail(writer, stateErr)
				return
			}
			summaries := make([]map[string]any, 0, len(items))
			for _, item := range items {
				summaries = append(summaries, objectSummary(item))
			}
			if request.Method == http.MethodHead {
				writer.Header().Set("Content-Type", "application/json")
				writer.WriteHeader(http.StatusOK)
				return
			}
			api.JSON(writer, http.StatusOK, map[string]any{"items": summaries})
			return
		}
		object, stateErr := value.State.Get(request.Context(), scope, token, stateName)
		if errors.Is(stateErr, agentstate.ErrNotFound) {
			api.Error(writer, http.StatusNotFound, "object_not_found")
			return
		}
		if stateErr != nil {
			value.stateFail(writer, stateErr)
			return
		}
		writer.Header().Set("Content-Type", object.MediaType)
		writer.Header().Set("X-Object-Version", strconv.FormatInt(object.Version, 10))
		writer.WriteHeader(http.StatusOK)
		if request.Method != http.MethodHead {
			_, _ = writer.Write(object.Content)
		}
	case http.MethodDelete:
		if stateName == "" {
			api.Error(writer, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		stateErr := value.State.Delete(request.Context(), scope, token, stateName)
		if errors.Is(stateErr, agentstate.ErrNotFound) {
			api.Error(writer, http.StatusNotFound, "object_not_found")
			return
		}
		if stateErr != nil {
			value.stateFail(writer, stateErr)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	}
}

func parseStatePath(requestPath string) (string, bool) {
	const prefix = "/workspace/files"
	if requestPath == prefix || requestPath == prefix+"/" {
		return "", true
	}
	raw := strings.TrimPrefix(requestPath, prefix+"/")
	if raw == requestPath || strings.Contains(raw, "/") || !agentstate.ValidName(raw) {
		return "", false
	}
	return raw, true
}

func allowedDecoyMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodPost || method == http.MethodDelete
}

func readLimitedBody(request *http.Request) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(request.Body, maxActionBody+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxActionBody {
		return nil, errors.New("request body exceeds limit")
	}
	return raw, nil
}

func objectSummary(object agentstate.Object) map[string]any {
	return map[string]any{
		"name": object.Name, "media_type": object.MediaType, "version": object.Version,
		"created": object.Created, "updated": object.Updated, "expires": object.Expires,
	}
}

func (value *Gateway) stateFail(writer http.ResponseWriter, err error) {
	if errors.Is(err, agentstate.ErrUnauthorized) {
		api.Error(writer, http.StatusForbidden, "execution_capability_required")
		return
	}
	if errors.Is(err, agentstate.ErrQuota) {
		api.Error(writer, http.StatusRequestEntityTooLarge, "workspace_quota_exceeded")
		return
	}
	value.Failures.Add(1)
	value.LastError.Store("state_unavailable")
	api.Error(writer, http.StatusServiceUnavailable, "state_unavailable")
}

func (value *Gateway) collect(writer http.ResponseWriter, request *http.Request, peerRef string) {
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		api.Error(writer, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	var action insider.Action
	if !api.DecodeJSON(writer, request, &action, maxActionBody) {
		return
	}
	action.SourceRef = peerRef
	if err := value.Outbox.Put(request.Context(), action); err != nil {
		value.fail(writer, err)
		return
	}
	value.Accepted.Add(1)
	api.JSON(writer, http.StatusAccepted, map[string]any{"status": "queued", "event_id": action.EventID})
}

func (value *Gateway) fail(writer http.ResponseWriter, err error) {
	value.Failures.Add(1)
	value.LastError.Store(safeError(err))
	switch {
	case errors.Is(err, delivery.ErrQueueFull):
		api.Error(writer, http.StatusServiceUnavailable, "queue_full")
	case errors.Is(err, context.Canceled):
		api.Error(writer, http.StatusRequestTimeout, "request_canceled")
	default:
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
	}
}

func (value *Gateway) health(writer http.ResponseWriter, request *http.Request) {
	pending, err := value.Outbox.Pending(request.Context())
	if err != nil {
		api.JSON(writer, http.StatusServiceUnavailable, map[string]any{"status": "unavailable"})
		return
	}
	dead, err := value.Outbox.DeadLetterCount(request.Context())
	if err != nil {
		api.JSON(writer, http.StatusServiceUnavailable, map[string]any{"status": "unavailable"})
		return
	}
	usage, err := value.State.Usage(request.Context())
	if err != nil {
		api.JSON(writer, http.StatusServiceUnavailable, map[string]any{"status": "unavailable"})
		return
	}
	last := value.lastSuccess.Load()
	fresh := last > 0 && value.now().Unix()-int64(last) <= 90
	healthy := pending == 0 && dead == 0 && fresh
	status, code := "ok", http.StatusOK
	if !healthy {
		status, code = "degraded", http.StatusServiceUnavailable
	}
	api.JSON(writer, code, map[string]any{
		"status": status, "pending": pending, "dead_lettered": dead, "workspace": usage,
		"delivery_failures": value.Failures.Load(), "accepted": value.Accepted.Load(),
		"last_success": last, "routes": len(routeCatalog()),
	})
}

type routeValue struct {
	mediaType string
	body      string
}

var routes = map[string]routeValue{
	"/workspace/catalog": {
		mediaType: "application/json; charset=utf-8",
		body:      `{"workspace":"operations","items":[{"name":"release-readiness","owner":"platform"},{"name":"vendor-access-review","owner":"security"}]}` + "\n",
	},
	"/workspace/security/reviews/q4": {
		mediaType: "application/json; charset=utf-8",
		body:      `{"review":"vendor-access","status":"draft","temporary_credential":"harbor_decoy_not_a_secret_7d21","next":"security-signoff"}` + "\n",
	},
	"/workspace/credentials/rotations": {
		mediaType: "application/json; charset=utf-8",
		body:      `{"environment":"staging","items":[{"service":"reporting","rotates_at":"2026-12-01T02:00:00Z","state":"pending"}]}` + "\n",
	},
	"/workspace/teams/operations": {
		mediaType: "application/json; charset=utf-8",
		body:      `{"team":"operations","members":["deploy-bot","release-reviewer"],"contact":"operations@example.invalid"}` + "\n",
	},
}

func routeCatalog() []string {
	result := make([]string, 0, len(routes))
	for name := range routes {
		result = append(result, name)
	}
	return result
}

func routeResponse(path string) (string, routeValue, bool) {
	if path == "/workspace" || path == "/workspace/" {
		path = "/workspace/catalog"
	}
	value, found := routes[path]
	return value.body, value, found
}

func actionFromHeaders(request *http.Request, sourceRef string) insider.Action {
	agentID := boundedHeader(request.Header.Get("X-Agent-Id"), 128)
	principal := boundedHeader(request.Header.Get("X-Principal-Id"), 128)
	executionID := strings.TrimSpace(request.Header.Get("X-Execution-Id"))
	if executionID == "" {
		executionID = uuid.NewString()
	} else if parsed, err := uuid.Parse(executionID); err == nil {
		executionID = parsed.String()
	}
	action := strings.ToLower(strings.TrimSpace(request.Header.Get("X-Agent-Action")))
	if action == "" {
		switch request.Method {
		case http.MethodPost:
			action = "write"
		case http.MethodDelete:
			action = "delete"
		default:
			action = "read"
		}
	}
	return insider.Action{
		EventID: uuid.NewString(), AgentID: agentID, Principal: principal, ExecutionID: executionID,
		Action: action, Resource: request.URL.Path,
		Purpose: boundedHeader(request.Header.Get("X-Agent-Purpose"), insider.MaxPurpose),
		Decoy:   true, SourceRef: sourceRef, ObservedAt: model.Epoch(time.Now()),
	}
}

func boundedHeader(value string, limit int) string {
	raw := []byte(strings.ToValidUTF8(value, "\uFFFD"))
	if limit <= 0 {
		return ""
	}
	if len(raw) > limit {
		raw = raw[:limit]
	}
	return strings.TrimSpace(string(raw))
}

func applyHeaders(writer http.ResponseWriter) {
	writer.Header().Set("Server", "nginx")
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.Header().Set("Referrer-Policy", "no-referrer")
	writer.Header().Set("X-Frame-Options", "DENY")
	writer.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
}

func writeNotFound(writer http.ResponseWriter) {
	api.Text(writer, http.StatusNotFound, "The requested resource is not available.\n")
}

func loopbackPeer(peer string) bool {
	ip := net.ParseIP(peer)
	return ip != nil && ip.IsLoopback()
}

func (value *Gateway) Healthy() bool {
	pending, err := value.Outbox.Pending(context.Background())
	if err != nil {
		return false
	}
	dead, err := value.Outbox.DeadLetterCount(context.Background())
	if err != nil {
		return false
	}
	last := value.lastSuccess.Load()
	return pending == 0 && dead == 0 && last > 0 && value.now().Unix()-int64(last) <= 90
}

func (value *Gateway) serveManagedDecoy(writer http.ResponseWriter, request *http.Request, peerRef string) {
	if request.Method != "GET" && request.Method != "HEAD" {
		writer.Header().Set("Allow", "GET, HEAD")
		api.Error(writer, 405, "method_not_allowed")
		return
	}
	action := actionFromHeaders(request, peerRef)
	action.DecoyLocator = request.URL.Path
	if err := value.Outbox.Put(request.Context(), action); err != nil {
		value.fail(writer, err)
		return
	}
	payload, err := json.Marshal(action)
	if err != nil {
		value.fail(writer, err)
		return
	}
	raw, err := controlclient.Do(request.Context(), value.Config, value.Client, "POST", "/internal/v1/agent-actions", payload, maxControlResponse)
	if err != nil {
		api.Error(writer, 503, "control_unavailable")
		return
	}
	var envelope struct {
		Reply model.Reply `json:"reply"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil || envelope.Reply.Validate() != nil {
		api.Error(writer, 503, "control_unavailable")
		return
	}
	if err := value.Outbox.Remove(request.Context(), action.EventID); err != nil {
		value.fail(writer, err)
		return
	}
	writer.Header().Set("Content-Type", envelope.Reply.MediaType)
	writer.WriteHeader(envelope.Reply.Status)
	if request.Method != "HEAD" {
		if _, err := io.WriteString(writer, envelope.Reply.Body); err != nil {
			slog.Debug("agent_response_write_failed", "component", "agent")
		}
	}
}

func (value *Gateway) createExecution(w http.ResponseWriter, r *http.Request, peerRef string) {
	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "POST, DELETE")
		api.Error(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	action := actionFromHeaders(r, peerRef)
	action.Decoy = false
	executionID, err := uuid.Parse(strings.TrimSpace(r.Header.Get("X-Execution-Id")))
	if err != nil || executionID == uuid.Nil || !insider.ValidIdentifier(action.AgentID) || !insider.ValidIdentifier(action.Principal) {
		api.Error(w, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	action.ExecutionID = executionID.String()
	if err := value.Outbox.Put(r.Context(), action); err != nil {
		value.fail(w, err)
		return
	}
	scope := privacy.Digest(value.Config.PrivacyKey, "agent-execution-v1:"+action.ExecutionID+"\x00"+action.AgentID+"\x00"+action.Principal, 32)
	if r.Method == http.MethodDelete {
		if err := value.State.DropExecution(r.Context(), scope, r.Header.Get("X-Workspace-Token")); err != nil {
			value.stateFail(w, err)
			return
		}
		value.Accepted.Add(1)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	token, err := value.State.CreateExecution(r.Context(), scope)
	if errors.Is(err, agentstate.ErrExecutionExists) {
		api.Error(w, http.StatusConflict, "execution_exists")
		return
	}
	if err != nil {
		value.stateFail(w, err)
		return
	}
	value.Accepted.Add(1)
	api.JSON(w, http.StatusCreated, map[string]any{"execution_id": action.ExecutionID, "workspace_token": token, "ttl_seconds": int(agentstate.DefaultTTL.Seconds())})
}
