package sensor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Coff0xc/agentharbor/internal/api"
	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/controlclient"
	"github.com/Coff0xc/agentharbor/internal/delivery"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/narrative"
	"github.com/Coff0xc/agentharbor/internal/persona"
	"github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/scenario"

	"github.com/google/uuid"
)

const (
	defaultSyncInterval = 5 * time.Second
	policyStaleAfter    = 30 * time.Second
	maxControlResponse  = api.MaxEventBody
	maxReplayAttempts   = 50
	replayStartBudget   = time.Second
	payloadRetryDelay   = time.Minute
)

var peerPattern = regexp.MustCompile(`^[a-f0-9]{24}$`)

type Directive struct {
	SensorID  string  `json:"sensor_id"`
	PeerRef   string  `json:"peer_ref"`
	ExpiresAt float64 `json:"expires_at"`
}

type directiveEnvelope struct {
	Items      []Directive `json:"items"`
	ServerTime float64     `json:"server_time"`
}

type Metrics struct {
	Connections int64 `json:"connections"`
	Commands    int64 `json:"commands"`
	Rejected    int64 `json:"rejected"`
	Errors      int64 `json:"errors"`
}

type heartbeatInput struct {
	SensorID string   `json:"sensor_id"`
	Pending  int      `json:"pending"`
	Terminal *Metrics `json:"terminal,omitempty"`
}

// ScenarioRoute is a declared downstream target. Virtual clients may only
// reach hosts listed here; there is no arbitrary network path.
type ScenarioRoute struct {
	Role  string
	Port  int
	Files map[string]string
}

type Runtime struct {
	Config                     config.Config
	ScenarioRoutes             map[string]ScenarioRoute
	Outbox                     *delivery.Outbox
	Persona                    persona.Persona
	Credentials                []scenario.Credential
	Client                     *http.Client
	Limiter                    *delivery.RateLimiter
	Metrics                    Metrics
	Failures                   atomic.Uint64
	BlockedCount               atomic.Uint64
	Inflight                   atomic.Int64
	LastError                  atomic.Value `json:"-"`
	LifecycleRateLimited       atomic.Uint64
	LifecycleCaptureFailures   atomic.Uint64
	HTTPPassiveQueued          atomic.Uint64
	HTTPPassiveQueueFailures   atomic.Uint64
	HTTPPassiveQueueFull       atomic.Uint64
	HTTPPassiveCaptureFailures atomic.Uint64
	listening                  atomic.Bool
	controlRefreshes           atomic.Uint64

	operation        chan struct{}
	replaySlot       int
	waitingMu        sync.Mutex
	waiting          map[uuid.UUID]chan model.Reply
	stateMu          sync.RWMutex
	policy           model.Policy
	seen             time.Time
	directives       map[string]Directive
	narrativePack    *narrative.Pack
	narrativeProfile string
	scenarioBundle   *scenario.Bundle
	scenarioRoleID   string

	metricsMu sync.Mutex
	now       func() time.Time
	interval  time.Duration
}

func (value *Runtime) syncInterval() time.Duration {
	if value.interval > 0 {
		return value.interval
	}
	return defaultSyncInterval
}

func New(ctx context.Context, cfg config.Config, outboxName string) (*Runtime, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.RequireSecrets("sensor"); err != nil {
		return nil, err
	}
	if outboxName == "" || filepath.Base(outboxName) != outboxName {
		return nil, errors.New("outbox file name must be a basename")
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	client, err := controlclient.New(cfg)
	if err != nil {
		return nil, err
	}
	outbox, err := delivery.OpenOutbox(ctx, filepath.Join(cfg.StateDir, outboxName), cfg.SpoolLimit)
	if err != nil {
		return nil, err
	}
	scene := persona.FromSettings(cfg.PrivacyKey, cfg.AuditKey, cfg.PersonaSeed, cfg.SSHPort, cfg.HTTPPort)
	value := &Runtime{
		Config: cfg, Outbox: outbox,
		Persona: scene,
		Client:  client, Limiter: delivery.NewRateLimiter(cfg.RequestsPerMinute),
		policy: model.Policy{Version: 1, Mode: "paused"}, directives: map[string]Directive{},
		now: time.Now, operation: make(chan struct{}, 1), waiting: map[uuid.UUID]chan model.Reply{},
	}
	if err := value.buildNarrativeLocked(""); err != nil {
		_ = outbox.Close()
		return nil, err
	}
	return value, nil
}

// ActiveNarrative returns the currently active web narrative pack, if any.
func (value *Runtime) ActiveNarrative() *narrative.Pack {
	value.stateMu.RLock()
	defer value.stateMu.RUnlock()
	return value.narrativePack
}

func (value *Runtime) effectiveNarrativeProfile(policyProfile string) string {
	if policyProfile != "" {
		return policyProfile
	}
	return value.Config.NarrativeProfile
}

func (value *Runtime) buildNarrativeLocked(policyProfile string) error {
	effective := value.effectiveNarrativeProfile(policyProfile)
	if effective == "" {
		value.narrativePack = nil
		value.narrativeProfile = ""
		return nil
	}
	narrativePersona := value.Persona
	if value.scenarioBundle != nil && value.scenarioBundle.Spec.ID != "" {
		narrativePersona = narrativePersona.WithProject(value.scenarioBundle.Spec.ID)
	}
	pack, err := narrative.New(narrative.Config{
		Profile:    effective,
		Persona:    narrativePersona,
		MCPEnabled: value.Config.MCPEnabled,
		Bundle:     value.scenarioBundle,
		RoleID:     value.scenarioRoleID,
	})
	if err != nil {
		return err
	}
	value.narrativePack = pack
	value.narrativeProfile = effective
	return nil
}

// SetScenarioBundle binds scenario credentials and retains the bundle so
// narrative profiles enabled at startup or via control policy hot-reload
// include synthetic bundle keys without mutating the node Persona.
func (value *Runtime) SetScenarioBundle(bundle *scenario.Bundle, roleID string) error {
	if bundle == nil {
		return nil
	}
	value.Credentials = append([]scenario.Credential(nil), bundle.Credentials...)
	value.stateMu.Lock()
	defer value.stateMu.Unlock()
	value.scenarioBundle = bundle
	value.scenarioRoleID = roleID
	return value.buildNarrativeLocked(value.policy.NarrativeProfile)
}

func NewHTTP(ctx context.Context, cfg config.Config) (*Runtime, error) {
	return New(ctx, cfg, "outbox.db")
}

func NewTerminal(ctx context.Context, cfg config.Config) (*Runtime, error) {
	return New(ctx, cfg, "terminal-outbox.db")
}

func (value *Runtime) Close() error {
	value.Client.CloseIdleConnections()
	return value.Outbox.Close()
}

func (value *Runtime) Start(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		value.syncLoop(ctx)
	}()
	return done
}

func (value *Runtime) syncLoop(ctx context.Context) {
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
			delay = nextDelay(delay)
			if value.controlRefreshes.Load() != beforeRefresh {
				// Evidence failures must not stretch the control-state interval
				// to the policy cache's expiration boundary.
				delay = value.syncInterval()
			}
			value.recordFailure(err)
		} else {
			delay = value.syncInterval()
		}
	}
}

func nextDelay(previous time.Duration) time.Duration {
	if previous < time.Second {
		return time.Second
	}
	if previous >= 30*time.Second {
		return 30 * time.Second
	}
	next := previous * 2
	if next > 30*time.Second {
		return 30 * time.Second
	}
	return next
}

func (value *Runtime) Synchronize(ctx context.Context) error {
	if err := value.acquireOperation(ctx); err != nil {
		return err
	}
	defer value.releaseOperation()
	pending, err := value.Outbox.Pending(ctx)
	if err != nil {
		return err
	}
	var terminal *Metrics
	if strings.HasSuffix(value.Config.SensorID, "-ssh") {
		snapshot := value.MetricsSnapshot()
		terminal = &snapshot
	}
	writeHeartbeat := func(pending int) error {
		heartbeat, err := json.Marshal(heartbeatInput{SensorID: value.Config.SensorID, Pending: pending, Terminal: terminal})
		if err != nil {
			return err
		}
		_, err = value.controlRequest(ctx, http.MethodPost, "/internal/v1/heartbeat", heartbeat)
		return err
	}
	if err := writeHeartbeat(pending); err != nil {
		return err
	}
	policyBody, err := value.controlRequest(ctx, http.MethodGet, "/internal/v1/policy", nil)
	if err != nil {
		return err
	}
	var policy model.Policy
	if err := decodeStrict(policyBody, &policy); err != nil || !validPolicy(policy) {
		return errors.New("control returned an invalid policy")
	}
	directivesBody, err := value.controlRequest(ctx, http.MethodGet, "/internal/v1/directives", nil)
	if err != nil {
		return err
	}
	var envelope directiveEnvelope
	if err := decodeStrict(directivesBody, &envelope); err != nil {
		return errors.New("control returned invalid directives")
	}
	directives := map[string]Directive{}
	now := value.now().Unix()
	for _, item := range envelope.Items {
		if !peerPattern.MatchString(item.PeerRef) || item.ExpiresAt <= float64(now) || item.ExpiresAt > float64(now)+8*86400 {
			return errors.New("control returned an invalid directive")
		}
		if value.Config.NodeID != "" && item.SensorID != value.Config.NodeID+"-http" && item.SensorID != value.Config.NodeID+"-ssh" {
			return errors.New("control returned a directive for another node")
		}
		// The control response includes both transports belonging to the node.
		if item.SensorID != value.Config.SensorID {
			continue
		}
		directives[item.SensorID+":"+item.PeerRef] = item
	}
	value.stateMu.Lock()
	if value.effectiveNarrativeProfile(policy.NarrativeProfile) != value.narrativeProfile {
		if err := value.buildNarrativeLocked(policy.NarrativeProfile); err != nil {
			value.stateMu.Unlock()
			return err
		}
	}
	value.policy = policy
	value.directives = directives
	value.seen = value.now()
	value.stateMu.Unlock()
	value.controlRefreshes.Add(1)
	// Updating policy before replay lets a throttled evidence endpoint recover a paused node.
	flushErr := value.flushLocked(ctx)
	remaining, err := value.Outbox.Pending(ctx)
	if err != nil {
		return errors.Join(flushErr, err)
	}
	var heartbeatErr error
	if remaining != pending {
		heartbeatErr = writeHeartbeat(remaining)
	}
	if terminal != nil {
		return errors.Join(flushErr, heartbeatErr, value.writeTerminalHealth(ctx, remaining))
	}
	return errors.Join(flushErr, heartbeatErr)
}

func validPolicy(value model.Policy) bool {
	return value.Version >= 1 && value.SamplePercent >= 0 && value.SamplePercent <= 100 &&
		(value.Mode == "observe" || value.Mode == "adaptive" || value.Mode == "paused") &&
		model.ValidNarrativeProfile(value.NarrativeProfile) &&
		(value.ExpiresAt == nil || *value.ExpiresAt > 0)
}

func decodeStrict(raw []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON document")
	}
	return nil
}

func (value *Runtime) controlRequest(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	return controlclient.Do(ctx, value.Config, value.Client, method, path, body, maxControlResponse)
}

func (value *Runtime) exchange(ctx context.Context, observation model.Observation) (model.Reply, error) {
	// Go 2.0.0 labeled virtual HTTP fetches inside SSH as HTTP evidence.
	// Persist the corrected envelope before sending so a lost acknowledgement
	// cannot create a different fingerprint on the next retry.
	if strings.HasSuffix(value.Config.SensorID, "-ssh") && observation.SensorID == value.Config.SensorID &&
		observation.Transport == "ssh" && observation.Method == "SSH" && observation.Respond && observation.Evidence != "" {
		if _, err := fernet.ParseKey(value.Config.EvidenceKey); err != nil {
			return model.Reply{}, err
		}
		opened, err := evidence.Open(value.Config.EvidenceKey, observation.Evidence)
		// A retained item can use a retired key after node.env is updated. Send
		// its original ciphertext to control's keyring; only an authenticated
		// successful control reply removes it from the durable queue.
		if err == nil && opened.Protocol == "http" && opened.Version == 1 && opened.EventID == observation.EventID &&
			opened.SensorID == observation.SensorID && strings.HasPrefix(opened.Summary, "GET ") &&
			privacy.Digest(value.Config.PrivacyKey, opened.PeerIP, 24) == observation.PeerRef {
			opened.Protocol = observation.Transport
			body, err := json.Marshal(opened)
			if err != nil {
				return model.Reply{}, err
			}
			key, err := fernet.ParseKey(value.Config.EvidenceKey)
			if err != nil {
				return model.Reply{}, err
			}
			observation.Evidence, err = key.Encrypt(body)
			if err != nil {
				return model.Reply{}, err
			}
			if err := value.Outbox.UpdateEvidence(ctx, observation.EventID.String(), observation.Evidence); err != nil {
				return model.Reply{}, err
			}
			slog.Info("legacy_ssh_evidence_repaired", "component", "sensor")
		}
	}
	payload, err := json.Marshal(observation)
	if err != nil {
		return model.Reply{}, err
	}
	raw, err := value.controlRequest(ctx, http.MethodPost, "/internal/v1/interact", payload)
	if err != nil {
		return model.Reply{}, err
	}
	var reply model.Reply
	if err := decodeStrict(raw, &reply); err != nil {
		return model.Reply{}, fmt.Errorf("invalid control reply: %w", err)
	}
	if err := reply.Validate(); err != nil {
		return model.Reply{}, fmt.Errorf("invalid control reply: %w", err)
	}
	if err := value.Outbox.Remove(ctx, observation.EventID.String()); err != nil {
		return model.Reply{}, err
	}
	return reply, nil
}

func (value *Runtime) flushLocked(ctx context.Context) error {
	_, _, err := value.replayLocked(ctx, uuid.Nil)
	return err
}

func (value *Runtime) Deliver(ctx context.Context, observation model.Observation) (model.Reply, error) {
	completed := make(chan model.Reply, 1)
	value.waitingMu.Lock()
	if _, exists := value.waiting[observation.EventID]; exists {
		value.waitingMu.Unlock()
		return model.FallbackReply(), errors.New("observation already has a waiting caller")
	}
	value.waiting[observation.EventID] = completed
	value.waitingMu.Unlock()
	defer func() {
		value.waitingMu.Lock()
		delete(value.waiting, observation.EventID)
		value.waitingMu.Unlock()
	}()
	if err := value.Outbox.Put(ctx, observation); err != nil {
		return model.Reply{}, err
	}
	if err := value.acquireOperation(ctx); err != nil {
		select {
		case reply := <-completed:
			return reply, nil
		default:
		}
		return model.FallbackReply(), err
	}
	defer value.releaseOperation()
	select {
	case reply := <-completed:
		return reply, nil
	default:
	}
	reply, delivered, err := value.replayLocked(ctx, observation.EventID)
	if delivered {
		return reply, nil
	}
	return model.FallbackReply(), errors.Join(err, errors.New("observation remains queued"))
}

func (value *Runtime) acquireOperation(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case value.operation <- struct{}{}:
		if err := ctx.Err(); err != nil {
			value.releaseOperation()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (value *Runtime) releaseOperation() { <-value.operation }

func (value *Runtime) replayLocked(ctx context.Context, target uuid.UUID) (model.Reply, bool, error) {
	started := time.Now()
	blocked := map[delivery.Lane]bool{}
	var replayErr error
	for attempts := 0; attempts < maxReplayAttempts && (!blocked[delivery.OrdinaryLane] || !blocked[delivery.LifecycleLane]); {
		if err := ctx.Err(); err != nil {
			return model.Reply{}, false, errors.Join(replayErr, err)
		}
		// A slow valid request may finish. The elapsed budget only prevents
		// starting more work; it never makes the first item fail forever.
		if attempts > 0 && time.Since(started) >= replayStartBudget {
			break
		}
		lane := delivery.OrdinaryLane
		if value.replaySlot == 4 {
			lane = delivery.LifecycleLane
		}
		value.replaySlot = (value.replaySlot + 1) % 5
		if blocked[lane] {
			continue
		}
		observation, found, err := value.Outbox.Next(ctx, lane, value.now())
		if err != nil {
			var stored *delivery.StoredRecordError
			if !errors.As(err, &stored) {
				return model.Reply{}, false, errors.Join(replayErr, err)
			}
			attempts++
			if deferErr := value.deferPayload(ctx, stored.ID, 0); deferErr != nil {
				return model.Reply{}, false, errors.Join(replayErr, err, deferErr)
			}
			replayErr = errors.Join(replayErr, err)
			continue
		}
		if !found {
			blocked[lane] = true
			continue
		}
		attempts++
		reply, err := value.exchange(ctx, observation)
		if err != nil {
			replayErr = errors.Join(replayErr, err)
			var status *controlclient.StatusError
			var stored *delivery.StoredRecordError
			if errors.As(err, &stored) {
				if deferErr := value.deferPayload(ctx, stored.ID, 0); deferErr != nil {
					return model.Reply{}, false, errors.Join(replayErr, deferErr)
				}
			} else if errors.As(err, &status) && (status.Status == http.StatusBadRequest ||
				status.Status == http.StatusConflict || status.Status == http.StatusUnprocessableEntity) {
				if deferErr := value.deferPayload(ctx, observation.EventID.String(), status.Status); deferErr != nil {
					return model.Reply{}, false, errors.Join(replayErr, deferErr)
				}
			} else if errors.As(err, &status) && (status.Status == http.StatusTooManyRequests || status.Status == http.StatusServiceUnavailable) {
				if retryErr := value.Outbox.RetryLater(ctx, observation.EventID.String(), status.Status, status.RetryAfter, value.now()); retryErr != nil {
					return model.Reply{}, false, errors.Join(replayErr, retryErr)
				}
				blocked[lane] = true
			} else {
				// Endpoint, credentials and capacity failures retain the head
				// for retry without blocking the other traffic class.
				blocked[lane] = true
			}
			continue
		}
		value.waitingMu.Lock()
		if completed := value.waiting[observation.EventID]; completed != nil {
			select {
			case completed <- reply:
			default:
			}
		}
		value.waitingMu.Unlock()
		if observation.EventID == target {
			return reply, true, nil
		}
	}
	return model.Reply{}, false, replayErr
}

func (value *Runtime) deferPayload(ctx context.Context, id string, status int) error {
	if err := value.Outbox.Defer(ctx, id, status, value.now().Add(payloadRetryDelay)); err != nil {
		return err
	}
	value.Increment("errors")
	slog.Warn("sensor_payload_retry_deferred", "component", "sensor", "status", status)
	return nil
}

func (value *Runtime) Observation(peer, sessionKey, transport string, target model.Target,
	signals []model.Signal, method model.Method, canary string) model.Observation {
	if signals == nil {
		signals = []model.Signal{}
	}
	return model.Observation{
		EventID: uuid.New(), SensorID: value.Config.SensorID,
		SessionKey: sessionKey, PeerRef: privacy.Digest(value.Config.PrivacyKey, peer, 24),
		Transport: transport, Target: target, Signals: signals, Method: method, Canary: canary,
		Respond: transport == "http",
	}
}

func (value *Runtime) Record(ctx context.Context, peer string, observation model.Observation, summary, raw string, terminal *model.TerminalCapture) error {
	sealed, err := evidence.Capture(value.Config.EvidenceKey, peer, observation.Transport,
		summary, raw, observation.EventID, observation.SensorID, terminal)
	if err != nil {
		return err
	}
	observation.Evidence = sealed
	_, err = value.Deliver(ctx, observation)
	return err
}

// correlationRef links one planted credential across nodes and protocols. The
// cluster-wide key is preferred; PrivacyKey is per-node and kept only as a
// documented single-node fallback.
func (value *Runtime) CorrelationRef(credentialID string) string {
	key := value.Config.CorrelationKey
	if key == "" {
		key = value.Config.PrivacyKey
	}
	if credentialID == "" || key == "" {
		return ""
	}
	return privacy.CredentialRef(key, credentialID)
}

// CorrelationScheme names the derivation behind CorrelationRef. A fallback
// deployment is explicitly marked so a chain can never silently look complete.
func (value *Runtime) CorrelationScheme() string {
	if value.Config.CorrelationKey != "" {
		return model.KeySchemeDerived
	}
	return model.KeySchemeFallback
}

func (value *Runtime) Blocked(peer string) bool {
	peerRef := privacy.Digest(value.Config.PrivacyKey, peer, 24)
	return value.BlockedRef(peerRef)
}

func (value *Runtime) BlockedRef(peerRef string) bool {
	value.stateMu.RLock()
	defer value.stateMu.RUnlock()
	item, ok := value.directives[value.Config.SensorID+":"+peerRef]
	return ok && item.ExpiresAt > float64(value.now().Unix())
}

func (value *Runtime) Policy() (model.Policy, bool) {
	value.stateMu.RLock()
	defer value.stateMu.RUnlock()
	return value.policy, value.now().Sub(value.seen) <= policyStaleAfter
}

func (value *Runtime) Paused() bool {
	policy, fresh := value.Policy()
	return !fresh || policy.Mode == "paused"
}

func (value *Runtime) Healthy() bool {
	_, fresh := value.Policy()
	return fresh && value.Inflight.Load() < 64
}

func (value *Runtime) MetricsSnapshot() Metrics {
	value.metricsMu.Lock()
	defer value.metricsMu.Unlock()
	return value.Metrics
}

func (value *Runtime) Increment(field string) {
	value.metricsMu.Lock()
	defer value.metricsMu.Unlock()
	switch field {
	case "connections":
		value.Metrics.Connections++
	case "commands":
		value.Metrics.Commands++
	case "rejected":
		value.Metrics.Rejected++
	case "errors":
		value.Metrics.Errors++
	}
}

func (value *Runtime) SetConnections(count int64) {
	value.metricsMu.Lock()
	value.Metrics.Connections = count
	value.metricsMu.Unlock()
}

func (value *Runtime) recordFailure(err error) {
	value.Failures.Add(1)
	value.LastError.Store(safeError(err))
	slog.Warn("node_control_unavailable", "component", "sensor", "delivery", "queued", "error_class", "control")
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

type terminalHealth struct {
	Updated                  float64             `json:"updated"`
	Pending                  int                 `json:"pending"`
	DeliveryFailures         uint64              `json:"delivery_failures"`
	Terminal                 Metrics             `json:"terminal"`
	Listening                bool                `json:"listening"`
	Queue                    delivery.QueueStats `json:"queue"`
	LifecycleRateLimited     uint64              `json:"lifecycle_rate_limited"`
	LifecycleCaptureFailures uint64              `json:"lifecycle_capture_failures"`
}

func (value *Runtime) SetListening(listening bool) { value.listening.Store(listening) }

func (value *Runtime) LifecycleAdmissionLimited() {
	count := value.LifecycleRateLimited.Add(1)
	if count == 1 || count%128 == 0 {
		slog.Warn("ssh_lifecycle_admission_limited", "component", "terminal", "connections", count)
	}
}

func (value *Runtime) writeTerminalHealth(ctx context.Context, pending int) error {
	stats, err := value.Outbox.Stats(ctx)
	if err != nil {
		return err
	}
	document := terminalHealth{
		Updated: model.Epoch(value.now()), Pending: pending,
		DeliveryFailures: value.Failures.Load(), Terminal: value.MetricsSnapshot(),
		Listening: value.listening.Load(), Queue: stats,
		LifecycleRateLimited: value.LifecycleRateLimited.Load(), LifecycleCaptureFailures: value.LifecycleCaptureFailures.Load(),
	}
	raw, err := json.Marshal(document)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	temp, err := os.CreateTemp(value.Config.StateDir, ".terminal-health-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(raw); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	target := filepath.Join(value.Config.StateDir, "terminal-health.json")
	if err := os.Rename(name, target); err != nil {
		return err
	}
	return nil
}
