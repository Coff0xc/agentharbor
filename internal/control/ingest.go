package control

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/Coff0xc/agentharbor/internal/api"
	"github.com/Coff0xc/agentharbor/internal/engine"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/nodes"
	"github.com/Coff0xc/agentharbor/internal/persona"
	"github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/store"
)

type heartbeatInput struct {
	SensorID string           `json:"sensor_id"`
	Pending  int              `json:"pending"`
	Terminal *TerminalMetrics `json:"terminal"`
}

func (value *Server) interact(writer http.ResponseWriter, request *http.Request) {
	var observation model.Observation
	if !api.DecodeJSON(writer, request, &observation, api.MaxEventBody) {
		return
	}
	if err := observation.Validate(); err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	identity, registered := identityFrom(request.Context())
	if registered {
		if !identity.Owns(observation.SensorID, observation.Transport) {
			value.authFailed.Add(1)
			api.Error(writer, http.StatusForbidden, "node_identity_mismatch")
			return
		}
	} else {
		owned, err := value.Registry.SensorIsRegistered(request.Context(), observation.SensorID)
		if err != nil {
			value.storageError(writer, err)
			return
		}
		if owned {
			value.authFailed.Add(1)
			api.Error(writer, http.StatusForbidden, "node_identity_mismatch")
			return
		}
	}
	sourceRef := ""
	observedAt := 0.0
	if observation.Evidence != "" {
		if !registered || identity.EvidenceKey == "" {
			api.Error(writer, http.StatusBadRequest, "registered_evidence_required")
			return
		}
		opened, err := value.Registry.OpenEvidence(request.Context(), identity.ID, observation.Evidence)
		if err != nil && !errors.Is(err, nodes.ErrInvalidEvidence) {
			value.storageError(writer, err)
			return
		}
		if err != nil || opened.EventID != observation.EventID || opened.SensorID != observation.SensorID || opened.Protocol != observation.Transport {
			api.Error(writer, http.StatusBadRequest, "invalid_evidence")
			return
		}
		sourceRef = privacy.Digest(value.Config.PrivacyKey, "source-v1:"+opened.PeerIP, 32)
		observedAt = opened.ObservedAt
		if observation.Transport == "ssh" && observation.Lifecycle == nil && (opened.Terminal != nil || opened.Summary == "SSH command") {
			observation.CommandRef = privacy.Digest(value.Config.PrivacyKey, "ssh-command-v1:"+opened.InputSHA256, 32)
		}
		if observation.Lifecycle != nil {
			fingerprint, err := observation.Lifecycle.Fingerprint()
			if err != nil || fingerprint != opened.InputSHA256 || opened.Terminal != nil {
				api.Error(writer, http.StatusBadRequest, "invalid_evidence")
				return
			}
		}
	}
	if observation.Lifecycle != nil {
		if !registered || sourceRef == "" {
			api.Error(writer, http.StatusBadRequest, "registered_evidence_required")
			return
		}
		err := value.Store.RecordSSHLifecycle(request.Context(), identity.ID, sourceRef, observation, observedAt,
			value.Config.SSHLifecycleMaxEvents, value.Config.SSHLifecycleMaxEventsPerNode)
		switch {
		case errors.Is(err, store.ErrSSHLifecycleCapacity):
			value.lifecycleCapacity.Add(1)
			writer.Header().Set("Retry-After", "60")
			api.Error(writer, http.StatusServiceUnavailable, "capacity_reached")
		case errors.Is(err, store.ErrSSHLifecycleConflict):
			api.Error(writer, http.StatusConflict, "connection_conflict")
		case err != nil:
			value.storageError(writer, err)
		default:
			api.JSON(writer, http.StatusOK, model.Reply{Status: http.StatusOK, MediaType: "text/plain", Source: "rules"})
		}
		return
	}
	selected := value.Engine
	if registered {
		selected = &engine.Engine{Store: value.Store, MaxEvents: value.Config.MaxEvents, NodeID: identity.ID,
			Persona: persona.FromSeed(identity.PersonaSeed, value.Config.SSHPort, value.Config.HTTPPort).WithProject(value.ScenarioProject)}
	}
	reply, err := selected.Interact(request.Context(), observation, sourceRef)
	if err != nil {
		switch {
		case errors.Is(err, engine.ErrCapacity):
			writer.Header().Set("Retry-After", "60")
			api.Error(writer, http.StatusServiceUnavailable, "capacity_reached")
		case errors.Is(err, engine.ErrConflict), errors.Is(err, engine.ErrDuplicateContent):
			api.Error(writer, http.StatusConflict, "session_conflict")
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			api.Error(writer, http.StatusRequestTimeout, "request_timeout")
		default:
			value.storageError(writer, err)
		}
		return
	}
	nodeID := ""
	if registered {
		nodeID = identity.ID
	}
	policy, err := value.Store.Policy(request.Context(), nodeID)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	shouldGenerate := observation.Respond && observation.Target == "unknown" && policy.Mode == "adaptive" &&
		samplePercent(observation.SessionKey) < policy.SamplePercent
	if shouldGenerate {
		if cached, found, cacheErr := value.Store.CachedReply(request.Context(), observation.EventID.String()); cacheErr != nil {
			value.storageError(writer, cacheErr)
			return
		} else if found {
			api.JSON(writer, http.StatusOK, cached)
			return
		}
		value.llmMu.Lock()
		defer value.llmMu.Unlock()
		if cached, found, cacheErr := value.Store.CachedReply(request.Context(), observation.EventID.String()); cacheErr != nil {
			value.storageError(writer, cacheErr)
			return
		} else if found {
			api.JSON(writer, http.StatusOK, cached)
			return
		}
		message, modelErr := value.Broker.Narrative(request.Context(), reply.SessionID, observation.Transport)
		if modelErr != nil {
			value.ingestFail.Add(1)
		} else if message != "" {
			reply.Body, reply.Source = message, "llm"
		}
		if err := value.Store.UpdateEventReply(request.Context(), observation.EventID.String(), reply); err != nil {
			value.storageError(writer, err)
			return
		}
	}
	api.JSON(writer, http.StatusOK, reply)
}

func (value *Server) heartbeat(writer http.ResponseWriter, request *http.Request) {
	var input heartbeatInput
	if !api.DecodeJSON(writer, request, &input, api.MaxDocumentBody) {
		return
	}
	if !validSensorID(input.SensorID) || input.Pending < 0 || input.Pending > 200000 ||
		(input.Terminal != nil && !input.Terminal.valid()) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	identity, registered := identityFrom(request.Context())
	if registered {
		if !identity.Owns(input.SensorID, "") {
			value.authFailed.Add(1)
			api.Error(writer, http.StatusForbidden, "node_identity_mismatch")
			return
		}
	} else {
		owned, err := value.Registry.SensorIsRegistered(request.Context(), input.SensorID)
		if err != nil {
			value.storageError(writer, err)
			return
		}
		if owned {
			value.authFailed.Add(1)
			api.Error(writer, http.StatusForbidden, "node_identity_mismatch")
			return
		}
	}
	if input.Terminal != nil && (!registered || len(input.SensorID) < 4 || input.SensorID[len(input.SensorID)-4:] != "-ssh") {
		api.Error(writer, http.StatusForbidden, "node_identity_mismatch")
		return
	}
	if err := value.Store.Heartbeat(request.Context(), input.SensorID, input.Pending); err != nil {
		value.storageError(writer, err)
		return
	}
	if input.Terminal != nil {
		value.terminalMu.Lock()
		value.terminals[input.SensorID] = terminalSample{seen: time.Now(), metrics: *input.Terminal}
		value.terminalMu.Unlock()
	}
	api.JSON(writer, http.StatusOK, map[string]string{"status": "ok"})
}

func (value *Server) nodePolicy(writer http.ResponseWriter, request *http.Request) {
	nodeID := ""
	if identity, ok := identityFrom(request.Context()); ok {
		nodeID = identity.ID
	}
	policy, err := value.Store.Policy(request.Context(), nodeID)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, policy)
}

func (value *Server) directives(writer http.ResponseWriter, request *http.Request) {
	nodeID := ""
	if identity, ok := identityFrom(request.Context()); ok {
		nodeID = identity.ID
	}
	items, err := value.Investigation.Directives(request.Context(), nodeID)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, map[string]any{"items": items, "server_time": model.Epoch(time.Now())})
}

func validSensorID(raw string) bool {
	if len(raw) < 1 || len(raw) > 40 {
		return false
	}
	for _, r := range raw {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

func samplePercent(sessionKey string) int {
	if len(sessionKey) < 8 {
		return 100
	}
	value, err := strconv.ParseUint(sessionKey[:8], 16, 32)
	if err != nil {
		return 100
	}
	return int(value % 100)
}
