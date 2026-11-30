package control

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Coff0xc/agentharbor/internal/api"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/insider"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/store"

	"github.com/google/uuid"
)

func (value *Server) recordAgentAction(writer http.ResponseWriter, request *http.Request) {
	identity, registered := identityFrom(request.Context())
	if !registered {
		api.Error(writer, http.StatusForbidden, "registered_node_required")
		return
	}
	var action insider.Action
	if !api.DecodeJSON(writer, request, &action, api.MaxDocumentBody) {
		return
	}
	now := time.Now()
	if err := action.ValidateWindow(now, time.Duration(value.Config.RetentionDays)*24*time.Hour); err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	resource, err := insider.NormalizeResource(action.Resource)
	if err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	agentRef := privacy.Digest(value.Config.PrivacyKey, "agent-v1:"+action.AgentID, 32)
	principalRef := privacy.Digest(value.Config.PrivacyKey, "principal-v1:"+action.Principal, 32)
	executionID := action.ExecutionID
	if executionID == "" {
		executionID = action.EventID
	}
	executionRef := privacy.Digest(value.Config.PrivacyKey, "execution-v1:"+executionID, 32)
	resourceRef := privacy.Digest(value.Config.PrivacyKey, "resource-v1:"+resource, 32)
	baseline, err := value.Store.AgentBaseline(request.Context(), identity.ID, agentRef)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	recent, err := value.Store.CountAgentActions(request.Context(), identity.ID, agentRef,
		float64(now.Add(-insider.WindowSeconds*time.Second).UnixNano())/1e9)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	var evaluationBaseline *insider.Baseline
	if baseline != nil {
		evaluationBaseline = &insider.Baseline{
			NodeID: baseline.NodeID, AgentRef: baseline.AgentRef,
			AllowedActions: baseline.AllowedActions, ResourcePrefixes: baseline.ResourcePrefixes,
			DecoyPrefixes: baseline.DecoyPrefixes, MaxActionsPer10Min: baseline.MaxActionsPer10Min,
			Version: baseline.Version, Updated: baseline.Updated,
		}
	}
	assessment := insider.Evaluate(resource, action.Action, action.Purpose, action.Decoy, evaluationBaseline, recent)
	eventID, err := uuid.Parse(action.EventID)
	if err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	raw, err := json.Marshal(action)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	summary := "agent " + safeAgentField(action.AgentID) + " principal " + safeAgentField(action.Principal) +
		" action " + action.Action + " resource " + resource
	sealed, err := evidence.Capture(identity.EvidenceKey, api.Peer(request), "agent", summary, string(raw),
		eventID, identity.ID+"-agent", nil)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	sourceRef := action.SourceRef
	if sourceRef == "" {
		sourceRef = privacy.Digest(value.Config.PrivacyKey, "agent-source-v1:"+api.Peer(request), 24)
	}
	record := store.AgentEventRecord{
		DecoyLocator: action.DecoyLocator, ID: action.EventID, NodeID: identity.ID, AgentRef: agentRef, PrincipalRef: principalRef,
		ExecutionRef: executionRef, Action: action.Action, ResourceRef: resourceRef, SourceRef: sourceRef,
		Decoy: containsString(assessment.Reasons, "decoy_resource_accessed"),
		Risk:  assessment.Risk, Decision: assessment.Decision, Reasons: assessment.Reasons,
		Evidence: sealed, Created: float64(now.UnixNano()) / 1e9,
	}
	stored, inserted, err := value.Store.InsertAgentEvent(request.Context(), record, value.Config.MaxEvents)
	if errors.Is(err, store.ErrOperationCapacity) {
		api.Error(writer, http.StatusServiceUnavailable, "capacity_reached")
		return
	}
	if err != nil {
		value.storageError(writer, err)
		return
	}
	if !inserted && (stored.NodeID != record.NodeID || stored.AgentRef != record.AgentRef ||
		stored.PrincipalRef != record.PrincipalRef || stored.ExecutionRef != record.ExecutionRef ||
		stored.Action != record.Action ||
		stored.ResourceRef != record.ResourceRef || stored.SourceRef != record.SourceRef ||
		stored.Decoy != record.Decoy) {
		api.Error(writer, http.StatusConflict, "agent_event_conflict")
		return
	}
	managedReply := model.Reply{Status: 404, Body: "The requested resource is not available.\n", MediaType: "text/plain", Source: "rules"}
	if action.DecoyLocator != "" {
		err := value.Store.Write(request.Context(), func(tx *sql.Tx) error {
			decoy, generation, err := value.Store.ResolveLocatorTx(request.Context(), tx, identity.ID, "agent", action.DecoyLocator)
			if errors.Is(err, store.ErrOperationMissing) {
				return nil
			}
			if err != nil {
				return err
			}
			outcome, deliveryState := "unavailable", "unknown"
			if decoy.Status == "active" && generation == decoy.Version {
				managedReply = model.Reply{Status: 200, Body: decoy.Body, MediaType: decoy.MediaType, Source: "rules"}
				outcome, deliveryState = "resolved", "generated"
			}
			if !inserted {
				return nil
			}
			return value.Store.RecordDecoyOutcomeTx(request.Context(), tx, stored.ID, outcome, deliveryState, strings.ToUpper(action.Action))
		})
		if err != nil {
			value.storageError(writer, err)
			return
		}
	}
	api.JSON(writer, http.StatusAccepted, map[string]any{
		"reply":    managedReply,
		"event_id": stored.ID, "decision": stored.Decision, "risk": stored.Risk,
		"reasons": stored.Reasons, "decoy": stored.Decoy,
		"pause_recommended": stored.Decision == "contain_recommended", "duplicate": !inserted,
	})
}

func (value *Server) changeAgentBaselineByRef(writer http.ResponseWriter, request *http.Request) {
	agentRef := request.PathValue("agent_ref")
	if !validAgentRef(agentRef) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	var input insider.BaselineInput
	if !api.DecodeJSON(writer, request, &input, api.MaxDocumentBody) {
		return
	}
	if !validNodeID(input.NodeID) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	if err := input.Normalize(); err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	if err := value.Registry.Required(request.Context(), input.NodeID); err != nil {
		value.nodeError(writer, err)
		return
	}
	record := store.AgentBaselineRecord{
		NodeID: input.NodeID, AgentRef: agentRef,
		AllowedActions: input.AllowedActions, ResourcePrefixes: input.ResourcePrefixes,
		DecoyPrefixes: input.DecoyPrefixes, MaxActionsPer10Min: input.MaxActionsPer10Min,
	}
	result, err := value.Store.SaveAgentBaseline(request.Context(), record, input.ExpectedVersion)
	if errors.Is(err, store.ErrAgentBaselineConflict) {
		api.Error(writer, http.StatusConflict, "agent_baseline_conflict")
		return
	}
	if err != nil {
		value.storageError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, result)
}

func validAgentRef(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, character := range value {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func (value *Server) listAgentBaselines(writer http.ResponseWriter, request *http.Request) {
	items, err := value.Store.ListAgentBaselines(request.Context())
	if err != nil {
		value.storageError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, map[string]any{"items": items})
}

func (value *Server) changeAgentBaseline(writer http.ResponseWriter, request *http.Request) {
	agentID := request.PathValue("agent_id")
	if !insider.ValidIdentifier(agentID) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	var input insider.BaselineInput
	if !api.DecodeJSON(writer, request, &input, api.MaxDocumentBody) {
		return
	}
	if !validNodeID(input.NodeID) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	if err := input.Normalize(); err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	if err := value.Registry.Required(request.Context(), input.NodeID); err != nil {
		value.nodeError(writer, err)
		return
	}
	record := store.AgentBaselineRecord{
		NodeID:         input.NodeID,
		AgentRef:       privacy.Digest(value.Config.PrivacyKey, "agent-v1:"+agentID, 32),
		AllowedActions: input.AllowedActions, ResourcePrefixes: input.ResourcePrefixes,
		DecoyPrefixes: input.DecoyPrefixes, MaxActionsPer10Min: input.MaxActionsPer10Min,
	}
	result, err := value.Store.SaveAgentBaseline(request.Context(), record, input.ExpectedVersion)
	if errors.Is(err, store.ErrAgentBaselineConflict) {
		api.Error(writer, http.StatusConflict, "agent_baseline_conflict")
		return
	}
	if err != nil {
		value.storageError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, result)
}

func (value *Server) listAgentEvents(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	nodeID := query.Get("node_id")
	if nodeID != "" && !validNodeID(nodeID) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	decision := query.Get("decision")
	if decision != "" && decision != "observed" && decision != "review" && decision != "contain_recommended" {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	limit, err := queryInt(query.Get("limit"), 50, 1, 200)
	if err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	offset, err := queryInt(query.Get("offset"), 0, 0, 100000)
	if err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	items, err := value.Store.ListAgentEvents(request.Context(), nodeID, decision, limit, offset)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, map[string]any{"items": items, "limit": limit, "offset": offset})
}

func (value *Server) agentEventEvidence(writer http.ResponseWriter, request *http.Request) {
	eventID := request.PathValue("event_id")
	if !validUUID(eventID) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	record, found, err := value.Store.AgentEvent(request.Context(), eventID)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	if !found {
		api.Error(writer, http.StatusNotFound, "record_not_found")
		return
	}
	opened, err := value.Registry.OpenEvidence(request.Context(), record.NodeID, record.Evidence)
	if err != nil {
		value.investigationError(writer, err)
		return
	}
	storedEventID, parseErr := uuid.Parse(record.ID)
	if parseErr != nil || opened.EventID != storedEventID || opened.SensorID != record.NodeID+"-agent" || opened.Protocol != "agent" {
		value.investigationError(writer, errors.New("agent evidence binding mismatch"))
		return
	}
	if err := value.Store.Write(request.Context(), func(tx *sql.Tx) error {
		return value.Store.Audit(request.Context(), tx, "agent_evidence_read", map[string]any{"event_id": eventID})
	}); err != nil {
		value.storageError(writer, err)
		return
	}
	record.Evidence = ""
	api.JSON(writer, http.StatusOK, map[string]any{"event": record, "observation": opened})
}

func safeAgentField(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 128 {
		value = value[:128]
	}
	return value
}

func containsString(values []string, needle string) bool {
	for _, value := range values {
		if value == needle {
			return true
		}
	}
	return false
}
