package control

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/Coff0xc/agentharbor/internal/api"
	"github.com/Coff0xc/agentharbor/internal/investigation"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/nodes"
	"github.com/Coff0xc/agentharbor/internal/store"
)

func (value *Server) overview(writer http.ResponseWriter, request *http.Request) {
	result, err := value.Store.Overview(request.Context())
	if err != nil {
		value.storageError(writer, err)
		return
	}
	runtime, err := value.runtimeStatus(request.Context())
	if err != nil {
		value.storageError(writer, err)
		return
	}
	result["runtime_status"] = runtime
	counters := value.Broker.Counters()
	result["model"] = map[string]any{
		"enabled": value.Config.LLMURL != "", "configured": value.Config.LLMURL != "", "daily_limit": value.Config.LLMDailyCalls,
		"successes": counters.Successes, "failures": counters.Failures, "skipped": counters.Skipped,
	}
	api.JSON(writer, http.StatusOK, result)
}

func (value *Server) sessions(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	sourceFilter := query.Get("source_filter")
	if !store.ValidSourceFilter(sourceFilter) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	classification := query.Get("classification")
	if classification != "" && classification != "unknown" && classification != "automation" && classification != "suspected_agent" {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	limit, err := queryInt(query.Get("limit"), 50, 1, 200)
	if err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	offset, err := queryInt(query.Get("offset"), 0, 0, 10000)
	if err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	nodeID := query.Get("node_id")
	if nodeID != "" && !validNodeID(nodeID) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	items, err := value.Store.SessionsWithSourceFilter(request.Context(), classification, limit, offset, nodeID, sourceFilter)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, map[string]any{"items": items, "offset": offset, "limit": limit})
}

func (value *Server) session(writer http.ResponseWriter, request *http.Request) {
	sessionID := request.PathValue("session_id")
	if !validUUID(sessionID) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	after, err := queryInt(request.URL.Query().Get("after"), 0, 0, 1<<30)
	if err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	result, found, err := value.Store.Session(request.Context(), sessionID, after)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	if !found {
		api.Error(writer, http.StatusNotFound, "session_not_found")
		return
	}
	api.JSON(writer, http.StatusOK, result)
}

func (value *Server) analysis(writer http.ResponseWriter, request *http.Request) {
	sessionID, ok := pathUUID(writer, request)
	if !ok {
		return
	}
	result, err := value.Investigation.Analysis(request.Context(), sessionID)
	if err != nil {
		value.investigationError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, result)
}

func (value *Server) evidence(writer http.ResponseWriter, request *http.Request) {
	sessionID, ok := pathUUID(writer, request)
	if !ok {
		return
	}
	after, err := queryInt(request.URL.Query().Get("after"), 0, 0, 1<<30)
	if err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	result, err := value.Investigation.Evidence(request.Context(), sessionID, after)
	if err != nil {
		value.investigationError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, result)
}

func (value *Server) report(writer http.ResponseWriter, request *http.Request) {
	sessionID, ok := pathUUID(writer, request)
	if !ok {
		return
	}
	after, err := queryInt(request.URL.Query().Get("after"), 0, 0, 1<<30)
	if err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	through, err := investigation.ParseThrough(request.URL.Query().Get("through"))
	if err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	result, err := value.Investigation.Report(request.Context(), sessionID, after, through)
	if err != nil {
		value.investigationError(writer, err)
		return
	}
	writer.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"investigation-%s.json\"", sessionID))
	api.JSON(writer, http.StatusOK, result)
}

func (value *Server) contain(writer http.ResponseWriter, request *http.Request) {
	sessionID, ok := pathUUID(writer, request)
	if !ok {
		return
	}
	var change investigation.ContainmentChange
	if !api.DecodeJSON(writer, request, &change, api.MaxDocumentBody) {
		return
	}
	result, err := value.Investigation.Contain(request.Context(), sessionID, change.TTLSeconds)
	if err != nil {
		value.investigationError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, result)
}

func (value *Server) release(writer http.ResponseWriter, request *http.Request) {
	sessionID, ok := pathUUID(writer, request)
	if !ok {
		return
	}
	if err := value.Investigation.Release(request.Context(), sessionID); err != nil {
		value.investigationError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, map[string]string{"status": "released"})
}

func (value *Server) alerts(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	sourceFilter := query.Get("source_filter")
	if !store.ValidSourceFilter(sourceFilter) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	status := query.Get("status")
	if status != "" && status != "open" && status != "acknowledged" && status != "closed" {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	limit, err := queryInt(query.Get("limit"), 50, 1, 200)
	if err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	offset, err := queryInt(query.Get("offset"), 0, 0, 10000)
	if err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	items, err := value.Store.AlertsWithSourceFilter(request.Context(), status, limit, offset, sourceFilter)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, map[string]any{"items": items, "offset": offset, "limit": limit})
}

func (value *Server) alert(writer http.ResponseWriter, request *http.Request) {
	alertID := request.PathValue("alert_id")
	if !validUUID(alertID) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	var change investigation.AlertChange
	if !api.DecodeJSON(writer, request, &change, api.MaxDocumentBody) {
		return
	}
	result, err := value.Investigation.ChangeAlert(request.Context(), alertID, change)
	if err != nil {
		value.investigationError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, result)
}

func (value *Server) policy(writer http.ResponseWriter, request *http.Request) {
	result, err := value.Store.Policy(request.Context(), "")
	if err != nil {
		value.storageError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, result)
}

func (value *Server) changePolicy(writer http.ResponseWriter, request *http.Request) {
	value.changePolicyFor(writer, request, "")
}

func (value *Server) changeNodePolicy(writer http.ResponseWriter, request *http.Request) {
	nodeID := request.PathValue("node_id")
	if !validNodeID(nodeID) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	if err := value.Registry.Required(request.Context(), nodeID); err != nil {
		value.nodeError(writer, err)
		return
	}
	value.changePolicyFor(writer, request, nodeID)
}

func (value *Server) changePolicyFor(writer http.ResponseWriter, request *http.Request, nodeID string) {
	var change model.PolicyChange
	if !api.DecodeJSON(writer, request, &change, api.MaxDocumentBody) {
		return
	}
	if err := change.Validate(); err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	result, changed, err := value.Store.ChangePolicy(request.Context(), change, nodeID)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	if !changed {
		api.Error(writer, http.StatusConflict, "policy_version_conflict")
		return
	}
	api.JSON(writer, http.StatusOK, result)
}

func (value *Server) nodePolicyAdmin(writer http.ResponseWriter, request *http.Request) {
	nodeID := request.PathValue("node_id")
	if !validNodeID(nodeID) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	if err := value.Registry.Required(request.Context(), nodeID); err != nil {
		value.nodeError(writer, err)
		return
	}
	result, err := value.Store.Policy(request.Context(), nodeID)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, result)
}

func (value *Server) resetNodePolicy(writer http.ResponseWriter, request *http.Request) {
	nodeID := request.PathValue("node_id")
	if !validNodeID(nodeID) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	expected, err := queryInt(request.URL.Query().Get("expected_version"), 0, 1, 1<<30)
	if err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	result, err := value.Registry.ResetPolicy(request.Context(), nodeID, expected)
	if err != nil {
		value.nodeError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, result)
}

func (value *Server) listNodes(writer http.ResponseWriter, request *http.Request) {
	items, err := value.Registry.List(request.Context())
	if err != nil {
		value.storageError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, map[string]any{"items": items})
}

func (value *Server) createNode(writer http.ResponseWriter, request *http.Request) {
	var input nodes.CreateInput
	if !api.DecodeJSON(writer, request, &input, api.MaxDocumentBody) {
		return
	}
	result, err := value.Registry.Create(request.Context(), input)
	if err != nil {
		switch {
		case errors.Is(err, nodes.ErrConflict), errors.Is(err, nodes.ErrCapacity), errors.Is(err, nodes.ErrNotFound):
			value.nodeError(writer, err)
		default:
			api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		}
		return
	}
	api.JSON(writer, http.StatusCreated, result)
}

func (value *Server) rotateNode(writer http.ResponseWriter, request *http.Request) {
	nodeID := request.PathValue("node_id")
	if !validNodeID(nodeID) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	if err := value.Registry.Required(request.Context(), nodeID); err != nil {
		value.nodeError(writer, err)
		return
	}
	var input nodes.VersionInput
	if !api.DecodeJSON(writer, request, &input, api.MaxDocumentBody) {
		return
	}
	if input.ExpectedVersion < 1 {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	result, err := value.Registry.Credential(request.Context(), nodeID, input.ExpectedVersion, true)
	if err != nil {
		value.nodeError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, result)
}

func (value *Server) rotateNodeEvidenceKey(writer http.ResponseWriter, request *http.Request) {
	nodeID := request.PathValue("node_id")
	if !validNodeID(nodeID) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	var input nodes.VersionInput
	if !api.DecodeJSON(writer, request, &input, api.MaxDocumentBody) {
		return
	}
	if input.ExpectedVersion < 1 {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	result, err := value.Registry.RotateEvidenceKey(request.Context(), nodeID, input.ExpectedVersion)
	if err != nil {
		value.nodeError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, result)
}

func (value *Server) revokeNode(writer http.ResponseWriter, request *http.Request) {
	nodeID := request.PathValue("node_id")
	if !validNodeID(nodeID) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	if err := value.Registry.Required(request.Context(), nodeID); err != nil {
		value.nodeError(writer, err)
		return
	}
	expected, err := queryInt(request.URL.Query().Get("expected_version"), 0, 1, 1<<30)
	if err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	result, err := value.Registry.Credential(request.Context(), nodeID, expected, false)
	if err != nil {
		value.nodeError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, result)
}

func (value *Server) exportEvents(writer http.ResponseWriter, request *http.Request) {
	limit, err := queryInt(request.URL.Query().Get("limit"), 1000, 1, 10000)
	if err != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	if err := value.Store.Write(request.Context(), func(tx *sql.Tx) error {
		return value.Store.Audit(request.Context(), tx, "events_exported", map[string]any{"limit": limit})
	}); err != nil {
		value.storageError(writer, err)
		return
	}
	rows, err := value.Store.ExportRows(request.Context(), limit)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	writer.Header().Set("Content-Type", "application/x-ndjson")
	writer.Header().Set("Content-Disposition", "attachment; filename=\"agentharbor-events.jsonl\"")
	writer.WriteHeader(http.StatusOK)
	encoder := json.NewEncoder(writer)
	for _, row := range rows {
		if err := encoder.Encode(row); err != nil {
			return
		}
	}
}

func (value *Server) audit(writer http.ResponseWriter, request *http.Request) {
	valid, err := value.Store.VerifyAudit(request.Context())
	if err != nil {
		value.storageError(writer, err)
		return
	}
	items, err := value.Store.AuditEntries(request.Context())
	if err != nil {
		value.storageError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, map[string]any{"valid": valid, "items": items})
}

func (value *Server) nodeError(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, nodes.ErrNotFound):
		api.Error(writer, http.StatusNotFound, "node_not_found")
	case errors.Is(err, nodes.ErrConflict):
		api.Error(writer, http.StatusConflict, "node_conflict")
	case errors.Is(err, nodes.ErrEvidenceKeyCapacity):
		api.Error(writer, http.StatusConflict, "evidence_key_history_full")
	case errors.Is(err, nodes.ErrCapacity):
		api.Error(writer, http.StatusConflict, "node_capacity_reached")
	case errors.Is(err, nodes.ErrRevoked):
		api.Error(writer, http.StatusConflict, "node_revoked")
	default:
		value.storageError(writer, err)
	}
}

func (value *Server) investigationError(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, investigation.ErrNotFound):
		api.Error(writer, http.StatusNotFound, "record_not_found")
	case errors.Is(err, investigation.ErrConflict):
		api.Error(writer, http.StatusConflict, "record_conflict")
	default:
		slog.Error("evidence_or_investigation_failed", "component", "control", "error_class", "integrity")
		value.ingestFail.Add(1)
		api.Error(writer, http.StatusServiceUnavailable, "evidence_integrity_failed")
	}
}

func pathUUID(writer http.ResponseWriter, request *http.Request) (string, bool) {
	raw := request.PathValue("session_id")
	if !validUUID(raw) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return "", false
	}
	return raw, true
}

func queryInt(raw string, fallback, minimum, maximum int) (int, error) {
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < minimum || value > maximum {
		return 0, errors.New("invalid integer")
	}
	return value, nil
}

func validNodeID(raw string) bool {
	if len(raw) < 1 || len(raw) > 32 || strings.TrimSpace(raw) != raw {
		return false
	}
	first := raw[0]
	if (first < 'a' || first > 'z') && (first < '0' || first > '9') {
		return false
	}
	for _, r := range raw[1:] {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}
