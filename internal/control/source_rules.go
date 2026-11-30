package control

import (
	"errors"
	"net/http"

	"github.com/Coff0xc/agentharbor/internal/api"
	"github.com/Coff0xc/agentharbor/internal/store"
)

func (value *Server) sourceRulesRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/source-rules", value.admin(http.HandlerFunc(value.listSourceRules)))
	mux.Handle("GET /api/v1/sessions/{session_id}/source-rules", value.admin(http.HandlerFunc(value.sessionSourceRules)))
	mux.Handle("PUT /api/v1/sessions/{session_id}/source-rules/{source_ref}", value.admin(http.HandlerFunc(value.changeSourceRule)))
	mux.Handle("DELETE /api/v1/source-rules/{source_ref}", value.admin(http.HandlerFunc(value.revokeSourceRule)))
}

func (value *Server) sourceRuleError(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrSourceRuleInvalid):
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
	case errors.Is(err, store.ErrSourceRuleMissing):
		api.Error(writer, http.StatusNotFound, "source_rule_not_found")
	case errors.Is(err, store.ErrSourceUnobserved):
		api.Error(writer, http.StatusConflict, "source_not_observed")
	case errors.Is(err, store.ErrSourceRuleConflict):
		api.Error(writer, http.StatusConflict, "source_rule_version_conflict")
	case errors.Is(err, store.ErrSourceRuleCapacity):
		api.Error(writer, http.StatusServiceUnavailable, "source_rule_capacity_reached")
	default:
		value.storageError(writer, err)
	}
}

func (value *Server) listSourceRules(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	status := query.Get("status")
	if status == "" {
		status = "active"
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
	items, err := value.Store.ListSourceRules(request.Context(), status, limit, offset)
	if err != nil {
		value.sourceRuleError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, map[string]any{"items": items, "limit": limit, "offset": offset, "status": status})
}

func (value *Server) sessionSourceRules(writer http.ResponseWriter, request *http.Request) {
	sessionID, ok := pathUUID(writer, request)
	if !ok {
		return
	}
	state, err := value.Store.SourceRuleState(request.Context(), sessionID)
	if err != nil {
		value.sourceRuleError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, state)
}

func (value *Server) changeSourceRule(writer http.ResponseWriter, request *http.Request) {
	sessionID, ok := pathUUID(writer, request)
	if !ok {
		return
	}
	var change store.SourceRuleChange
	if !api.DecodeJSON(writer, request, &change, api.MaxDocumentBody) {
		return
	}
	item, err := value.Store.ChangeSourceRule(request.Context(), sessionID, request.PathValue("source_ref"), change)
	if err != nil {
		value.sourceRuleError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, item)
}

func (value *Server) revokeSourceRule(writer http.ResponseWriter, request *http.Request) {
	expected, err := queryInt(request.URL.Query().Get("expected_version"), 0, 1, 1<<30)
	if err != nil || expected == 0 {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	item, err := value.Store.RevokeSourceRule(request.Context(), request.PathValue("source_ref"), expected)
	if err != nil {
		value.sourceRuleError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, item)
}
