package control

import (
	"errors"
	"github.com/Coff0xc/agentharbor/internal/api"
	"github.com/Coff0xc/agentharbor/internal/notify"
	"github.com/Coff0xc/agentharbor/internal/store"
	"net/http"
	"strings"
)

func (value *Server) operationsRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/decoys", value.admin(http.HandlerFunc(value.decoys)))
	mux.Handle("POST /api/v1/decoys", value.admin(http.HandlerFunc(value.createDecoy)))
	mux.Handle("POST /api/v1/decoys/{id}/{action}", value.admin(http.HandlerFunc(value.changeDecoy)))
	mux.Handle("DELETE /api/v1/decoys/{id}", value.admin(http.HandlerFunc(value.deleteDecoy)))
	mux.Handle("GET /api/v1/decoys/{id}/hits", value.admin(http.HandlerFunc(value.decoyHits)))
	mux.Handle("PUT /api/v1/decoys/{id}/publication", value.admin(http.HandlerFunc(value.changeDecoyPublication)))
	mux.Handle("PUT /api/v1/decoy-hits/{id}", value.admin(http.HandlerFunc(value.classifyDecoyHit)))
	mux.Handle("GET /api/v1/connectors", value.admin(http.HandlerFunc(value.connectors)))
	mux.Handle("PUT /api/v1/connectors/{id}", value.admin(http.HandlerFunc(value.saveConnector)))
	mux.Handle("POST /api/v1/connectors/{id}/revoke", value.admin(http.HandlerFunc(value.connectorRevoke)))
	mux.Handle("GET /api/v1/deliveries", value.admin(http.HandlerFunc(value.deliveries)))
	mux.Handle("POST /api/v1/deliveries/{id}/{action}", value.admin(http.HandlerFunc(value.deliveryAction)))
	mux.Handle("GET /api/v1/approvals", value.approver(http.HandlerFunc(value.approvals)))
	mux.Handle("POST /api/v1/approvals/connectors/{id}/{action}", value.approver(http.HandlerFunc(value.connectorApprove)))
	mux.Handle("POST /api/v1/approvals/deliveries/{id}/{action}", value.approver(http.HandlerFunc(value.deliveryApprove)))
}
func (value *Server) approver(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if value.Config.ApproverToken == "" {
			api.Error(w, 503, "approver_not_configured")
			return
		}
		if !api.RequireBearer(r, value.Config.ApproverToken) {
			value.authFailed.Add(1)
			api.Error(w, 401, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}
func (value *Server) operationsError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrOperationMissing):
		api.Error(w, 404, "operation_not_found")
	case errors.Is(err, store.ErrStateConflict):
		api.Error(w, 409, "operation_conflict")
	case errors.Is(err, store.ErrOperationCapacity):
		api.Error(w, 503, "operation_capacity")
	case errors.Is(err, store.ErrInvalidDecoyPublication):
		api.Error(w, 422, "validation_failed")
	default:
		value.storageError(w, err)
	}
}
func (value *Server) decoys(w http.ResponseWriter, r *http.Request) {
	items, err := value.Store.ListDecoys(r.Context(), "")
	if err != nil {
		value.operationsError(w, err)
		return
	}
	api.JSON(w, 200, map[string]any{"items": items})
}
func (value *Server) createDecoy(w http.ResponseWriter, r *http.Request) {
	var input store.DecoyInput
	if !api.DecodeJSON(w, r, &input, api.MaxDocumentBody) {
		return
	}
	if err := input.Validate(); err != nil {
		api.Error(w, 422, "validation_failed")
		return
	}
	if err := value.Registry.Required(r.Context(), input.NodeID); err != nil {
		value.nodeError(w, err)
		return
	}
	item, err := value.Store.CreateDecoy(r.Context(), input)
	if err != nil {
		value.operationsError(w, err)
		return
	}
	api.JSON(w, 201, item)
}
func (value *Server) changeDecoy(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	if action != "rotate" && action != "revoke" {
		api.Error(w, 422, "validation_failed")
		return
	}
	value.decoyTransition(w, r, action)
}
func (value *Server) deleteDecoy(w http.ResponseWriter, r *http.Request) {
	value.decoyTransition(w, r, "delete")
}
func (value *Server) decoyTransition(w http.ResponseWriter, r *http.Request, action string) {
	var input struct {
		ExpectedVersion int `json:"expected_version"`
	}
	if !api.DecodeJSON(w, r, &input, api.MaxDocumentBody) {
		return
	}
	if !validUUID(r.PathValue("id")) || input.ExpectedVersion < 1 {
		api.Error(w, 422, "validation_failed")
		return
	}
	if err := value.Store.ChangeDecoy(r.Context(), r.PathValue("id"), action, input.ExpectedVersion); err != nil {
		value.operationsError(w, err)
		return
	}
	api.JSON(w, 200, map[string]any{"status": "ok"})
}
func (value *Server) decoyHits(w http.ResponseWriter, r *http.Request) {
	if !validUUID(r.PathValue("id")) {
		api.Error(w, 422, "validation_failed")
		return
	}
	items, err := value.Store.DecoyHits(r.Context(), r.PathValue("id"))
	if err != nil {
		value.operationsError(w, err)
		return
	}
	api.JSON(w, 200, map[string]any{"items": items})
}
func (value *Server) changeDecoyPublication(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Discoverable    *bool `json:"discoverable"`
		ExpectedVersion *int  `json:"expected_version"`
	}
	if !api.DecodeJSON(w, r, &input, api.MaxDocumentBody) {
		return
	}
	if !validUUID(r.PathValue("id")) || input.Discoverable == nil || input.ExpectedVersion == nil || *input.ExpectedVersion < 0 || *input.ExpectedVersion > 1<<30 {
		api.Error(w, 422, "validation_failed")
		return
	}
	item, err := value.Store.ChangeDecoyPublication(r.Context(), r.PathValue("id"), *input.Discoverable, *input.ExpectedVersion)
	if err != nil {
		value.operationsError(w, err)
		return
	}
	api.JSON(w, 200, item)
}
func (value *Server) classifyDecoyHit(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Disposition string `json:"disposition"`
	}
	if !api.DecodeJSON(w, r, &input, api.MaxDocumentBody) {
		return
	}
	if input.Disposition != "benign" && input.Disposition != "malicious" && input.Disposition != "unknown" {
		api.Error(w, 422, "validation_failed")
		return
	}
	if err := value.Store.ClassifyHit(r.Context(), r.PathValue("id"), input.Disposition); err != nil {
		value.operationsError(w, err)
		return
	}
	api.JSON(w, 200, map[string]any{"status": "ok"})
}
func (value *Server) connectors(w http.ResponseWriter, r *http.Request) {
	items, err := value.Notifications.List(r.Context())
	if err != nil {
		value.operationsError(w, err)
		return
	}
	api.JSON(w, 200, map[string]any{"items": items, "approver_configured": value.Config.ApproverToken != ""})
}
func (value *Server) saveConnector(w http.ResponseWriter, r *http.Request) {
	var input notify.Input
	if !api.DecodeJSON(w, r, &input, api.MaxDocumentBody) {
		return
	}
	if !validUUID(r.PathValue("id")) || notify.Validate(input) != nil {
		api.Error(w, 422, "validation_failed")
		return
	}
	item, err := value.Notifications.Save(r.Context(), r.PathValue("id"), input)
	if err != nil {
		value.operationsError(w, err)
		return
	}
	api.JSON(w, 200, item)
}
func (value *Server) connectorRevoke(w http.ResponseWriter, r *http.Request) {
	value.connectorTransition(w, r, "revoke")
}
func (value *Server) connectorApprove(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	if action != "approve" && action != "reject" {
		api.Error(w, 422, "validation_failed")
		return
	}
	value.connectorTransition(w, r, action)
}
func (value *Server) connectorTransition(w http.ResponseWriter, r *http.Request, action string) {
	var input struct {
		ExpectedVersion int `json:"expected_version"`
	}
	if !api.DecodeJSON(w, r, &input, api.MaxDocumentBody) {
		return
	}
	if !validUUID(r.PathValue("id")) || input.ExpectedVersion < 1 {
		api.Error(w, 422, "validation_failed")
		return
	}
	if err := value.Notifications.Transition(r.Context(), r.PathValue("id"), action, input.ExpectedVersion); err != nil {
		value.operationsError(w, err)
		return
	}
	api.JSON(w, 200, map[string]any{"status": "ok"})
}
func (value *Server) deliveries(w http.ResponseWriter, r *http.Request) {
	items, err := value.Notifications.Deliveries(r.Context())
	if err != nil {
		value.operationsError(w, err)
		return
	}
	counts, err := value.Notifications.Metrics(r.Context())
	if err != nil {
		value.operationsError(w, err)
		return
	}
	api.JSON(w, 200, map[string]any{"items": items, "counts": counts})
}
func (value *Server) deliveryAction(w http.ResponseWriter, r *http.Request) {
	value.deliveryTransition(w, r, false)
}
func (value *Server) deliveryApprove(w http.ResponseWriter, r *http.Request) {
	value.deliveryTransition(w, r, true)
}
func (value *Server) deliveryTransition(w http.ResponseWriter, r *http.Request, approve bool) {
	action := r.PathValue("action")

	if (approve && action != "replay" && action != "reject") || (!approve && action != "replay" && action != "cancel") || len(r.PathValue("id")) > 200 || strings.ContainsAny(r.PathValue("id"), "\x00\r\n") {
		api.Error(w, 422, "validation_failed")
		return
	}
	if err := value.Notifications.ChangeDelivery(r.Context(), r.PathValue("id"), action, approve); err != nil {
		value.operationsError(w, err)
		return
	}
	api.JSON(w, 200, map[string]any{"status": "ok"})
}
func (value *Server) approvals(w http.ResponseWriter, r *http.Request) {
	connectors, err := value.Notifications.List(r.Context())
	if err != nil {
		value.operationsError(w, err)
		return
	}
	pending := []notify.Connector{}
	for _, item := range connectors {
		if item.Status == "pending_approval" {
			pending = append(pending, item)
		}
	}
	deliveries, err := value.Notifications.Deliveries(r.Context(), "replay_approval")
	if err != nil {
		value.operationsError(w, err)
		return
	}
	api.JSON(w, 200, map[string]any{"items": pending, "deliveries": deliveries})
}
