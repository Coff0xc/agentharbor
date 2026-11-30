package control

import (
	"errors"
	"net/http"

	"github.com/Coff0xc/agentharbor/internal/api"
	"github.com/Coff0xc/agentharbor/internal/store"
)

type deliveryInput struct {
	EventID       string `json:"event_id"`
	DeliveryState string `json:"delivery_state"`
}

// recordDelivery advances a managed-decoy hit from generated to a proven write.
// A node may only report hits from its own events; the state machine refuses to
// move backwards, and a written byte still does not prove a client read it.
func (value *Server) recordDelivery(writer http.ResponseWriter, request *http.Request) {
	var input deliveryInput
	if !api.DecodeJSON(writer, request, &input, 4<<10) {
		return
	}
	if !validUUID(input.EventID) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	identity, registered := identityFrom(request.Context())
	if !registered {
		api.Error(writer, http.StatusForbidden, "registered_node_required")
		return
	}
	updated, err := value.Store.RecordDecoyDelivery(request.Context(), identity.ID, input.EventID, input.DeliveryState)
	if err != nil {
		if errors.Is(err, store.ErrInvalidDelivery) {
			api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
			return
		}
		if errors.Is(err, store.ErrDeliveryForbidden) {
			api.Error(writer, http.StatusForbidden, "delivery_not_owned")
			return
		}
		value.storageError(writer, err)
		return
	}
	api.JSON(writer, http.StatusAccepted, map[string]any{"updated": updated})
}
