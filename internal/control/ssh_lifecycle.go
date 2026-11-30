package control

import (
	"errors"
	"net/http"

	"github.com/Coff0xc/agentharbor/internal/api"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/store"
)

func (value *Server) sshLifecycleRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/ssh-connections", value.admin(http.HandlerFunc(value.sshConnections)))
	mux.Handle("POST /api/v1/ssh-connections/{connection_id}/evidence", value.admin(http.HandlerFunc(value.sshConnectionEvidence)))
}

func (value *Server) sshConnections(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	nodeID, sourceFilter := query.Get("node_id"), query.Get("source_filter")
	limit, limitErr := queryInt(query.Get("limit"), 50, 1, 200)
	offset, offsetErr := queryInt(query.Get("offset"), 0, 0, 10000)
	if nodeID != "" && !validNodeID(nodeID) || !store.ValidSourceFilter(sourceFilter) || limitErr != nil || offsetErr != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	items, err := value.Store.ListSSHConnections(request.Context(), nodeID, limit, offset, sourceFilter)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, map[string]any{"items": items, "limit": limit, "offset": offset})
}

func (value *Server) sshConnectionEvidence(writer http.ResponseWriter, request *http.Request) {
	id := request.PathValue("connection_id")
	if !validUUID(id) {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	connection, records, err := value.Store.ReadSSHLifecycle(request.Context(), id)
	if errors.Is(err, store.ErrSSHLifecycleMissing) {
		api.Error(writer, http.StatusNotFound, "connection_not_found")
		return
	}
	if err != nil {
		value.storageError(writer, err)
		return
	}
	type result struct {
		EventID     string             `json:"event_id"`
		ReceivedAt  float64            `json:"received_at"`
		Lifecycle   model.SSHLifecycle `json:"lifecycle"`
		Observation model.Evidence     `json:"observation"`
	}
	items := []result{}
	for _, record := range records {
		opened, err := value.Registry.OpenEvidence(request.Context(), connection.NodeID, record.Sealed)
		fingerprint, fingerprintErr := record.Lifecycle.Fingerprint()
		if err != nil || fingerprintErr != nil || opened.InputSHA256 != fingerprint ||
			opened.EventID.String() != record.EventID || opened.SensorID != connection.SensorID ||
			opened.Protocol != "ssh" || opened.Terminal != nil || opened.ObservedAt != record.ObservedAt ||
			privacy.Digest(value.Config.PrivacyKey, "source-v1:"+opened.PeerIP, 32) != connection.SourceRef {
			api.Error(writer, http.StatusServiceUnavailable, "evidence_integrity_failed")
			return
		}
		items = append(items, result{record.EventID, record.ReceivedAt, record.Lifecycle, opened})
	}
	api.JSON(writer, http.StatusOK, map[string]any{"connection": connection, "items": items})
}
