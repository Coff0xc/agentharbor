package control

import (
	"net/http"
	"time"

	"github.com/Coff0xc/agentharbor/internal/api"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/store"
)

func (value *Server) activityGroups(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	nodeID, filter := query.Get("node_id"), query.Get("source_filter")
	limit, limitErr := queryInt(query.Get("limit"), 20, 1, 200)
	offset, offsetErr := queryInt(query.Get("offset"), 0, 0, 10000)
	if nodeID != "" && !validNodeID(nodeID) || !store.ValidSourceFilter(filter) || limitErr != nil || offsetErr != nil {
		api.Error(writer, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	now := model.Epoch(time.Now())
	groups, commands, err := value.Store.ActivityGroups(request.Context(), nodeID, filter, now-86400, now, limit, offset)
	if err != nil {
		value.storageError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, map[string]any{"items": groups, "commands": commands,
		"window_start": now - 86400, "server_time": now, "limit": limit, "offset": offset})
}
