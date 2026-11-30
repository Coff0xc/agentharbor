package control

import (
	"net/http"

	"github.com/Coff0xc/agentharbor/internal/api"
)

func (value *Server) sourceIdentity(writer http.ResponseWriter, request *http.Request) {
	sessionID, ok := pathUUID(writer, request)
	if !ok {
		return
	}
	result, err := value.Investigation.SourceIdentity(request.Context(), sessionID)
	if err != nil {
		value.investigationError(writer, err)
		return
	}
	api.JSON(writer, http.StatusOK, result)
}
