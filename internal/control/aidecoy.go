package control

import (
	"database/sql"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/Coff0xc/agentharbor/internal/aidecoy"
	"github.com/Coff0xc/agentharbor/internal/api"
	"github.com/Coff0xc/agentharbor/internal/decoyjournal"
	"github.com/Coff0xc/agentharbor/internal/scenario"
)

func (value *Server) aiDecoyRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/ai-decoy", value.admin(http.HandlerFunc(value.aiDecoyOverview)))
	mux.Handle("POST /api/v1/ai-decoy/events/{event_id}/evidence", value.admin(http.HandlerFunc(value.aiDecoyEvidence)))
}

func openAIJournal() (*decoyjournal.Journal, error) {
	return decoyjournal.ReadOnly(os.Getenv("TRAP_AIDECOY_DATABASE"), os.Getenv("TRAP_AIDECOY_EVIDENCE_KEY"))
}

func (value *Server) aiDecoyOverview(w http.ResponseWriter, r *http.Request) {
	if os.Getenv("TRAP_AIDECOY_DATABASE") == "" {
		api.JSON(w, 200, map[string]any{"configured": false, "items": []aidecoy.Event{}})
		return
	}
	journal, err := openAIJournal()
	if err != nil {
		api.Error(w, 503, "ai_journal_unavailable")
		return
	}
	defer journal.Close()
	stats, err := journal.Stats(r.Context())
	if err != nil {
		api.Error(w, 503, "ai_journal_unavailable")
		return
	}
	items, err := journal.List(r.Context(), 100)
	if err != nil {
		api.Error(w, 503, "ai_journal_integrity_failed")
		return
	}
	for index := range items {
		items[index].PeerIP = ""
		items[index].Excerpt = ""
		items[index].UserAgent = ""
	}
	var spec *scenario.Spec
	var credentials *scenario.CredentialStatus
	warnings := []string{}
	if stats.Remaining == 0 {
		warnings = append(warnings, "journal_full")
	} else if int64(stats.Events)*100 >= int64(stats.Capacity)*80 {
		warnings = append(warnings, "journal_capacity_high")
	}
	if file := os.Getenv("TRAP_AIDECOY_GATEWAY"); file != "" {
		gateway, err := scenario.LoadGateway(file)
		if err != nil {
			api.Error(w, 503, "ai_scenario_unavailable")
			return
		}
		spec = &gateway.Spec
		status := gateway.Status(time.Now())
		credentials = &status
		if status.Uncovered > 0 {
			warnings = append(warnings, "placements_without_active_credentials")
		}
		if status.ExpiringSoon > 0 {
			warnings = append(warnings, "credentials_expiring_soon")
		}
	} else {
		warnings = append(warnings, "credential_configuration_unavailable")
	}
	api.JSON(w, 200, map[string]any{"configured": true, "stats": stats, "scenario": spec,
		"credentials": credentials, "warnings": warnings, "deployment_confirmation": "unknown",
		"items": items, "classification": "unassessed"})
}

func (value *Server) aiDecoyEvidence(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("event_id")
	if !validUUID(id) {
		api.Error(w, 422, "validation_failed")
		return
	}
	journal, err := openAIJournal()
	if err != nil {
		api.Error(w, 503, "ai_journal_unavailable")
		return
	}
	defer journal.Close()
	event, err := journal.Get(r.Context(), id)
	if errors.Is(err, decoyjournal.ErrNotFound) {
		api.Error(w, 404, "not_found")
		return
	}
	if err != nil {
		api.Error(w, 503, "ai_journal_integrity_failed")
		return
	}
	if err := value.Store.Write(r.Context(), func(tx *sql.Tx) error {
		return value.Store.Audit(r.Context(), tx, "ai_decoy_evidence_read", map[string]any{"event_id": id})
	}); err != nil {
		value.storageError(w, err)
		return
	}
	api.JSON(w, 200, event)
}
