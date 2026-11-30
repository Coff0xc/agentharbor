package control

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Coff0xc/agentharbor/internal/api"
	"github.com/Coff0xc/agentharbor/internal/gateway"
	"github.com/Coff0xc/agentharbor/internal/store"
)

type gatewayRuleInput struct {
	ID              string          `json:"id"`
	Priority        int             `json:"priority"`
	Action          string          `json:"action"`
	Reason          string          `json:"reason"`
	TTLSeconds      int             `json:"ttl_seconds"`
	Match           json.RawMessage `json:"match"`
	Honeypot        string          `json:"honeypot"`
	Enabled         bool            `json:"enabled"`
	ExpectedUpdated float64         `json:"expected_updated"`
}

func (value *Server) listGatewayRules(w http.ResponseWriter, r *http.Request) {
	rules, err := value.Store.GatewayRules(r.Context())
	if err != nil {
		value.storageError(w, err)
		return
	}
	api.JSON(w, http.StatusOK, map[string]any{"items": rules})
}

func (value *Server) saveGatewayRule(w http.ResponseWriter, r *http.Request) {
	var input gatewayRuleInput
	if !api.DecodeJSON(w, r, &input, api.MaxDocumentBody) {
		return
	}
	var match struct {
		SourceCIDRs []string `json:"source_cidrs"`
		SNI         []string `json:"sni"`
		UserAgent   []string `json:"user_agent"`
		Paths       []string `json:"paths"`
	}
	if len(input.Match) > 0 {
		if err := json.Unmarshal(input.Match, &match); err != nil {
			api.Error(w, http.StatusUnprocessableEntity, "validation_failed")
			return
		}
	}
	rule := gateway.Rule{ID: input.ID, Priority: input.Priority, Action: gateway.Action(input.Action), Reason: input.Reason,
		TTL: time.Duration(input.TTLSeconds) * time.Second, SourceCIDRs: match.SourceCIDRs, SNI: match.SNI,
		UserAgent: match.UserAgent, Paths: match.Paths, Honeypot: input.Honeypot, Enabled: input.Enabled}
	if err := gateway.ValidateRule(rule); err != nil {
		api.Error(w, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	if input.Priority < 0 || input.Priority > 10000 {
		api.Error(w, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	row := store.GatewayRuleRow{ID: input.ID, Priority: input.Priority, Action: string(rule.Action), Reason: rule.Reason,
		TTLSeconds: input.TTLSeconds, Match: input.Match, Honeypot: rule.Honeypot, Enabled: rule.Enabled}
	if err := value.Store.SaveGatewayRule(r.Context(), row, input.ExpectedUpdated); err != nil {
		if errors.Is(err, store.ErrGatewayRuleConflict) {
			api.Error(w, http.StatusConflict, "version_conflict")
			return
		}
		value.storageError(w, err)
		return
	}
	api.JSON(w, http.StatusOK, map[string]any{"id": input.ID, "saved": true})
}

func (value *Server) deleteGatewayRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if len(id) == 0 || len(id) > 64 {
		api.Error(w, http.StatusUnprocessableEntity, "validation_failed")
		return
	}
	if err := value.Store.DeleteGatewayRule(r.Context(), id); err != nil {
		if errors.Is(err, errors.New("gateway rule not found")) {
			api.Error(w, http.StatusNotFound, "not_found")
			return
		}
		value.storageError(w, err)
		return
	}
	api.JSON(w, http.StatusOK, map[string]any{"id": id, "deleted": true})
}

func (value *Server) gatewayDecisions(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := parseIntDefault(raw, 200, 1, 1000)
		if err != nil {
			api.Error(w, http.StatusUnprocessableEntity, "validation_failed")
			return
		}
		limit = parsed
	}
	items, err := value.Store.GatewayDecisions(r.Context(), limit)
	if err != nil {
		value.storageError(w, err)
		return
	}
	api.JSON(w, http.StatusOK, map[string]any{"items": items})
}

func parseIntDefault(raw string, def, min, max int) (int, error) {
	if raw == "" {
		return def, nil
	}
	n := 0
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, errors.New("not a number")
		}
		n = n*10 + int(c-'0')
		if n > max {
			return 0, errors.New("too large")
		}
	}
	if n < min {
		return 0, errors.New("too small")
	}
	return n, nil
}
