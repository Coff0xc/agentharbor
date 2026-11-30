package engine

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/Coff0xc/agentharbor/internal/canonical"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/store"
)

func decoyTransport(obs model.Observation) string {
	if obs.Transport == "ssh" {
		return "http"
	}
	return obs.Transport
}

func (value *Engine) discoveryReplyTx(ctx context.Context, tx *sql.Tx, obs model.Observation, reply *model.Reply, replay bool) ([]store.DiscoverableDecoy, error) {
	if !obs.Respond || reply.Status != 200 || reply.MediaType != "application/json" || (obs.Target != "config" && obs.Target != "projects") {
		return nil, nil
	}
	items, err := value.Store.DiscoverableDecoysTx(ctx, tx, value.NodeID)
	if err != nil {
		return nil, err
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal([]byte(reply.Body), &document); err != nil {
		return nil, err
	}
	if obs.Target == "projects" {
		_, previouslyLinked := document["configuration"]
		delete(document, "configuration")
		if len(items) > 0 && (!replay || previouslyLinked) {
			document["configuration"] = json.RawMessage(`"/config.json"`)
		}
	} else {
		type attachment struct {
			Name string `json:"name"`
			Path string `json:"path"`
		}
		previous := map[string]bool{}
		if replay {
			var attachments []attachment
			if raw, exists := document["attachments"]; exists {
				if err := json.Unmarshal(raw, &attachments); err != nil {
					return nil, err
				}
				for _, item := range attachments {
					previous[item.Path] = true
				}
			}
		}
		delete(document, "attachments")
		attachments := []attachment{}
		published := []store.DiscoverableDecoy{}
		for _, item := range items {
			// A replay may remove stale links, but must not publish unrecorded new ones.
			if !replay || previous[item.Locator] {
				attachments = append(attachments, attachment{Name: item.Label, Path: item.Locator})
				published = append(published, item)
			}
		}
		if len(attachments) > 0 {
			encoded, err := canonical.Marshal(attachments)
			if err != nil {
				return nil, err
			}
			document["attachments"] = encoded
		}
		items = published
	}
	encoded, err := canonical.Marshal(document)
	if err != nil {
		return nil, err
	}
	reply.Body = string(encoded)
	if replay || obs.Target != "config" || obs.Method == "HEAD" {
		return nil, nil
	}
	return items, nil
}
