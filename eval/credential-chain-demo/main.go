// Command credential-chain-demo renders a synthetic credential chain with the
// same store query the control plane serves. It is evaluation data only: no
// public traffic, no planted values from production.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/store"

	"github.com/google/uuid"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	dir, err := os.MkdirTemp("", "credential-chain-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	ctx := context.Background()
	database, err := store.Open(ctx, filepath.Join(dir, "control.db"), strings.Repeat("a", 48))
	if err != nil {
		return err
	}
	defer database.Close()
	for _, id := range []string{"edge-01", "edge-02"} {
		if _, err := database.DB.Exec(`INSERT INTO nodes(id,label,token_hash,persona_seed,version,created,revoked,evidence_key)
			VALUES(?,'Synthetic node',?,?,1,0,0,'')`, id, privacy.Digest("t", id, 64), strings.Repeat("e", 64)); err != nil {
			return err
		}
	}
	key := privacy.CredentialRef(strings.Repeat("c", 48), "cred-synthetic-1")
	base := model.Epoch(time.Now().UTC().Add(-10 * time.Minute))
	root, err := appendUse(ctx, database, "edge-01", "edge-01-ssh", "ssh", key, "derived_v1", "cred-synthetic-1", "place-ops", base)
	if err != nil {
		return err
	}
	for index, item := range []struct {
		node, sensor, transport string
	}{
		{"edge-01", "edge-01-http", "http"},
		{"edge-02", "edge-02-http", "redis"},
		{"edge-02", "edge-02-ssh", "ssh"},
	} {
		if _, err := appendUse(ctx, database, item.node, item.sensor, item.transport, key, "derived_v1", "cred-synthetic-1", "place-ops", base+float64(index+1)); err != nil {
			return err
		}
	}
	// An unattributed login must stay outside the chain.
	if _, err := appendUse(ctx, database, "edge-01", "edge-01-ssh", "ssh", "", "", "", "", base+4); err != nil {
		return err
	}
	chain, err := database.TraceByEvent(ctx, root)
	if err != nil {
		return err
	}
	mixedBase := base + 60
	mixedKey := privacy.CredentialRef(strings.Repeat("c", 48), "cred-synthetic-mixed")
	mixedRoot, err := appendUse(ctx, database, "edge-01", "edge-01-ssh", "ssh", mixedKey, "derived_v1", "cred-synthetic-mixed", "place-mixed", mixedBase)
	if err != nil {
		return err
	}
	if _, err := appendUse(ctx, database, "edge-02", "edge-02-http", "redis", mixedKey, "per_node_fallback", "cred-synthetic-mixed", "place-mixed", mixedBase+1); err != nil {
		return err
	}
	mixed, err := database.TraceByEvent(ctx, mixedRoot)
	if err != nil {
		return err
	}
	document := map[string]any{
		"note":        "synthetic evaluation data; not public traffic and not a production reading",
		"date":        time.Now().UTC().Format(time.RFC3339),
		"chain":       chain,
		"mixed_chain": mixed,
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(document)
}

func appendUse(ctx context.Context, database *store.Store, nodeID, sensorID, transport, correlation, scheme, credentialID, placementID string, at float64) (string, error) {
	event := uuid.NewString()
	err := database.Write(ctx, func(tx *sql.Tx) error {
		session := store.Session{ID: uuid.NewString(), SensorID: sensorID, SessionKey: privacy.Digest("s", event, 64),
			PeerRef: strings.Repeat("p", 24), Transport: transport, CorrelationKey: correlation, KeyScheme: scheme,
			FirstSeen: at, LastSeen: at, Steps: 1, State: "observed", CWD: "/", Signals: []string{}}
		if err := database.SaveSession(ctx, tx, session); err != nil {
			return err
		}
		return database.InsertEvent(ctx, tx, store.Event{ID: event, SessionID: session.ID, Seq: 1, Created: at,
			Target: "ssh_login", Method: "SSH", Signals: []string{}, State: "observed",
			CredentialID: credentialID, PlacementID: placementID}, uuid.NewString(), nodeID, "synthetic-sealed-evidence", "")
	})
	return event, err
}
