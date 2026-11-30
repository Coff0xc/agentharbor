package engine

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/persona"
	"github.com/Coff0xc/agentharbor/internal/store"

	"github.com/google/uuid"
)

func TestResolvedDecoyRecordsGeneratedNotDelivered(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, filepath.Join(t.TempDir(), "control.db"), strings.Repeat("a", 48))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := database.DB.Exec(`INSERT INTO nodes(id,label,token_hash,persona_seed,version,created,revoked,evidence_key)
		VALUES('lab','Lab',?,?,1,0,0,'')`, strings.Repeat("d", 64), strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
	decoy, err := database.CreateDecoy(ctx, store.DecoyInput{NodeID: "lab", Transport: "http", Label: "config", Body: "synthetic", MediaType: "text/plain"})
	if err != nil {
		t.Fatal(err)
	}
	value := Engine{Store: database, MaxEvents: 100, Persona: persona.FromSeed(strings.Repeat("a", 64), 2222, 8080), NodeID: "lab"}
	obs := model.Observation{EventID: uuid.New(), SensorID: "lab-http", SessionKey: strings.Repeat("1", 64),
		PeerRef: strings.Repeat("2", 24), Transport: "http", Target: "managed_decoy", Method: "GET",
		Signals: []model.Signal{}, Respond: true, DecoyLocator: decoy.Locator}
	reply, err := value.Interact(ctx, obs, obs.PeerRef)
	if err != nil || reply.Status != 200 {
		t.Fatalf("resolve: %+v %v", reply, err)
	}
	var outcome, delivery string
	if err := database.DB.QueryRow("SELECT outcome,delivery_state FROM decoy_hit_outcomes WHERE event_id=?", obs.EventID.String()).Scan(&outcome, &delivery); err != nil {
		t.Fatal(err)
	}
	// resolved only proves content generation; the sensor must later prove a write.
	if outcome != "resolved" || delivery != "generated" {
		t.Fatalf("resolved was promoted to delivery: outcome=%s delivery=%s", outcome, delivery)
	}
}
