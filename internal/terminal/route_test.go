package terminal

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/sensor"
)

func TestDeclaredRouteServesDownstreamContentAndRecordsEvent(t *testing.T) {
	control := &capturedControl{}
	hub := httptest.NewServer(control)
	defer hub.Close()
	cfg := config.Defaults()
	cfg.StateDir, cfg.SensorID = t.TempDir(), "ops-ssh"
	cfg.SensorToken, cfg.PrivacyKey = strings.Repeat("s", 40), strings.Repeat("p", 40)
	cfg.ControlURL = hub.URL
	key, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg.EvidenceKey = key
	runtime, err := sensor.NewTerminal(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	runtime.ScenarioRoutes = map[string]sensor.ScenarioRoute{
		"portal.internal": {Role: "portal", Port: 80, Files: map[string]string{
			"/backups/application.env": "OPENAI_API_KEY=sk-ah-planted\n",
		}},
	}
	if err := runtime.Synchronize(context.Background()); err != nil {
		t.Fatal(err)
	}
	state := &connectionState{server: &Server{Runtime: runtime, Persona: runtime.Persona},
		peer: "203.0.113.60", session: strings.Repeat("a", 64), started: time.Now(), ctx: context.Background()}
	parsed, _ := url.Parse("http://portal.internal/backups/application.env")
	result, err := state.fetchScenarioRoute(context.Background(), parsed, runtime.ScenarioRoutes["portal.internal"], model.Method("GET"))
	if err != nil || !strings.Contains(result.Stdout, "sk-ah-planted") {
		t.Fatalf("route fetch: %+v %v", result, err)
	}
	control.mu.Lock()
	defer control.mu.Unlock()
	found := false
	for _, observation := range control.observations {
		record, err := evidence.Open(cfg.EvidenceKey, observation.Evidence)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(record.Summary, "route=portal") {
			found = true
		}
		if strings.Contains(record.Summary, "sk-ah-planted") {
			t.Fatal("route content leaked into the event summary")
		}
	}
	if !found {
		t.Fatal("declared connectivity event was not recorded")
	}
	// The resolver refuses undeclared hosts.
	if _, ok := runtime.ScenarioRoutes["evil.internal"]; ok {
		t.Fatal("undeclared host appeared in routes")
	}
}
