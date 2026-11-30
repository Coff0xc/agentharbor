package sensor

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/scenario"

	"github.com/google/uuid"
)

func TestHTTPPlantedCredentialBecomesCorrelationKey(t *testing.T) {
	fixture := newSensorFixture(t, false, 120)
	key := "sk-ah-" + strings.Repeat("12", 32)
	fixture.runtime.Credentials = []scenario.Credential{{
		ID: "cred-corr-1", PlacementID: "place-web", TokenSHA256: scenario.TokenHash(key),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}}
	performRequest(fixture.runtime, http.MethodGet, "/", nil, "203.0.113.90:2048",
		map[string]string{"Authorization": "Bearer " + key})
	var correlation string
	if err := fixture.database.DB.QueryRow("SELECT correlation_key FROM sessions ORDER BY first_seen DESC LIMIT 1").Scan(&correlation); err != nil {
		t.Fatal(err)
	}
	if len(correlation) != 32 {
		t.Fatalf("planted credential did not become the primary correlation key: %q", correlation)
	}
	// A second request from a different IP and UA still joins the same chain.
	performRequest(fixture.runtime, http.MethodGet, "/", nil, "198.51.100.7:9999",
		map[string]string{"Authorization": "Bearer " + key, "User-Agent": "other-client"})
	var joined int
	if err := fixture.database.DB.QueryRow("SELECT COUNT(*) FROM sessions WHERE correlation_key=?", correlation).Scan(&joined); err != nil || joined < 1 {
		t.Fatalf("correlation chain lost: joined=%d err=%v", joined, err)
	}
}

func TestUnattributedHTTPRequestHasNoCorrelationKey(t *testing.T) {
	fixture := newSensorFixture(t, false, 120)
	performRequest(fixture.runtime, http.MethodGet, "/", nil, "203.0.113.91:2048", nil)
	var correlation string
	if err := fixture.database.DB.QueryRow("SELECT correlation_key FROM sessions ORDER BY first_seen DESC LIMIT 1").Scan(&correlation); err != nil {
		t.Fatal(err)
	}
	if correlation != "" {
		t.Fatalf("an unmatched request invented a token chain: %q", correlation)
	}
}

func TestReportDeliveryPostsWriteReceipt(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	var body []byte
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/internal/v1/delivery" {
			body, _ = io.ReadAll(r.Body)
		}
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer hub.Close()
	cfg := config.Defaults()
	cfg.StateDir, cfg.SensorID = t.TempDir(), "edge-01-http"
	cfg.SensorToken, cfg.PrivacyKey = strings.Repeat("s", 40), strings.Repeat("p", 40)
	evidenceKey, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg.EvidenceKey = evidenceKey
	if err != nil {
		t.Fatal(err)
	}
	cfg.ControlURL, cfg.ControlAllowHTTP = hub.URL, true
	runtime, err := NewHTTP(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	observation := runtime.Observation("203.0.113.92", strings.Repeat("a", 64), "http", "managed_decoy", nil, "GET", "")
	runtime.reportDelivery(context.Background(), observation, "write_succeeded")
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 1 || paths[0] != "/internal/v1/delivery" {
		t.Fatalf("unexpected control calls: %v", paths)
	}
	var input map[string]string
	if err := json.Unmarshal(body, &input); err != nil {
		t.Fatal(err)
	}
	if input["event_id"] != observation.EventID.String() || input["delivery_state"] != "write_succeeded" {
		t.Fatalf("receipt body=%s", body)
	}
}

func TestReportDeliverySkipsNonDecoyTargets(t *testing.T) {
	runtime := &Runtime{Config: config.Defaults()}
	observation := model.Observation{EventID: uuid.New(), Target: "root"}
	runtime.reportDelivery(context.Background(), observation, "write_succeeded")
}
