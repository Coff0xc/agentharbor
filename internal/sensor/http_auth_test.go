package sensor

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/scenario"
)

func TestHTTPPlantedAuthorizationRecordsCredentialUse(t *testing.T) {
	fixture := newSensorFixture(t, false, 120)
	key := "sk-ah-" + strings.Repeat("ef", 32)
	fixture.runtime.Credentials = []scenario.Credential{{
		ID: "cred-http-1", PlacementID: "place-web", TokenSHA256: scenario.TokenHash(key),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}}
	response := performRequest(fixture.runtime, http.MethodGet, "/", nil, "203.0.113.80:2048",
		map[string]string{"Authorization": "Bearer " + key})
	if response.Code == http.StatusUnauthorized {
		t.Fatal("web honeypot rejected a planted bearer instead of tagging it")
	}
	var signals, target string
	if err := fixture.database.DB.QueryRow(`SELECT signals, target FROM events ORDER BY created DESC LIMIT 1`).Scan(&signals, &target); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(signals, "planted_credential") {
		t.Fatalf("planted HTTP authorization was not tagged: signals=%s target=%s", signals, target)
	}
}

func TestHTTPUnmatchedAuthorizationDoesNotKeepSecret(t *testing.T) {
	fixture := newSensorFixture(t, false, 120)
	secret := "unmatched-bearer-value"
	basic := base64.StdEncoding.EncodeToString([]byte("deploy:" + secret))
	response := performRequest(fixture.runtime, http.MethodGet, "/", nil, "203.0.113.81:2048",
		map[string]string{"Authorization": "Basic " + basic})
	if response.Code == 0 {
		t.Fatal("request was not handled")
	}
	var observation model.Observation
	raw, err := json.Marshal(observation)
	if err != nil {
		t.Fatal(err)
	}
	_ = raw
	var sealed, signals string
	if err := fixture.database.DB.QueryRow(`SELECT e.sealed, v.signals FROM events v JOIN event_evidence e ON e.event_id=v.id ORDER BY v.created DESC LIMIT 1`).Scan(&sealed, &signals); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, secret) || strings.Contains(signals, "planted_credential") {
		t.Fatalf("unmatched HTTP secret leaked or was tagged planted: signals=%s", signals)
	}
}
