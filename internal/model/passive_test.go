package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/canonical"
	"github.com/google/uuid"
)

func TestPassiveObservationValidation(t *testing.T) {
	for _, test := range []struct {
		name, transport         string
		passive, respond, valid bool
	}{
		{"passive_http", "http", true, false, true},
		{"active_response", "http", true, true, false},
		{"passive_ssh", "ssh", true, false, false},
		{"active_ssh", "ssh", true, true, false},
		{"mcp_protocol", "http", false, false, true},
		{"legacy_ssh", "ssh", false, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			obs := Observation{EventID: uuid.New(), SensorID: "test-http", SessionKey: strings.Repeat("a", 64), PeerRef: strings.Repeat("b", 24), Transport: test.transport, Target: "unknown", Method: "POST", Passive: test.passive, Respond: test.respond}
			if err := obs.Validate(); (err == nil) != test.valid {
				t.Fatalf("valid=%v error=%v", test.valid, err)
			}
		})
	}
}

func TestPassiveFalsePreservesLegacyObservationFingerprint(t *testing.T) {
	legacy := []byte(fmt.Sprintf(`{"event_id":"fef231ee-1a46-4cc9-a22e-1df2cd116090","sensor_id":"legacy-http","session_key":"%s","peer_ref":"%s","transport":"http","target":"unknown","method":"POST","signals":[],"canary":"","respond":false,"evidence":""}`, strings.Repeat("a", 64), strings.Repeat("b", 24)))
	var obs Observation
	var fields map[string]any
	if err := json.Unmarshal(legacy, &obs); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(legacy, &fields); err != nil {
		t.Fatal(err)
	}
	before, err := canonical.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	after, err := canonical.Marshal(obs)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Passive || !bytes.Equal(before, after) || bytes.Contains(after, []byte(`"passive"`)) {
		t.Fatalf("legacy canonical bytes changed: before=%s after=%s", before, after)
	}
	obs.Passive = true
	encoded, err := json.Marshal(obs)
	if err != nil || !bytes.Contains(encoded, []byte(`"passive":true`)) {
		t.Fatalf("passive state was not serialized: %s %v", encoded, err)
	}
	var replayed Observation
	if err := json.Unmarshal(encoded, &replayed); err != nil || !replayed.Passive || replayed.Respond {
		t.Fatalf("replay lost passive contract: %+v %v", replayed, err)
	}
}
