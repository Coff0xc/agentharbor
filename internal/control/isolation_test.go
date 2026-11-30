package control

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/delivery"
	"github.com/Coff0xc/agentharbor/internal/nodes"

	"github.com/google/uuid"
)

func secondNodeToken(t *testing.T, fixture *controlFixture) string {
	t.Helper()
	created, err := fixture.server.Registry.Create(context.Background(), nodes.CreateInput{
		ID: "edge-02", Label: "Second edge", ControlURL: "https://hub.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(created["deployment_env"].(string), "\n") {
		if token, ok := strings.CutPrefix(line, "TRAP_SENSOR_TOKEN="); ok {
			return token
		}
	}
	t.Fatal("second node token missing")
	return ""
}

func TestAuthenticatedNodeRateLimitDoesNotMergeProxyPeers(t *testing.T) {
	fixture := newControlFixture(t)
	other := secondNodeToken(t, fixture)
	fixture.server.limiter = delivery.NewRateLimiter(1)
	heartbeat := func(token, sensor string, want int) {
		t.Helper()
		response := fixture.request(t, http.MethodPost, "/internal/v1/heartbeat", token, map[string]any{"sensor_id": sensor, "pending": 0})
		if response.Code != want {
			t.Fatalf("heartbeat %s: got %d want %d", sensor, response.Code, want)
		}
	}
	heartbeat(fixture.node, "edge-01-http", http.StatusOK)
	heartbeat(fixture.node, "edge-01-http", http.StatusTooManyRequests)
	heartbeat(other, "edge-02-http", http.StatusOK)
	// Invalid credentials have no authenticated node budget to consume.
	heartbeat("invalid", "edge-02-http", http.StatusUnauthorized)
	response := fixture.request(t, http.MethodGet, "/internal/v1/policy", other, nil)
	if response.Code != http.StatusOK {
		t.Fatalf("node control-state route shared heartbeat allowance: %d", response.Code)
	}
}

func TestLifecycleNodeQuotaPreservesOtherNodesAndExactRetry(t *testing.T) {
	fixture := newControlFixture(t)
	fixture.server.Config.MaxEvents = 100
	fixture.server.Config.MaxNodes = 20
	fixture.server.Config.SSHLifecycleMaxEvents = 100
	fixture.server.Config.SSHLifecycleMaxEventsPerNode = 5
	other := secondNodeToken(t, fixture)
	first := controlLifecycleObservation(t, fixture, "198.51.100.1", uuid.NewString(), "connected")
	for i := 0; i < 5; i++ {
		observation := first
		if i != 0 {
			observation = controlLifecycleObservation(t, fixture, "198.51.100.1", uuid.NewString(), "connected")
		}
		if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, observation); response.Code != http.StatusOK {
			t.Fatalf("quota rejected retained phase %d: %d", i, response.Code)
		}
	}
	extra := controlLifecycleObservation(t, fixture, "198.51.100.1", uuid.NewString(), "connected")
	if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, extra); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("node lifecycle quota not enforced: %d", response.Code)
	}
	if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, first); response.Code != http.StatusOK {
		t.Fatalf("exact retry rejected at quota: %d", response.Code)
	}
	second := *fixture
	second.node = other
	observation := controlLifecycleObservation(t, &second, "198.51.100.2", uuid.NewString(), "connected")
	if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", other, observation); response.Code != http.StatusOK {
		t.Fatalf("other node lost reserved lifecycle capacity: %d", response.Code)
	}
}
