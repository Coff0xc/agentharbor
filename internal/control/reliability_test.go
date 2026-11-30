package control

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/delivery"
	"github.com/Coff0xc/agentharbor/internal/model"

	"github.com/google/uuid"
)

func TestLifecycleSaturationRetainsEvidenceAndRecoversWithoutStarvingOrdinaryEvents(t *testing.T) {
	fixture := newControlFixture(t)
	fixture.server.Config.SSHLifecycleMaxEvents = 3
	fixture.server.Config.SSHLifecycleMaxEventsPerNode = 3
	runtime := registeredRuntime(t, fixture, "ssh")
	ctx := context.Background()
	var first model.Observation
	for index := 0; index < 3; index++ {
		observation := controlLifecycleObservation(t, fixture, "198.51.100.80", uuid.NewString(), "connected")
		if index == 0 {
			first = observation
		}
		if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, observation); response.Code != 200 {
			t.Fatalf("capacity fill: %d %s", response.Code, response.Body.String())
		}
	}
	if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, first); response.Code != 200 {
		t.Fatalf("saturation rejected exact retry: %d", response.Code)
	}
	for index := 0; index < 2; index++ {
		observation := controlLifecycleObservation(t, fixture, "198.51.100.80", uuid.NewString(), "connected")
		if err := runtime.Outbox.Put(ctx, observation); err != nil {
			t.Fatal(err)
		}
	}
	before := time.Now()
	if err := runtime.Synchronize(ctx); err == nil {
		t.Fatal("saturation was not reported")
	}
	stats, err := runtime.Outbox.Stats(ctx)
	if err != nil || stats.Lifecycle != 2 || stats.LaneRetries[delivery.LifecycleLane].Status != 503 || stats.LaneRetries[delivery.LifecycleLane].RetryAt < model.Epoch(before.Add(59*time.Second)) {
		t.Fatalf("Retry-After not durably retained: %+v %v", stats, err)
	}
	ordinary := runtime.Observation("198.51.100.80", strings.Repeat("d", 64), "ssh", "help", nil, "SSH", "")
	if err := runtime.Record(ctx, "198.51.100.80", ordinary, "SSH command", "help", nil); err != nil {
		t.Fatalf("saturated lifecycle lane starved ordinary evidence: %v", err)
	}
	metrics := fixture.request(t, http.MethodGet, "/metrics", fixture.admin, nil)
	for _, expected := range []string{
		"agentharbor_ssh_lifecycle_capacity 3\n", "agentharbor_ssh_lifecycle_retained 3\n", "agentharbor_ssh_lifecycle_remaining 0\n",
		"agentharbor_node_ssh_lifecycle_capacity{node=\"edge-01\"} 3\n",
		"agentharbor_node_ssh_lifecycle_retained{node=\"edge-01\"} 3\n",
		"agentharbor_node_ssh_lifecycle_remaining{node=\"edge-01\"} 0\n",
	} {
		if metrics.Code != 200 || !strings.Contains(metrics.Body.String(), expected) {
			t.Fatalf("missing diagnostic %q: %d %s", expected, metrics.Code, metrics.Body.String())
		}
	}
	// Increase admission capacity only; all retained evidence stays in place.
	fixture.server.Config.SSHLifecycleMaxEvents = 5
	fixture.server.Config.SSHLifecycleMaxEventsPerNode = 5
	if err := runtime.Synchronize(ctx); err != nil {
		t.Fatal(err)
	}
	if stats, err := runtime.Outbox.Stats(ctx); err != nil || stats.Lifecycle != 2 || fixture.server.lifecycleCapacity.Load() != 1 {
		t.Fatalf("new synchronization bypassed Retry-After: %+v err=%v refusals=%d", stats, err, fixture.server.lifecycleCapacity.Load())
	}
	// Advance only the persisted deadline to simulate elapsed time without a
	// one-minute test sleep. Event bytes, IDs and insertion order stay intact.
	if _, err := runtime.Outbox.DB.Exec("UPDATE outbox SET available_at=0 WHERE blocks_lane=1"); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Synchronize(ctx); err != nil {
		t.Fatalf("capacity recovery: %v", err)
	}
	if pending, err := runtime.Outbox.Pending(ctx); err != nil || pending != 0 {
		t.Fatalf("backlog did not drain: %d %v", pending, err)
	}
	var lifecycle, ordinaryCount int
	if err := fixture.server.Store.DB.QueryRow("SELECT COUNT(*) FROM ssh_lifecycle").Scan(&lifecycle); err != nil {
		t.Fatal(err)
	}
	if err := fixture.server.Store.DB.QueryRow("SELECT COUNT(*) FROM events").Scan(&ordinaryCount); err != nil {
		t.Fatal(err)
	}
	if lifecycle != 5 || ordinaryCount != 1 {
		t.Fatalf("recovery lost/duplicated records: lifecycle=%d ordinary=%d", lifecycle, ordinaryCount)
	}
	// A lower limit changes admission, never retention or exact retry handling.
	fixture.server.Config.SSHLifecycleMaxEvents = 3
	fixture.server.Config.SSHLifecycleMaxEventsPerNode = 3
	if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, first); response.Code != 200 {
		t.Fatalf("lower capacity rejected retained retry: %d", response.Code)
	}
	if err := fixture.server.Store.DB.QueryRow("SELECT COUNT(*) FROM ssh_lifecycle").Scan(&lifecycle); err != nil || lifecycle != 5 {
		t.Fatalf("lower capacity removed evidence: %d %v", lifecycle, err)
	}
}

func TestLifecycleGlobalCapacityIsIndependentOfOrdinaryCapacityAndNodeLimit(t *testing.T) {
	fixture := newControlFixture(t)
	fixture.server.Config.MaxEvents = 1
	fixture.server.Config.MaxNodes = 20
	fixture.server.Config.SSHLifecycleMaxEvents = 3
	fixture.server.Config.SSHLifecycleMaxEventsPerNode = 3
	second := *fixture
	second.node = secondNodeToken(t, fixture)
	for _, source := range []*controlFixture{fixture, fixture, &second} {
		observation := controlLifecycleObservation(t, source, "198.51.100.81", uuid.NewString(), "connected")
		if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", source.node, observation); response.Code != 200 {
			t.Fatalf("ordinary/node config changed lifecycle capacity: %d", response.Code)
		}
	}
	observation := controlLifecycleObservation(t, &second, "198.51.100.81", uuid.NewString(), "connected")
	response := fixture.request(t, http.MethodPost, "/internal/v1/interact", second.node, observation)
	if response.Code != 503 || response.Header().Get("Retry-After") != "60" {
		t.Fatalf("global capacity not enforced: %d retry=%q", response.Code, response.Header().Get("Retry-After"))
	}
	metrics := fixture.request(t, http.MethodGet, "/metrics", fixture.admin, nil)
	if metrics.Code != 200 || !strings.Contains(metrics.Body.String(), "agentharbor_node_ssh_lifecycle_remaining{node=\"edge-02\"} 0\n") {
		t.Fatalf("node headroom ignored global saturation: %d %s", metrics.Code, metrics.Body.String())
	}
}
