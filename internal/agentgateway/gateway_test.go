package agentgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/controlclient"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/insider"
	"github.com/google/uuid"
)

func testGateway(t *testing.T) (*Gateway, config.Config) {
	t.Helper()
	cfg := config.Defaults()
	cfg.StateDir = filepath.Join(t.TempDir(), "agent")
	cfg.NodeID = "edge-01"
	cfg.SensorID = "edge-01-agent"
	cfg.SensorToken = strings.Repeat("s", 48)
	cfg.PrivacyKey = strings.Repeat("p", 48)
	cfg.PersonaSeed = strings.Repeat("d", 64)
	cfg.ControlURL = "http://127.0.0.1:1"
	cfg.ControlAllowHTTP = true
	evidenceKey, err := fernet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg.EvidenceKey = evidenceKey
	gateway, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gateway.Close() })
	return gateway, cfg
}

func queueAgentAction(t *testing.T, gateway *Gateway) insider.Action {
	t.Helper()
	action := insider.Action{EventID: uuid.NewString(), AgentID: "review-agent", Principal: "ci-bot",
		ExecutionID: uuid.NewString(), Action: "read", Resource: "/workspace/catalog", ObservedAt: float64(time.Now().UnixNano()) / 1e9}
	if err := gateway.Outbox.Put(context.Background(), action); err != nil {
		t.Fatal(err)
	}
	return action
}

func request(gateway *Gateway, method, target, peer string, headers map[string]string) *httptest.ResponseRecorder {
	return requestBody(gateway, method, target, peer, headers, nil)
}

func requestBody(gateway *Gateway, method, target, peer string, headers map[string]string, body []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, target, bytes.NewReader(body))
	request.RemoteAddr = peer
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	recorder := httptest.NewRecorder()
	gateway.Handler().ServeHTTP(recorder, request)
	return recorder
}

func TestRemoteClientsCannotReachHealthOrDecoys(t *testing.T) {
	gateway, _ := testGateway(t)
	remoteHealth := request(gateway, http.MethodGet, "/_sensor/healthz", "192.0.2.10:43120", nil)
	remoteDecoy := request(gateway, http.MethodGet, "/workspace/catalog", "192.0.2.10:43120", map[string]string{
		"X-Agent-Id": "remote-agent", "X-Principal-Id": "remote-user",
	})
	localUnknown := request(gateway, http.MethodGet, "/missing", "127.0.0.1:43121", nil)
	if remoteHealth.Code != http.StatusNotFound || remoteDecoy.Code != http.StatusNotFound || localUnknown.Code != http.StatusNotFound {
		t.Fatalf("unexpected exposure: health=%d decoy=%d unknown=%d", remoteHealth.Code, remoteDecoy.Code, localUnknown.Code)
	}
	if remoteHealth.Body.String() != localUnknown.Body.String() || remoteDecoy.Body.String() != localUnknown.Body.String() {
		t.Fatal("remote and unknown responses differ")
	}
	for name, value := range localUnknown.Header() {
		if strings.Join(remoteHealth.Header().Values(name), "\n") != strings.Join(value, "\n") {
			t.Fatalf("header %s differs between responses", name)
		}
	}
	pending, err := gateway.Outbox.Pending(context.Background())
	if err != nil || pending != 0 {
		t.Fatalf("remote probe enqueued events: pending=%d err=%v", pending, err)
	}
}

func TestDecoyResponsesAreStableAcrossSessionsAndQueuesSurviveControlFailure(t *testing.T) {
	gateway, cfg := testGateway(t)
	headers := map[string]string{
		"X-Agent-Id": "review-agent", "X-Principal-Id": "ci-bot", "X-Execution-Id": "6386e369-9e8d-452a-87ed-b29d450b155d",
		"X-Forwarded-For": "198.51.100.20",
	}
	first := request(gateway, http.MethodGet, "/workspace/catalog", "127.0.0.1:43120", headers)
	headers["X-Execution-Id"] = "7386e369-9e8d-452a-87ed-b29d450b155d"
	headers["X-Forwarded-For"] = "198.51.100.21"
	second := request(gateway, http.MethodGet, "/workspace/catalog", "127.0.0.1:43121", headers)
	if first.Code != http.StatusOK || second.Code != http.StatusOK || first.Body.String() != second.Body.String() {
		t.Fatalf("unstable decoy response: %d %q / %d %q", first.Code, first.Body.String(), second.Code, second.Body.String())
	}
	for name, values := range first.Header() {
		if strings.Join(values, "\n") != strings.Join(second.Header().Values(name), "\n") {
			t.Fatalf("header %s changed between probes", name)
		}
	}
	items, err := gateway.Outbox.Batch(context.Background())
	if err != nil || len(items) != 2 {
		t.Fatalf("actions were not queued: count=%d err=%v", len(items), err)
	}
	for _, item := range items {
		if len(item.SourceRef) != 24 || strings.Contains(item.SourceRef, "198.51.100") {
			t.Fatalf("unsafe source reference %q", item.SourceRef)
		}
		if item.SourceRef != items[0].SourceRef {
			t.Fatal("loopback source reference changed between local sessions")
		}
	}
	if err := gateway.Synchronize(context.Background()); err == nil {
		t.Fatal("synchronization unexpectedly reached the unavailable control endpoint")
	}
	pending, err := gateway.Outbox.Pending(context.Background())
	if err != nil || pending != 2 {
		t.Fatalf("failed synchronization lost queue entries: pending=%d err=%v", pending, err)
	}
	if err := gateway.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	pending, err = reopened.Outbox.Pending(context.Background())
	if err != nil || pending != 2 {
		t.Fatalf("reopened queue pending=%d err=%v", pending, err)
	}
}

func TestAgentWorkspaceIsStatefulAndExecutionScoped(t *testing.T) {
	gateway, _ := testGateway(t)
	first := map[string]string{
		"X-Agent-Id": "review-agent", "X-Principal-Id": "ci-bot",
		"X-Execution-Id": "6386e369-9e8d-452a-87ed-b29d450b155d",
		"Content-Type":   "application/json",
	}
	provisionExecution(t, gateway, first)
	created := requestBody(gateway, http.MethodPost, "/workspace/files/plan.json", "127.0.0.1:43120", first, []byte(`{"step":1}`))
	if created.Code != http.StatusCreated {
		t.Fatalf("create returned %d %s", created.Code, created.Body.String())
	}
	read := request(gateway, http.MethodGet, "/workspace/files/plan.json", "127.0.0.1:43120", first)
	if read.Code != http.StatusOK || read.Body.String() != `{"step":1}` {
		t.Fatalf("read returned %d %q", read.Code, read.Body.String())
	}
	listed := request(gateway, http.MethodGet, "/workspace/files", "127.0.0.1:43120", first)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), "plan.json") {
		t.Fatalf("list returned %d %s", listed.Code, listed.Body.String())
	}
	second := map[string]string{
		"X-Agent-Id": "review-agent", "X-Principal-Id": "ci-bot",
		"X-Execution-Id": "7386e369-9e8d-452a-87ed-b29d450b155d",
	}
	provisionExecution(t, gateway, second)
	isolated := request(gateway, http.MethodGet, "/workspace/files/plan.json", "127.0.0.1:43120", second)
	if isolated.Code != http.StatusNotFound {
		t.Fatalf("cross-execution read returned %d %s", isolated.Code, isolated.Body.String())
	}
	deleted := request(gateway, http.MethodDelete, "/workspace/files/plan.json", "127.0.0.1:43120", first)
	if deleted.Code != http.StatusNoContent {
		t.Fatalf("delete returned %d %s", deleted.Code, deleted.Body.String())
	}
	missing := request(gateway, http.MethodGet, "/workspace/files/plan.json", "127.0.0.1:43120", first)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("deleted object remained visible: %d %s", missing.Code, missing.Body.String())
	}
	items, err := gateway.Outbox.Batch(context.Background())
	if err != nil || len(items) < 6 {
		t.Fatalf("actions were not independently queued: count=%d err=%v", len(items), err)
	}
	seen := map[string]bool{}
	for _, item := range items {
		if seen[item.EventID] {
			t.Fatalf("duplicate event id %s", item.EventID)
		}
		seen[item.EventID] = true
		if item.ExecutionID == "" {
			t.Fatal("execution context was not retained")
		}
	}
}

func TestDeadLetterMarksAgentUnhealthy(t *testing.T) {
	gateway, _ := testGateway(t)
	now := time.Now()
	action := insider.Action{
		EventID: "9386e369-9e8d-452a-87ed-b29d450b155d", AgentID: "review-agent", Principal: "ci-bot",
		ExecutionID: "a386e369-9e8d-452a-87ed-b29d450b155d", Action: "read", Resource: "/workspace/catalog",
		ObservedAt: float64(now.UnixNano()) / 1e9,
	}
	if err := gateway.Outbox.Put(context.Background(), action); err != nil {
		t.Fatal(err)
	}
	if err := gateway.Outbox.Reject(context.Background(), action, "control_422"); err != nil {
		t.Fatal(err)
	}
	gateway.lastSuccess.Store(uint64(time.Now().Unix()))
	response := request(gateway, http.MethodGet, "/_sensor/healthz", "127.0.0.1:43120", nil)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), `"dead_lettered":1`) {
		t.Fatalf("dead letter did not degrade health: %d %s", response.Code, response.Body.String())
	}
}

func TestSynchronizationSendsHeartbeatBeforeBoundedReplay(t *testing.T) {
	gateway, _ := testGateway(t)
	var actions atomic.Int32
	heartbeats := make(chan struct{ pending, actions int }, 2)
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/agent-actions" {
			actions.Add(1)
		} else if r.URL.Path == "/internal/v1/heartbeat" {
			var heartbeat struct {
				Pending int `json:"pending"`
			}
			if err := json.NewDecoder(r.Body).Decode(&heartbeat); err != nil {
				t.Error(err)
			}
			heartbeats <- struct{ pending, actions int }{heartbeat.Pending, int(actions.Load())}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer hub.Close()
	gateway.Config.ControlURL = hub.URL
	for index := 0; index < 60; index++ {
		queueAgentAction(t, gateway)
	}
	if err := gateway.Synchronize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if actions.Load() > maxReplayAttempts || actions.Load() == 0 || len(heartbeats) != 2 {
		t.Fatalf("replay did not preserve bounded heartbeat updates: actions=%d heartbeat=%d", actions.Load(), len(heartbeats))
	}
	pending, err := gateway.Outbox.Pending(context.Background())
	if err != nil || pending == 0 {
		t.Fatalf("bounded cycle unexpectedly drained all records: %d %v", pending, err)
	}
	first, final := <-heartbeats, <-heartbeats
	if first.pending != 60 || first.actions != 0 || final.pending != pending || final.actions != int(actions.Load()) {
		t.Fatalf("heartbeat did not surround replay with current pending: first=%+v final=%+v pending=%d", first, final, pending)
	}
}

func TestActionFailureKeepsHeartbeatAndRecoversRetainedQueue(t *testing.T) {
	gateway, cfg := testGateway(t)
	action := queueAgentAction(t, gateway)
	now := time.Now().Truncate(time.Second)
	gateway.now = func() time.Time { return now }
	var actionStatus atomic.Int32
	actionStatus.Store(http.StatusServiceUnavailable)
	paths := make(chan string, 5)
	heartbeats := make(chan int, 3)
	deliveries := make(chan insider.Action, 2)
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths <- r.URL.Path
		switch r.URL.Path {
		case "/internal/v1/heartbeat":
			var heartbeat struct {
				SensorID string `json:"sensor_id"`
				Pending  int    `json:"pending"`
			}
			if err := json.NewDecoder(r.Body).Decode(&heartbeat); err != nil {
				t.Error(err)
			}
			if heartbeat.SensorID != cfg.SensorID {
				t.Errorf("heartbeat identity changed: %q", heartbeat.SensorID)
			}
			heartbeats <- heartbeat.Pending
		case "/internal/v1/agent-actions":
			var received insider.Action
			if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
				t.Error(err)
			}
			deliveries <- received
			w.WriteHeader(int(actionStatus.Load()))
		default:
			t.Errorf("unexpected control path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer hub.Close()
	gateway.Config.ControlURL = hub.URL
	err := gateway.Synchronize(context.Background())
	var status *controlclient.StatusError
	if !errors.As(err, &status) || status.Status != http.StatusServiceUnavailable {
		t.Fatalf("transient action failure was hidden: %v", err)
	}
	if len(paths) != 2 || <-paths != "/internal/v1/heartbeat" || <-paths != "/internal/v1/agent-actions" ||
		len(heartbeats) != 1 || <-heartbeats != 1 {
		t.Fatal("action failure suppressed the initial pending heartbeat")
	}
	if last := gateway.lastSuccess.Load(); last != uint64(now.Unix()) {
		t.Fatalf("successful heartbeat was not recorded: %d", last)
	}
	items, err := gateway.Outbox.Batch(context.Background())
	if err != nil || len(items) != 1 || items[0] != action {
		t.Fatalf("transient action failure changed retained evidence: %+v %v", items, err)
	}
	if delivered := <-deliveries; delivered != action {
		t.Fatalf("replay changed the original action: %+v", delivered)
	}
	health := request(gateway, http.MethodGet, "/_sensor/healthz", "127.0.0.1:43120", nil)
	if health.Code != http.StatusServiceUnavailable || !strings.Contains(health.Body.String(), `"pending":1`) || gateway.Healthy() {
		t.Fatalf("pending action did not degrade health after heartbeat: %d %s", health.Code, health.Body.String())
	}
	actionStatus.Store(http.StatusOK)
	now = now.Add(time.Second)
	if err := gateway.Synchronize(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(paths) != 3 || <-paths != "/internal/v1/heartbeat" || <-paths != "/internal/v1/agent-actions" ||
		<-paths != "/internal/v1/heartbeat" || len(heartbeats) != 2 || <-heartbeats != 1 || <-heartbeats != 0 {
		t.Fatal("successful recovery did not report the emptied queue")
	}
	if delivered := <-deliveries; delivered != action {
		t.Fatalf("retry changed the retained action: %+v", delivered)
	}
	health = request(gateway, http.MethodGet, "/_sensor/healthz", "127.0.0.1:43120", nil)
	if health.Code != http.StatusOK || !gateway.Healthy() {
		t.Fatalf("drained queue did not restore health: %d %s", health.Code, health.Body.String())
	}
	if pending, err := gateway.Outbox.Pending(context.Background()); err != nil || pending != 0 {
		t.Fatalf("recovered queue was not drained: %d %v", pending, err)
	}
}

func TestHeartbeatFailurePreservesQueueWithoutReplaying(t *testing.T) {
	gateway, _ := testGateway(t)
	queueAgentAction(t, gateway)
	lastSuccess := uint64(time.Now().Add(-time.Minute).Unix())
	gateway.lastSuccess.Store(lastSuccess)
	var actions, heartbeats atomic.Int32
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/heartbeat" {
			heartbeats.Add(1)
		} else {
			actions.Add(1)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer hub.Close()
	gateway.Config.ControlURL = hub.URL
	err := gateway.Synchronize(context.Background())
	var status *controlclient.StatusError
	if !errors.As(err, &status) || status.Status != http.StatusServiceUnavailable {
		t.Fatalf("heartbeat failure was hidden: %v", err)
	}
	if heartbeats.Load() != 1 || actions.Load() != 0 || gateway.lastSuccess.Load() != lastSuccess {
		t.Fatalf("failed heartbeat changed successful state or replayed actions: heartbeat=%d actions=%d last=%d",
			heartbeats.Load(), actions.Load(), gateway.lastSuccess.Load())
	}
	if pending, err := gateway.Outbox.Pending(context.Background()); err != nil || pending != 1 {
		t.Fatalf("failed heartbeat changed the pending queue: %d %v", pending, err)
	}
}

func TestActionFailureKeepsHeartbeatAtNormalInterval(t *testing.T) {
	gateway, _ := testGateway(t)
	gateway.interval = 50 * time.Millisecond
	queueAgentAction(t, gateway)
	var heartbeats atomic.Int32
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/v1/heartbeat" {
			heartbeats.Add(1)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer hub.Close()
	gateway.Config.ControlURL = hub.URL
	ctx, cancel := context.WithCancel(context.Background())
	done := gateway.Start(ctx)
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(2 * time.Second)
	for heartbeats.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("initial heartbeat did not reach control before failed action replay")
		}
		time.Sleep(time.Millisecond)
	}
	half := time.Now().Add(gateway.syncInterval() / 2)
	for time.Now().Before(half) {
		if count := heartbeats.Load(); count != 1 {
			t.Fatalf("action failure changed the successful heartbeat cadence: %d", count)
		}
		time.Sleep(time.Millisecond)
	}
	deadline = time.Now().Add(200 * time.Millisecond)
	for heartbeats.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("failed replay delayed a successful heartbeat beyond its normal interval")
		}
		time.Sleep(time.Millisecond)
	}
}

func provisionExecution(t *testing.T, gateway *Gateway, headers map[string]string) {
	t.Helper()
	response := request(gateway, "POST", "/workspace/executions", "127.0.0.1:43120", headers)
	if response.Code != 201 {
		t.Fatalf("execution provisioning: %d %s", response.Code, response.Body.String())
	}
	var result struct {
		Token string `json:"workspace_token"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	headers["X-Workspace-Token"] = result.Token
}

func TestExecutionDeletionAndCapabilitiesAreEnforcedOverHTTP(t *testing.T) {
	gateway, _ := testGateway(t)
	headers := map[string]string{"X-Agent-Id": "agent", "X-Principal-Id": "principal", "X-Execution-Id": "6386e369-9e8d-452a-87ed-b29d450b155d", "Content-Type": "application/json"}
	provisionExecution(t, gateway, headers)
	for _, method := range []string{"GET", "POST", "DELETE"} {
		wrong := map[string]string{}
		for k, v := range headers {
			wrong[k] = v
		}
		wrong["X-Workspace-Token"] = strings.Repeat("0", 64)
		response := requestBody(gateway, method, "/workspace/files/file.json", "127.0.0.1:40100", wrong, []byte(`{"x":1}`))
		if response.Code != 403 {
			t.Fatalf("%s with wrong token: %d %s", method, response.Code, response.Body.String())
		}
	}
	if response := requestBody(gateway, "POST", "/workspace/files/file.json", "127.0.0.1:40100", headers, []byte(`{"x":1}`)); response.Code != 201 {
		t.Fatal(response.Code, response.Body.String())
	}
	if response := request(gateway, "HEAD", "/workspace/files", "127.0.0.1:40100", headers); response.Code != 200 || response.Body.Len() != 0 {
		t.Fatal("HEAD returned body")
	}
	if response := request(gateway, "DELETE", "/workspace/executions", "127.0.0.1:40100", headers); response.Code != 204 {
		t.Fatal(response.Code, response.Body.String())
	}
	if response := request(gateway, "GET", "/workspace/files/file.json", "127.0.0.1:40100", headers); response.Code != 403 {
		t.Fatal(response.Code, response.Body.String())
	}
	provisionExecution(t, gateway, headers)
	if response := request(gateway, "GET", "/workspace/files/file.json", "127.0.0.1:40100", headers); response.Code != 404 {
		t.Fatal("deleted files reappeared")
	}
	for _, method := range []string{"POST", "DELETE"} {
		if response := request(gateway, method, "/workspace/catalog", "127.0.0.1:40100", headers); response.Code != 405 {
			t.Fatal("static decoy acknowledged no-op mutation")
		}
	}
}
