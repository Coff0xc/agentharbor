package sensor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/delivery"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/store"
)

type passiveCountingTransport struct{ calls atomic.Int64 }

func (value *passiveCountingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	value.calls.Add(1)
	return nil, errors.New("control must not be contacted during passive capture")
}

func TestHTTPPassiveCaptureQueuesWithoutControlAndSurvivesRestart(t *testing.T) {
	for _, mode := range []string{"paused", "stale", "cold", "mcp"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newSensorFixture(t, true, 120)
			runtime := fixture.runtime
			runtime.stateMu.Lock()
			switch mode {
			case "paused", "mcp":
				runtime.policy.Mode = "paused"
			case "stale":
				runtime.seen = time.Now().Add(-policyStaleAfter - time.Second)
			case "cold":
				runtime.policy = model.Policy{Version: 1, Mode: "paused"}
				runtime.seen = time.Time{}
			}
			runtime.stateMu.Unlock()
			transport := &passiveCountingTransport{}
			runtime.Client.Transport = transport
			// Even an occupied replay slot must not hold up passive collection.
			if err := runtime.acquireOperation(context.Background()); err != nil {
				t.Fatal(err)
			}
			target := runtime.Persona.SupportPath
			body := []byte("synthetic-observation")
			if mode == "mcp" {
				target = "/mcp"
				body = []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}`)
			}
			responseCh := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				responseCh <- performRequest(runtime, http.MethodPost, target, body, "203.0.113.41:1234", map[string]string{"Accept": mcpAccept, "Content-Type": "application/json"})
			}()
			select {
			case response := <-responseCh:
				runtime.releaseOperation()
				if response.Code != http.StatusServiceUnavailable || response.Header().Get("Mcp-Session-Id") != "" || strings.Contains(response.Body.String(), "diagnostic_check") {
					t.Fatalf("passive response activated a service: %d %s", response.Code, response.Body.String())
				}
			case <-time.After(2 * time.Second):
				runtime.releaseOperation()
				<-responseCh
				t.Fatal("passive capture waited for the replay operation")
			}
			if transport.calls.Load() != 0 || runtime.HTTPPassiveQueued.Load() != 1 {
				t.Fatalf("calls=%d queued=%d", transport.calls.Load(), runtime.HTTPPassiveQueued.Load())
			}
			obs, found, err := runtime.Outbox.Next(context.Background(), delivery.OrdinaryLane, time.Now())
			if err != nil || !found || obs.Respond || !obs.Passive || obs.Transport != "http" || obs.Evidence == "" {
				t.Fatalf("invalid passive record: %+v found=%v err=%v", obs, found, err)
			}
			record, err := evidence.Open(runtime.Config.EvidenceKey, obs.Evidence)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256([]byte("POST " + target + "\n\n" + string(body)))
			if record.InputSHA256 != hex.EncodeToString(digest[:]) || record.PeerIP != "203.0.113.41" || record.EventID != obs.EventID {
				t.Fatalf("passive evidence changed: %+v", record)
			}
			cfg := runtime.Config
			if err := runtime.Close(); err != nil {
				t.Fatal(err)
			}
			fixture.runtime = nil
			restarted, err := NewHTTP(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			fixture.runtime = restarted
			if pending, err := restarted.Outbox.Pending(context.Background()); err != nil || pending != 1 {
				t.Fatalf("restart lost passive record: %d %v", pending, err)
			}
			if err := restarted.Synchronize(context.Background()); err != nil {
				t.Fatal(err)
			}
			if pending, err := restarted.Outbox.Pending(context.Background()); err != nil || pending != 0 {
				t.Fatalf("passive replay not acknowledged: %d %v", pending, err)
			}
			var rawReply, signals, sealed string
			if err := fixture.database.DB.QueryRow(`SELECT e.response,s.signals,x.sealed FROM events e JOIN sessions s ON s.id=e.session_id JOIN event_evidence x ON x.event_id=e.id WHERE e.id=?`, obs.EventID.String()).Scan(&rawReply, &signals, &sealed); err != nil {
				t.Fatal(err)
			}
			var reply model.Reply
			if err := json.Unmarshal([]byte(rawReply), &reply); err != nil {
				t.Fatal(err)
			}
			if reply.Status != 503 || strings.Contains(reply.Body, "diagnostic_check") || strings.Contains(signals, "challenge_issued") || sealed != obs.Evidence {
				t.Fatalf("replay activated response or changed evidence: %+v signals=%s", reply, signals)
			}
		})
	}
}

func TestHTTPPassiveCaptureHonorsAdmissionAndEvidenceLimits(t *testing.T) {
	for _, kind := range []string{"blocked", "body", "encoding", "inflight", "rate", "evidence"} {
		t.Run(kind, func(t *testing.T) {
			fixture := newSensorFixture(t, false, 1)
			runtime := fixture.runtime
			runtime.policy.Mode = "paused"
			peer := "203.0.113.42"
			body := []byte(nil)
			headers := map[string]string{}
			want := http.StatusServiceUnavailable
			switch kind {
			case "blocked":
				runtime.directives[runtime.Config.SensorID+":"+digestForTest(runtime, peer)] = Directive{ExpiresAt: model.Epoch(time.Now().Add(time.Hour))}
				want = http.StatusForbidden
			case "body":
				body = make([]byte, maxProbeBody+1)
				want = http.StatusRequestEntityTooLarge
			case "encoding":
				headers["Content-Encoding"] = "gzip"
				want = http.StatusUnsupportedMediaType
			case "inflight":
				runtime.Inflight.Store(64)
			case "rate":
				runtime.Limiter.Allow(digestForTest(runtime, peer))
				want = http.StatusTooManyRequests
			case "evidence":
				runtime.Config.EvidenceKey = "invalid"
			}
			response := performRequest(runtime, http.MethodPost, "/config.json", body, peer+":1234", headers)
			if response.Code != want {
				t.Fatalf("got %d want %d: %s", response.Code, want, response.Body.String())
			}
			if pending, err := runtime.Outbox.Pending(context.Background()); err != nil || pending != 0 {
				t.Fatalf("rejected request entered queue: %d %v", pending, err)
			}
			if kind == "evidence" && runtime.HTTPPassiveCaptureFailures.Load() != 1 {
				t.Fatal("capture failure is not counted")
			}
		})
	}
}

func TestHTTPPassiveQueueFullIsVisibleAndDoesNotOverwriteEvidence(t *testing.T) {
	fixture := newSensorFixture(t, false, 120)
	runtime := fixture.runtime
	runtime.policy.Mode = "paused"
	runtime.Outbox.Limit = 10
	for i := 0; i < 11; i++ {
		response := performRequest(runtime, http.MethodGet, "/config.json", nil, "203.0.113.43:1234", nil)
		if response.Code != 503 {
			t.Fatalf("passive response: %d", response.Code)
		}
	}
	if pending, err := runtime.Outbox.Pending(context.Background()); err != nil || pending != 10 {
		t.Fatalf("bounded queue changed: %d %v", pending, err)
	}
	if runtime.HTTPPassiveQueueFull.Load() != 1 || runtime.HTTPPassiveQueueFailures.Load() != 1 || runtime.HTTPPassiveQueued.Load() != 10 || runtime.MetricsSnapshot().Errors != 1 {
		t.Fatal("queue saturation was not counted")
	}
	health := performRequest(runtime, http.MethodGet, "/_sensor/healthz", nil, "127.0.0.1:1234", nil)
	if health.Code != 503 || !strings.Contains(health.Body.String(), `"queue_full":1`) || !strings.Contains(health.Body.String(), `"pending":10`) {
		t.Fatalf("queue rejection not visible in local health: %d %s", health.Code, health.Body.String())
	}
}

func TestHTTPHeadPreservesGetMetadataOnWire(t *testing.T) {
	fixture := newSensorFixture(t, false, 120)
	ctx := context.Background()
	if _, _, err := fixture.database.ChangePolicy(ctx, model.PolicyChange{ExpectedVersion: 2, Mode: "observe", SamplePercent: 100, TTLSeconds: 300}, ""); err != nil {
		t.Fatal(err)
	}
	if err := fixture.runtime.Synchronize(ctx); err != nil {
		t.Fatal(err)
	}
	item, err := fixture.database.CreateDecoy(ctx, store.DecoyInput{NodeID: "edge-01", Transport: "http", Label: "Unicode notes", Body: strings.Repeat("测试资料\n", 400), MediaType: "text/plain", Discoverable: true})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(fixture.runtime.Handler())
	defer server.Close()
	for _, target := range []string{"/", "/config.json", "/missing-resource", item.Locator} {
		t.Run(target, func(t *testing.T) {
			get, err := server.Client().Get(server.URL + target)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(get.Body)
			get.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			head, err := server.Client().Head(server.URL + target)
			if err != nil {
				t.Fatal(err)
			}
			headBody, err := io.ReadAll(head.Body)
			head.Body.Close()
			if err != nil || len(headBody) != 0 || head.StatusCode != get.StatusCode || head.ContentLength != int64(len(body)) || head.Header.Get("Content-Type") != get.Header.Get("Content-Type") || head.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
				t.Fatalf("GET/HEAD metadata differs: get=%d bytes=%d head=%d length=%d body=%d err=%v", get.StatusCode, len(body), head.StatusCode, head.ContentLength, len(headBody), err)
			}
		})
	}
	fixture.runtime.policy.Mode = "paused"
	head, err := server.Client().Head(server.URL + "/config.json")
	if err != nil {
		t.Fatal(err)
	}
	defer head.Body.Close()
	body, err := io.ReadAll(head.Body)
	if err != nil || head.StatusCode != 503 || len(body) != 0 {
		t.Fatalf("HEAD error body reached wire: %d bytes=%d err=%v", head.StatusCode, len(body), err)
	}
}
