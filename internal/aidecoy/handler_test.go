package aidecoy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/scenario"
)

type captureRecorder struct {
	mu     sync.Mutex
	events []Event
	err    error
}

func (r *captureRecorder) Record(_ context.Context, e Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return r.err
	}
	r.events = append(r.events, e)
	return nil
}

func fixture(t *testing.T) (*Handler, *Registry, *captureRecorder, *scenario.Bundle, []string) {
	t.Helper()
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	s := scenario.Spec{SchemaVersion: 1, ID: "demo", Revision: 2, ProjectName: "Demo", BaseURL: "https://api.example.test/v1", ModelID: "model-1", Roles: []scenario.Role{{ID: "web", Kind: "web", ConnectsTo: []string{"api"}}, {ID: "api", Kind: "ai"}}, Placements: []scenario.Placement{{ID: "web-config", RoleID: "web", Path: "/app/.env", ExpiresAt: now.Add(time.Hour)}, {ID: "old-config", RoleID: "web", Path: "/app/.env.old", ExpiresAt: now.Add(time.Hour)}}}
	b, err := scenario.Generate(s, now)
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRegistry(s, b.Credentials)
	if err != nil {
		t.Fatal(err)
	}
	recorder := &captureRecorder{}
	h, err := NewHandler(Config{Scenario: s, Credentials: r, Recorder: recorder, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for _, a := range b.Artifacts {
		for line := range strings.SplitSeq(a.Content, "\n") {
			if strings.HasPrefix(line, "OPENAI_API_KEY=") {
				keys = append(keys, strings.TrimPrefix(line, "OPENAI_API_KEY="))
			}
		}
	}
	return h, r, recorder, b, keys
}

func request(h http.Handler, method, path, key, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "192.0.2.7:12345"
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestUsageBindsToIssuedCredentialNotRequestIdentity(t *testing.T) {
	h, _, rec, b, keys := fixture(t)
	for i, key := range keys {
		body := `{"model":"model-1","messages":[{"role":"user","content":"hello"}],"placement_id":"forged","credential_id":"forged","scenario_revision":99}`
		w := request(h, "POST", "/v1/chat/completions", key, body)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		e := rec.events[i]
		if e.PlacementID != b.Credentials[i].PlacementID || e.CredentialID != b.Credentials[i].ID || e.ScenarioRevision != 2 || e.PeerIP != "192.0.2.7" || e.Operation != "inference_requested" || e.MessageCount != 1 || e.Excerpt != "" {
			t.Fatalf("wrong binding: %+v", e)
		}
		encoded, _ := json.Marshal(e)
		if bytes.Contains(encoded, []byte(key)) {
			t.Fatal("event exposed key")
		}
	}
	w := request(h, "GET", "/v1/models", keys[0], "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "model-1") {
		t.Fatal(w.Code, w.Body.String())
	}
	if rec.events[2].Operation != "credential_validated" {
		t.Fatal("wrong models operation")
	}
}

func TestUnknownRevokedExpiredKeysNeverRecorded(t *testing.T) {
	h, registry, rec, b, keys := fixture(t)
	for _, key := range []string{"", "real-secret-key", "sk-ah-" + strings.Repeat("a", 64)} {
		w := request(h, "GET", "/v1/models", key, "")
		if w.Code != 401 {
			t.Fatal(w.Code)
		}
		if key != "" && strings.Contains(w.Body.String(), key) {
			t.Fatal("response exposed key")
		}
	}
	if !registry.Revoke(b.Credentials[0].ID, h.config.Now()) {
		t.Fatal("revoke failed")
	}
	if request(h, "GET", "/v1/models", keys[0], "").Code != 401 {
		t.Fatal("revoked key accepted")
	}
	h.config.Now = func() time.Time { return b.Credentials[1].ExpiresAt }
	if request(h, "GET", "/v1/models", keys[1], "").Code != 401 {
		t.Fatal("expired key accepted")
	}
	if len(rec.events) != 0 {
		t.Fatal("unauthenticated data persisted")
	}
	loaded, err := NewRegistry(b.Spec, registry.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := loaded.Authenticate(keys[0], b.CreatedAt); ok {
		t.Fatal("revocation did not survive snapshot")
	}
}

func TestRegistryRejectsIdentitySubstitution(t *testing.T) {
	_, _, _, b, _ := fixture(t)
	for _, mutate := range []func([]scenario.Credential){func(c []scenario.Credential) { c[0].ScenarioRevision++ }, func(c []scenario.Credential) { c[0].ScenarioID = "other" }, func(c []scenario.Credential) { c[0].PlacementID = "other" }, func(c []scenario.Credential) { c[0].ExpiresAt = c[0].ExpiresAt.Add(time.Hour) }, func(c []scenario.Credential) { c[1].TokenSHA256 = c[0].TokenSHA256 }, func(c []scenario.Credential) { c[1].ID = c[0].ID }, func(c []scenario.Credential) { c[0].TokenSHA256 = "plaintext-secret" }} {
		c := append([]scenario.Credential(nil), b.Credentials...)
		mutate(c)
		if _, err := NewRegistry(b.Spec, c); err == nil {
			t.Fatal("accepted substituted registry")
		}
	}
}

func TestStreamAndRecordingFailure(t *testing.T) {
	h, _, rec, _, keys := fixture(t)
	body := `{"model":"model-1","stream":true,"messages":[{"role":"user","content":"hello"}]}`
	w := request(h, "POST", "/v1/chat/completions", keys[0], body)
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/event-stream") || !strings.HasSuffix(w.Body.String(), "data: [DONE]\n\n") {
		t.Fatal(w.Code, w.Body.String())
	}
	if strings.Count(w.Body.String(), "chat.completion.chunk") != 3 || !rec.events[0].Stream {
		t.Fatal("invalid SSE")
	}
	if strings.Contains(w.Body.String(), "usage") || !strings.Contains(w.Body.String(), syntheticReply) {
		t.Fatal("invented inference usage")
	}
	rec.err = errors.New("private storage detail must never be exposed")
	w = request(h, "POST", "/v1/chat/completions", keys[0], body)
	if w.Code != 503 || strings.Contains(w.Body.String(), "data:") || strings.Contains(w.Body.String(), "private storage") {
		t.Fatal("success before durable record")
	}
}

func TestRequestBoundariesAndDuplicateIdentity(t *testing.T) {
	cases := []struct {
		name, body string
		status     int
	}{
		{"duplicate-model", `{"model":"model-1","model":"other","messages":[{"role":"user","content":"x"}]}`, 400},
		{"case-alias", `{"model":"model-1","Model":"other","messages":[{"role":"user","content":"x"}]}`, 400},
		{"unicode-case-alias", `{"model":"model-1","stream":false,"ſtream":true,"messages":[{"role":"user","content":"x"}]}`, 400},
		{"nested-duplicate", `{"model":"model-1","messages":[{"role":"user","role":"assistant","content":"x"}]}`, 400},
		{"proxy", `{"model":"model-1","base_url":"http://127.0.0.1/secret","messages":[{"role":"user","content":"x"}]}`, 400},
		{"multiple", `{} {}`, 400}, {"null", `null`, 400}, {"scalar", `2`, 400},
		{"missing-content", `{"model":"model-1","messages":[{"role":"user"}]}`, 400},
		{"key-as-model", `{"model":"sk-secretsecret","messages":[{"role":"user","content":"x"}]}`, 400},
		{"unknown-model", `{"model":"other-model","messages":[{"role":"user","content":"x"}]}`, 404},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, _, rec, _, keys := fixture(t)
			w := request(h, "POST", "/v1/chat/completions", keys[0], c.body)
			if w.Code != c.status {
				t.Fatal(w.Code, w.Body.String())
			}
			if c.status == 404 {
				if len(rec.events) != 1 || rec.events[0].Outcome != "model_not_found" {
					t.Fatal("model attempt not recorded")
				}
			} else if len(rec.events) != 0 {
				t.Fatal("invalid request recorded as usage")
			}
		})
	}
	h, _, rec, _, keys := fixture(t)
	h.config.MaxBodyBytes = 128
	w := request(h, "POST", "/v1/chat/completions", keys[0], strings.Repeat("x", 129))
	if w.Code != 413 || len(rec.events) != 0 {
		t.Fatal("body limit failed")
	}
	r := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(strings.Repeat("x", 129)))
	r.ContentLength = -1
	r.Header.Set("Authorization", "Bearer "+keys[0])
	r.RemoteAddr = "192.0.2.7:1"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 413 {
		t.Fatal("chunked body bypass")
	}
}

func TestNoRemoteFetchingAndTrustedPeer(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(500) }))
	defer server.Close()
	h, _, rec, _, keys := fixture(t)
	body := `{"model":"model-1","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"` + server.URL + `"}}]}],"tools":[{"type":"function","function":{"name":"fetch","parameters":{"url":"` + server.URL + `"}}}]}`
	r := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+keys[0])
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	r.RemoteAddr = "[2001:db8::8]:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || hits.Load() != 0 || rec.events[0].PeerIP != "2001:db8::8" || rec.events[0].ToolCount != 1 {
		t.Fatal("fetch or peer trust violation")
	}
	for _, target := range []string{server.URL + "/v1/models", "/v1/models?url=" + server.URL, "/%76%31/models"} {
		if request(h, "GET", target, keys[0], "").Code != 400 {
			t.Fatal("accepted proxy target")
		}
	}
}

func TestRedactionAndDefaultDisabled(t *testing.T) {
	h, _, rec, _, keys := fixture(t)
	h.config.ExcerptBytes = 128
	secret := "sk-realabcdefgh123456"
	body, _ := json.Marshal(map[string]any{"model": "model-1", "messages": []any{map[string]any{"role": "user", "content": keys[0] + " " + secret + " password=hiddenpass 保留内容"}}})
	r := httptest.NewRequest("POST", "/v1/chat/completions", bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+keys[0])
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "client "+keys[0])
	r.RemoteAddr = "192.0.2.7:1"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	event, _ := json.Marshal(rec.events[0])
	for _, value := range []string{keys[0], secret, "hiddenpass"} {
		if bytes.Contains(event, []byte(value)) {
			t.Fatal("secret in event")
		}
	}
	if len(rec.events[0].Excerpt) > 128 {
		t.Fatal("unbounded excerpt")
	}
}

func TestRateAndConcurrency(t *testing.T) {
	h, _, rec, _, keys := fixture(t)
	h.config.RequestsPerMinute = 1
	if request(h, "GET", "/v1/models", keys[0], "").Code != 200 || request(h, "GET", "/v1/models", keys[1], "").Code != 429 || len(rec.events) != 1 {
		t.Fatal("source rate limit failed")
	}
	h, _, _, _, keys = fixture(t)
	h.config.RequestsPerMinute = 1
	if request(h, "GET", "/v1/models", keys[0], "").Code != 200 {
		t.Fatal("first request")
	}
	r := httptest.NewRequest("GET", "/v1/models", nil)
	r.RemoteAddr = "192.0.2.8:3"
	r.Header.Set("Authorization", "Bearer "+keys[0])
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 429 {
		t.Fatal("credential rate limit failed")
	}
	h, _, _, _, keys = fixture(t)
	h.inflight = make(chan struct{}, 1)
	entered, release := make(chan struct{}), make(chan struct{})
	h.config.Recorder = RecorderFunc(func(ctx context.Context, e Event) error { close(entered); <-release; return nil })
	done := make(chan *httptest.ResponseRecorder)
	go func() { done <- request(h, "GET", "/v1/models", keys[0], "") }()
	<-entered
	if request(h, "GET", "/v1/models", keys[1], "").Code != 503 {
		t.Fatal("concurrency limit failed")
	}
	close(release)
	if (<-done).Code != 200 {
		t.Fatal("first request failed")
	}
}

func TestUnknownModelCannotSmuggleKeysIntoEventsOrResponses(t *testing.T) {
	for _, stream := range []bool{false, true} {
		h, _, rec, _, keys := fixture(t)
		body, _ := json.Marshal(map[string]any{"model": "x-" + keys[0], "stream": stream, "messages": []any{map[string]any{"role": "user", "content": "hello"}}})
		w := request(h, "POST", "/v1/chat/completions", keys[0], string(body))
		if w.Code != 404 || len(rec.events) != 1 || !strings.HasPrefix(rec.events[0].RequestModel, "sha256:") {
			t.Fatal("unknown model must only store digest")
		}
		encoded, _ := json.Marshal(rec.events[0])
		if bytes.Contains(encoded, []byte(keys[0])) || strings.Contains(w.Body.String(), keys[0]) || strings.Contains(w.Body.String(), "data:") {
			t.Fatal("key leaked through model")
		}
	}
}

func TestMalformedAuthAndCompressedBody(t *testing.T) {
	h, _, rec, _, keys := fixture(t)
	r := httptest.NewRequest("GET", "/v1/models", nil)
	r.RemoteAddr = "192.0.2.7:1"
	r.Header.Add("Authorization", "Bearer "+keys[0])
	r.Header.Add("Authorization", "Bearer "+keys[1])
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 || len(rec.events) != 0 {
		t.Fatal("ambiguous auth accepted")
	}
	r = httptest.NewRequest("POST", "/v1/chat/completions", io.NopCloser(strings.NewReader("data")))
	r.RemoteAddr = "192.0.2.7:1"
	r.Header.Set("Authorization", "Bearer "+keys[0])
	r.Header.Set("Content-Encoding", "gzip")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 415 {
		t.Fatal("compressed body accepted")
	}
}
