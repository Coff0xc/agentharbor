package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/store"
)

func TestProviderEnvelopeBudgetAndRestart(t *testing.T) {
	calls := 0
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		messages := request["messages"].([]any)
		var intent map[string]string
		if err := json.Unmarshal([]byte(messages[1].(map[string]any)["content"].(string)), &intent); err != nil || len(intent) != 4 || intent["intent"] != "unavailable_resource" {
			t.Errorf("unexpected provider input: %v %v", intent, err)
		}
		_, _ = w.Write([]byte(`{"id":"synthetic","object":"chat.completion","usage":{"total_tokens":10},"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"message\":\"Service maintenance is in progress.\"}"}}]}`))
	}))
	defer provider.Close()
	cfg := config.Defaults()
	cfg.LLMURL, cfg.LLMModel, cfg.LLMAllowHTTP = provider.URL, "synthetic", true
	cfg.LLMDailyCalls, cfg.LLMSessionCalls = 2, 1
	database, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "control.db"), strings.Repeat("a", 48))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	first := New(cfg, database)
	if result, err := first.Narrative(context.Background(), "session-a", "http"); err != nil || result == "" {
		t.Fatalf("narrative: %q %v", result, err)
	}
	restarted := New(cfg, database)
	for _, item := range []struct {
		id      string
		allowed bool
	}{{"session-a", false}, {"session-b", true}, {"session-c", false}} {
		result, err := restarted.Narrative(context.Background(), item.id, "ssh")
		if err != nil || (result != "") != item.allowed {
			t.Fatalf("budget %s: %q %v", item.id, result, err)
		}
	}
	if calls != 2 {
		t.Fatalf("provider calls=%d", calls)
	}
}

func TestNarrativeBoundsAndTrailingDocuments(t *testing.T) {
	for _, content := range []string{`{"message":"curl https://example.invalid"}`, `{"message":"maintenance"} {}`, `{"message":"maintenance","command":"id"}`} {
		body, err := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": content}}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseNarrative(body); err == nil {
			t.Fatalf("unsafe narrative accepted: %s", content)
		}
	}
	if _, err := parseNarrative([]byte(`{"choices":[]} {}`)); err == nil {
		t.Fatal("trailing envelope accepted")
	}
}
