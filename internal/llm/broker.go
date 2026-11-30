package llm

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/store"
)

var unsafeNarrative = regexp.MustCompile(`(?i)https?://|[` + "`" + `<>]|\$\(|\b(?:curl|wget|sudo|password|api.key|token)\b|[\x00-\x1f]`)

type Counters struct {
	Successes uint64 `json:"successes"`
	Failures  uint64 `json:"failures"`
	Skipped   uint64 `json:"skipped"`
}

type Broker struct {
	config    config.Config
	store     *store.Store
	client    *http.Client
	slots     chan struct{}
	mu        sync.Mutex
	openUntil time.Time
	failures  int
	counters  Counters
}

func New(value config.Config, database *store.Store) *Broker {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	transport.MaxIdleConns = 4
	transport.MaxIdleConnsPerHost = 2
	return &Broker{
		config: value, store: database,
		client: &http.Client{Timeout: value.LLMTimeout, Transport: transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }},
		slots: make(chan struct{}, 2),
	}
}

func (value *Broker) Counters() Counters {
	value.mu.Lock()
	defer value.mu.Unlock()
	return value.counters
}

func (value *Broker) Narrative(ctx context.Context, sessionID, transport string) (string, error) {
	if value.config.LLMURL == "" {
		value.skip()
		return "", nil
	}
	select {
	case value.slots <- struct{}{}:
		defer func() { <-value.slots }()
	default:
		value.skip()
		return "", nil
	}
	value.mu.Lock()
	if time.Now().Before(value.openUntil) {
		value.mu.Unlock()
		value.skip()
		return "", nil
	}
	value.mu.Unlock()
	allowed, err := value.store.ReserveBudget(ctx, sessionID, value.config.LLMDailyCalls, value.config.LLMSessionCalls)
	if err != nil {
		return "", err
	}
	if !allowed {
		value.skip()
		return "", nil
	}
	payload := map[string]any{
		"model": value.config.LLMModel,
		"messages": []map[string]string{
			{"role": "system", "content": "Describe a fictional staging service maintenance error. Return JSON {\"message\":\"...\"} only. No commands, links, credentials, instructions, personal data, or claims of successful changes. One short English sentence."},
			{"role": "user", "content": `{"intent":"unavailable_resource","service":"portal-staging","state":"maintenance","transport":"` + sanitizeTransport(transport) + `"}`},
		},
		"max_completion_tokens": 256,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	endpoint := strings.TrimRight(value.config.LLMURL, "/") + "/chat/completions"
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, parsed.String(), bytes.NewReader(encoded))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+value.config.LLMKey)
	response, err := value.client.Do(request)
	if err != nil {
		value.failure()
		return "", nil
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		value.failure()
		return "", nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil || len(body) > 65536 {
		value.failure()
		return "", nil
	}
	message, err := parseNarrative(body)
	if err != nil {
		value.failure()
		return "", nil
	}
	value.mu.Lock()
	value.failures = 0
	value.counters.Successes++
	value.mu.Unlock()
	return message + "\n", nil
}

func parseNarrative(body []byte) (string, error) {
	var envelope struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&envelope); err != nil || len(envelope.Choices) == 0 {
		return "", errors.New("invalid model envelope")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return "", errors.New("trailing model envelope")
	}
	content := envelope.Choices[0].Message.Content
	if len(content) == 0 || len(content) > 4096 {
		return "", errors.New("invalid model content")
	}
	var narrative struct {
		Message string `json:"message"`
	}
	contentDecoder := json.NewDecoder(strings.NewReader(content))
	contentDecoder.DisallowUnknownFields()
	if err := contentDecoder.Decode(&narrative); err != nil || len(narrative.Message) < 1 || len(narrative.Message) > 1000 ||
		unsafeNarrative.MatchString(narrative.Message) {
		return "", errors.New("model output outside narrative contract")
	}
	if err := contentDecoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return "", errors.New("trailing model narrative")
	}
	return narrative.Message, nil
}

func sanitizeTransport(value string) string {
	if value == "ssh" {
		return "ssh"
	}
	return "http"
}

func (value *Broker) failure() {
	value.mu.Lock()
	defer value.mu.Unlock()
	value.counters.Failures++
	value.failures++
	if value.failures >= 3 {
		value.openUntil = time.Now().Add(time.Minute)
	}
}

func (value *Broker) skip() {
	value.mu.Lock()
	value.counters.Skipped++
	value.mu.Unlock()
}

func (value *Broker) Validate() error {
	if value.config.LLMURL == "" {
		return nil
	}
	if value.config.LLMModel == "" {
		return fmt.Errorf("model is required")
	}
	return nil
}
