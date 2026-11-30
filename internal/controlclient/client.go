// Package controlclient provides the node-to-control TLS and authentication
// boundary shared by capture services.
package controlclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
)

// New returns a bounded client that validates the configured control endpoint
// and never follows redirects.
func New(cfg config.Config) (*http.Client, error) {
	parsed, err := url.Parse(cfg.ControlURL)
	if err != nil || parsed.Hostname() == "" {
		return nil, errors.New("invalid control URL")
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if cfg.ControlCA != "" {
		raw, readErr := os.ReadFile(cfg.ControlCA)
		if readErr != nil {
			return nil, fmt.Errorf("read control CA: %w", readErr)
		}
		if len(raw) == 0 || len(raw) > 1<<20 || !roots.AppendCertsFromPEM(raw) {
			return nil, errors.New("control CA file contains no valid certificates")
		}
	}
	transport := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: cfg.LLMTimeout + 3*time.Second,
	}
	return &http.Client{
		Transport:     transport,
		Timeout:       cfg.LLMTimeout + 4*time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// StatusError exposes a bounded status code so durable queues can distinguish
// permanent payload rejection from an unavailable or revoked control endpoint.
type StatusError struct {
	Status int
	// RetryAfter is zero for missing/invalid headers, otherwise bounded to
	// one second through five minutes. Error text never includes response data.
	RetryAfter time.Duration
}

func (value *StatusError) Error() string { return fmt.Sprintf("control status %d", value.Status) }

// Do sends a node-authenticated request and returns a bounded response.
func Do(ctx context.Context, cfg config.Config, client *http.Client, method, path string, body []byte, maxResponse int64) ([]byte, error) {
	if client == nil || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") ||
		maxResponse < 1 || maxResponse > 64<<20 {
		return nil, errors.New("invalid control request")
	}
	request, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(cfg.ControlURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+cfg.SensorToken)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "AgentHarbor/2")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		// Error bodies are not part of the retry contract. Waiting for a slow
		// body could consume the caller's deadline before it persists backoff.
		// Closing unread bodies may forgo connection reuse on this error path.
		return nil, &StatusError{Status: response.StatusCode, RetryAfter: parseRetryAfter(response.Header.Get("Retry-After"), time.Now())}
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxResponse {
		return nil, errors.New("control response exceeds limit")
	}
	return raw, nil
}

func parseRetryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	var delay time.Duration
	if seconds, err := strconv.ParseUint(raw, 10, 64); err == nil {
		// Clamp before conversion to avoid overflowing time.Duration.
		if seconds > 300 {
			seconds = 300
		}
		delay = time.Duration(seconds) * time.Second
	} else if date, err := http.ParseTime(raw); err == nil {
		delay = date.Sub(now)
	} else {
		return 0
	}
	if delay < time.Second {
		return time.Second
	}
	if delay > 5*time.Minute {
		return 5 * time.Minute
	}
	return delay
}
