package controlclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
)

func TestRetryAfterParsingIsBounded(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		header string
		want   time.Duration
	}{
		{"", 0}, {"nonsense", 0}, {"-5", 0}, {"1.5", 0},
		{"0", time.Second}, {" 60 ", time.Minute},
		{"18446744073709551615", 5 * time.Minute},
		{now.Add(45 * time.Second).Format(http.TimeFormat), 45 * time.Second},
		{now.Add(-time.Hour).Format(http.TimeFormat), time.Second},
		{now.Add(time.Hour).Format(http.TimeFormat), 5 * time.Minute},
	} {
		if got := parseRetryAfter(test.header, now); got != test.want {
			t.Errorf("Retry-After %q: got %v want %v", test.header, got, test.want)
		}
	}
}

func TestDoPreservesBackpressureForOversizedErrorPages(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(strings.Repeat("private response data", 100)))
			}))
			defer hub.Close()
			cfg := config.Defaults()
			cfg.ControlURL = hub.URL
			_, err := Do(context.Background(), cfg, hub.Client(), http.MethodPost, "/internal/v1/interact", nil, 10)
			var got *StatusError
			if !errors.As(err, &got) || got.Status != status || got.RetryAfter != time.Minute || strings.Contains(err.Error(), "private") {
				t.Fatalf("lost bounded backpressure contract: %v", err)
			}
		})
	}
}

func TestDoReturnsBackpressureBeforeErrorBodyCompletes(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			defer hub.Close()
			cfg := config.Defaults()
			cfg.ControlURL = hub.URL
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_, err := Do(ctx, cfg, hub.Client(), http.MethodPost, "/internal/v1/interact", nil, 1024)
			var got *StatusError
			if !errors.As(err, &got) || got.Status != status || got.RetryAfter != time.Minute {
				t.Fatalf("lost backpressure response: %v", err)
			}
			if ctx.Err() != nil {
				t.Fatal("waiting for an unused error body consumed the context needed to persist retry state")
			}
		})
	}
}
