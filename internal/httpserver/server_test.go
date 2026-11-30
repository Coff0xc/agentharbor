package httpserver

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestRunServesAndStopsOnCancellation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Defaults(address), http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(http.StatusNoContent)
		}))
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		request, requestErr := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+address, nil)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 200 * time.Millisecond}
		response, requestErr := client.Do(request)
		if requestErr == nil {
			_ = response.Body.Close()
			if response.StatusCode != http.StatusNoContent {
				t.Fatalf("unexpected status %d", response.StatusCode)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("HTTP server did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("HTTP server did not stop")
	}
}

func TestRunRequiresTLSKeyPair(t *testing.T) {
	config := Defaults("127.0.0.1:0")
	config.TLSCert = "certificate.pem"
	if err := Run(context.Background(), config, http.NewServeMux()); err == nil {
		t.Fatal("TLS certificate without a key was accepted")
	}
}

func TestRunReleasesPortAfterTLSSetupFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	config := Defaults(address)
	config.TLSCert = filepath.Join(t.TempDir(), "missing.pem")
	config.TLSKey = filepath.Join(t.TempDir(), "missing.key")
	if err := Run(context.Background(), config, http.NewServeMux()); err == nil {
		t.Fatal("missing TLS files accepted")
	}
	replacement, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("failed startup retained listener: %v", err)
	}
	_ = replacement.Close()
}
