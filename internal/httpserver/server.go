// Package httpserver provides the bounded lifecycle used by AgentHarbor's
// HTTP-facing processes.
package httpserver

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

// Config controls listener and request resource limits.
type Config struct {
	Address           string
	TLSCert           string
	TLSKey            string
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	MaxHeaderBytes    int
	ShutdownTimeout   time.Duration
}

// Defaults returns conservative limits for API and decoy traffic.
func Defaults(address string) Config {
	return Config{
		Address:           address,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ShutdownTimeout:   12 * time.Second,
	}
}

// Run serves until startup fails or ctx is canceled. TLS credentials must be
// supplied as a pair.
func Run(ctx context.Context, config Config, handler http.Handler) error {
	if handler == nil {
		return errors.New("HTTP handler is required")
	}
	if (config.TLSCert == "") != (config.TLSKey == "") {
		return errors.New("TLS certificate and key must be set together")
	}
	listener, err := net.Listen("tcp", config.Address)
	if err != nil {
		return err
	}
	// ServeTLS can fail while loading credentials before Serve owns the listener.
	defer listener.Close()
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: config.ReadHeaderTimeout,
		ReadTimeout:       config.ReadTimeout,
		WriteTimeout:      config.WriteTimeout,
		IdleTimeout:       config.IdleTimeout,
		MaxHeaderBytes:    config.MaxHeaderBytes,
		BaseContext: func(net.Listener) context.Context {
			return ctx
		},
	}
	errCh := make(chan error, 1)
	go func() {
		var serveErr error
		if config.TLSCert != "" {
			serveErr = server.ServeTLS(listener, config.TLSCert, config.TLSKey)
		} else {
			serveErr = server.Serve(listener)
		}
		errCh <- serveErr
	}()

	select {
	case serveErr := <-errCh:
		if serveErr == nil || errors.Is(serveErr, http.ErrServerClosed) || errors.Is(serveErr, net.ErrClosed) {
			return nil
		}
		return serveErr
	case <-ctx.Done():
		timeout := config.ShutdownTimeout
		if timeout <= 0 {
			timeout = 12 * time.Second
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			return err
		}
		return nil
	}
}
