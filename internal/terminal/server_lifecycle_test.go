package terminal

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/sensor"
)

type lifecycleListener struct {
	closed  chan struct{}
	once    sync.Once
	accepts atomic.Int32
}

func (l *lifecycleListener) Accept() (net.Conn, error) {
	l.accepts.Add(1)
	<-l.closed
	return nil, net.ErrClosed
}

func (l *lifecycleListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *lifecycleListener) Addr() net.Addr {
	// Give concurrent callers a chance to contend while Listen holds the lock.
	runtime.Gosched()
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}
}

func TestConcurrentServeHasOneAcceptLoop(t *testing.T) {
	for round := 0; round < 40; round++ {
		listener := &lifecycleListener{closed: make(chan struct{})}
		server := &Server{Runtime: &sensor.Runtime{}, listener: listener}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		start := make(chan struct{})
		var workers sync.WaitGroup
		for i := 0; i < 32; i++ {
			workers.Add(1)
			go func() {
				defer workers.Done()
				<-start
				err := server.Serve(ctx, "unused")
				if err != nil && !errors.Is(err, errAlreadyServing) && !errors.Is(err, errSSHClosing) {
					t.Errorf("serve: %v", err)
				}
			}()
		}
		close(start)
		workers.Wait()
		cancel()
		shutdownCtx, stop := context.WithTimeout(context.Background(), time.Second)
		err := server.Shutdown(shutdownCtx)
		stop()
		if err != nil {
			t.Fatal(err)
		}
		if got := listener.accepts.Load(); got != 1 {
			t.Fatalf("concurrent Serve started %d accept loops", got)
		}
	}
}

func TestServeRacingShutdown(t *testing.T) {
	for round := 0; round < 100; round++ {
		listener := &lifecycleListener{closed: make(chan struct{})}
		server := &Server{Runtime: &sensor.Runtime{}, listener: listener}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		done := make(chan error, 1)
		go func() { done <- server.Serve(ctx, "unused") }()
		err := server.Shutdown(ctx)
		serveErr := <-done
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if serveErr != nil && !errors.Is(serveErr, errSSHClosing) {
			t.Fatal(serveErr)
		}
		if _, err := server.Listen("127.0.0.1:0"); !errors.Is(err, errSSHClosing) {
			t.Fatalf("closed server allowed Listen: %v", err)
		}
	}
}
