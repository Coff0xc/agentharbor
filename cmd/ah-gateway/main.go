// Command gateway serves the Envoy external_processor decision endpoint and
// renders the Envoy bootstrap from the same policy the management API edits.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/gateway"
	"github.com/Coff0xc/agentharbor/internal/gatewayext"
	"github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/store"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

func main() {
	if err := run(); err != nil {
		slog.Error("gateway_failed", "error", err.Error())
		os.Exit(1)
	}
}

func run() error {
	flags := flag.NewFlagSet("gateway", flag.ContinueOnError)
	listen := flags.String("listen", "127.0.0.1:9099", "ext_proc gRPC listen address")
	bootstrap := flags.String("bootstrap", "", "write the Envoy bootstrap YAML to this path and exit")
	routes := flags.String("routes", "", "write the Envoy route config YAML to this path and exit")
	publicListen := flags.String("public", "0.0.0.0:8443", "public TLS listener")
	adminListen := flags.String("admin", "127.0.0.1:9901", "Envoy admin listener (loopback)")
	defaultCluster := flags.String("default-cluster", "", "fail-closed default honeypot cluster")
	real := flags.String("real", "", "comma-separated name=host:port real clusters")
	honeypotList := flags.String("honeypot", "", "comma-separated name=host:port honeypot clusters")
	stickyTTL := flags.Duration("sticky", 30*time.Minute, "diversion stickiness")
	stateDir := flags.String("state-dir", "", "control state directory (shares control.db)")
	renderOnly := flags.Bool("render", false, "render config and exit")
	tlsCert := flags.String("tls-cert", "", "TLS certificate chain for the public listener")
	tlsKey := flags.String("tls-key", "", "TLS private key for the public listener")
	if err := flags.Parse(os.Args[1:]); err != nil {
		return err
	}

	cfg := gateway.Config{Listen: *publicListen, AdminListen: *adminListen, ExtProcListen: *listen,
		RealClusters: parseClusters(*real), HoneypotClusters: parseClusters(*honeypotList), DefaultCluster: *defaultCluster, TLSCert: *tlsCert, TLSKey: *tlsKey}
	if *bootstrap != "" || *routes != "" || *renderOnly {
		if *bootstrap != "" {
			out, err := cfg.Render()
			if err != nil {
				return err
			}
			if err := os.WriteFile(*bootstrap, []byte(out), 0o600); err != nil {
				return err
			}
		}
		if *routes != "" {
			out, err := cfg.Routes()
			if err != nil {
				return err
			}
			if err := os.WriteFile(*routes, []byte(out), 0o600); err != nil {
				return err
			}
		}
		return nil
	}

	loaded, err := config.Load(*stateDir)
	if err != nil {
		return err
	}
	database, err := store.Open(context.Background(), controlDBPath(loaded.StateDir), string(loaded.AuditKey))
	if err != nil {
		return err
	}
	defer database.Close()

	sourceRef := func(ip string) string { return privacy.Digest(loaded.PrivacyKey, "source-v1:"+ip, 32) }
	decider, err := gateway.NewDecider(database, nil, *stickyTTL, gateway.ActionMirror, func(sni, host string) string {
		if *defaultCluster != "" {
			return *defaultCluster
		}
		return "default"
	})
	if err != nil {
		return err
	}
	decider.SourceRef = sourceRef

	extract := func(ctx context.Context, md map[string]string) (gateway.Input, bool) {
		source := md[":authority"] // replaced below by the actual downstream address
		_ = source
		peer := md["x-forwarded-for"]
		if peer == "" {
			peer = md["x-envoy-external-address"]
		}
		if peer == "" {
			// Envoy sets the downstream address in dynamic metadata; the
			// attribute is exposed as "source_address" by our Lua shim.
			peer = md["x-ah-source"]
		}
		if net.ParseIP(peer) == nil {
			return gateway.Input{}, false
		}
		return gateway.Input{SourceIP: peer, SNI: md[":authority"], Host: md["host"], Method: md[":method"],
			Path: md[":path"], UserAgent: md["user-agent"], Port: 443}, true
	}
	recorder := func(ctx context.Context, in gateway.Input, v gateway.Verdict) {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := decider.Record(cctx, in, v); err != nil {
			slog.Warn("gateway_decision_not_recorded", "error_class", "store")
		}
	}
	server := gatewayext.New(decider, *listen, extract, recorder)
	healthServer := health.NewServer()
	_ = healthServer

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	grpcServer := grpc.NewServer(grpc.MaxRecvMsgSize(1<<20), grpc.MaxSendMsgSize(1<<20))
	gatewayext.Register(grpcServer, server)
	healthpb.RegisterHealthServer(grpcServer, health.NewServer())
	go func() {
		<-ctx.Done()
		grpcServer.GracefulStop()
	}()
	slog.Info("gateway_started", "listen", *listen, "public", *publicListen, "default_cluster", *defaultCluster)
	_ = httputil.DumpRequest
	_ = http.DefaultClient
	return grpcServer.Serve(lis)
}

func parseClusters(raw string) map[string]string {
	out := map[string]string{}
	for _, item := range strings.Split(raw, ",") {
		name, addr, ok := strings.Cut(strings.TrimSpace(item), "=")
		if ok && name != "" && addr != "" {
			out[name] = addr
		}
	}
	return out
}

func controlDBPath(stateDir string) string {
	if stateDir == "" {
		stateDir = "data"
	}
	return fmt.Sprintf("%s/control.db", stateDir)
}

var _ = strconv.Itoa
var _ = errors.New
