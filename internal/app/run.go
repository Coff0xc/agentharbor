// Package app implements the AgentHarbor command-line entry point.
package app

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Coff0xc/agentharbor/internal/access"
	"github.com/Coff0xc/agentharbor/internal/agentgateway"
	"github.com/Coff0xc/agentharbor/internal/backup"
	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/control"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/gateway"
	"github.com/Coff0xc/agentharbor/internal/gatewayext"
	"github.com/Coff0xc/agentharbor/internal/httpserver"
	"github.com/Coff0xc/agentharbor/internal/lureproto"
	"github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/publicai"
	"github.com/Coff0xc/agentharbor/internal/sensor"
	"github.com/Coff0xc/agentharbor/internal/store"
	"github.com/Coff0xc/agentharbor/internal/terminal"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

const maxReportBytes = 64 << 20

// Run executes one CLI command. It never prints secret values.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		writeUsage(stderr)
		return errors.New("a command is required")
	}
	switch args[0] {
	case "help", "-h", "--help":
		writeUsage(stdout)
		return nil
	case "version":
		_, err := fmt.Fprintf(stdout, "agentharbor %s\n", control.Version)
		return err
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "scenario":
		return runScenario(args[1:], stdout, stderr)
	case "ai-backup":
		return runAIBackup(ctx, args[1:], stdout, stderr)
	case "ai-verify":
		return runAIVerify(ctx, args[1:], stdout, stderr)
	case "outbox-verify":
		return runOutboxVerify(ctx, args[1:], stdout, stderr)
	case "scenario-verify":
		return runScenarioVerify(args[1:], stdout, stderr)
	case "serve":
		return runServe(ctx, args[1:], stderr)
	case "backup":
		return runBackup(ctx, args[1:], stdout, stderr)
	case "restore":
		return runRestore(ctx, args[1:], stdout, stderr)
	case "verify-audit":
		return runVerifyAudit(ctx, args[1:], stdout, stderr)
	case "verify-report":
		return runVerifyReport(ctx, args[1:], stdout, stderr)
	case "terminal-health":
		return runTerminalHealth(args[1:], stdout, stderr)
	case "health":
		return runProbe(ctx, args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func writeUsage(writer io.Writer) {
	_, _ = io.WriteString(writer, "AgentHarbor distributed AI honeypot\n\n"+
		"Usage:\n"+
		"  agentharbor init [--output .env]\n"+
		"  agentharbor serve control [--host HOST] [--port PORT]\n"+
		"  agentharbor serve sensor  [--host HOST] [--port PORT]\n"+
		"  agentharbor serve terminal\n"+
		"  agentharbor serve agent [--host 127.0.0.1] [--port PORT]\n"+
		"  agentharbor serve access [--host 127.0.0.1] [--port 9082]\n"+
		"  agentharbor serve aidecoy --gateway FILE --state-dir DIR [--host HOST] [--port PORT]\n"+
		"  agentharbor scenario generate --spec FILE --output DIRECTORY\n"+
		"  agentharbor ai-backup --database FILE --output FILE\n"+
		"  agentharbor ai-verify --database FILE\n"+
		"  agentharbor outbox-verify --database FILE\n"+
		"  agentharbor scenario-verify --bundle FILE --gateway FILE\n"+
		"  agentharbor backup DESTINATION\n"+
		"  agentharbor restore SOURCE [--state-dir DIR]\n"+
		"  agentharbor verify-audit\n"+
		"  agentharbor verify-report REPORT.json\n"+
		"  agentharbor terminal-health [--check-banner] [--host 127.0.0.1] [--port PORT]\n"+
		"  agentharbor health --url URL\n"+
		"  agentharbor version\n")
}

func runInit(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("init", flag.ContinueOnError)
	flags.SetOutput(stderr)
	output := flags.String("output", ".env", "deployment environment file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("init accepts only --output")
	}
	secrets, err := newSecrets(6)
	if err != nil {
		return err
	}
	evidenceKey, err := fernet.GenerateKey()
	if err != nil {
		return err
	}
	document := strings.Join([]string{
		"# AgentHarbor deployment secrets. Keep mode 0600 and never commit this file.",
		"TRAP_STATE_DIR=data",
		"TRAP_ADMIN_TOKEN=" + secrets[0],
		"TRAP_APPROVER_TOKEN=" + secrets[5],
		"TRAP_SENSOR_TOKEN=" + secrets[1],
		"TRAP_PRIVACY_KEY=" + secrets[2],
		"TRAP_AUDIT_KEY=" + secrets[3],
		"TRAP_EVIDENCE_KEY=" + evidenceKey,
		"TRAP_SENSOR_ID=edge-01",
		"TRAP_ALLOW_LEGACY_SENSORS=false",
		"TRAP_CONTROL_URL=http://127.0.0.1:9000",
		"TRAP_CONTROL_ALLOW_HTTP=false",
		"TRAP_CONTROL_TLS_CERT=",
		"TRAP_CONTROL_TLS_KEY=",
		"TRAP_AGENT_ENABLED=true",
		"TRAP_AGENT_PORT=9090",
		"TRAP_RETENTION_DAYS=7",
		"TRAP_MAX_EVENTS=100000",
		"TRAP_SPOOL_LIMIT=10000",
		"TRAP_MINIMUM_DISK_MB=64",
		"",
	}, "\n")
	if err := writeExclusiveFile(*output, []byte(document)); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "Created %s. Read TRAP_ADMIN_TOKEN from the file; no secrets were printed.\n", *output)
	return err
}

func newSecrets(count int) ([]string, error) {
	result := make([]string, count)
	seen := map[string]bool{}
	for index := range result {
		for {
			raw := make([]byte, 48)
			if _, err := rand.Read(raw); err != nil {
				return nil, err
			}
			value := base64.RawURLEncoding.EncodeToString(raw)
			if !seen[value] {
				seen[value] = true
				result[index] = value
				break
			}
		}
	}
	return result, nil
}

func writeExclusiveFile(path string, body []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		file.Close()
		if cleanup {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(body); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func runServe(ctx context.Context, args []string, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "aidecoy" {
		return serveAIDecoy(ctx, args[1:], stderr)
	}
	if len(args) > 0 && args[0] == "access" {
		return serveAccess(ctx, args[1:], stderr)
	}
	if len(args) == 0 {
		return errors.New("serve requires control, sensor, terminal, agent, or access")
	}
	role := args[0]
	if role != "control" && role != "sensor" && role != "terminal" && role != "agent" && role != "publicai" && role != "gateway" {
		return errors.New("serve role must be control, sensor, terminal, agent, publicai, gateway, or access")
	}
	flags := flag.NewFlagSet("serve "+role, flag.ContinueOnError)
	flags.SetOutput(stderr)
	hostDefault := strings.TrimSpace(os.Getenv("AGENTHARBOR_BIND"))
	if hostDefault == "" {
		hostDefault = "127.0.0.1"
	}
	host := flags.String("host", hostDefault, "listen address")
	port := flags.Int("port", 0, "listen port")
	stateDir := flags.String("state-dir", "", "state directory override")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("serve has unexpected positional arguments")
	}
	cfg, err := config.Load(*stateDir)
	if err != nil {
		return err
	}
	if *port == 0 {
		switch role {
		case "control":
			*port = 9000
		case "sensor":
			*port = cfg.HTTPPort
		case "terminal":
			*port = cfg.SSHPort
		case "agent":
			*port = cfg.AgentPort
		case "publicai":
			*port = 9084
		case "gateway":
			*port = 9099
		}
	}
	if *port < 1 || *port > 65535 {
		return errors.New("listen port is outside 1-65535")
	}
	address := net.JoinHostPort(*host, strconv.Itoa(*port))
	switch role {
	case "control":
		return serveControl(ctx, cfg, address)
	case "sensor":
		return serveSensor(ctx, cfg, address)
	case "agent":
		return serveAgent(ctx, cfg, address)
	case "publicai":
		return servePublicAI(ctx, cfg, address)
	case "gateway":
		return serveGateway(ctx, cfg, address)
	default:
		return serveTerminal(ctx, cfg, address)
	}
}

func serveAccess(ctx context.Context, args []string, stderr io.Writer) error {
	flags := flag.NewFlagSet("serve access", flag.ContinueOnError)
	flags.SetOutput(stderr)
	host := flags.String("host", "127.0.0.1", "loopback listen address")
	port := flags.Int("port", 9082, "listen port")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !net.ParseIP(*host).IsLoopback() || *port < 1 || *port > 65535 {
		return errors.New("access requires a loopback listen address and port 1-65535")
	}
	gateway, err := access.New(os.Getenv("TRAP_ACCESS_USER"), os.Getenv("TRAP_ACCESS_PASSWORD_HASH"), os.Getenv("TRAP_ACCESS_ORIGIN"), "http://127.0.0.1:9000")
	if err != nil {
		return err
	}
	slog.Info("access_started", "component", "access")
	return httpserver.Run(ctx, httpserver.Defaults(net.JoinHostPort(*host, strconv.Itoa(*port))), gateway.Handler())
}

func serveControl(ctx context.Context, cfg config.Config, address string) error {
	server, err := control.New(ctx, cfg)
	if err != nil {
		return err
	}
	defer server.Close()
	slog.Info("control_started", "component", "control", "version", control.Version, "address", address)
	err = server.Serve(ctx, address)
	if err != nil {
		return err
	}
	slog.Info("control_stopped", "component", "control")
	return nil
}

func serveSensor(ctx context.Context, cfg config.Config, address string) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	runtime, err := sensor.NewHTTP(runCtx, cfg)
	if err != nil {
		return err
	}
	if cfg.CorrelationKey == "" {
		slog.Warn("correlation_key_fallback", "component", "sensor",
			"detail", "TRAP_CORRELATION_KEY is unset; credential chains are per-node and may be incomplete across nodes")
	}
	bundle, err := loadScenarioBundle(os.Getenv("TRAP_SCENARIO_BUNDLE"))
	if err != nil {
		_ = runtime.Close()
		return err
	}
	if err := runtime.SetScenarioBundle(bundle, os.Getenv("TRAP_SCENARIO_ROLE")); err != nil {
		_ = runtime.Close()
		return err
	}
	lures, err := lureproto.Listen(runtime)
	if err != nil {
		_ = runtime.Close()
		return err
	}
	done := runtime.Start(runCtx)
	defer func() {
		cancel()
		_ = lures.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			slog.Warn("sensor_sync_stop_timeout", "component", "sensor")
		}
		_ = runtime.Close()
	}()
	go func() { _ = lures.Serve(runCtx) }()
	serverConfig := httpserver.Defaults(address)
	slog.Info("sensor_started", "component", "sensor", "address", address)
	return httpserver.Run(runCtx, serverConfig, runtime.Handler())
}

func serveAgent(ctx context.Context, cfg config.Config, address string) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	gateway, err := agentgateway.New(runCtx, cfg)
	if err != nil {
		return err
	}
	done := gateway.Start(runCtx)
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			slog.Warn("agent_sync_stop_timeout", "component", "agent")
		}
		_ = gateway.Close()
	}()
	serverConfig := httpserver.Defaults(address)
	slog.Info("agent_gateway_started", "component", "agent", "address", address)
	return httpserver.Run(runCtx, serverConfig, gateway.Handler())
}

func servePublicAI(ctx context.Context, cfg config.Config, address string) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	runtime, err := sensor.NewHTTP(runCtx, cfg)
	if err != nil {
		return err
	}
	bundle, err := loadScenarioBundle(os.Getenv("TRAP_SCENARIO_BUNDLE"))
	if err != nil {
		_ = runtime.Close()
		return err
	}
	if err := runtime.SetScenarioBundle(bundle, os.Getenv("TRAP_SCENARIO_ROLE")); err != nil {
		_ = runtime.Close()
		return err
	}
	if cfg.CorrelationKey == "" {
		slog.Warn("correlation_key_fallback", "component", "publicai",
			"detail", "TRAP_CORRELATION_KEY is unset; credential chains are per-node and may be incomplete across nodes")
	}
	publicaiCfg := publicai.DefaultConfig()
	if bundle != nil {
		if bundle.Spec.ModelID != "" {
			publicaiCfg.Model = bundle.Spec.ModelID
		}
		if bundle.Spec.ProjectName != "" {
			publicaiCfg.ServiceName = bundle.Spec.ProjectName
		}
	} else if cfg.NarrativeProfile != "" {
		publicaiCfg.ServiceName = runtime.Persona.Service
	}
	if cfg.PublicAILatencyMS > 0 {
		publicaiCfg.LatencyMedian = time.Duration(cfg.PublicAILatencyMS) * time.Millisecond
	}
	adapter, err := publicai.New(runtime, publicaiCfg)
	if err != nil {
		_ = runtime.Close()
		return err
	}
	done := runtime.Start(runCtx)
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			slog.Warn("publicai_sync_stop_timeout", "component", "publicai")
		}
		_ = runtime.Close()
	}()
	serverConfig := httpserver.Defaults(address)
	slog.Info("publicai_started", "component", "publicai", "address", address)
	return httpserver.Run(runCtx, serverConfig, adapter.Handler())
}

// serveGateway runs the Envoy external_processor decision endpoint. It shares
// the control store so rules edited in the workbench apply immediately.
func serveGateway(ctx context.Context, cfg config.Config, address string) error {
	database, err := store.Open(ctx, filepath.Join(cfg.StateDir, "control.db"), cfg.AuditKey)
	if err != nil {
		return err
	}
	defer database.Close()
	defaultCluster := os.Getenv("TRAP_GATEWAY_DEFAULT_CLUSTER")
	if defaultCluster == "" {
		defaultCluster = "default"
	}
	decider, err := gateway.NewDecider(database, nil, 30*time.Minute, gateway.ActionMirror, func(sni, host string) string {
		return defaultCluster
	})
	if err != nil {
		return err
	}
	decider.SourceRef = func(ip string) string { return privacy.Digest(cfg.PrivacyKey, "source-v1:"+ip, 32) }
	extract := func(ctx context.Context, md map[string]string) (gateway.Input, bool) {
		// x-ah-source is injected by the Lua filter after stripping any
		// client-supplied copy, so it is trusted over forwarded headers.
		peer := md["x-ah-source"]
		if net.ParseIP(peer) == nil {
			peer = md["source_ip"]
		}
		if net.ParseIP(peer) == nil {
			peer = md["x-envoy-external-address"]
		}
		if net.ParseIP(peer) == nil {
			return gateway.Input{}, false
		}
		port := 443
		if raw := md["x-ah-port"]; raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil {
				port = parsed
			}
		}
		return gateway.Input{SourceIP: peer, SNI: md["sni"], Host: md[":authority"], Method: md[":method"],
			Path: md[":path"], UserAgent: md["user-agent"], Port: port}, true
	}
	recorder := func(ctx context.Context, in gateway.Input, v gateway.Verdict) {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := decider.Record(cctx, in, v); err != nil {
			slog.Warn("gateway_decision_not_recorded", "component", "gateway", "error_class", "store")
		}
	}
	server := gatewayext.New(decider, address, extract, recorder)
	server.Debug = os.Getenv("TRAP_GATEWAY_DEBUG") == "true"
	grpcServer := grpc.NewServer(grpc.MaxRecvMsgSize(1<<20), grpc.MaxSendMsgSize(1<<20))
	gatewayext.Register(grpcServer, server)
	healthpb.RegisterHealthServer(grpcServer, health.NewServer())
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		grpcServer.GracefulStop()
	}()
	slog.Info("gateway_started", "component", "gateway", "address", address, "default_cluster", defaultCluster)
	return grpcServer.Serve(listener)
}

func serveTerminal(ctx context.Context, cfg config.Config, address string) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	runtime, err := sensor.NewTerminal(runCtx, cfg)
	if err != nil {
		return err
	}
	if cfg.CorrelationKey == "" {
		slog.Warn("correlation_key_fallback", "component", "terminal",
			"detail", "TRAP_CORRELATION_KEY is unset; credential chains are per-node and may be incomplete across nodes")
	}
	planted, err := loadTerminalScenario(runtime, os.Getenv("TRAP_SCENARIO_BUNDLE"), os.Getenv("TRAP_SCENARIO_ROLE"))
	if err != nil {
		_ = runtime.Close()
		return err
	}
	server, err := terminal.NewServer(runtime)
	if err != nil {
		cancel()
		_ = runtime.Close()
		return err
	}
	server.Credentials = planted
	done := runtime.Start(runCtx)
	defer func() {
		shutdownCtx, stopShutdown := context.WithTimeout(context.Background(), 10*time.Second)
		shutdownErr := server.Shutdown(shutdownCtx)
		stopShutdown()
		if shutdownErr != nil {
			slog.Warn("terminal_connection_stop_timeout", "component", "terminal")
		}
		cancel()
		stopped := false
		select {
		case <-done:
			stopped = true
		case <-time.After(5 * time.Second):
			slog.Warn("terminal_sync_stop_timeout", "component", "terminal")
		}
		if stopped && shutdownErr == nil {
			drainCtx, stopDrain := context.WithTimeout(context.Background(), 5*time.Second)
			if err := runtime.Synchronize(drainCtx); err != nil {
				slog.Warn("terminal_final_drain_failed", "component", "terminal", "delivery", "queued")
			} else {
				slog.Info("terminal_final_drain_completed", "component", "terminal")
			}
			stopDrain()
		}
		_ = runtime.Close()
	}()
	slog.Info("terminal_started", "component", "terminal", "address", address)
	return server.Serve(runCtx, address)
}

func runBackup(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("backup", flag.ContinueOnError)
	flags.SetOutput(stderr)
	stateDir := flags.String("state-dir", "", "state directory override")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return errors.New("backup requires one destination")
	}
	cfg, err := config.Load(*stateDir)
	if err != nil {
		return err
	}
	if err := cfg.RequireSecrets("control"); err != nil {
		return err
	}
	database, err := store.Open(ctx, filepath.Join(cfg.StateDir, "control.db"), cfg.AuditKey)
	if err != nil {
		return err
	}
	defer database.Close()
	if err := database.Backup(ctx, flags.Arg(0)); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, "Created a consistent control database backup. Back up the deployment environment and TLS keys separately.")
	return err
}

func runRestore(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("restore", flag.ContinueOnError)
	flags.SetOutput(stderr)
	stateDir := flags.String("state-dir", "", "empty destination state directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return errors.New("restore requires one source backup")
	}
	cfg, err := config.Load(*stateDir)
	if err != nil {
		return err
	}
	if err := cfg.RequireSecrets("control"); err != nil {
		return err
	}
	target, err := backup.Restore(ctx, flags.Arg(0), cfg.StateDir, cfg.AuditKey)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "Restored and verified %s. Restore the matching deployment environment and TLS keys before starting the center.\n", target)
	return err
}

func runVerifyAudit(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("verify-audit", flag.ContinueOnError)
	flags.SetOutput(stderr)
	stateDir := flags.String("state-dir", "", "state directory override")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("verify-audit accepts only --state-dir")
	}
	cfg, err := config.Load(*stateDir)
	if err != nil {
		return err
	}
	if err := cfg.RequireSecrets("control"); err != nil {
		return err
	}
	database, err := store.Open(ctx, filepath.Join(cfg.StateDir, "control.db"), cfg.AuditKey)
	if err != nil {
		return err
	}
	defer database.Close()
	valid, err := database.VerifyAudit(ctx)
	if err != nil {
		return err
	}
	if !valid {
		return errors.New("audit verification failed")
	}
	_, err = fmt.Fprintln(stdout, "Audit chain verified. Use an external checkpoint to detect whole-tail truncation.")
	return err
}

func runVerifyReport(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("verify-report", flag.ContinueOnError)
	flags.SetOutput(stderr)
	stateDir := flags.String("state-dir", "", "state directory override")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return errors.New("verify-report requires one JSON file")
	}
	cfg, err := config.Load(*stateDir)
	if err != nil {
		return err
	}
	if err := cfg.RequireSecrets("control"); err != nil {
		return err
	}
	file, err := os.Open(flags.Arg(0))
	if err != nil {
		return err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxReportBytes+1))
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > maxReportBytes {
		return errors.New("report is empty or exceeds 64 MiB")
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	var report evidence.SignedReport
	if err := decoder.Decode(&report); err != nil {
		return errors.New("report JSON is invalid")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("report has trailing JSON")
	}
	if !evidence.VerifyReport([]byte(cfg.AuditKey), report) {
		return errors.New("report verification failed")
	}
	_, err = fmt.Fprintln(stdout, "Investigation report signature and SHA-256 verified.")
	return err
}

func runTerminalHealth(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("terminal-health", flag.ContinueOnError)
	flags.SetOutput(stderr)
	stateDir := flags.String("state-dir", "", "state directory override")
	host := flags.String("host", "127.0.0.1", "SSH listener host")
	port := flags.Int("port", 0, "SSH listener port")
	checkBanner := flags.Bool("check-banner", false, "also open an SSH connection for explicit banner diagnosis")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("terminal-health has unexpected positional arguments")
	}
	cfg, err := config.Load(*stateDir)
	if err != nil {
		return err
	}
	if *port == 0 {
		*port = cfg.SSHPort
	}
	file, err := os.Open(filepath.Join(cfg.StateDir, "terminal-health.json"))
	if err != nil {
		return errors.New("terminal health snapshot is unavailable")
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 64<<10))
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	var health struct {
		Updated          float64        "json:\"updated\""
		Pending          int            "json:\"pending\""
		DeliveryFailures uint64         "json:\"delivery_failures\""
		Terminal         sensor.Metrics "json:\"terminal\""
		Listening        bool           "json:\"listening\""
	}
	if err := decoder.Decode(&health); err != nil || health.Pending < 0 {
		return errors.New("terminal health snapshot is invalid")
	}
	now := float64(time.Now().UnixNano()) / 1e9
	if health.Updated <= 0 || now-health.Updated > 30 || health.Updated-now > 5 {
		return errors.New("terminal health snapshot is stale")
	}
	if health.Pending != 0 {
		return errors.New("terminal delivery queue is not drained")
	}
	if !health.Listening {
		return errors.New("terminal SSH listener is unavailable")
	}
	if !*checkBanner {
		_, err = fmt.Fprintln(stdout, "Terminal delivery and listener status are healthy.")
		return err
	}
	address := net.JoinHostPort(*host, strconv.Itoa(*port))
	connection, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		return err
	}
	defer connection.Close()
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	banner := make([]byte, 256)
	count, err := connection.Read(banner)
	if err != nil || count == 0 || !strings.HasPrefix(string(banner[:count]), "SSH-2.0-") {
		return errors.New("terminal SSH banner is unavailable")
	}
	_, err = fmt.Fprintln(stdout, "Terminal delivery and SSH listener are healthy.")
	return err
}

func runProbe(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("health", flag.ContinueOnError)
	flags.SetOutput(stderr)
	rawURL := flags.String("url", "", "health endpoint URL")
	timeout := flags.Duration("timeout", 3*time.Second, "request timeout")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("health has unexpected positional arguments")
	}
	parsed, err := url.Parse(*rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("health URL must be an absolute HTTP(S) URL")
	}
	if *timeout <= 0 || *timeout > 30*time.Second {
		return errors.New("health timeout must be between 0 and 30 seconds")
	}
	requestCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return err
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("health endpoint returned HTTP %d", response.StatusCode)
	}
	_, err = fmt.Fprintln(stdout, "HTTP health endpoint is ready.")
	return err
}
