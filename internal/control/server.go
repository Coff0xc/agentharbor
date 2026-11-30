package control

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Coff0xc/agentharbor/internal/api"
	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/delivery"
	"github.com/Coff0xc/agentharbor/internal/engine"
	"github.com/Coff0xc/agentharbor/internal/investigation"
	"github.com/Coff0xc/agentharbor/internal/llm"
	"github.com/Coff0xc/agentharbor/internal/nodes"
	"github.com/Coff0xc/agentharbor/internal/notify"
	"github.com/Coff0xc/agentharbor/internal/persona"
	"github.com/Coff0xc/agentharbor/internal/scenario"
	"github.com/Coff0xc/agentharbor/internal/store"
)

const Version = "2.10.1"

var ErrAlreadyServed = errors.New("control server has already been served")

type terminalSample struct {
	seen    time.Time
	metrics TerminalMetrics
}

type Server struct {
	Config        config.Config
	Store         *store.Store
	Registry      *nodes.Registry
	Investigation *investigation.Investigation
	Engine        *engine.Engine
	Notifications *notify.Manager
	Broker        *llm.Broker
	Handler       http.Handler

	gate              *api.Gate
	limiter           *delivery.RateLimiter
	ingressLimiter    *delivery.RateLimiter
	llmMu             sync.Mutex
	authFailed        atomic.Uint64
	ingestFail        atomic.Uint64
	requests          atomic.Uint64
	throttled         atomic.Uint64
	lifecycleCapacity atomic.Uint64
	terminals         map[string]terminalSample
	ScenarioProject   string
	terminalMu        sync.Mutex

	lifecycleMu       sync.Mutex
	httpServer        *http.Server
	served            bool
	maintenanceCancel context.CancelFunc
}

func New(ctx context.Context, cfg config.Config) (*Server, error) {
	if err := cfg.RequireSecrets("control"); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	database, err := store.Open(ctx, filepath.Join(cfg.StateDir, "control.db"), cfg.AuditKey)
	if err != nil {
		return nil, err
	}
	registry, err := nodes.New(database, cfg.MaxNodes)
	if err != nil {
		database.Close()
		return nil, err
	}
	scene := persona.FromSettings(cfg.PrivacyKey, cfg.AuditKey, cfg.PersonaSeed, cfg.SSHPort, cfg.HTTPPort)
	project := ""
	if file := os.Getenv("TRAP_AIDECOY_GATEWAY"); file != "" {
		gateway, err := scenario.LoadGateway(file)
		if err != nil {
			database.Close()
			return nil, err
		}
		project = gateway.Spec.ID
		scene = scene.WithProject(project)
	}
	broker := llm.New(cfg, database)
	if err := broker.Validate(); err != nil {
		database.Close()
		return nil, err
	}
	notifications, err := notify.New(database, cfg.WebhookAllowedCIDRs)
	if err != nil {
		database.Close()
		return nil, err
	}
	value := &Server{Notifications: notifications,
		Config: cfg, Store: database, Registry: registry,
		ScenarioProject: project,
		Investigation:   investigation.New(database, registry),
		Engine:          &engine.Engine{Store: database, MaxEvents: cfg.MaxEvents, Persona: scene},
		Broker:          broker,
		gate:            api.NewGate(128),
		limiter:         delivery.NewRateLimiter(maxInt(cfg.RequestsPerMinute*4, 240)),
		ingressLimiter:  delivery.NewRateLimiter(maxInt(cfg.RequestsPerMinute*4, 240) * maxInt(cfg.MaxNodes, 1)),
		terminals:       map[string]terminalSample{},
	}
	value.buildHandler()
	return value, nil
}

func (value *Server) Close() error { value.Notifications.Close(); return value.Store.Close() }

// Serve exposes the control API with bounded HTTP resources and shuts down
// cleanly when the supplied context is canceled. A Server instance accepts one
// Serve call so that duplicate goroutines cannot race over the same database.
func (value *Server) Serve(ctx context.Context, address string) error {
	value.lifecycleMu.Lock()
	if value.served {
		value.lifecycleMu.Unlock()
		return ErrAlreadyServed
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		value.lifecycleMu.Unlock()
		return err
	}
	server := &http.Server{
		Handler:           value.Handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
		BaseContext: func(net.Listener) context.Context {
			return ctx
		},
	}
	maintenanceCtx, maintenanceCancel := context.WithCancel(ctx)
	value.served = true
	value.httpServer = server
	value.maintenanceCancel = maintenanceCancel
	value.lifecycleMu.Unlock()

	notificationsDone := value.Notifications.Start(maintenanceCtx)
	go value.maintenance(maintenanceCtx)
	serverErr := make(chan error, 1)
	go func() {
		var serveErr error
		if value.Config.ControlTLSCert != "" {
			serveErr = server.ServeTLS(listener, value.Config.ControlTLSCert, value.Config.ControlTLSKey)
		} else {
			serveErr = server.Serve(listener)
		}
		serverErr <- serveErr
	}()

	var result error
	select {
	case err := <-serverErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			result = err
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		result = value.Shutdown(shutdownCtx)
	}
	maintenanceCancel()
	<-notificationsDone
	value.lifecycleMu.Lock()
	value.maintenanceCancel = nil
	value.lifecycleMu.Unlock()
	return result
}

// Shutdown stops accepting requests and waits for active handlers. Database
// close remains a separate operation delegated to the process owner.
func (value *Server) Shutdown(ctx context.Context) error {
	value.lifecycleMu.Lock()
	server := value.httpServer
	cancel := value.maintenanceCancel
	value.lifecycleMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if server == nil {
		return nil
	}
	err := server.Shutdown(ctx)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (value *Server) buildHandler() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", value.health)
	mux.HandleFunc("GET /readyz", value.ready)
	mux.Handle("GET /metrics", value.admin(http.HandlerFunc(value.metrics)))

	mux.Handle("POST /internal/v1/interact", value.node(http.HandlerFunc(value.interact)))
	mux.Handle("POST /internal/v1/heartbeat", value.node(http.HandlerFunc(value.heartbeat)))
	mux.Handle("GET /internal/v1/policy", value.node(http.HandlerFunc(value.nodePolicy)))
	mux.Handle("GET /internal/v1/directives", value.node(http.HandlerFunc(value.directives)))
	mux.Handle("POST /internal/v1/agent-actions", value.node(http.HandlerFunc(value.recordAgentAction)))
	mux.Handle("POST /internal/v1/delivery", value.node(http.HandlerFunc(value.recordDelivery)))

	mux.Handle("GET /api/v1/overview", value.admin(http.HandlerFunc(value.overview)))
	mux.Handle("GET /api/v1/sessions", value.admin(http.HandlerFunc(value.sessions)))
	mux.Handle("GET /api/v1/sessions/{session_id}", value.admin(http.HandlerFunc(value.session)))
	mux.Handle("GET /api/v1/events/{event_id}/chain", value.admin(http.HandlerFunc(value.credentialChain)))
	mux.Handle("GET /api/v1/gateway/rules", value.admin(http.HandlerFunc(value.listGatewayRules)))
	mux.Handle("POST /api/v1/gateway/rules", value.admin(http.HandlerFunc(value.saveGatewayRule)))
	mux.Handle("DELETE /api/v1/gateway/rules/{id}", value.admin(http.HandlerFunc(value.deleteGatewayRule)))
	mux.Handle("GET /api/v1/gateway/decisions", value.admin(http.HandlerFunc(value.gatewayDecisions)))
	mux.Handle("GET /api/v1/sessions/{session_id}/analysis", value.admin(http.HandlerFunc(value.analysis)))
	mux.Handle("POST /api/v1/sessions/{session_id}/source-identity", value.admin(http.HandlerFunc(value.sourceIdentity)))
	mux.Handle("POST /api/v1/sessions/{session_id}/evidence", value.admin(http.HandlerFunc(value.evidence)))
	mux.Handle("POST /api/v1/sessions/{session_id}/report", value.admin(http.HandlerFunc(value.report)))
	mux.Handle("POST /api/v1/sessions/{session_id}/containment", value.admin(http.HandlerFunc(value.contain)))
	mux.Handle("DELETE /api/v1/sessions/{session_id}/containment", value.admin(http.HandlerFunc(value.release)))
	mux.Handle("GET /api/v1/alerts", value.admin(http.HandlerFunc(value.alerts)))
	mux.Handle("PATCH /api/v1/alerts/{alert_id}", value.admin(http.HandlerFunc(value.alert)))
	mux.Handle("GET /api/v1/policy", value.admin(http.HandlerFunc(value.policy)))
	mux.Handle("PUT /api/v1/policy", value.admin(http.HandlerFunc(value.changePolicy)))
	mux.Handle("GET /api/v1/nodes", value.admin(http.HandlerFunc(value.listNodes)))
	mux.Handle("POST /api/v1/nodes", value.admin(http.HandlerFunc(value.createNode)))
	mux.Handle("POST /api/v1/nodes/{node_id}/credentials", value.admin(http.HandlerFunc(value.rotateNode)))
	mux.Handle("POST /api/v1/nodes/{node_id}/evidence-key", value.admin(http.HandlerFunc(value.rotateNodeEvidenceKey)))
	mux.Handle("DELETE /api/v1/nodes/{node_id}/credentials", value.admin(http.HandlerFunc(value.revokeNode)))
	mux.Handle("GET /api/v1/nodes/{node_id}/policy", value.admin(http.HandlerFunc(value.nodePolicyAdmin)))
	mux.Handle("PUT /api/v1/nodes/{node_id}/policy", value.admin(http.HandlerFunc(value.changeNodePolicy)))
	mux.Handle("DELETE /api/v1/nodes/{node_id}/policy", value.admin(http.HandlerFunc(value.resetNodePolicy)))
	mux.Handle("GET /api/v1/events/export", value.admin(http.HandlerFunc(value.exportEvents)))
	mux.Handle("GET /api/v1/agent-baselines", value.admin(http.HandlerFunc(value.listAgentBaselines)))
	mux.Handle("PUT /api/v1/agent-baselines/{agent_id}", value.admin(http.HandlerFunc(value.changeAgentBaseline)))
	mux.Handle("PUT /api/v1/agent-baselines/refs/{agent_ref}", value.admin(http.HandlerFunc(value.changeAgentBaselineByRef)))
	mux.Handle("GET /api/v1/agent-events", value.admin(http.HandlerFunc(value.listAgentEvents)))
	mux.Handle("POST /api/v1/agent-events/{event_id}/evidence", value.admin(http.HandlerFunc(value.agentEventEvidence)))
	mux.Handle("GET /api/v1/audit", value.admin(http.HandlerFunc(value.audit)))
	value.operationsRoutes(mux)
	value.sourceRulesRoutes(mux)
	mux.Handle("GET /api/v1/activity-groups", value.admin(http.HandlerFunc(value.activityGroups)))
	value.sshLifecycleRoutes(mux)
	value.aiDecoyRoutes(mux)
	mux.HandleFunc("GET /", value.index)
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", uiHandler()))

	value.Handler = api.SecureHeaders(value.bounded(mux))
}

func (value *Server) bounded(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		value.requests.Add(1)
		if request.URL.Path != "/healthz" && request.URL.Path != "/readyz" && !isStatic(request.URL.Path) {
			limiter := value.limiter
			if strings.HasPrefix(request.URL.Path, "/internal/") {
				// Ingress proxies share a TCP peer. Apply fleet-sized abuse protection
				// here and isolate each authenticated node's allowance below.
				limiter = value.ingressLimiter
			}
			if !limiter.Allow(api.Peer(request) + ":" + request.URL.Path) {
				value.throttled.Add(1)
				writer.Header().Set("Retry-After", "60")
				api.Error(writer, http.StatusTooManyRequests, "rate_limited")
				return
			}
		}
		ctx, cancel := context.WithTimeout(request.Context(), 18*time.Second)
		defer cancel()
		value.gate.Wrap(next).ServeHTTP(writer, request.WithContext(ctx))
	})
}

func (value *Server) admin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !api.RequireBearer(request, value.Config.AdminToken) {
			value.authFailed.Add(1)
			writer.Header().Set("WWW-Authenticate", "Bearer")
			api.Error(writer, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(writer, request)
	})
}

func (value *Server) node(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		token, ok := api.BearerToken(request)
		if !ok {
			value.authFailed.Add(1)
			writer.Header().Set("WWW-Authenticate", "Bearer")
			api.Error(writer, http.StatusUnauthorized, "unauthorized")
			return
		}
		identity, found, err := value.Registry.Authenticate(request.Context(), token)
		if err != nil {
			value.storageError(writer, err)
			return
		}
		if found {
			if !value.allowNodeRequest(writer, request, identity.ID) {
				return
			}
			request = request.WithContext(withIdentity(request.Context(), identity))
			next.ServeHTTP(writer, request)
			return
		}
		if value.Config.AllowLegacy && api.TokenEqual(token, value.Config.SensorToken) {
			if !value.allowNodeRequest(writer, request, "legacy:"+api.Peer(request)) {
				return
			}
			next.ServeHTTP(writer, request)
			return
		}
		value.authFailed.Add(1)
		api.Error(writer, http.StatusUnauthorized, "unauthorized")
	})
}

func (value *Server) allowNodeRequest(writer http.ResponseWriter, request *http.Request, nodeID string) bool {
	if value.limiter.Allow("node:" + nodeID + ":" + request.URL.Path) {
		return true
	}
	value.throttled.Add(1)
	writer.Header().Set("Retry-After", "60")
	api.Error(writer, http.StatusTooManyRequests, "rate_limited")
	return false
}

func (value *Server) maintenance(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := value.Store.Prune(ctx, value.Config.RetentionDays); err != nil {
				slog.Error("maintenance_failed", "component", "control", "error_class", "storage")
			}
		}
	}
}

func (value *Server) storageError(writer http.ResponseWriter, _ error) {
	value.ingestFail.Add(1)
	slog.Error("storage_unavailable", "component", "control")
	api.Error(writer, http.StatusServiceUnavailable, "storage_unavailable")
}

func maxInt(left, right int) int {
	return int(math.Max(float64(left), float64(right)))
}
