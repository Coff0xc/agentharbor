// Package gatewayext is the Envoy external_processor server that turns Envoy
// request metadata into gateway verdicts. It is intentionally thin: all policy
// lives in the decider; this file only translates the ext_proc protocol.
package gatewayext

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/Coff0xc/sahara/internal/gateway"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Server implements envoy.service.ext_proc.v3.ExternalProcessor.
type Server struct {
	extprocv3.UnimplementedExternalProcessorServer
	Decider   *gateway.Decider
	Record    func(ctx context.Context, in gateway.Input, v gateway.Verdict)
	Metadata  func(ctx context.Context, md map[string]string) (gateway.Input, bool)
	Listen    string
	Honeypots map[string]string // cluster -> host:port (informational)
	Extract   func(ctx context.Context, md map[string]string) (gateway.Input, bool)
	Debug     bool
}

// New wires a server with the given decider and a metadata extractor.
func New(decider *gateway.Decider, listen string, extractor func(context.Context, map[string]string) (gateway.Input, bool), recorder func(context.Context, gateway.Input, gateway.Verdict)) *Server {
	return &Server{Decider: decider, Listen: listen, Extract: extractor, Record: recorder}
}

// Serve runs until ctx is cancelled.
func (value *Server) Serve(ctx context.Context) error {
	listener, err := net.Listen("tcp", value.Listen)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()
	return value.serve(listener)
}

func (value *Server) serve(listener net.Listener) error {
	server := grpc.NewServer(grpc.MaxRecvMsgSize(1 << 20))
	extprocv3.RegisterExternalProcessorServer(server, value)
	return server.Serve(listener)
}

// Process handles the request/response stream. Only request headers are
// inspected; bodies are never read, so attacker content cannot steer a decision.
func (value *Server) Process(srv extprocv3.ExternalProcessor_ProcessServer) error {
	ctx := srv.Context()
	for {
		req, err := srv.Recv()
		if err != nil {
			return err
		}
		switch r := req.Request.(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			headers := headersToMap(r.RequestHeaders.Headers)
			// Merge dynamic metadata (set by the Lua filter) into the header map
			// so the decider sees source_ip/sni/port without trusting client headers.
			if md := req.MetadataContext; md != nil {
				if ns := md.GetFilterMetadata()["sahara.gateway"]; ns != nil {
					for key, field := range ns.GetFields() {
						switch field.GetKind().(type) {
						case *structpb.Value_StringValue:
							headers[key] = field.GetStringValue()
						case *structpb.Value_NumberValue:
							headers[key] = strconv.FormatFloat(field.GetNumberValue(), 'f', -1, 64)
						}
					}
				}
			}
			if value.Debug {
				keys := make([]string, 0, len(headers))
				for k := range headers {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				slog.Info("ext_proc_headers", "component", "gateway", "keys", strings.Join(keys, ","), "source_ip", headers["x-sahara-source"])
			}
			if value.Extract == nil {
				if err := srv.Send(immediateResponse(403, "gateway_no_extractor")); err != nil {
					return err
				}
				continue
			}
			in, found := value.Extract(ctx, headers)
			if !found {
				if err := srv.Send(immediateResponse(403, "gateway_no_input")); err != nil {
					return err
				}
				continue
			}
			verdict, derr := value.Decider.Decide(ctx, in)
			if derr != nil && verdict.Action == "" {
				verdict = gateway.Verdict{Action: gateway.ActionReject, Reason: "decider_error"}
			}
			if value.Record != nil {
				value.Record(ctx, in, verdict)
			}
			if err := srv.Send(responseFor(verdict)); err != nil {
				return err
			}
		default:
			if err := srv.Send(&extprocv3.ProcessingResponse{}); err != nil {
				return err
			}
		}
	}
}

func headersToMap(h *corev3.HeaderMap) map[string]string {
	out := map[string]string{}
	if h == nil {
		return out
	}
	for _, item := range h.Headers {
		value := item.Value
		if value == "" && len(item.RawValue) > 0 {
			value = string(item.RawValue)
		}
		out[strings.ToLower(item.Key)] = value
	}
	return out
}

// responseFor turns a verdict into Envoy ext_proc directives.
//
// Envoy matches the route before this response is applied and caches it, so
// ClearRouteCache is required or every request keeps the pre-decision route
// (which, because Lua always sets x-sahara-real, was the real business).
func responseFor(v gateway.Verdict) *extprocv3.ProcessingResponse {
	if v.Action == gateway.ActionReject {
		return immediateResponse(403, v.Reason)
	}
	set, remove := headerMutation(
		"x-sahara-action", string(v.Action),
		"x-sahara-cluster", clusterName(v),
		"x-sahara-reason", v.Reason,
		"x-sahara-sticky", v.StickyKey,
	)
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestHeaders{
			RequestHeaders: &extprocv3.HeadersResponse{
				Response: &extprocv3.CommonResponse{
					ClearRouteCache: true,
					HeaderMutation:  &extprocv3.HeaderMutation{SetHeaders: set, RemoveHeaders: remove},
				},
			},
		},
	}
}

// clusterName maps a verdict onto an Envoy cluster. Divert uses the named
// honeypot; pass/mirror leave the cluster header empty because those routes
// key off x-sahara-action plus the Lua-injected x-sahara-real.
func clusterName(v gateway.Verdict) string {
	if v.Action != gateway.ActionDivert {
		return ""
	}
	name := v.Cluster
	if name == "" {
		return ""
	}
	if strings.HasPrefix(name, "honeypot-") || strings.HasPrefix(name, "real-") {
		return name
	}
	return "honeypot-" + name
}

// headerMutation builds Envoy header options. Envoy 1.31+ ignores the
// deprecated string Value field on the wire and reads RawValue; empty values
// are listed in remove_headers so a reused stream cannot inherit a stale one.
func headerMutation(pairs ...string) ([]*corev3.HeaderValueOption, []string) {
	var set []*corev3.HeaderValueOption
	var remove []string
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] == "" {
			remove = append(remove, pairs[i])
			continue
		}
		set = append(set, &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: pairs[i], RawValue: []byte(pairs[i+1])},
			AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
		})
	}
	return set, remove
}

// headers is the historical helper used by immediateResponse.
func headers(pairs ...string) []*corev3.HeaderValueOption {
	set, _ := headerMutation(pairs...)
	return set
}

func immediateResponse(code uint32, reason string) *extprocv3.ProcessingResponse {
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ImmediateResponse{
			ImmediateResponse: &extprocv3.ImmediateResponse{
				Status:  &typev3.HttpStatus{Code: typev3.StatusCode(code)},
				Body:    []byte(fmt.Sprintf(`{"error":%q}`+string(rune(10)), reason)),
				Headers: &extprocv3.HeaderMutation{SetHeaders: headers("content-type", "application/json")},
			},
		},
	}
}

// ActionRejectSafe is exported so callers without importing gateway can build
// a safe default.
func ActionRejectSafe() gateway.Action { return gateway.ActionReject }

// VerdictJSON is a convenience for logging.
func VerdictJSON(v gateway.Verdict) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

var _ = status.Code
var _ = codes.OK

// Register wires the server into a gRPC server.
func Register(server *grpc.Server, srv *Server) {
	extprocv3.RegisterExternalProcessorServer(server, srv)
}
