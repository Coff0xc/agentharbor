// Package gatewayext is the Envoy external_processor server that turns Envoy
// request metadata into gateway verdicts. It is intentionally thin: all policy
// lives in the decider; this file only translates the ext_proc protocol.
package gatewayext

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"github.com/Coff0xc/agentharbor/internal/gateway"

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
		out[strings.ToLower(item.Key)] = item.Value
	}
	return out
}

// responseFor turns a verdict into Envoy ext_proc directives.
func responseFor(v gateway.Verdict) *extprocv3.ProcessingResponse {
	if v.Action == gateway.ActionReject {
		return immediateResponse(403, v.Reason)
	}
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestHeaders{
			RequestHeaders: &extprocv3.HeadersResponse{
				Response: &extprocv3.CommonResponse{
					HeaderMutation: &extprocv3.HeaderMutation{SetHeaders: headers(
						"x-ah-action", string(v.Action),
						"x-ah-cluster", v.Cluster,
						"x-ah-reason", v.Reason,
						"x-ah-sticky", v.StickyKey,
					)},
				},
			},
		},
	}
}

// headers builds Envoy header options; empty values are omitted.
func headers(pairs ...string) []*corev3.HeaderValueOption {
	out := []*corev3.HeaderValueOption{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] == "" {
			continue
		}
		out = append(out, &corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: pairs[i], Value: pairs[i+1]}})
	}
	return out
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
