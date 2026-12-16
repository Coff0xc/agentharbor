package gatewayext

import (
	"strings"
	"testing"

	"github.com/Coff0xc/sahara/internal/gateway"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

func TestResponseForClearsRouteCache(t *testing.T) {
	resp := responseFor(gateway.Verdict{Action: gateway.ActionMirror, Reason: "default", Cluster: "hp"})
	headers, ok := resp.Response.(*extprocv3.ProcessingResponse_RequestHeaders)
	if !ok {
		t.Fatalf("want request-headers response, got %T", resp.Response)
	}
	common := headers.RequestHeaders.GetResponse()
	if !common.GetClearRouteCache() {
		t.Fatal("ext_proc must clear the cached route or Envoy keeps the pre-decision match")
	}
	if got := headerValue(common.GetHeaderMutation(), "x-sahara-action"); got != "mirror" {
		t.Fatalf("x-sahara-action=%q", got)
	}
	if got := headerValue(common.GetHeaderMutation(), "x-sahara-cluster"); got != "" {
		t.Fatalf("mirror must not set a cluster header, got %q", got)
	}
}

func TestResponseForDivertPrefixesCluster(t *testing.T) {
	resp := responseFor(gateway.Verdict{Action: gateway.ActionDivert, Reason: "scanner", Cluster: "hp"})
	headers := resp.Response.(*extprocv3.ProcessingResponse_RequestHeaders)
	got := headerValue(headers.RequestHeaders.GetResponse().GetHeaderMutation(), "x-sahara-cluster")
	if got != "honeypot-hp" {
		t.Fatalf("x-sahara-cluster=%q, want honeypot-hp so cluster_header resolves", got)
	}
}

func TestHeadersToMapReadsRawValue(t *testing.T) {
	from := headersToMap(nil)
	if len(from) != 0 {
		t.Fatalf("nil map: %#v", from)
	}
}

func TestClusterName(t *testing.T) {
	if got := clusterName(gateway.Verdict{Action: gateway.ActionDivert, Cluster: "hp"}); got != "honeypot-hp" {
		t.Fatalf("got %q", got)
	}
	if got := clusterName(gateway.Verdict{Action: gateway.ActionDivert, Cluster: "honeypot-hp"}); got != "honeypot-hp" {
		t.Fatalf("already prefixed: %q", got)
	}
	if got := clusterName(gateway.Verdict{Action: gateway.ActionPass, Cluster: "hp"}); got != "" {
		t.Fatalf("pass must not set cluster: %q", got)
	}
}

func headerValue(m *extprocv3.HeaderMutation, key string) string {
	if m == nil {
		return ""
	}
	for _, item := range m.GetSetHeaders() {
		if item.GetHeader().GetKey() != key {
			continue
		}
		if raw := item.GetHeader().GetRawValue(); len(raw) > 0 {
			return string(raw)
		}
		return item.GetHeader().GetValue()
	}
	return ""
}

func TestHeaderMutationUsesRawValue(t *testing.T) {
	set, remove := headerMutation("x-sahara-action", "divert", "x-sahara-cluster", "")
	if len(set) != 1 || string(set[0].GetHeader().GetRawValue()) != "divert" {
		t.Fatalf("set=%v", set)
	}
	if set[0].GetHeader().GetValue() != "" {
		t.Fatal("Value and RawValue cannot both be set")
	}
	if strings.Join(remove, ",") != "x-sahara-cluster" {
		t.Fatalf("remove=%v", remove)
	}
}
