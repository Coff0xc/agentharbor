package gateway

import (
	"strings"
	"testing"
)

func TestBootstrapRendersFailClosed(t *testing.T) {
	cfg := Config{Listen: "0.0.0.0:8443", AdminListen: "127.0.0.1:9901", ExtProcListen: "127.0.0.1:9099",
		RealClusters:     map[string]string{"app": "10.0.0.10:8443"},
		HoneypotClusters: map[string]string{"hp": "127.0.0.1:19080"},
		DefaultCluster:   "hp"}
	bootstrap, err := cfg.Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"failure_mode_allow: false", "request_body_mode: NONE", "name: decision", "name: real-app", "name: honeypot-hp", "use_remote_address: true"} {
		if !strings.Contains(bootstrap, want) {
			t.Fatalf("bootstrap missing %q", want)
		}
	}
	routes, err := cfg.Routes()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(routes, "cluster_header: x-sahara-cluster") {
		t.Fatal("divert route missing")
	}
	// The final fallthrough must be the honeypot, never the real cluster.
	if !strings.HasSuffix(strings.TrimSpace(routes), "response_headers_to_add:\n  - header: { key: server, value: nginx }") {
		t.Fatal("unexpected tail")
	}
	idxHP := strings.LastIndex(routes, "cluster: honeypot-hp")
	idxReal := strings.LastIndex(routes, "cluster: real-app")
	if idxHP < idxReal {
		t.Fatalf("fail-closed default is not last: hp=%d real=%d", idxHP, idxReal)
	}
}

func TestRoutesSingleHeadersKey(t *testing.T) {
	cfg := Config{RealClusters: map[string]string{"app": "10.0.0.10:8443"}, HoneypotClusters: map[string]string{"hp": "x"}, DefaultCluster: "hp"}
	routes, err := cfg.Routes()
	if err != nil {
		t.Fatal(err)
	}
	// A second headers: key under the same match overwrites the first in YAML,
	// which previously made the mirror route match every Lua-tagged request.
	if strings.Contains(routes, "exact: mirror }\n        headers:") {
		t.Fatal("duplicate headers keys would ignore x-sahara-action on the mirror route")
	}
	if strings.Contains(routes, "exact: pass }\n        headers:") {
		t.Fatal("duplicate headers keys would ignore x-sahara-action on the pass route")
	}
	if !strings.Contains(routes, "exact: mirror }\n        - name: x-sahara-real") {
		t.Fatal("mirror route must match both x-sahara-action and x-sahara-real")
	}
}

func TestRoutesRefuseRealDefault(t *testing.T) {
	cfg := Config{RealClusters: map[string]string{"app": "10.0.0.10:8443"}, HoneypotClusters: map[string]string{"hp": "x"}, DefaultCluster: "app"}
	if _, err := cfg.Routes(); err == nil {
		t.Fatal("real cluster accepted as fail-closed default")
	}
	cfg.DefaultCluster = ""
	if _, err := cfg.Render(); err == nil {
		t.Fatal("missing default accepted")
	}
}
