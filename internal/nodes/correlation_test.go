package nodes

import (
	"strings"
	"testing"
)

func TestRegisteredNodesShareOneCorrelationKey(t *testing.T) {
	registry, _, _ := newRegistry(t, 20)
	first := deploymentValue(t, createNode(t, registry, "edge-01")["deployment_env"].(string), "TRAP_CORRELATION_KEY")
	second := deploymentValue(t, createNode(t, registry, "edge-02")["deployment_env"].(string), "TRAP_CORRELATION_KEY")
	if len(first) < 32 || first != second {
		t.Fatalf("nodes received different correlation keys: %q vs %q", first, second)
	}
	if first == deploymentValue(t, createNode(t, registry, "edge-03")["deployment_env"].(string), "TRAP_PRIVACY_KEY") {
		// The cluster key must not be mistaken for a per-node privacy key.
		t.Fatal("correlation key reused the per-node privacy key")
	}
	if strings.Contains(second, "\n") {
		t.Fatal("correlation key contains a newline")
	}
}
