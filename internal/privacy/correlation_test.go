package privacy

import (
	"strings"
	"testing"
)

func TestCredentialRefIsIdenticalAcrossNodesWithSharedKey(t *testing.T) {
	t.Parallel()
	// Two nodes deployed with the same TRAP_CORRELATION_KEY must derive the
	// same link for one credential; this is the property the product relies on.
	nodeA := CredentialRef(strings.Repeat("k", 48), "cred-7f3a")
	nodeB := CredentialRef(strings.Repeat("k", 48), "cred-7f3a")
	if nodeA != nodeB || len(nodeA) != 32 {
		t.Fatalf("shared-key reference diverged: %q vs %q", nodeA, nodeB)
	}
	other := CredentialRef(strings.Repeat("j", 48), "cred-7f3a")
	if other == nodeA {
		t.Fatal("correlation reference ignored the key")
	}
	second := CredentialRef(strings.Repeat("k", 48), "cred-0000")
	if second == nodeA {
		t.Fatal("correlation reference ignored the credential id")
	}
}

func TestKeySchemeMatchesConfiguration(t *testing.T) {
	t.Parallel()
	// A deployment with the cluster key must advertise derived_v1; without it
	// the fallback must be named, never silently assumed.
	if KeySchemeFor("cluster-key") != "derived_v1" {
		t.Fatal("cluster key did not select derived_v1")
	}
	if KeySchemeFor("") != "per_node_fallback" {
		t.Fatal("missing cluster key did not select per_node_fallback")
	}
}
