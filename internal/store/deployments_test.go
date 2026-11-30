package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeploymentStagesAreIndependent(t *testing.T) {
	value, err := Open(context.Background(), filepath.Join(t.TempDir(), "control.db"), strings.Repeat("a", 48))
	if err != nil {
		t.Fatal(err)
	}
	defer value.Close()
	ctx := context.Background()
	if err := value.RecordDeployment(ctx, "atlas", "edge-01", 2, StageApplied); err != nil {
		t.Fatal(err)
	}
	if err := value.RecordDeployment(ctx, "atlas", "edge-01", 2, StageHealthy()); err != nil {
		t.Fatal(err)
	}
	if err := value.RecordDeployment(ctx, "atlas", "edge-01", 2, StageVerified); err != nil {
		t.Fatal(err)
	}
	states, err := value.ScenarioDeployments(ctx, "atlas")
	if err != nil || len(states) != 1 {
		t.Fatalf("states=%+v err=%v", states, err)
	}
	state := states[0]
	if state.Revisions["applied"] != 2 || state.Revisions["health"] != 2 || state.Revisions["verified"] != 2 {
		t.Fatalf("stage revisions lost: %+v", state)
	}
	if !state.Verified || state.Cleaned {
		t.Fatalf("verification/cleanup flags wrong: %+v", state)
	}
	// Registering a node is not deployment: a different node has no stages.
	if err := value.RecordDeployment(ctx, "atlas", "edge-02", 2, StageApplied); err != nil {
		t.Fatal(err)
	}
	states, _ = value.ScenarioDeployments(ctx, "atlas")
	if len(states) != 2 {
		t.Fatalf("second node missing: %+v", states)
	}
	if err := value.RecordDeployment(ctx, "atlas", "edge-01", 1, StageCleanup); err != nil {
		t.Fatal(err)
	}
	states, _ = value.ScenarioDeployments(ctx, "atlas")
	for _, item := range states {
		if item.NodeID == "edge-01" && (!item.Cleaned || item.Revisions["applied"] != 2) {
			t.Fatalf("cleanup overwrote other stages: %+v", item)
		}
	}
	if err := value.RecordDeployment(ctx, "atlas", "edge-01", 1, "madeup"); err == nil {
		t.Fatal("invalid stage accepted")
	}
}

func StageHealthy() DeploymentStage { return StageHealth }
