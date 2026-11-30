package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// DeploymentStage names an independently recorded deployment fact. Registering
// a node is not deployment; each stage is proven separately.
type DeploymentStage string

const (
	StageApplied  DeploymentStage = "applied"
	StageHealth   DeploymentStage = "health"
	StageVerified DeploymentStage = "verified"
	StageCleanup  DeploymentStage = "cleanup"
)

var ErrInvalidStage = errors.New("invalid deployment stage")

// RecordDeployment stores one stage for one node. Stages never overwrite each
// other, and a later revision advances only the stage it proves.
func (value *Store) RecordDeployment(ctx context.Context, scenarioID, nodeID string, revision int, stage DeploymentStage) error {
	switch stage {
	case StageApplied, StageHealth, StageVerified, StageCleanup:
	default:
		return ErrInvalidStage
	}
	if scenarioID == "" || nodeID == "" || revision < 1 {
		return ErrInvalidStage
	}
	return value.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO scenario_deployments(scenario_id,node_id,stage,revision,updated)
      VALUES(?,?,?,?,?)
      ON CONFLICT(scenario_id,node_id,stage) DO UPDATE SET revision=excluded.revision,updated=excluded.updated`,
			scenarioID, nodeID, string(stage), revision, float64(time.Now().UnixNano())/1e9)
		return err
	})
}

// DeploymentState is the per-node view; missing stages are simply absent.
type DeploymentState struct {
	NodeID    string         `json:"node_id"`
	Revisions map[string]int `json:"revisions"`
	Verified  bool           `json:"verified"`
	Cleaned   bool           `json:"cleanup"`
}

func (value *Store) ScenarioDeployments(ctx context.Context, scenarioID string) ([]DeploymentState, error) {
	rows, err := value.DB.QueryContext(ctx, `SELECT node_id,stage,revision FROM scenario_deployments WHERE scenario_id=?`, scenarioID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byNode := map[string]*DeploymentState{}
	for rows.Next() {
		var node, stage string
		var revision int
		if err := rows.Scan(&node, &stage, &revision); err != nil {
			return nil, err
		}
		state := byNode[node]
		if state == nil {
			state = &DeploymentState{NodeID: node, Revisions: map[string]int{}}
			byNode[node] = state
		}
		state.Revisions[stage] = revision
		if stage == string(StageVerified) {
			state.Verified = true
		}
		if stage == string(StageCleanup) {
			state.Cleaned = true
		}
	}
	result := make([]DeploymentState, 0, len(byNode))
	for _, state := range byNode {
		result = append(result, *state)
	}
	return result, rows.Err()
}
