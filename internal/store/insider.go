package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var ErrAgentBaselineConflict = errors.New("agent baseline changed")

type AgentBaselineRecord struct {
	NodeID             string   `json:"node_id"`
	AgentRef           string   `json:"agent_ref"`
	AllowedActions     []string `json:"allowed_actions"`
	ResourcePrefixes   []string `json:"resource_prefixes"`
	DecoyPrefixes      []string `json:"decoy_prefixes"`
	MaxActionsPer10Min int      `json:"max_actions_per_10m"`
	Version            int      `json:"version"`
	Updated            float64  `json:"updated"`
}

type AgentEventRecord struct {
	DecoyLocator string   `json:"-"`
	ID           string   `json:"id"`
	NodeID       string   `json:"node_id"`
	AgentRef     string   `json:"agent_ref"`
	PrincipalRef string   `json:"principal_ref"`
	ExecutionRef string   `json:"execution_ref"`
	Action       string   `json:"action"`
	ResourceRef  string   `json:"resource_ref"`
	SourceRef    string   `json:"source_ref,omitempty"`
	Decoy        bool     `json:"decoy"`
	Risk         int      `json:"risk"`
	Decision     string   `json:"decision"`
	Reasons      []string `json:"reasons"`
	Created      float64  `json:"created"`
	Evidence     string   `json:"-"`
}

func (value *Store) AgentBaseline(ctx context.Context, nodeID, agentRef string) (*AgentBaselineRecord, error) {
	var result AgentBaselineRecord
	var actions, resources, decoys string
	err := value.DB.QueryRowContext(ctx, `SELECT node_id,agent_ref,actions,resources,decoys,max_actions_10m,version,updated
		FROM agent_baselines WHERE node_id=? AND agent_ref=?`, nodeID, agentRef).Scan(
		&result.NodeID, &result.AgentRef, &actions, &resources, &decoys,
		&result.MaxActionsPer10Min, &result.Version, &result.Updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal([]byte(actions), &result.AllowedActions) != nil ||
		json.Unmarshal([]byte(resources), &result.ResourcePrefixes) != nil ||
		json.Unmarshal([]byte(decoys), &result.DecoyPrefixes) != nil {
		return nil, errors.New("stored agent baseline is invalid")
	}
	return &result, nil
}

func (value *Store) SaveAgentBaseline(ctx context.Context, record AgentBaselineRecord, expectedVersion int) (AgentBaselineRecord, error) {
	actions, err := json.Marshal(record.AllowedActions)
	if err != nil {
		return AgentBaselineRecord{}, err
	}
	resources, err := json.Marshal(record.ResourcePrefixes)
	if err != nil {
		return AgentBaselineRecord{}, err
	}
	decoys, err := json.Marshal(record.DecoyPrefixes)
	if err != nil {
		return AgentBaselineRecord{}, err
	}
	err = value.Write(ctx, func(tx *sql.Tx) error {
		var current int
		err := tx.QueryRowContext(ctx, "SELECT version FROM agent_baselines WHERE node_id=? AND agent_ref=?",
			record.NodeID, record.AgentRef).Scan(&current)
		exists := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if exists && current != expectedVersion {
			return ErrAgentBaselineConflict
		}
		if !exists {
			if expectedVersion != 0 {
				return ErrAgentBaselineConflict
			}
			current = 0
		}
		record.Version = current + 1
		record.Updated = float64(time.Now().UnixNano()) / 1e9
		_, err = tx.ExecContext(ctx, `INSERT INTO agent_baselines(node_id,agent_ref,actions,resources,decoys,max_actions_10m,version,updated)
			VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(node_id,agent_ref) DO UPDATE SET
			actions=excluded.actions,resources=excluded.resources,decoys=excluded.decoys,
			max_actions_10m=excluded.max_actions_10m,version=excluded.version,updated=excluded.updated`,
			record.NodeID, record.AgentRef, string(actions), string(resources), string(decoys),
			record.MaxActionsPer10Min, record.Version, record.Updated)
		if err != nil {
			return err
		}
		return value.Audit(ctx, tx, "agent_baseline_saved", map[string]any{
			"node_id": record.NodeID, "agent_ref": record.AgentRef, "version": record.Version,
		})
	})
	return record, err
}

func (value *Store) CountAgentActions(ctx context.Context, nodeID, agentRef string, since float64) (int, error) {
	var count int
	err := value.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_events
		WHERE node_id=? AND agent_ref=? AND created>=?`, nodeID, agentRef, since).Scan(&count)
	return count, err
}

func (value *Store) InsertAgentEvent(ctx context.Context, record AgentEventRecord, limit int) (AgentEventRecord, bool, error) {
	reasons, err := json.Marshal(record.Reasons)
	if err != nil {
		return AgentEventRecord{}, false, err
	}
	inserted := false
	err = value.Write(ctx, func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM agent_events").Scan(&count); err != nil {
			return err
		}
		if count >= limit {
			var existing int
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM agent_events WHERE id=?", record.ID).Scan(&existing); err != nil {
				return err
			}
			if existing == 0 {
				return ErrOperationCapacity
			}
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO agent_events(
			id,node_id,agent_ref,principal_ref,execution_ref,action,resource_ref,source_ref,decoy,risk,decision,reasons,evidence,created)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
			record.ID, record.NodeID, record.AgentRef, record.PrincipalRef, record.ExecutionRef, record.Action,
			record.ResourceRef, record.SourceRef, record.Decoy, record.Risk, record.Decision, string(reasons),
			record.Evidence, record.Created)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		inserted = changed == 1
		if !inserted {
			return nil
		}
		if record.DecoyLocator != "" {
			decoy, generation, err := value.ResolveLocatorTx(ctx, tx, record.NodeID, "agent", record.DecoyLocator)
			if err != nil && !errors.Is(err, ErrOperationMissing) {
				return err
			}
			if err == nil {
				if err := value.RecordDecoyHitTx(ctx, tx, decoy.ID, record.ID, generation); err != nil {
					return err
				}
				if err := value.EnqueueNotificationTx(ctx, tx, "decoy:"+record.ID, "decoy.hit", map[string]any{"event_id": record.ID, "decoy_id": decoy.ID, "node_id": record.NodeID, "generation": generation}); err != nil {
					return err
				}
			}
		}
		if record.Risk >= 35 {
			if err := value.EnqueueNotificationTx(ctx, tx, "agent:"+record.ID, "agent.assessment", map[string]any{"event_id": record.ID, "node_id": record.NodeID, "agent_ref": record.AgentRef, "risk": record.Risk, "decision": record.Decision, "reasons": record.Reasons}); err != nil {
				return err
			}
		}
		return value.Audit(ctx, tx, "agent_action_recorded", map[string]any{
			"node_id": record.NodeID, "agent_ref": record.AgentRef, "risk": record.Risk,
			"decision": record.Decision,
		})
	})
	if err != nil {
		return AgentEventRecord{}, false, err
	}
	if inserted {
		return record, true, nil
	}
	existing, found, err := value.AgentEvent(ctx, record.ID)
	if err != nil {
		return AgentEventRecord{}, false, err
	}
	if !found {
		return AgentEventRecord{}, false, errors.New("duplicate agent event disappeared")
	}
	return existing, false, nil
}

func (value *Store) AgentEvent(ctx context.Context, id string) (AgentEventRecord, bool, error) {
	var result AgentEventRecord
	var reasons string
	err := value.DB.QueryRowContext(ctx, `SELECT id,node_id,agent_ref,principal_ref,execution_ref,action,resource_ref,source_ref,
		decoy,risk,decision,reasons,evidence,created FROM agent_events WHERE id=?`, id).Scan(
		&result.ID, &result.NodeID, &result.AgentRef, &result.PrincipalRef, &result.ExecutionRef, &result.Action,
		&result.ResourceRef, &result.SourceRef, &result.Decoy, &result.Risk, &result.Decision, &reasons,
		&result.Evidence, &result.Created)
	if errors.Is(err, sql.ErrNoRows) {
		return AgentEventRecord{}, false, nil
	}
	if err != nil {
		return AgentEventRecord{}, false, err
	}
	if err := json.Unmarshal([]byte(reasons), &result.Reasons); err != nil {
		return AgentEventRecord{}, false, err
	}
	return result, true, nil
}

func (value *Store) ListAgentBaselines(ctx context.Context) ([]AgentBaselineRecord, error) {
	rows, err := value.DB.QueryContext(ctx, `SELECT node_id,agent_ref,actions,resources,decoys,max_actions_10m,version,updated
		FROM agent_baselines ORDER BY updated DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []AgentBaselineRecord{}
	for rows.Next() {
		var item AgentBaselineRecord
		var actions, resources, decoys string
		if err := rows.Scan(&item.NodeID, &item.AgentRef, &actions, &resources, &decoys,
			&item.MaxActionsPer10Min, &item.Version, &item.Updated); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(actions), &item.AllowedActions) != nil ||
			json.Unmarshal([]byte(resources), &item.ResourcePrefixes) != nil ||
			json.Unmarshal([]byte(decoys), &item.DecoyPrefixes) != nil {
			return nil, errors.New("stored agent baseline is invalid")
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (value *Store) ListAgentEvents(ctx context.Context, nodeID, decision string, limit, offset int) ([]AgentEventRecord, error) {
	if limit < 1 || limit > 200 || offset < 0 || offset > 100000 {
		return nil, errors.New("invalid agent event pagination")
	}
	query := `SELECT id,node_id,agent_ref,principal_ref,execution_ref,action,resource_ref,source_ref,decoy,risk,decision,reasons,created
		FROM agent_events WHERE 1=1`
	args := []any{}
	if nodeID != "" {
		query += " AND node_id=?"
		args = append(args, nodeID)
	}
	if decision != "" {
		query += " AND decision=?"
		args = append(args, decision)
	}
	query += " ORDER BY created DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)
	rows, err := value.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []AgentEventRecord{}
	for rows.Next() {
		var item AgentEventRecord
		var reasons string
		if err := rows.Scan(&item.ID, &item.NodeID, &item.AgentRef, &item.PrincipalRef, &item.ExecutionRef,
			&item.Action, &item.ResourceRef, &item.SourceRef, &item.Decoy, &item.Risk, &item.Decision,
			&reasons, &item.Created); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(reasons), &item.Reasons); err != nil {
			return nil, fmt.Errorf("decode agent event reasons: %w", err)
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
