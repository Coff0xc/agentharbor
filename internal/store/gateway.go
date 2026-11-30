package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

const gatewaySchema = `
CREATE TABLE IF NOT EXISTS gateway_rules(
 id TEXT PRIMARY KEY,priority INTEGER NOT NULL,action TEXT NOT NULL,reason TEXT NOT NULL,ttl_seconds INTEGER NOT NULL,
 match_json TEXT NOT NULL,honeypot TEXT NOT NULL,enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS gateway_decisions(
 id TEXT PRIMARY KEY,sticky_key TEXT NOT NULL,action TEXT NOT NULL,cluster TEXT NOT NULL,reason TEXT NOT NULL,
 sni TEXT NOT NULL,host TEXT NOT NULL,path TEXT NOT NULL,method TEXT NOT NULL,port INTEGER NOT NULL,created REAL NOT NULL);
CREATE INDEX IF NOT EXISTS gateway_decisions_created ON gateway_decisions(created);
CREATE INDEX IF NOT EXISTS gateway_decisions_sticky ON gateway_decisions(sticky_key);
`

// GatewayRuleRow is the storage form; match_json carries CIDRs/SNI/UA/paths.
type GatewayRuleRow struct {
	ID         string          `json:"id"`
	Priority   int             `json:"priority"`
	Action     string          `json:"action"`
	Reason     string          `json:"reason"`
	TTLSeconds int             `json:"ttl_seconds"`
	Match      json.RawMessage `json:"match"`
	Honeypot   string          `json:"honeypot"`
	Enabled    bool            `json:"enabled"`
	Updated    float64         `json:"updated"`
}

var ErrGatewayRuleConflict = errors.New("gateway rule version conflict")

func (value *Store) ensureGateway(ctx context.Context) error {
	_, err := value.DB.ExecContext(ctx, gatewaySchema)
	return err
}

func (value *Store) SaveGatewayRule(ctx context.Context, row GatewayRuleRow, expectedUpdated float64) error {
	if row.ID == "" || len(row.ID) > 64 || row.TTLSeconds < 0 || row.TTLSeconds > 86400*7 {
		return errors.New("invalid gateway rule")
	}
	match, err := json.Marshal(row.Match)
	if err != nil {
		return err
	}
	return value.Write(ctx, func(tx *sql.Tx) error {
		var current float64
		err := tx.QueryRowContext(ctx, "SELECT updated FROM gateway_rules WHERE id=?", row.ID).Scan(&current)
		if errors.Is(err, sql.ErrNoRows) {
			if expectedUpdated != 0 {
				return ErrGatewayRuleConflict
			}
		} else if err != nil {
			return err
		} else if current != expectedUpdated {
			return ErrGatewayRuleConflict
		}
		now := float64(time.Now().UnixNano()) / 1e9
		row.Updated = now
		enabled := 0
		if row.Enabled {
			enabled = 1
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO gateway_rules(id,priority,action,reason,ttl_seconds,match_json,honeypot,enabled,updated)
 VALUES(?,?,?,?,?,?,?,?,?)
 ON CONFLICT(id) DO UPDATE SET priority=excluded.priority,action=excluded.action,reason=excluded.reason,ttl_seconds=excluded.ttl_seconds,
 match_json=excluded.match_json,honeypot=excluded.honeypot,enabled=excluded.enabled,updated=excluded.updated`,
			row.ID, row.Priority, row.Action, row.Reason, row.TTLSeconds, string(match), row.Honeypot, enabled, now)
		if err != nil {
			return err
		}
		return value.Audit(ctx, tx, "gateway_rule_saved", map[string]any{"rule_id": row.ID, "action": row.Action, "priority": row.Priority})
	})
}

func (value *Store) DeleteGatewayRule(ctx context.Context, id string) error {
	return value.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "DELETE FROM gateway_rules WHERE id=?", id)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return errors.New("gateway rule not found")
		}
		return value.Audit(ctx, tx, "gateway_rule_deleted", map[string]any{"rule_id": id})
	})
}

func (value *Store) GatewayRules(ctx context.Context) ([]GatewayRuleRow, error) {
	rows, err := value.DB.QueryContext(ctx, `SELECT id,priority,action,reason,ttl_seconds,match_json,honeypot,enabled,updated
 FROM gateway_rules ORDER BY priority,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []GatewayRuleRow{}
	for rows.Next() {
		var row GatewayRuleRow
		var match string
		var enabled int
		if err := rows.Scan(&row.ID, &row.Priority, &row.Action, &row.Reason, &row.TTLSeconds, &match, &row.Honeypot, &enabled, &row.Updated); err != nil {
			return nil, err
		}
		row.Match = json.RawMessage(match)
		row.Enabled = enabled == 1
		items = append(items, row)
	}
	return items, rows.Err()
}

// DecisionRecord is the durable audit row for one gateway verdict.
type DecisionRecord struct {
	ID        string
	StickyKey string
	Action    string
	Cluster   string
	Reason    string
	SNI       string
	Host      string
	Path      string
	Method    string
	Port      int
	Created   float64
}

func (value *Store) RecordGatewayDecision(ctx context.Context, record DecisionRecord) error {
	_, err := value.DB.ExecContext(ctx, `INSERT INTO gateway_decisions(id,sticky_key,action,cluster,reason,sni,host,path,method,port,created)
 VALUES(?,?,?,?,?,?,?,?,?,?,?)`, record.ID, record.StickyKey, string(record.Action), record.Cluster, record.Reason,
		record.SNI, record.Host, record.Path, record.Method, record.Port, record.Created)
	return err
}

// SourceUsedPlantedCredential reports whether a source has already used a
// planted credential. The caller passes the centre-side source reference
// (HMAC of the address), which is what evidence rows store; raw addresses are
// never written to the database.
func (value *Store) SourceUsedPlantedCredential(ctx context.Context, sourceRef string) (bool, error) {
	if sourceRef == "" {
		return false, nil
	}
	var count int
	err := value.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM event_evidence ee
 JOIN events e ON e.id=ee.event_id
 WHERE ee.source_ref=? AND e.credential_id<>''`, sourceRef).Scan(&count)
	return count > 0, err
}

// GatewayDecision is one audit row as shown to administrators.
type GatewayDecision struct {
	ID        string  `json:"id"`
	StickyKey string  `json:"sticky_key"`
	Action    string  `json:"action"`
	Cluster   string  `json:"cluster"`
	Reason    string  `json:"reason"`
	SNI       string  `json:"sni"`
	Host      string  `json:"host"`
	Path      string  `json:"path"`
	Method    string  `json:"method"`
	Port      int     `json:"port"`
	Created   float64 `json:"created"`
}

func (value *Store) GatewayDecisions(ctx context.Context, limit int) ([]GatewayDecision, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := value.DB.QueryContext(ctx, `SELECT id,sticky_key,action,cluster,reason,sni,host,path,method,port,created
 FROM gateway_decisions ORDER BY created DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []GatewayDecision{}
	for rows.Next() {
		var item GatewayDecision
		if err := rows.Scan(&item.ID, &item.StickyKey, &item.Action, &item.Cluster, &item.Reason, &item.SNI, &item.Host,
			&item.Path, &item.Method, &item.Port, &item.Created); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
