package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/Coff0xc/agentharbor/internal/canonical"
	"github.com/Coff0xc/agentharbor/internal/model"
)

// Independent tables preserve the meaning of existing session and event counters.
const sshLifecycleSchema = `
CREATE TABLE IF NOT EXISTS ssh_connections (
 id TEXT PRIMARY KEY,node_id TEXT NOT NULL REFERENCES nodes(id),sensor_id TEXT NOT NULL,
 session_key TEXT NOT NULL,peer_ref TEXT NOT NULL,source_ref TEXT NOT NULL,created REAL NOT NULL,
 UNIQUE(sensor_id,session_key)
);
CREATE TABLE IF NOT EXISTS ssh_lifecycle (
 id TEXT PRIMARY KEY,connection_id TEXT NOT NULL REFERENCES ssh_connections(id) ON DELETE CASCADE,
 stage TEXT NOT NULL,created REAL NOT NULL,observed_at REAL NOT NULL,metadata TEXT NOT NULL,
 sealed TEXT NOT NULL,fingerprint TEXT NOT NULL,UNIQUE(connection_id,stage)
);
CREATE INDEX IF NOT EXISTS ssh_lifecycle_created ON ssh_lifecycle(created);
CREATE INDEX IF NOT EXISTS ssh_connections_node ON ssh_connections(node_id,created DESC);
`

var ErrSSHLifecycleConflict = errors.New("SSH lifecycle identity or content conflict")
var ErrSSHLifecycleCapacity = errors.New("SSH lifecycle capacity reached")
var ErrSSHLifecycleMissing = errors.New("SSH connection not found")

type SSHConnection struct {
	ID                string   `json:"id"`
	NodeID            string   `json:"node_id"`
	SensorID          string   `json:"sensor_id"`
	SessionKey        string   `json:"-"`
	PeerRef           string   `json:"peer_ref"`
	SourceRef         string   `json:"source_ref"`
	SessionID         *string  `json:"session_id"`
	OpenedAt          *float64 `json:"opened_at"`
	ClosedAt          *float64 `json:"closed_at"`
	LastSeen          float64  `json:"last_seen"`
	Stage             string   `json:"stage"`
	Reason            string   `json:"reason"`
	DurationMS        int64    `json:"duration_ms"`
	AuthAttempts      int      `json:"auth_attempts"`
	Commands          int64    `json:"commands"`
	HandshakeComplete bool     `json:"handshake_complete"`
	Authenticated     bool     `json:"authenticated"`
	PhaseMissing      bool     `json:"phase_missing"`
	SourceSuppressed  bool     `json:"source_suppressed"`
}

type SSHLifecycleRecord struct {
	EventID    string             `json:"event_id"`
	ReceivedAt float64            `json:"received_at"`
	ObservedAt float64            `json:"-"`
	Lifecycle  model.SSHLifecycle `json:"lifecycle"`
	Sealed     string             `json:"-"`
}

func (value *Store) RecordSSHLifecycle(ctx context.Context, nodeID, sourceRef string, observation model.Observation, observedAt float64, maximum int, nodeMaximum ...int) error {
	if err := observation.Validate(); err != nil {
		return err
	}
	if observation.Lifecycle == nil || observation.Evidence == "" || !ValidSourceRef(sourceRef) || maximum < 1 ||
		observedAt <= 0 || math.IsNaN(observedAt) || math.IsInf(observedAt, 0) || observation.SensorID != nodeID+"-ssh" {
		return ErrSSHLifecycleConflict
	}
	perNode := maximum
	if len(nodeMaximum) > 1 {
		return ErrSSHLifecycleConflict
	}
	if len(nodeMaximum) == 1 {
		perNode = nodeMaximum[0]
		if perNode < 1 || perNode > maximum {
			return ErrSSHLifecycleConflict
		}
	}
	raw, err := canonical.Marshal(observation)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	fingerprint := hex.EncodeToString(digest[:])
	metadata, err := canonical.Marshal(observation.Lifecycle)
	if err != nil {
		return err
	}
	return value.Write(ctx, func(tx *sql.Tx) error {
		var existing string
		err := tx.QueryRowContext(ctx, "SELECT fingerprint FROM ssh_lifecycle WHERE id=?", observation.EventID.String()).Scan(&existing)
		if err == nil {
			if existing != fingerprint {
				return ErrSSHLifecycleConflict
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM events WHERE id=?", observation.EventID.String()).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return ErrSSHLifecycleConflict
		}
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM ssh_lifecycle").Scan(&count); err != nil {
			return err
		}
		if count >= maximum {
			return ErrSSHLifecycleCapacity
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM ssh_lifecycle l
 JOIN ssh_connections c ON c.id=l.connection_id WHERE c.node_id=?`, nodeID).Scan(&count); err != nil {
			return err
		}
		if count >= perNode {
			return ErrSSHLifecycleCapacity
		}
		var ownerNode, sensor, session, peer, source string
		err = tx.QueryRowContext(ctx, "SELECT node_id,sensor_id,session_key,peer_ref,source_ref FROM ssh_connections WHERE id=?", observation.Lifecycle.ConnectionID).
			Scan(&ownerNode, &sensor, &session, &peer, &source)
		if err == nil {
			if ownerNode != nodeID || sensor != observation.SensorID || session != observation.SessionKey || peer != observation.PeerRef || source != sourceRef {
				return ErrSSHLifecycleConflict
			}
		} else if errors.Is(err, sql.ErrNoRows) {
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM ssh_connections WHERE sensor_id=? AND session_key=?", observation.SensorID, observation.SessionKey).Scan(&count); err != nil {
				return err
			}
			if count != 0 {
				return ErrSSHLifecycleConflict
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO ssh_connections(id,node_id,sensor_id,session_key,peer_ref,source_ref,created) VALUES(?,?,?,?,?,?,?)`,
				observation.Lifecycle.ConnectionID, nodeID, observation.SensorID, observation.SessionKey, observation.PeerRef, sourceRef, model.Epoch(time.Now())); err != nil {
				return err
			}
		} else {
			return err
		}
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM ssh_lifecycle WHERE connection_id=? AND stage=?", observation.Lifecycle.ConnectionID, observation.Lifecycle.Stage).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return ErrSSHLifecycleConflict
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO ssh_lifecycle(id,connection_id,stage,created,observed_at,metadata,sealed,fingerprint) VALUES(?,?,?,?,?,?,?,?)`,
			observation.EventID.String(), observation.Lifecycle.ConnectionID, observation.Lifecycle.Stage, model.Epoch(time.Now()), observedAt, string(metadata), observation.Evidence, fingerprint)
		return err
	})
}

func (value *Store) ListSSHConnections(ctx context.Context, nodeID string, limit, offset int, sourceFilter string) ([]SSHConnection, error) {
	if !ValidSourceFilter(sourceFilter) || limit < 1 || limit > 200 || offset < 0 || offset > 10000 {
		return nil, ErrSourceRuleInvalid
	}
	if sourceFilter == "" {
		sourceFilter = "exclude"
	}
	rows, err := value.DB.QueryContext(ctx, `WITH latest AS (
 SELECT *,ROW_NUMBER() OVER(PARTITION BY connection_id ORDER BY CASE stage WHEN 'closed' THEN 3 WHEN 'authenticated' THEN 2 ELSE 1 END DESC) ranking FROM ssh_lifecycle
 ), visible AS (
 SELECT c.*,EXISTS(SELECT 1 FROM source_rules r WHERE r.source_ref=c.source_ref AND r.revoked=0 AND r.expires_at>?) AS source_suppressed FROM ssh_connections c
 ) SELECT c.id,c.node_id,c.sensor_id,c.session_key,c.peer_ref,c.source_ref,s.id,
 connected.observed_at,closed.observed_at,l.created,l.metadata,c.source_suppressed,
 EXISTS(SELECT 1 FROM ssh_lifecycle a WHERE a.connection_id=c.id AND a.stage='authenticated') FROM visible c
 JOIN latest l ON l.connection_id=c.id AND l.ranking=1
 LEFT JOIN ssh_lifecycle connected ON connected.connection_id=c.id AND connected.stage='connected'
 LEFT JOIN ssh_lifecycle closed ON closed.connection_id=c.id AND closed.stage='closed'
 LEFT JOIN sessions s ON s.sensor_id=c.sensor_id AND s.session_key=c.session_key
 WHERE (?='' OR c.node_id=?) AND `+sourceFilterSQL+` ORDER BY l.created DESC,c.id LIMIT ? OFFSET ?`, model.Epoch(time.Now()), nodeID, nodeID, sourceFilter, sourceFilter, sourceFilter, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []SSHConnection{}
	for rows.Next() {
		var item SSHConnection
		var metadata string
		var authenticationObserved bool
		if err := rows.Scan(&item.ID, &item.NodeID, &item.SensorID, &item.SessionKey, &item.PeerRef, &item.SourceRef, &item.SessionID,
			&item.OpenedAt, &item.ClosedAt, &item.LastSeen, &metadata, &item.SourceSuppressed, &authenticationObserved); err != nil {
			return nil, err
		}
		var phase model.SSHLifecycle
		if err := json.Unmarshal([]byte(metadata), &phase); err != nil {
			return nil, err
		}
		applySSHLifecycleSummary(&item, phase, authenticationObserved)
		result = append(result, item)
	}
	return result, rows.Err()
}

func applySSHLifecycleSummary(connection *SSHConnection, latest model.SSHLifecycle, authenticationObserved bool) {
	connection.Stage, connection.Reason, connection.DurationMS = latest.Stage, latest.Reason, latest.DurationMS
	connection.AuthAttempts, connection.Commands = latest.AuthAttempts, latest.Commands
	connection.HandshakeComplete, connection.Authenticated = latest.HandshakeComplete, latest.Authenticated
	connection.PhaseMissing = connection.OpenedAt == nil || latest.Authenticated && !authenticationObserved
}

// ReadSSHLifecycle commits the access audit before any caller opens the evidence.
func (value *Store) ReadSSHLifecycle(ctx context.Context, connectionID string) (SSHConnection, []SSHLifecycleRecord, error) {
	var connection SSHConnection
	items := []SSHLifecycleRecord{}
	err := value.Write(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT c.id,c.node_id,c.sensor_id,c.session_key,c.peer_ref,c.source_ref,s.id,
 EXISTS(SELECT 1 FROM source_rules r WHERE r.source_ref=c.source_ref AND r.revoked=0 AND r.expires_at>?)
 FROM ssh_connections c LEFT JOIN sessions s ON s.sensor_id=c.sensor_id AND s.session_key=c.session_key WHERE c.id=?`, model.Epoch(time.Now()), connectionID).
			Scan(&connection.ID, &connection.NodeID, &connection.SensorID, &connection.SessionKey, &connection.PeerRef, &connection.SourceRef,
				&connection.SessionID, &connection.SourceSuppressed)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrSSHLifecycleMissing
		}
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT id,created,observed_at,stage,metadata,sealed FROM ssh_lifecycle WHERE connection_id=? ORDER BY CASE stage WHEN 'closed' THEN 3 WHEN 'authenticated' THEN 2 ELSE 1 END LIMIT 3`, connectionID)
		if err != nil {
			return err
		}
		var authenticationObserved bool
		for rows.Next() {
			var item SSHLifecycleRecord
			var stage, metadata string
			if err := rows.Scan(&item.EventID, &item.ReceivedAt, &item.ObservedAt, &stage, &metadata, &item.Sealed); err != nil {
				rows.Close()
				return err
			}
			if err := json.Unmarshal([]byte(metadata), &item.Lifecycle); err != nil {
				rows.Close()
				return err
			}
			switch stage {
			case "connected":
				connection.OpenedAt = &item.ObservedAt
			case "authenticated":
				authenticationObserved = true
			case "closed":
				connection.ClosedAt = &item.ObservedAt
			}
			items = append(items, item)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if len(items) > 0 {
			latest := items[len(items)-1]
			connection.LastSeen = latest.ReceivedAt
			applySSHLifecycleSummary(&connection, latest.Lifecycle, authenticationObserved)
		}
		return value.Audit(ctx, tx, "ssh_connection_evidence_accessed", map[string]any{"connection_id": connectionID, "count": len(items)})
	})
	return connection, items, err
}
