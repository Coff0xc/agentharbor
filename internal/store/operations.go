package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

const operationsSchema = `
CREATE TABLE IF NOT EXISTS decoys(
 id TEXT PRIMARY KEY,node_id TEXT NOT NULL REFERENCES nodes(id),transport TEXT NOT NULL,
 label TEXT NOT NULL,locator TEXT NOT NULL UNIQUE,body TEXT NOT NULL,media_type TEXT NOT NULL,
 status TEXT NOT NULL,version INTEGER NOT NULL,created REAL NOT NULL,updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS decoy_locators(locator TEXT PRIMARY KEY,decoy_id TEXT NOT NULL REFERENCES decoys(id),generation INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS decoy_hits(
 event_id TEXT PRIMARY KEY,decoy_id TEXT NOT NULL REFERENCES decoys(id),generation INTEGER NOT NULL,
 disposition TEXT NOT NULL DEFAULT 'unknown',created REAL NOT NULL);
CREATE INDEX IF NOT EXISTS decoy_hits_decoy ON decoy_hits(decoy_id);
CREATE TABLE IF NOT EXISTS decoy_publications(
 decoy_id TEXT PRIMARY KEY REFERENCES decoys(id),discoverable INTEGER NOT NULL CHECK(discoverable IN (0,1)),
 version INTEGER NOT NULL CHECK(version>=1),updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS decoy_hit_outcomes(
 event_id TEXT PRIMARY KEY REFERENCES decoy_hits(event_id) ON DELETE CASCADE,
 outcome TEXT NOT NULL CHECK(outcome IN ('resolved','unavailable','suppressed','unknown','metadata')),
 method TEXT NOT NULL,created REAL NOT NULL,
 delivery_state TEXT NOT NULL DEFAULT 'unknown' CHECK(delivery_state IN ('generated','write_attempted','write_succeeded','unknown')));
CREATE TABLE IF NOT EXISTS decoy_publication_events(
 event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
 decoy_id TEXT NOT NULL REFERENCES decoys(id),generation INTEGER NOT NULL,
 session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,created REAL NOT NULL,
 PRIMARY KEY(event_id,decoy_id,generation,session_id));
CREATE INDEX IF NOT EXISTS decoy_publication_events_decoy ON decoy_publication_events(decoy_id);
CREATE TABLE IF NOT EXISTS connectors(
 id TEXT PRIMARY KEY,label TEXT NOT NULL,url TEXT NOT NULL,secret TEXT NOT NULL,
 status TEXT NOT NULL,version INTEGER NOT NULL,created REAL NOT NULL,updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS notification_events(
 id TEXT PRIMARY KEY,kind TEXT NOT NULL,payload TEXT NOT NULL,created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS notification_deliveries(
 id TEXT PRIMARY KEY,connector_id TEXT NOT NULL REFERENCES connectors(id),event_id TEXT NOT NULL REFERENCES notification_events(id),
 status TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,next_attempt REAL NOT NULL,
 lease_until REAL NOT NULL DEFAULT 0,lease_token TEXT NOT NULL DEFAULT '',connector_version INTEGER NOT NULL DEFAULT 0,retraction_of TEXT NOT NULL DEFAULT '',error_class TEXT NOT NULL DEFAULT '',created REAL NOT NULL,updated REAL NOT NULL,
 UNIQUE(connector_id,event_id));
CREATE INDEX IF NOT EXISTS notification_due ON notification_deliveries(status,next_attempt);
`

var ErrStateConflict = errors.New("operation state changed")
var ErrOperationMissing = errors.New("operation not found")
var ErrOperationCapacity = errors.New("operation capacity reached")

// EnqueueNotificationTx commits an immutable, sanitized event and all intended
// deliveries in the originating event transaction, so a crash cannot lose an alert.
func (value *Store) EnqueueNotificationTx(ctx context.Context, tx *sql.Tx, id, kind string, detail map[string]any) error {
	now := float64(time.Now().UnixNano()) / 1e9
	payload, err := json.Marshal(map[string]any{"schema_version": 1, "id": id, "type": kind, "created": now, "data": detail})
	if err != nil {
		return err
	}
	// Record the event even without active connectors: repeated ingress must
	// never fan an old event out to destinations approved at a later time.
	result, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO notification_events(id,kind,payload,created) VALUES(?,?,?,?)", id, kind, string(payload), now)
	if err != nil {
		return err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if inserted == 0 {
		return nil
	}
	var active, count int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM connectors WHERE status='active'").Scan(&active); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM notification_deliveries WHERE status NOT IN ('delivered','canceled','retracted')").Scan(&count); err != nil {
		return err
	}
	if count+active > 100000 {
		return ErrOperationCapacity
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO notification_deliveries(id,connector_id,event_id,status,next_attempt,created,updated,connector_version)
 SELECT id||':'||?,id,?,'pending',?,?,?,version FROM connectors WHERE status='active'`, id, id, now, now, now)
	return err
}

func (value *Store) EnqueueNotification(ctx context.Context, id, kind string, detail map[string]any) error {
	return value.Write(ctx, func(tx *sql.Tx) error { return value.EnqueueNotificationTx(ctx, tx, id, kind, detail) })
}

func (value *Store) migrateOperations(ctx context.Context) error {
	for _, column := range []struct{ name, definition string }{
		{"connector_version", "INTEGER NOT NULL DEFAULT 0"},
		{"lease_token", "TEXT NOT NULL DEFAULT ''"},
		{"retraction_of", "TEXT NOT NULL DEFAULT ''"},
	} {
		exists, err := tableHasColumn(ctx, value.DB, "notification_deliveries", column.name)
		if err != nil {
			return err
		}
		if !exists {
			if _, err := value.DB.ExecContext(ctx, "ALTER TABLE notification_deliveries ADD COLUMN "+column.name+" "+column.definition); err != nil {
				return err
			}
		}
	}
	return value.Write(ctx, func(tx *sql.Tx) error {
		// Legacy delivered rows have no verifiable destination version. They stay
		// at version zero so a retraction cannot be sent to an edited destination.
		if _, err := tx.ExecContext(ctx, `UPDATE notification_deliveries SET connector_version=(SELECT version FROM connectors WHERE id=connector_id)
 WHERE connector_version=0 AND status IN ('pending','sending','dead_letter','replay_approval')`); err != nil {
			return err
		}
		return nil
	})
}
