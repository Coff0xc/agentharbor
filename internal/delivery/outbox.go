package delivery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/agentharbor/internal/model"

	_ "modernc.org/sqlite"
)

var ErrQueueFull = errors.New("durable queue capacity reached")

type Lane string

const (
	OrdinaryLane  Lane = "ordinary"
	LifecycleLane Lane = "lifecycle"
)

type QueueStats struct {
	Ordinary           int                `json:"ordinary"`
	Lifecycle          int                `json:"lifecycle"`
	Deferred           int                `json:"deferred"`
	RetryAttempts      int                `json:"retry_attempts"`
	DeferredByStatus   map[int]int        `json:"deferred_by_status"`
	CapacityPerLane    int                `json:"capacity_per_lane"`
	OrdinaryRemaining  int                `json:"ordinary_remaining"`
	LifecycleRemaining int                `json:"lifecycle_remaining"`
	LaneRetries        map[Lane]LaneRetry `json:"lane_retries"`
}

type LaneRetry struct {
	RetryAt  float64 `json:"retry_at"`
	Status   int     `json:"status"`
	Attempts int     `json:"attempts"`
}

// StoredRecordError identifies a retained record without exposing its payload.
type StoredRecordError struct {
	ID  string
	Err error
}

func (value *StoredRecordError) Error() string { return "invalid stored observation" }
func (value *StoredRecordError) Unwrap() error { return value.Err }

type Outbox struct {
	DB    *sql.DB
	Path  string
	Limit int
	mu    sync.Mutex
}

func OpenOutbox(ctx context.Context, path string, limit int) (*Outbox, error) {
	if strings.TrimSpace(path) == "" || limit < 10 {
		return nil, errors.New("outbox path and capacity are required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	dsn, err := outboxDSN(path)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	value := &Outbox{DB: db, Path: path, Limit: limit}
	if _, err := db.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY,payload TEXT NOT NULL,created REAL NOT NULL)"); err != nil {
		db.Close()
		return nil, err
	}
	if err := value.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		db.Close()
		return nil, err
	}
	return value, nil
}

func (value *Outbox) Close() error { return value.DB.Close() }

func (value *Outbox) migrate(ctx context.Context) error {
	tx, err := value.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, "PRAGMA table_info(outbox)")
	if err != nil {
		return err
	}
	columns := map[string]bool{}
	for rows.Next() {
		var index, required, primary int
		var name, kind string
		var defaultValue sql.NullString
		if err := rows.Scan(&index, &name, &kind, &required, &defaultValue, &primary); err != nil {
			rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, column := range []struct{ name, definition string }{
		{"lane", "TEXT NOT NULL DEFAULT 'ordinary'"},
		{"available_at", "REAL NOT NULL DEFAULT 0"},
		{"attempts", "INTEGER NOT NULL DEFAULT 0"},
		{"last_status", "INTEGER NOT NULL DEFAULT 0"},
		{"blocks_lane", "INTEGER NOT NULL DEFAULT 0"},
	} {
		if !columns[column.name] {
			if _, err := tx.ExecContext(ctx, "ALTER TABLE outbox ADD COLUMN "+column.name+" "+column.definition); err != nil {
				return err
			}
		}
	}
	// Older binaries keep inserting the original columns. Reclassify their
	// lifecycle records without changing the original bytes or retry identity.
	rows, err = tx.QueryContext(ctx, "SELECT id,payload FROM outbox WHERE lane=?", OrdinaryLane)
	if err != nil {
		return err
	}
	var lifecycleIDs []string
	for rows.Next() {
		var id, payload string
		if err := rows.Scan(&id, &payload); err != nil {
			rows.Close()
			return err
		}
		var envelope struct {
			Lifecycle *json.RawMessage `json:"lifecycle"`
		}
		if err := json.Unmarshal([]byte(payload), &envelope); err == nil && envelope.Lifecycle != nil {
			lifecycleIDs = append(lifecycleIDs, id)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, id := range lifecycleIDs {
		if _, err := tx.ExecContext(ctx, "UPDATE outbox SET lane=? WHERE id=?", LifecycleLane, id); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "CREATE INDEX IF NOT EXISTS outbox_lane_order ON outbox(lane,created,id)"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "CREATE INDEX IF NOT EXISTS outbox_lane_retry ON outbox(lane,blocks_lane,available_at)"); err != nil {
		return err
	}
	return tx.Commit()
}

func (value *Outbox) Put(ctx context.Context, observation model.Observation) error {
	if err := observation.Validate(); err != nil {
		return err
	}
	payload, err := json.Marshal(observation)
	if err != nil {
		return err
	}
	value.mu.Lock()
	defer value.mu.Unlock()
	tx, err := value.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	lane := OrdinaryLane
	if observation.Lifecycle != nil {
		lane = LifecycleLane
	}
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM outbox WHERE lane=?", lane).Scan(&count); err != nil {
		return err
	}
	if count >= value.Limit {
		var existing int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM outbox WHERE id=?", observation.EventID.String()).Scan(&existing); err != nil {
			return err
		}
		if existing == 0 {
			return ErrQueueFull
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO outbox(id,payload,created,lane) VALUES(?,?,?,?)",
		observation.EventID.String(), string(payload), model.Epoch(time.Now()), lane); err != nil {
		return err
	}
	return tx.Commit()
}

func (value *Outbox) Remove(ctx context.Context, eventID string) error {
	_, err := value.DB.ExecContext(ctx, "DELETE FROM outbox WHERE id=?", eventID)
	return err
}

// UpdateEvidence preserves queue position and event identity during a local
// envelope migration. The transaction also preserves all other payload fields.
func (value *Outbox) UpdateEvidence(ctx context.Context, eventID, sealed string) error {
	value.mu.Lock()
	defer value.mu.Unlock()
	tx, err := value.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var raw string
	if err := tx.QueryRowContext(ctx, "SELECT payload FROM outbox WHERE id=?", eventID).Scan(&raw); err != nil {
		return err
	}
	observation, err := decodeObservation(raw)
	if err != nil {
		return err
	}
	if observation.EventID.String() != eventID {
		return errors.New("outbox event identity mismatch")
	}
	observation.Evidence = sealed
	if err := observation.Validate(); err != nil {
		return err
	}
	payload, err := json.Marshal(observation)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE outbox SET payload=? WHERE id=?", string(payload), eventID); err != nil {
		return err
	}
	return tx.Commit()
}

func (value *Outbox) Pending(ctx context.Context) (int, error) {
	var count int
	err := value.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM outbox").Scan(&count)
	return count, err
}

func (value *Outbox) Stats(ctx context.Context) (QueueStats, error) {
	result := QueueStats{DeferredByStatus: map[int]int{}, CapacityPerLane: value.Limit, LaneRetries: map[Lane]LaneRetry{}}
	rows, err := value.DB.QueryContext(ctx, "SELECT lane,attempts>0,last_status,blocks_lane,COUNT(*),SUM(attempts),MAX(available_at) FROM outbox GROUP BY lane,attempts>0,last_status,blocks_lane")
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var lane Lane
		var deferred, blocksLane bool
		var status, count, attempts int
		var retryAt float64
		if err := rows.Scan(&lane, &deferred, &status, &blocksLane, &count, &attempts, &retryAt); err != nil {
			return result, err
		}
		if lane == LifecycleLane {
			result.Lifecycle += count
		} else {
			result.Ordinary += count
		}
		if deferred {
			result.RetryAttempts += attempts
			result.Deferred += count
			result.DeferredByStatus[status] += count
		}
		if blocksLane && retryAt >= result.LaneRetries[lane].RetryAt {
			result.LaneRetries[lane] = LaneRetry{RetryAt: retryAt, Status: status, Attempts: attempts}
		}
	}
	result.OrdinaryRemaining = max(0, value.Limit-result.Ordinary)
	result.LifecycleRemaining = max(0, value.Limit-result.Lifecycle)
	return result, rows.Err()
}

// Next preserves FIFO among eligible records in a lane. A 429/503 retry gates
// the entire lane; payload rejections only defer their individual record.
func (value *Outbox) Next(ctx context.Context, lane Lane, now time.Time) (model.Observation, bool, error) {
	if lane != OrdinaryLane && lane != LifecycleLane {
		return model.Observation{}, false, errors.New("invalid outbox lane")
	}
	var id, payload string
	err := value.DB.QueryRowContext(ctx, `SELECT id,payload FROM outbox WHERE lane=? AND available_at<=?
 AND NOT EXISTS (SELECT 1 FROM outbox WHERE lane=? AND blocks_lane=1 AND available_at>?)
 ORDER BY created,id LIMIT 1`, lane, model.Epoch(now), lane, model.Epoch(now)).Scan(&id, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Observation{}, false, nil
	}
	if err != nil {
		return model.Observation{}, false, err
	}
	observation, err := decodeObservation(payload)
	if err == nil && observation.EventID.String() != id {
		err = errors.New("outbox event identity mismatch")
	}
	if err != nil {
		return model.Observation{}, false, &StoredRecordError{ID: id, Err: err}
	}
	return observation, true, nil
}

func (value *Outbox) Defer(ctx context.Context, id string, status int, until time.Time) error {
	if status != 0 && status != 400 && status != 409 && status != 422 {
		return errors.New("only invalid payloads may be deferred")
	}
	result, err := value.DB.ExecContext(ctx, "UPDATE outbox SET available_at=?,attempts=attempts+1,last_status=?,blocks_lane=0 WHERE id=?",
		model.Epoch(until), status, id)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return errors.New("deferred outbox record is missing")
	}
	return nil
}

// RetryLater persists backpressure on the current head. It never deletes or
// moves evidence, and a process restart cannot bypass the retry deadline.
func (value *Outbox) RetryLater(ctx context.Context, id string, status int, retryAfter time.Duration, now time.Time) error {
	if status != 429 && status != 503 {
		return errors.New("only throttling or temporary unavailability may delay a lane")
	}
	value.mu.Lock()
	defer value.mu.Unlock()
	tx, err := value.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var attempts int
	if err := tx.QueryRowContext(ctx, "SELECT attempts FROM outbox WHERE id=?", id).Scan(&attempts); err != nil {
		return err
	}
	delay := time.Second << min(max(attempts, 0), 9)
	if retryAfter > delay {
		delay = retryAfter
	}
	if delay > 5*time.Minute {
		delay = 5 * time.Minute
	}
	if _, err := tx.ExecContext(ctx, "UPDATE outbox SET available_at=?,attempts=attempts+1,last_status=?,blocks_lane=1 WHERE id=?",
		model.Epoch(now.Add(delay)), status, id); err != nil {
		return err
	}
	return tx.Commit()
}

const maxBatchSize = 50

func (value *Outbox) Batch(ctx context.Context) ([]model.Observation, error) {
	rows, err := value.DB.QueryContext(ctx, "SELECT payload FROM outbox ORDER BY created,id LIMIT ?", maxBatchSize)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []model.Observation{}
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		observation, err := decodeObservation(payload)
		if err != nil {
			return nil, err
		}
		result = append(result, observation)
	}
	return result, rows.Err()
}

func decodeObservation(payload string) (model.Observation, error) {
	var observation model.Observation
	decoder := json.NewDecoder(strings.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&observation); err != nil {
		return model.Observation{}, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return model.Observation{}, errors.New("trailing outbox document")
	}
	return observation, observation.Validate()
}
