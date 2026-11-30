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

	"github.com/Coff0xc/agentharbor/internal/insider"
	"github.com/Coff0xc/agentharbor/internal/model"

	_ "modernc.org/sqlite"
)

// AgentOutbox keeps internal-agent observations on the node until the control
// plane accepts them. Permanently rejected records are retained separately for
// operator diagnosis instead of silently disappearing.
type AgentOutbox struct {
	DB    *sql.DB
	Path  string
	Limit int
	mu    sync.Mutex
}

func OpenAgentOutbox(ctx context.Context, path string, limit int) (*AgentOutbox, error) {
	if strings.TrimSpace(path) == "" || limit < 10 {
		return nil, errors.New("agent outbox path and capacity are required")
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
	value := &AgentOutbox{DB: db, Path: path, Limit: limit}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS agent_outbox(
		id TEXT PRIMARY KEY,payload TEXT NOT NULL,created REAL NOT NULL);
		CREATE TABLE IF NOT EXISTS agent_deadletter(
		id TEXT PRIMARY KEY,payload TEXT NOT NULL,reason TEXT NOT NULL,created REAL NOT NULL,failed REAL NOT NULL)`); err != nil {
		db.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		db.Close()
		return nil, err
	}
	return value, nil
}

func (value *AgentOutbox) Close() error { return value.DB.Close() }

func (value *AgentOutbox) Put(ctx context.Context, action insider.Action) error {
	if err := action.Validate(time.Now()); err != nil {
		return err
	}
	payload, err := json.Marshal(action)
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
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM agent_outbox").Scan(&count); err != nil {
		return err
	}
	if count >= value.Limit {
		var existing int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM agent_outbox WHERE id=?", action.EventID).Scan(&existing); err != nil {
			return err
		}
		if existing == 0 {
			return ErrQueueFull
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO agent_outbox(id,payload,created) VALUES(?,?,?)",
		action.EventID, string(payload), model.Epoch(time.Now())); err != nil {
		return err
	}
	return tx.Commit()
}

func (value *AgentOutbox) Batch(ctx context.Context) ([]insider.Action, error) {
	rows, err := value.DB.QueryContext(ctx, "SELECT payload FROM agent_outbox ORDER BY created,id LIMIT 50")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []insider.Action{}
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var action insider.Action
		decoder := json.NewDecoder(strings.NewReader(payload))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&action); err != nil {
			return nil, err
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			return nil, errors.New("trailing agent outbox document")
		}
		result = append(result, action)
	}
	return result, rows.Err()
}

func (value *AgentOutbox) Remove(ctx context.Context, eventID string) error {
	_, err := value.DB.ExecContext(ctx, "DELETE FROM agent_outbox WHERE id=?", eventID)
	return err
}

func (value *AgentOutbox) Reject(ctx context.Context, action insider.Action, reason string) error {
	if strings.TrimSpace(reason) == "" || len(reason) > 128 || strings.ContainsAny(reason, "\x00\r\n\t") {
		return errors.New("invalid dead-letter reason")
	}
	payload, err := json.Marshal(action)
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
	now := model.Epoch(time.Now())
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO agent_deadletter(id,payload,reason,created,failed)
		VALUES(?,?,?,?,?)`, action.EventID, string(payload), reason, now, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM agent_outbox WHERE id=?", action.EventID); err != nil {
		return err
	}
	return tx.Commit()
}

func (value *AgentOutbox) Pending(ctx context.Context) (int, error) {
	var count int
	err := value.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM agent_outbox").Scan(&count)
	return count, err
}

func (value *AgentOutbox) DeadLetterCount(ctx context.Context) (int, error) {
	var count int
	err := value.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM agent_deadletter").Scan(&count)
	return count, err
}
