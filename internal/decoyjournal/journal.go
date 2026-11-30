// Package decoyjournal stores synthetic gateway observations with encrypted
// evidence, bounded capacity, and durable idempotent writes.
package decoyjournal

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/agentharbor/internal/aidecoy"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/scenario"
	"github.com/Coff0xc/agentharbor/internal/sqliteutil"
	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

var (
	ErrFull          = errors.New("decoy journal capacity reached")
	ErrConflict      = errors.New("decoy journal event identity conflict")
	ErrReadOnly      = errors.New("decoy journal is read-only")
	ErrKeyMismatch   = errors.New("decoy journal key does not match")
	ErrInvalidEvent  = errors.New("invalid decoy journal event")
	ErrStorage       = errors.New("decoy journal storage operation failed")
	ErrIntegrity     = errors.New("decoy journal evidence integrity failed")
	ErrConfiguration = errors.New("invalid decoy journal configuration")
	ErrNotFound      = errors.New("decoy journal event not found")
)

const marker = "agentharbor-decoy-journal-v1"
const schema = `
CREATE TABLE journal_meta (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, capacity INTEGER NOT NULL, key_check TEXT NOT NULL);
CREATE TABLE journal_events (
 seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE,
 scenario_id TEXT NOT NULL, scenario_revision INTEGER NOT NULL,
 placement_id TEXT NOT NULL, credential_id TEXT NOT NULL, operation TEXT NOT NULL,
 occurred_at TEXT NOT NULL, received_at TEXT NOT NULL,
 content_sha256 TEXT NOT NULL, sealed TEXT NOT NULL
);
CREATE INDEX journal_scenario ON journal_events(scenario_id, scenario_revision, seq);
CREATE INDEX journal_placement ON journal_events(placement_id, seq);
`

type Journal struct {
	db       *sql.DB
	key      *fernet.Key
	path     string
	readOnly bool
	mu       sync.Mutex
}

type Stats struct {
	Events    int  `json:"events"`
	Capacity  int  `json:"capacity"`
	Remaining int  `json:"remaining"`
	ReadOnly  bool `json:"read_only"`
}

var _ aidecoy.Recorder = (*Journal)(nil)

// Open opens or creates a journal. key is a URL-safe base64 encoded 32-byte
// Fernet key. Existing journals must have the same persisted capacity and key.
func Open(path, key string, limit int) (*Journal, error) {
	return open(path, key, limit, false)
}

// ReadOnly opens an existing regular database with SQLite mode=ro. It does not
// create a missing database or change file/directory permissions. The writer's
// WAL/SHM must remain accessible; do not use immutable=1 for a live WAL database.
func ReadOnly(path, key string) (*Journal, error) {
	return open(path, key, 0, true)
}

func open(path, encoded string, limit int, readOnly bool) (*Journal, error) {
	key, err := fernet.ParseKey(encoded)
	if err != nil || strings.TrimSpace(path) == "" || (!readOnly && (limit < 1 || limit > 10_000_000)) {
		return nil, ErrConfiguration
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, ErrConfiguration
	}
	info, err := os.Lstat(abs)
	created := false
	if errors.Is(err, os.ErrNotExist) && !readOnly {
		if err = os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
			return nil, ErrStorage
		}
		f, e := os.OpenFile(abs, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if e != nil {
			return nil, ErrStorage
		}
		if e = f.Close(); e != nil {
			return nil, ErrStorage
		}
		created = true
	} else if err != nil || !info.Mode().IsRegular() {
		return nil, ErrStorage
	}
	q := url.Values{}
	q.Set("mode", "rw")
	q.Add("_pragma", "busy_timeout(5000)")
	if readOnly {
		q.Set("mode", "ro")
		// mode=ro protects the source database while permitting VACUUM INTO
		// a separate backup. query_only would also prohibit that output write.
	} else {
		q.Set("_txlock", "immediate")
		q.Add("_pragma", "synchronous(FULL)")
	}
	dsn, err := sqliteutil.DSN(abs, q)
	if err != nil {
		return nil, ErrStorage
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, ErrStorage
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	j := &Journal{db: db, key: key, path: abs, readOnly: readOnly}
	fail := func(e error) (*Journal, error) { _ = db.Close(); return nil, e }
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err = db.PingContext(ctx); err != nil {
		return fail(ErrStorage)
	}
	if created {
		token, e := key.Encrypt([]byte(marker))
		if e != nil {
			return fail(ErrStorage)
		}
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			return fail(ErrStorage)
		}
		if _, e = tx.ExecContext(ctx, schema); e == nil {
			_, e = tx.ExecContext(ctx, "INSERT INTO journal_meta(id,version,capacity,key_check) VALUES(1,1,?,?)", limit, token)
		}
		if e != nil {
			_ = tx.Rollback()
			return fail(ErrStorage)
		}
		if e = tx.Commit(); e != nil {
			return fail(ErrStorage)
		}
	}
	var version, capacity int
	var token string
	if err = db.QueryRowContext(ctx, "SELECT version,capacity,key_check FROM journal_meta WHERE id=1").Scan(&version, &capacity, &token); err != nil {
		return fail(ErrStorage)
	}
	if version != 1 || capacity < 1 || capacity > 10_000_000 {
		return fail(ErrConfiguration)
	}
	plain, err := key.Decrypt(token)
	if err != nil || string(plain) != marker {
		return fail(ErrKeyMismatch)
	}
	if !readOnly {
		if capacity != limit {
			return fail(ErrConfiguration)
		}
		var mode string
		if err = db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil || mode != "wal" {
			return fail(ErrStorage)
		}
		if err = os.Chmod(abs, 0o600); err != nil {
			return fail(ErrStorage)
		}
	}
	return j, nil
}

func storageError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return ErrStorage
}

func normalize(event aidecoy.Event) (aidecoy.Event, []byte, string, error) {
	id, err := uuid.Parse(event.EventID)
	if err != nil {
		return event, nil, "", ErrInvalidEvent
	}
	event.EventID = id.String()
	if !scenario.ValidID(event.ScenarioID) || event.ScenarioRevision < 1 || event.ScenarioRevision > 1_000_000 ||
		!scenario.ValidID(event.PlacementID) || !scenario.ValidID(event.CredentialID) ||
		(event.Operation != "credential_validated" && event.Operation != "inference_requested") ||
		(event.Outcome != "accepted" && event.Outcome != "model_not_found") ||
		(event.RequestModel != "" && len(event.RequestModel) > 256) ||
		event.MessageCount < 0 || event.ToolCount < 0 || event.ToolCallCount < 0 ||
		len(event.Excerpt) > 512 || len(event.UserAgent) > 256 || net.ParseIP(event.PeerIP) == nil ||
		!scenario.ValidTokenHash(event.RawRequestSHA256) || event.OccurredAt.IsZero() {
		return event, nil, "", ErrInvalidEvent
	}
	event.OccurredAt = event.OccurredAt.UTC()
	plain, err := json.Marshal(event)
	if err != nil || len(plain) > 8192 {
		return event, nil, "", ErrInvalidEvent
	}
	digest := sha256.Sum256(plain)
	return event, plain, hex.EncodeToString(digest[:]), nil
}

// Record commits encrypted evidence before returning success. Retries compare
// canonical full-event SHA256 before checking capacity; conflicting IDs fail.
func (j *Journal) Record(ctx context.Context, event aidecoy.Event) error {
	if j.readOnly {
		return ErrReadOnly
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	event, plain, digest, err := normalize(event)
	if err != nil {
		return err
	}
	sealed, err := j.key.Encrypt(plain)
	if err != nil {
		return ErrStorage
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		return storageError(ctx)
	}
	defer tx.Rollback()
	var existing string
	err = tx.QueryRowContext(ctx, "SELECT content_sha256 FROM journal_events WHERE event_id=?", event.EventID).Scan(&existing)
	if err == nil {
		if existing != digest {
			return ErrConflict
		}
		// A matching deduplication hash alone does not establish durability:
		// retained ciphertext or its indexes may have been damaged since commit.
		if _, err := j.decode(tx.QueryRowContext(ctx, `SELECT event_id,scenario_id,scenario_revision,placement_id,credential_id,operation,occurred_at,content_sha256,sealed FROM journal_events WHERE event_id=?`, event.EventID)); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return storageError(ctx)
	}
	var count, capacity int
	if err = tx.QueryRowContext(ctx, "SELECT (SELECT COUNT(*) FROM journal_events),capacity FROM journal_meta WHERE id=1").Scan(&count, &capacity); err != nil {
		return storageError(ctx)
	}
	if count >= capacity {
		return ErrFull
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO journal_events(event_id,scenario_id,scenario_revision,placement_id,credential_id,operation,occurred_at,received_at,content_sha256,sealed) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		event.EventID, event.ScenarioID, event.ScenarioRevision, event.PlacementID, event.CredentialID, event.Operation,
		event.OccurredAt.Format(time.RFC3339Nano), time.Now().UTC().Format(time.RFC3339Nano), digest, sealed)
	if err != nil {
		return storageError(ctx)
	}
	if err = tx.Commit(); err != nil {
		return storageError(ctx)
	}
	return nil
}

// List returns at most 1000 recent observations in newest-received order.
// Callers must authorize and audit access to decrypted peer/excerpt fields.
func (j *Journal) List(ctx context.Context, limit int) ([]aidecoy.Event, error) {
	if limit < 1 || limit > 1000 {
		return nil, ErrConfiguration
	}
	rows, err := j.db.QueryContext(ctx, `SELECT event_id,scenario_id,scenario_revision,placement_id,credential_id,operation,occurred_at,content_sha256,sealed FROM journal_events ORDER BY seq DESC LIMIT ?`, limit)
	if err != nil {
		return nil, storageError(ctx)
	}
	defer rows.Close()
	result := make([]aidecoy.Event, 0)
	for rows.Next() {
		event, e := j.decode(rows)
		if e != nil {
			return nil, e
		}
		result = append(result, event)
	}
	if rows.Err() != nil {
		return nil, storageError(ctx)
	}
	return result, nil
}

type scanner interface{ Scan(...any) error }

func (j *Journal) decode(row scanner) (aidecoy.Event, error) {
	var id, scenarioID, placement, credential, operation, occurred, digest, sealed string
	var revision int
	var event aidecoy.Event
	if err := row.Scan(&id, &scenarioID, &revision, &placement, &credential, &operation, &occurred, &digest, &sealed); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return event, ErrNotFound
		}
		return event, ErrStorage
	}
	plain, err := j.key.Decrypt(sealed)
	if err != nil {
		return event, ErrIntegrity
	}
	hash := sha256.Sum256(plain)
	if hex.EncodeToString(hash[:]) != digest {
		return event, ErrIntegrity
	}
	if err = json.Unmarshal(plain, &event); err != nil {
		return aidecoy.Event{}, ErrIntegrity
	}
	if event.EventID != id || event.ScenarioID != scenarioID || event.ScenarioRevision != revision || event.PlacementID != placement || event.CredentialID != credential || event.Operation != operation || event.OccurredAt.Format(time.RFC3339Nano) != occurred {
		return aidecoy.Event{}, ErrIntegrity
	}
	return event, nil
}

// Get decrypts one event. The control API must authorize and audit this access.
func (j *Journal) Get(ctx context.Context, eventID string) (aidecoy.Event, error) {
	id, err := uuid.Parse(eventID)
	if err != nil {
		return aidecoy.Event{}, ErrNotFound
	}
	event, err := j.decode(j.db.QueryRowContext(ctx, `SELECT event_id,scenario_id,scenario_revision,placement_id,credential_id,operation,occurred_at,content_sha256,sealed FROM journal_events WHERE event_id=?`, id.String()))
	if errors.Is(err, ErrStorage) && ctx.Err() != nil {
		return aidecoy.Event{}, ctx.Err()
	}
	return event, err
}

func (j *Journal) Stats(ctx context.Context) (Stats, error) {
	s := Stats{ReadOnly: j.readOnly}
	if err := j.db.QueryRowContext(ctx, "SELECT (SELECT COUNT(*) FROM journal_events),capacity FROM journal_meta WHERE id=1").Scan(&s.Events, &s.Capacity); err != nil {
		return Stats{}, storageError(ctx)
	}
	s.Remaining = s.Capacity - s.Events
	if s.Remaining < 0 {
		return Stats{}, ErrIntegrity
	}
	return s, nil
}

// Backup creates a standalone consistent SQLite snapshot including committed
// WAL data. It refuses existing destinations and never copies the live DB file.
func (j *Journal) Backup(ctx context.Context, destination string) error {
	if strings.TrimSpace(destination) == "" {
		return ErrConfiguration
	}
	abs, err := filepath.Abs(destination)
	if err != nil || filepath.Clean(abs) == filepath.Clean(j.path) {
		return ErrConfiguration
	}
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return ErrStorage
	}
	if err = f.Close(); err != nil {
		return ErrStorage
	}
	complete := false
	defer func() {
		if !complete {
			_ = os.Remove(abs)
		}
	}()
	j.mu.Lock()
	defer j.mu.Unlock()
	escaped := strings.ReplaceAll(filepath.ToSlash(abs), "'", "''")
	if _, err = j.db.ExecContext(ctx, "VACUUM INTO '"+escaped+"'"); err != nil {
		return storageError(ctx)
	}
	f, err = os.OpenFile(abs, os.O_RDWR, 0)
	if err != nil {
		return ErrStorage
	}
	err = f.Sync()
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return ErrStorage
	}
	if runtime.GOOS != "windows" {
		d, e := os.Open(filepath.Dir(abs))
		if e != nil {
			return ErrStorage
		}
		e = d.Sync()
		ce := d.Close()
		if e != nil || ce != nil {
			return ErrStorage
		}
	}
	complete = true
	return nil
}

func (j *Journal) Close() error {
	if j.db.Close() != nil {
		return ErrStorage
	}
	return nil
}
