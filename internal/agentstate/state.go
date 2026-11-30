package agentstate

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/sqliteutil"

	_ "modernc.org/sqlite"
)

const (
	DefaultTTL      = 24 * time.Hour
	MaxExecutions   = 512
	MaxTotalObjects = 8192
	MaxTotalBytes   = 16 << 20
	MaxObjects      = 64
	MaxObjectBytes  = 16 << 10
	MaxScopeBytes   = 128 << 10
)

var ErrNotFound = errors.New("agent object not found")
var ErrQuota = errors.New("agent workspace quota exceeded")
var ErrUnauthorized = errors.New("execution capability required")

type Object struct {
	Name      string  `json:"name"`
	MediaType string  `json:"media_type"`
	Content   []byte  `json:"-"`
	Version   int64   `json:"version"`
	Created   float64 `json:"created"`
	Updated   float64 `json:"updated"`
	Expires   float64 `json:"expires"`
}

type Store struct {
	vault *fernet.Key
	DB    *sql.DB
	Path  string
	TTL   time.Duration
	now   func() time.Time
}

func Open(ctx context.Context, path, key string) (*Store, error) {
	vault, err := fernet.ParseKey(key)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("agent state path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	query := url.Values{}
	query.Add("_pragma", "busy_timeout(5000)")
	query.Add("_pragma", "journal_mode(WAL)")
	query.Add("_pragma", "synchronous(FULL)")
	query.Set("_txlock", "immediate")
	dsn, err := sqliteutil.DSN(path, query)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	value := &Store{DB: db, Path: path, TTL: DefaultTTL, now: time.Now, vault: vault}
	schema := `
CREATE TABLE IF NOT EXISTS agent_objects(
 scope TEXT NOT NULL, name TEXT NOT NULL, content BLOB NOT NULL, media_type TEXT NOT NULL,plain_size INTEGER NOT NULL,
 version INTEGER NOT NULL, created REAL NOT NULL, updated REAL NOT NULL, expires REAL NOT NULL,
 PRIMARY KEY(scope,name)
);
CREATE INDEX IF NOT EXISTS agent_objects_expiry ON agent_objects(expires);
CREATE TABLE IF NOT EXISTS agent_executions(scope TEXT PRIMARY KEY,token_hash BLOB NOT NULL,expires REAL NOT NULL);
PRAGMA user_version=1;`
	if _, err := db.ExecContext(ctx, schema); err != nil {
		db.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		db.Close()
		return nil, err
	}
	return value, nil
}

func (value *Store) Close() error { return value.DB.Close() }

func (value *Store) Get(ctx context.Context, scope, token, name string) (Object, error) {
	if err := validateScopeName(scope, name); err != nil {
		return Object{}, err
	}
	tx, err := value.DB.BeginTx(ctx, nil)
	if err != nil {
		return Object{}, err
	}
	defer tx.Rollback()
	if _, err := value.authorizeTx(ctx, tx, scope, token); err != nil {
		return Object{}, err
	}
	now := epoch(value.now())
	var result Object
	err = tx.QueryRowContext(ctx, `SELECT name,media_type,content,version,created,updated,expires
        FROM agent_objects WHERE scope=? AND name=? AND expires>?`, scope, name, now).Scan(
		&result.Name, &result.MediaType, &result.Content, &result.Version,
		&result.Created, &result.Updated, &result.Expires)
	if errors.Is(err, sql.ErrNoRows) {
		return Object{}, ErrNotFound
	}
	if err != nil {
		return Object{}, err
	}
	raw, err := value.vault.Decrypt(string(result.Content))
	if err != nil {
		return Object{}, err
	}
	var opened struct {
		Scope   string
		Name    string
		Content []byte
	}
	if err := json.Unmarshal(raw, &opened); err != nil {
		return Object{}, err
	}
	if opened.Scope != scope || opened.Name != name {
		return Object{}, errors.New("object binding mismatch")
	}
	result.Content = opened.Content
	if err := tx.Commit(); err != nil {
		return Object{}, err
	}
	return result, nil
}

func (value *Store) Put(ctx context.Context, scope, token, name, mediaType string, content []byte) (Object, bool, error) {
	if err := validateScopeName(scope, name); err != nil {
		return Object{}, false, err
	}
	if !validMediaType(mediaType) {
		return Object{}, false, errors.New("invalid object media type")
	}
	if len(content) == 0 || len(content) > MaxObjectBytes {
		return Object{}, false, errors.New("agent object size is outside the supported range")
	}
	tx, err := value.DB.BeginTx(ctx, nil)
	if err != nil {
		return Object{}, false, err
	}
	defer tx.Rollback()
	executionExpiry, err := value.authorizeTx(ctx, tx, scope, token)
	if err != nil {
		return Object{}, false, err
	}
	now := epoch(value.now())
	if _, err := pruneTx(ctx, tx, now); err != nil {
		return Object{}, false, err
	}
	var count, total int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*),COALESCE(SUM(plain_size),0) FROM agent_objects WHERE scope=?",
		scope).Scan(&count, &total); err != nil {
		return Object{}, false, err
	}
	var previous int
	err = tx.QueryRowContext(ctx, "SELECT plain_size FROM agent_objects WHERE scope=? AND name=?",
		scope, name).Scan(&previous)
	created := now
	version := int64(1)
	createdExisting := false
	switch {
	case err == nil:
		count--
		total -= previous
		createdExisting = true
		if err := tx.QueryRowContext(ctx, "SELECT version,created FROM agent_objects WHERE scope=? AND name=?",
			scope, name).Scan(&version, &created); err != nil {
			return Object{}, false, err
		}
		version++
	case errors.Is(err, sql.ErrNoRows):
	default:
		return Object{}, false, err
	}
	var globalCount, globalBytes int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*),COALESCE(SUM(plain_size),0) FROM agent_objects").Scan(&globalCount, &globalBytes); err != nil {
		return Object{}, false, err
	}
	if createdExisting {
		globalCount--
		globalBytes -= previous
	}
	if count >= MaxObjects || total+len(content) > MaxScopeBytes || globalCount >= MaxTotalObjects || globalBytes+len(content) > MaxTotalBytes {
		return Object{}, false, ErrQuota
	}
	expires := min(now+value.ttl().Seconds(), executionExpiry)
	raw, err := json.Marshal(struct {
		Scope   string
		Name    string
		Content []byte
	}{scope, name, content})
	if err != nil {
		return Object{}, false, err
	}
	sealed, err := value.vault.Encrypt(raw)
	if err != nil {
		return Object{}, false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_objects(scope,name,content,plain_size,media_type,version,created,updated,expires)
        VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(scope,name) DO UPDATE SET
        content=excluded.content,plain_size=excluded.plain_size,media_type=excluded.media_type,version=excluded.version,
        updated=excluded.updated,expires=excluded.expires`, scope, name, []byte(sealed), len(content), mediaType, version, created, now, expires); err != nil {
		return Object{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return Object{}, false, err
	}
	return Object{Name: name, MediaType: mediaType, Content: append([]byte(nil), content...), Version: version,
		Created: created, Updated: now, Expires: expires}, !createdExisting, nil
}

func (value *Store) Delete(ctx context.Context, scope, token, name string) error {
	if err := validateScopeName(scope, name); err != nil {
		return err
	}
	tx, err := value.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := value.authorizeTx(ctx, tx, scope, token); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, "DELETE FROM agent_objects WHERE scope=? AND name=? AND expires>?", scope, name, epoch(value.now()))
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

func (value *Store) List(ctx context.Context, scope, token string) ([]Object, error) {
	if !validScope(scope) {
		return nil, errors.New("invalid agent state scope")
	}
	tx, err := value.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := value.authorizeTx(ctx, tx, scope, token); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT name,media_type,version,created,updated,expires
        FROM agent_objects WHERE scope=? AND expires>? ORDER BY name`, scope, epoch(value.now()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Object{}
	for rows.Next() {
		var item Object
		if err := rows.Scan(&item.Name, &item.MediaType, &item.Version, &item.Created, &item.Updated, &item.Expires); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

func pruneTx(ctx context.Context, tx *sql.Tx, now float64) (int64, error) {
	result, err := tx.ExecContext(ctx, `DELETE FROM agent_objects WHERE expires<=? OR scope NOT IN
        (SELECT scope FROM agent_executions WHERE expires>?)`, now, now)
	if err != nil {
		return 0, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM agent_executions WHERE expires<=?", now); err != nil {
		return 0, err
	}
	return n, nil
}

func (value *Store) Prune(ctx context.Context) (int64, error) {
	tx, err := value.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n, err := pruneTx(ctx, tx, epoch(value.now()))
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

func (value *Store) ttl() time.Duration {
	if value.TTL < time.Minute || value.TTL > 30*24*time.Hour {
		return DefaultTTL
	}
	return value.TTL
}

func validateScopeName(scope, name string) error {
	if !validScope(scope) || !ValidName(name) {
		return errors.New("invalid agent state identity")
	}
	return nil
}

func validScope(scope string) bool {
	if len(scope) != 32 {
		return false
	}
	for _, character := range scope {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func ValidName(name string) bool {
	if len(name) < 1 || len(name) > 64 || name == "." || name == ".." {
		return false
	}
	for index, character := range name {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '.' || character == '_' || character == '-' {
			if index == 0 && (character == '.' || character == '_' || character == '-') {
				return false
			}
			continue
		}
		return false
	}
	return true
}

func validMediaType(value string) bool {
	switch value {
	case "text/plain", "application/json", "application/octet-stream":
		return true
	default:
		return false
	}
}

func epoch(value time.Time) float64 {
	return model.Epoch(value)
}

var ErrExecutionExists = errors.New("execution already exists")

func (value *Store) CreateExecution(ctx context.Context, scope string) (string, error) {
	if !validScope(scope) {
		return "", errors.New("invalid execution scope")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	digest := sha256.Sum256([]byte(token))
	tx, err := value.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	now := epoch(value.now())
	if _, err := pruneTx(ctx, tx, now); err != nil {
		return "", err
	}
	var exists, count int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM agent_executions WHERE scope=?", scope).Scan(&exists); err != nil {
		return "", err
	}
	if exists > 0 {
		return "", ErrExecutionExists
	}
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM agent_executions").Scan(&count); err != nil {
		return "", err
	}
	if count >= MaxExecutions {
		return "", ErrQuota
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO agent_executions(scope,token_hash,expires) VALUES(?,?,?)", scope, digest[:], now+value.ttl().Seconds()); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return token, nil
}

// Authorization shares the operation transaction so expiration, deletion, and
// workspace reuse cannot race a previously authorized file operation.
func (value *Store) authorizeTx(ctx context.Context, tx *sql.Tx, scope, token string) (float64, error) {
	if len(token) != 64 || !validScope(scope) {
		return 0, ErrUnauthorized
	}
	var hash []byte
	var expires float64
	err := tx.QueryRowContext(ctx, "SELECT token_hash,expires FROM agent_executions WHERE scope=? AND expires>?", scope, epoch(value.now())).Scan(&hash, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrUnauthorized
	}
	if err != nil {
		return 0, err
	}
	supplied := sha256.Sum256([]byte(token))
	if !hmac.Equal(hash, supplied[:]) {
		return 0, ErrUnauthorized
	}
	return expires, nil
}

func (value *Store) DropExecution(ctx context.Context, scope, token string) error {
	tx, err := value.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := value.authorizeTx(ctx, tx, scope, token); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM agent_objects WHERE scope=?", scope); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM agent_executions WHERE scope=?", scope); err != nil {
		return err
	}
	return tx.Commit()
}

type Usage struct {
	Executions int `json:"executions"`
	Objects    int `json:"objects"`
	Bytes      int `json:"bytes"`
}

func (value *Store) Usage(ctx context.Context) (Usage, error) {
	var usage Usage
	now := epoch(value.now())
	err := value.DB.QueryRowContext(ctx, `SELECT
 (SELECT COUNT(*) FROM agent_executions WHERE expires>?),COUNT(*),COALESCE(SUM(plain_size),0)
 FROM agent_objects WHERE expires>? AND scope IN (SELECT scope FROM agent_executions WHERE expires>?)`, now, now, now).Scan(&usage.Executions, &usage.Objects, &usage.Bytes)
	return usage, err
}
