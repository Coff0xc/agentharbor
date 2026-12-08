package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Coff0xc/agentharbor/internal/canonical"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/sqliteutil"

	_ "modernc.org/sqlite"
)

const SchemaVersion = 11

const schema = `
CREATE TABLE IF NOT EXISTS sessions (
 id TEXT PRIMARY KEY, sensor_id TEXT NOT NULL, session_key TEXT NOT NULL,
 peer_ref TEXT NOT NULL, transport TEXT NOT NULL, first_seen REAL NOT NULL,
 last_seen REAL NOT NULL, steps INTEGER NOT NULL, state TEXT NOT NULL,
 score INTEGER NOT NULL, classification TEXT NOT NULL, signals TEXT NOT NULL,
 cwd TEXT NOT NULL, canary TEXT NOT NULL, targets TEXT NOT NULL,
 correlation_key TEXT NOT NULL DEFAULT '',
 key_scheme TEXT NOT NULL DEFAULT '',
 UNIQUE(sensor_id, session_key)
);
CREATE TABLE IF NOT EXISTS events (
 id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
 seq INTEGER NOT NULL, created REAL NOT NULL, target TEXT NOT NULL,
 method TEXT NOT NULL, signals TEXT NOT NULL, state TEXT NOT NULL,
 score INTEGER NOT NULL, response TEXT NOT NULL, llm_done INTEGER NOT NULL DEFAULT 0,
 UNIQUE(session_id, seq)
);
CREATE INDEX IF NOT EXISTS events_created ON events(created);
CREATE INDEX IF NOT EXISTS events_session ON events(session_id, seq);
CREATE TABLE IF NOT EXISTS scenario_deployments(
 scenario_id TEXT NOT NULL,node_id TEXT NOT NULL,stage TEXT NOT NULL,revision INTEGER NOT NULL,
 updated REAL NOT NULL,PRIMARY KEY(scenario_id,node_id,stage));
CREATE TABLE IF NOT EXISTS requests (
 event_id TEXT PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
 fingerprint TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_recent ON sessions(last_seen DESC);
CREATE TABLE IF NOT EXISTS policy (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
 id INTEGER PRIMARY KEY, created REAL NOT NULL, action TEXT NOT NULL,
 detail TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS budget (
 day TEXT NOT NULL, session_id TEXT NOT NULL, calls INTEGER NOT NULL,
 PRIMARY KEY(day, session_id)
);
CREATE TABLE IF NOT EXISTS sensors (
 id TEXT PRIMARY KEY, last_seen REAL NOT NULL, pending INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS nodes (
 id TEXT PRIMARY KEY, label TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
 persona_seed TEXT NOT NULL, version INTEGER NOT NULL, created REAL NOT NULL,
 revoked INTEGER NOT NULL DEFAULT 0, evidence_key TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS node_policies (
 node_id TEXT PRIMARY KEY REFERENCES nodes(id), value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS event_evidence (
 event_id TEXT PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
 node_id TEXT NOT NULL REFERENCES nodes(id), sealed TEXT NOT NULL, source_ref TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS evidence_source ON event_evidence(source_ref);
CREATE TABLE IF NOT EXISTS alerts (
 id TEXT PRIMARY KEY, session_id TEXT NOT NULL UNIQUE REFERENCES sessions(id) ON DELETE CASCADE,
 severity TEXT NOT NULL, status TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL,
 version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS containment (
 session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
 sensor_id TEXT NOT NULL, peer_ref TEXT NOT NULL, expires_at REAL NOT NULL,
 created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_baselines (
 node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
 agent_ref TEXT NOT NULL, actions TEXT NOT NULL, resources TEXT NOT NULL,
 decoys TEXT NOT NULL, max_actions_10m INTEGER NOT NULL,
 version INTEGER NOT NULL, updated REAL NOT NULL,
 PRIMARY KEY(node_id, agent_ref)
);
CREATE TABLE IF NOT EXISTS agent_events (
 id TEXT PRIMARY KEY, node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
 agent_ref TEXT NOT NULL, principal_ref TEXT NOT NULL, execution_ref TEXT NOT NULL, action TEXT NOT NULL,
 resource_ref TEXT NOT NULL, source_ref TEXT NOT NULL DEFAULT '', decoy INTEGER NOT NULL, risk INTEGER NOT NULL,
 decision TEXT NOT NULL, reasons TEXT NOT NULL, evidence TEXT NOT NULL,
 created REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS agent_events_recent ON agent_events(created DESC);
CREATE INDEX IF NOT EXISTS agent_events_node ON agent_events(node_id, created DESC);

`

type Store struct {
	DB       *sql.DB
	Path     string
	AuditKey []byte
	writeMu  sync.Mutex
}

type Session struct {
	ID, SensorID, SessionKey, PeerRef, Transport string
	// CorrelationKey is the primary cross-request link: a planted credential
	// or propagated token. PeerRef and the time bucket stay auxiliary signals.
	CorrelationKey      string
	KeyScheme           string
	FirstSeen, LastSeen float64
	Steps               int
	State               string
	Score               int
	Classification      string
	Signals             []string
	CWD, Canary         string
	Targets             []string
}

type Event struct {
	ID, SessionID, Target, Method, State string
	CommandRef                           string
	// CredentialID and PlacementID attribute a planted-credential use.
	CredentialID, PlacementID string
	Seq, Score                int
	Created                   float64
	Signals                   []string
	Response                  []byte
}

type Existing struct {
	SensorID, SessionKey, Fingerprint string
	Response                          []byte
}

func Open(ctx context.Context, path, auditKey string) (*Store, error) {
	if strings.TrimSpace(path) == "" || auditKey == "" {
		return nil, errors.New("database path and audit key are required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	query := url.Values{}
	query.Add("_pragma", "foreign_keys(ON)")
	query.Add("_pragma", "busy_timeout(5000)")
	query.Add("_pragma", "journal_mode(WAL)")
	query.Add("_pragma", "synchronous(FULL)")
	query.Add("_txlock", "immediate")
	dsn, err := sqliteutil.DSN(path, query)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(time.Hour)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, err
	}
	value := &Store{DB: db, Path: path, AuditKey: []byte(auditKey)}
	if err := value.initialize(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if chmodErr := os.Chmod(path, 0o600); chmodErr != nil {
		value.DB.Close()
		return nil, chmodErr
	}
	return value, nil
}

func (value *Store) initialize(ctx context.Context) error {
	var version int
	if err := value.DB.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version < 0 || version > SchemaVersion {
		return errors.New("unsupported database schema; use the matching release")
	}
	if _, err := value.DB.ExecContext(ctx, schema); err != nil {
		return err
	}
	for _, column := range []string{"credential_id", "placement_id"} {
		hasColumn, err := tableHasColumn(ctx, value.DB, "events", column)
		if err != nil {
			return err
		}
		if !hasColumn {
			if _, err := value.DB.ExecContext(ctx, "ALTER TABLE events ADD COLUMN "+column+" TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
		}
	}
	hasCorrelation, err := tableHasColumn(ctx, value.DB, "sessions", "correlation_key")
	if err != nil {
		return err
	}
	if !hasCorrelation {
		if _, err := value.DB.ExecContext(ctx, "ALTER TABLE sessions ADD COLUMN correlation_key TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	hasScheme, err := tableHasColumn(ctx, value.DB, "sessions", "key_scheme")
	if err != nil {
		return err
	}
	if !hasScheme {
		if _, err := value.DB.ExecContext(ctx, "ALTER TABLE sessions ADD COLUMN key_scheme TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	hasEvidence, err := tableHasColumn(ctx, value.DB, "nodes", "evidence_key")
	if err != nil {
		return err
	}
	if !hasEvidence {
		if _, err := value.DB.ExecContext(ctx, "ALTER TABLE nodes ADD COLUMN evidence_key TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	hasSourceRef, err := tableHasColumn(ctx, value.DB, "agent_events", "source_ref")
	if err != nil {
		return err
	}
	if !hasSourceRef {
		if _, err := value.DB.ExecContext(ctx, "ALTER TABLE agent_events ADD COLUMN source_ref TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	hasExecutionRef, err := tableHasColumn(ctx, value.DB, "agent_events", "execution_ref")
	if err != nil {
		return err
	}
	if !hasExecutionRef {
		if _, err := value.DB.ExecContext(ctx, "ALTER TABLE agent_events ADD COLUMN execution_ref TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	if _, err := value.DB.ExecContext(ctx, operationsSchema); err != nil {
		return err
	}
	if err := value.migrateOperations(ctx); err != nil {
		return err
	}
	hasDeliveryState, err := tableHasColumn(ctx, value.DB, "decoy_hit_outcomes", "delivery_state")
	if err != nil {
		return err
	}
	if !hasDeliveryState {
		if _, err := value.DB.ExecContext(ctx, "ALTER TABLE decoy_hit_outcomes ADD COLUMN delivery_state TEXT NOT NULL DEFAULT 'unknown'"); err != nil {
			return err
		}
	}
	if _, err := value.DB.ExecContext(ctx, sourceRulesSchema); err != nil {
		return err
	}
	if err := value.ensureGateway(ctx); err != nil {
		return err
	}
	if _, err := value.DB.ExecContext(ctx, sshLifecycleSchema); err != nil {
		return err
	}
	if _, err := value.DB.ExecContext(ctx, activitySchema); err != nil {
		return err
	}
	// Schema 8 preserves retired, wrapped node keys without rewriting evidence.
	if err := value.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS node_evidence_key_history (
 node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
 retired_version INTEGER NOT NULL CHECK(retired_version>0),
 wrapped_key TEXT NOT NULL CHECK(length(wrapped_key)>0), retired_at REAL NOT NULL,
 PRIMARY KEY(node_id,retired_version)
);
PRAGMA user_version=11;`)
		return err
	}); err != nil {
		return err
	}
	encoded, err := canonical.Marshal(model.Policy{Version: 1, Mode: "observe", SamplePercent: 100})
	if err != nil {
		return err
	}
	_, err = value.DB.ExecContext(ctx, "INSERT OR IGNORE INTO policy(id,value) VALUES(1,?)", string(encoded))
	return err
}

func tableHasColumn(ctx context.Context, db *sql.DB, table, column string) (bool, error) {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, primary int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primary); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

func (value *Store) Close() error { return value.DB.Close() }

func (value *Store) Read(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := value.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return fn(tx)
}

func (value *Store) Write(ctx context.Context, fn func(*sql.Tx) error) error {
	// BEGIN IMMEDIATE also covers other processes sharing the database. The
	// in-process lock keeps high-contention API writes deterministic and avoids
	// spending the SQLite busy timeout competing with ourselves.
	value.writeMu.Lock()
	defer value.writeMu.Unlock()
	tx, err := value.DB.BeginTx(ctx, &sql.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
func (value *Store) Audit(ctx context.Context, tx *sql.Tx, action string, detail map[string]any) error {
	body, err := canonical.Marshal(detail)
	if err != nil {
		return err
	}
	var sequence int
	var previous string
	err = tx.QueryRowContext(ctx, "SELECT id,hash FROM audit ORDER BY id DESC LIMIT 1").Scan(&sequence, &previous)
	if errors.Is(err, sql.ErrNoRows) {
		sequence, previous = 0, strings.Repeat("0", 64)
	} else if err != nil {
		return err
	}
	sequence++
	created := model.Epoch(time.Now())
	message, err := canonical.Marshal([]any{sequence, created, action, string(body), previous})
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, value.AuditKey)
	mac.Write(message)
	signature := hex.EncodeToString(mac.Sum(nil))
	_, err = tx.ExecContext(ctx, "INSERT INTO audit(id,created,action,detail,previous,hash) VALUES(?,?,?,?,?,?)",
		sequence, created, action, string(body), previous, signature)
	return err
}

func (value *Store) PolicyTx(ctx context.Context, tx *sql.Tx, nodeID string) (model.Policy, error) {
	scoped := nodeID != ""
	var raw string
	var err error
	if scoped {
		err = tx.QueryRowContext(ctx, "SELECT value FROM node_policies WHERE node_id=?", nodeID).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			scoped = false
		} else if err != nil {
			return model.Policy{}, err
		}
	}
	if !scoped {
		err = tx.QueryRowContext(ctx, "SELECT value FROM policy WHERE id=1").Scan(&raw)
	}
	if err != nil {
		return model.Policy{}, err
	}
	var result model.Policy
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		return model.Policy{}, err
	}
	if result.ExpiresAt != nil && *result.ExpiresAt <= model.Epoch(time.Now()) {
		result = model.Policy{Version: result.Version + 1, Mode: "observe", SamplePercent: result.SamplePercent}
		encoded, err := canonical.Marshal(result)
		if err != nil {
			return model.Policy{}, err
		}
		if scoped {
			_, err = tx.ExecContext(ctx, "UPDATE node_policies SET value=? WHERE node_id=?", string(encoded), nodeID)
		} else {
			_, err = tx.ExecContext(ctx, "UPDATE policy SET value=? WHERE id=1", string(encoded))
		}
		if err != nil {
			return model.Policy{}, err
		}
		if err := value.Audit(ctx, tx, "policy_expired", map[string]any{"version": result.Version, "node_id": nodeID}); err != nil {
			return model.Policy{}, err
		}
	}
	return result, nil
}

func (value *Store) Policy(ctx context.Context, nodeID string) (model.Policy, error) {
	var result model.Policy
	err := value.Write(ctx, func(tx *sql.Tx) error {
		var err error
		result, err = value.PolicyTx(ctx, tx, nodeID)
		return err
	})
	return result, err
}

func (value *Store) ChangePolicy(ctx context.Context, change model.PolicyChange, nodeID string) (model.Policy, bool, error) {
	var result model.Policy
	changed := false
	err := value.Write(ctx, func(tx *sql.Tx) error {
		current, err := value.PolicyTx(ctx, tx, nodeID)
		if err != nil {
			return err
		}
		if current.Version != change.ExpectedVersion {
			return nil
		}
		expires := model.Epoch(time.Now()) + float64(change.TTLSeconds)
		result = model.Policy{Version: current.Version + 1, Mode: change.Mode,
			ChallengeEnabled: change.ChallengeEnabled, SamplePercent: change.SamplePercent,
			NarrativeProfile: change.NarrativeProfile, ExpiresAt: &expires}
		encoded, err := canonical.Marshal(result)
		if err != nil {
			return err
		}
		if nodeID != "" {
			_, err = tx.ExecContext(ctx, "INSERT INTO node_policies(node_id,value) VALUES(?,?) ON CONFLICT(node_id) DO UPDATE SET value=excluded.value", nodeID, string(encoded))
		} else {
			_, err = tx.ExecContext(ctx, "UPDATE policy SET value=? WHERE id=1", string(encoded))
		}
		if err != nil {
			return err
		}
		detail := map[string]any{"version": result.Version, "mode": result.Mode,
			"challenge_enabled": result.ChallengeEnabled, "sample_percent": result.SamplePercent,
			"narrative_profile": result.NarrativeProfile,
			"expires_at":        expires, "node_id": nodeID}
		if err := value.Audit(ctx, tx, "policy_changed", detail); err != nil {
			return err
		}
		changed = true
		return nil
	})
	return result, changed, err
}

func (value *Store) SessionTx(ctx context.Context, tx *sql.Tx, sensorID, sessionKey string) (Session, bool, error) {
	var result Session
	var signals, targets string
	err := tx.QueryRowContext(ctx, `SELECT id,sensor_id,session_key,peer_ref,transport,first_seen,last_seen,
      steps,state,score,classification,signals,cwd,canary,targets,correlation_key,key_scheme FROM sessions
      WHERE sensor_id=? AND session_key=?`, sensorID, sessionKey).Scan(
		&result.ID, &result.SensorID, &result.SessionKey, &result.PeerRef, &result.Transport,
		&result.FirstSeen, &result.LastSeen, &result.Steps, &result.State, &result.Score,
		&result.Classification, &signals, &result.CWD, &result.Canary, &targets, &result.CorrelationKey, &result.KeyScheme)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, false, nil
	}
	if err != nil {
		return Session{}, false, err
	}
	if err := json.Unmarshal([]byte(signals), &result.Signals); err != nil {
		return Session{}, false, err
	}
	if err := json.Unmarshal([]byte(targets), &result.Targets); err != nil {
		return Session{}, false, err
	}
	return result, true, nil
}

func (value *Store) SaveSession(ctx context.Context, tx *sql.Tx, session Session) error {
	signals, err := json.Marshal(session.Signals)
	if err != nil {
		return err
	}
	targets, err := json.Marshal(session.Targets)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO sessions(id,sensor_id,session_key,peer_ref,transport,
      first_seen,last_seen,steps,state,score,classification,signals,cwd,canary,targets,correlation_key,key_scheme)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
      last_seen=excluded.last_seen,steps=excluded.steps,state=excluded.state,score=excluded.score,
      classification=excluded.classification,signals=excluded.signals,cwd=excluded.cwd,targets=excluded.targets,
      correlation_key=CASE WHEN sessions.correlation_key='' THEN excluded.correlation_key ELSE sessions.correlation_key END,
      key_scheme=CASE WHEN sessions.key_scheme='' THEN excluded.key_scheme ELSE sessions.key_scheme END`,
		session.ID, session.SensorID, session.SessionKey, session.PeerRef, session.Transport,
		session.FirstSeen, session.LastSeen, session.Steps, session.State, session.Score,
		session.Classification, string(signals), session.CWD, session.Canary, string(targets), session.CorrelationKey, session.KeyScheme)
	return err
}

func (value *Store) CountEvents(ctx context.Context, tx *sql.Tx) (int, error) {
	var count int
	err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM events").Scan(&count)
	return count, err
}

func (value *Store) ExistingEvent(ctx context.Context, tx *sql.Tx, eventID string) (Existing, bool, error) {
	var result Existing
	var response string
	err := tx.QueryRowContext(ctx, `SELECT e.response,s.sensor_id,s.session_key,COALESCE(r.fingerprint,'')
      FROM events e JOIN sessions s ON s.id=e.session_id LEFT JOIN requests r ON r.event_id=e.id WHERE e.id=?`, eventID).Scan(
		&response, &result.SensorID, &result.SessionKey, &result.Fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return Existing{}, false, nil
	}
	result.Response = []byte(response)
	return result, err == nil, err
}

func (value *Store) InsertEvent(ctx context.Context, tx *sql.Tx, event Event, fingerprint, nodeID, envelope, sourceRef string) error {
	signals, _ := json.Marshal(event.Signals)
	_, err := tx.ExecContext(ctx, `INSERT INTO events(id,session_id,seq,created,target,method,signals,state,score,response,llm_done,credential_id,placement_id)
      VALUES(?,?,?,?,?,?,?,?,?,?,0,?,?)`, event.ID, event.SessionID, event.Seq, event.Created,
		event.Target, event.Method, string(signals), event.State, event.Score, string(event.Response), event.CredentialID, event.PlacementID)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO requests(event_id,fingerprint) VALUES(?,?)", event.ID, fingerprint); err != nil {
		return err
	}
	if envelope != "" && nodeID != "" {
		_, err = tx.ExecContext(ctx, "INSERT INTO event_evidence(event_id,node_id,sealed,source_ref) VALUES(?,?,?,?)",
			event.ID, nodeID, envelope, sourceRef)
	}
	if err == nil && event.CommandRef != "" {
		if !ValidSourceRef(event.CommandRef) || envelope == "" || nodeID == "" {
			return errors.New("command fingerprint requires authenticated evidence")
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO event_commands(event_id,command_ref) VALUES(?,?)", event.ID, event.CommandRef)
	}
	return err
}

func (value *Store) CachedReply(ctx context.Context, eventID string) (model.Reply, bool, error) {
	var encoded string
	var done bool
	err := value.DB.QueryRowContext(ctx, "SELECT response,llm_done FROM events WHERE id=?", eventID).Scan(&encoded, &done)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Reply{}, false, nil
	}
	if err != nil {
		return model.Reply{}, false, err
	}
	if !done {
		return model.Reply{}, false, nil
	}
	var reply model.Reply
	if err := json.Unmarshal([]byte(encoded), &reply); err != nil {
		return model.Reply{}, false, err
	}
	return reply, true, nil
}

func (value *Store) UpdateEventReply(ctx context.Context, eventID string, reply model.Reply) error {
	if err := reply.Validate(); err != nil {
		return err
	}
	encoded, err := json.Marshal(reply)
	if err != nil {
		return err
	}
	return value.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "UPDATE events SET response=?,llm_done=1 WHERE id=?", string(encoded), eventID)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return sql.ErrNoRows
		}
		return nil
	})
}

func (value *Store) Heartbeat(ctx context.Context, sensorID string, pending int) error {
	if sensorID == "" || pending < 0 || pending > 200000 {
		return errors.New("invalid heartbeat")
	}
	_, err := value.DB.ExecContext(ctx, `INSERT INTO sensors(id,last_seen,pending) VALUES(?,?,?)
      ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen,pending=excluded.pending`,
		sensorID, model.Epoch(time.Now()), pending)
	return err
}

func (value *Store) Session(ctx context.Context, sessionID string, after int) (map[string]any, bool, error) {
	result := map[string]any{}
	err := value.Read(ctx, func(tx *sql.Tx) error {
		var id, sensorID, peerRef, transport, state, classification, signalsRaw string
		var firstSeen, lastSeen float64
		var steps, score int
		err := tx.QueryRowContext(ctx, `SELECT id,sensor_id,peer_ref,transport,first_seen,last_seen,steps,
          state,score,classification,signals FROM sessions WHERE id=?`, sessionID).Scan(
			&id, &sensorID, &peerRef, &transport, &firstSeen, &lastSeen, &steps, &state, &score, &classification, &signalsRaw)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		signals := []string{}
		if err := json.Unmarshal([]byte(signalsRaw), &signals); err != nil {
			return err
		}
		result = map[string]any{"id": id, "sensor_id": sensorID, "peer_ref": peerRef,
			"transport": transport, "first_seen": firstSeen, "last_seen": lastSeen, "steps": steps,
			"state": state, "score": score, "classification": classification, "signals": signals}
		rows, err := tx.QueryContext(ctx, `SELECT id,seq,created,target,method,signals,state,score,response
          FROM events WHERE session_id=? AND seq>? ORDER BY seq LIMIT 200`, sessionID, after)
		if err != nil {
			return err
		}
		defer rows.Close()
		events := []map[string]any{}
		next := after
		for rows.Next() {
			var eventID, target, method, signalsText, eventState, response string
			var seq, eventScore int
			var created float64
			if err := rows.Scan(&eventID, &seq, &created, &target, &method, &signalsText, &eventState, &eventScore, &response); err != nil {
				return err
			}
			eventSignals := []string{}
			var reply map[string]any
			if json.Unmarshal([]byte(signalsText), &eventSignals) != nil || json.Unmarshal([]byte(response), &reply) != nil {
				return errors.New("corrupt event JSON")
			}
			events = append(events, map[string]any{"id": eventID, "seq": seq, "created": created,
				"target": target, "method": method, "signals": eventSignals, "state": eventState,
				"score": eventScore, "response": reply})
			next = seq
		}
		if err := rows.Err(); err != nil {
			return err
		}
		result["events"], result["next_seq"] = events, next
		return nil
	})
	return result, len(result) > 0, err
}

func (value *Store) Overview(ctx context.Context) (map[string]any, error) {
	counters := map[string]int{}
	now := model.Epoch(time.Now())
	for name, query := range map[string]string{
		"sessions":        "SELECT COUNT(*) FROM sessions",
		"interactions":    "SELECT COALESCE(SUM(steps),0) FROM sessions",
		"suspected":       "SELECT COUNT(*) FROM sessions WHERE classification='suspected_agent'",
		"planted":         "SELECT COUNT(*) FROM sessions WHERE instr(signals, 'planted_credential') > 0",
		"credential_uses": "SELECT COUNT(*) FROM events WHERE COALESCE(credential_id,'') != ''",
		"alerts_open":     "SELECT COUNT(*) FROM alerts WHERE status='open'",
	} {
		count := 0
		if err := value.DB.QueryRowContext(ctx, query).Scan(&count); err != nil {
			return nil, err
		}
		counters[name] = count
	}
	var active int
	if err := value.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions WHERE last_seen>?", now-900).Scan(&active); err != nil {
		return nil, err
	}
	counters["active"] = active
	classifications := map[string]int{"unknown": 0, "automation": 0, "suspected_agent": 0}
	rows, err := value.DB.QueryContext(ctx, "SELECT classification,COUNT(*) FROM sessions GROUP BY classification")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var key string
		var count int
		if err := rows.Scan(&key, &count); err != nil {
			rows.Close()
			return nil, err
		}
		classifications[key] = count
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	groups := map[string]map[string]int{}
	for name, query := range map[string]string{
		"states":    "SELECT state,COUNT(*) FROM sessions GROUP BY state",
		"protocols": "SELECT transport,COUNT(*) FROM sessions GROUP BY transport",
	} {
		items := map[string]int{}
		groupRows, err := value.DB.QueryContext(ctx, query)
		if err != nil {
			return nil, err
		}
		for groupRows.Next() {
			var key string
			var count int
			if err := groupRows.Scan(&key, &count); err != nil {
				groupRows.Close()
				return nil, err
			}
			items[key] = count
		}
		err = groupRows.Err()
		groupRows.Close()
		if err != nil {
			return nil, err
		}
		groups[name] = items
	}
	timeline := []map[string]any{}
	rows, err = value.DB.QueryContext(ctx, "SELECT CAST(created/3600 AS INTEGER)*3600 AS hour,COUNT(*) FROM events WHERE created>? GROUP BY hour ORDER BY hour", now-86400)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var hour int64
		var count int
		if err := rows.Scan(&hour, &count); err != nil {
			rows.Close()
			return nil, err
		}
		timeline = append(timeline, map[string]any{"hour": hour, "count": count})
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	sensors := []map[string]any{}
	rows, err = value.DB.QueryContext(ctx, "SELECT id,last_seen,pending FROM sensors ORDER BY id")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		var lastSeen float64
		var pending int
		if err := rows.Scan(&id, &lastSeen, &pending); err != nil {
			rows.Close()
			return nil, err
		}
		sensors = append(sensors, map[string]any{"id": id, "last_seen": lastSeen, "pending": pending})
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	policy, err := value.Policy(ctx, "")
	if err != nil {
		return nil, err
	}
	today := time.Now().UTC().Format("2006-01-02")
	var calls int
	if err := value.DB.QueryRowContext(ctx, "SELECT COALESCE(SUM(calls),0) FROM budget WHERE day=?", today).Scan(&calls); err != nil {
		return nil, err
	}
	recent, err := value.RecentEvents(ctx, 40)
	if err != nil {
		return nil, err
	}
	return map[string]any{"counters": counters, "classifications": classifications, "policy": policy,
		"states": groups["states"], "protocols": groups["protocols"], "timeline": timeline, "sensors": sensors,
		"recent": recent, "llm_calls_today": calls, "server_time": now}, nil
}

// RecentEvents is the operator feed: newest activity first, same shape Canary/HFish
// put on the home page (time, node, protocol, action).
func (value *Store) RecentEvents(ctx context.Context, limit int) ([]map[string]any, error) {
	if limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := value.DB.QueryContext(ctx, `SELECT e.id,e.created,e.session_id,s.sensor_id,s.peer_ref,s.transport,
		e.target,e.method,e.signals,COALESCE(e.credential_id,''),COALESCE(e.placement_id,''),s.classification
		FROM events e JOIN sessions s ON s.id=e.session_id ORDER BY e.created DESC, e.id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []map[string]any{}
	for rows.Next() {
		var id, sessionID, sensorID, peerRef, transport, target, method, signalsRaw, cred, place, class string
		var created float64
		if err := rows.Scan(&id, &created, &sessionID, &sensorID, &peerRef, &transport, &target, &method, &signalsRaw, &cred, &place, &class); err != nil {
			return nil, err
		}
		var signals []string
		if json.Unmarshal([]byte(signalsRaw), &signals) != nil {
			signals = []string{}
		}
		result = append(result, map[string]any{
			"id": id, "created": created, "session_id": sessionID, "sensor_id": sensorID,
			"peer_ref": peerRef, "transport": transport, "target": target, "method": method,
			"signals": signals, "credential_id": cred, "placement_id": place, "classification": class,
		})
	}
	return result, rows.Err()
}
func (value *Store) ReserveBudget(ctx context.Context, sessionID string, daily, perSession int) (bool, error) {
	allowed := false
	err := value.Write(ctx, func(tx *sql.Tx) error {
		var total, current int
		today := time.Now().UTC().Format("2006-01-02")
		if err := tx.QueryRowContext(ctx, "SELECT COALESCE(SUM(calls),0) FROM budget WHERE day=?", today).Scan(&total); err != nil {
			return err
		}
		if total >= daily {
			return nil
		}
		err := tx.QueryRowContext(ctx, "SELECT COALESCE(calls,0) FROM budget WHERE day=? AND session_id=?", today, sessionID).Scan(&current)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if current >= perSession {
			return nil
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO budget(day,session_id,calls) VALUES(?,?,1)
          ON CONFLICT(day,session_id) DO UPDATE SET calls=calls+1`, today, sessionID)
		allowed = err == nil
		return err
	})
	return allowed, err
}

func (value *Store) AuditEntries(ctx context.Context) ([]map[string]any, error) {
	rows, err := value.DB.QueryContext(ctx, "SELECT id,created,action,detail,previous,hash FROM audit ORDER BY id DESC LIMIT 100")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []map[string]any{}
	for rows.Next() {
		var id int
		var created float64
		var action, detail, previous, hash string
		if err := rows.Scan(&id, &created, &action, &detail, &previous, &hash); err != nil {
			return nil, err
		}
		result = append(result, map[string]any{"id": id, "created": created, "action": action,
			"detail": detail, "previous": previous, "hash": hash})
	}
	return result, rows.Err()
}

func (value *Store) VerifyAudit(ctx context.Context) (bool, error) {
	rows, err := value.DB.QueryContext(ctx, "SELECT id,created,action,detail,previous,hash FROM audit ORDER BY id")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	previous, sequence := strings.Repeat("0", 64), 1
	for rows.Next() {
		var id int
		var created float64
		var action, detail, prior, signature string
		if err := rows.Scan(&id, &created, &action, &detail, &prior, &signature); err != nil {
			return false, err
		}
		message, err := canonical.Marshal([]any{id, created, action, detail, previous})
		if err != nil {
			return false, err
		}
		mac := hmac.New(sha256.New, value.AuditKey)
		mac.Write(message)
		expected := hex.EncodeToString(mac.Sum(nil))
		if id != sequence || prior != previous || !hmac.Equal([]byte(signature), []byte(expected)) {
			return false, nil
		}
		previous, sequence = signature, sequence+1
	}
	return true, rows.Err()
}

func (value *Store) Prune(ctx context.Context, days int) (int, error) {
	removed := 0
	cutoff := model.Epoch(time.Now()) - float64(days*86400)
	err := value.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "DELETE FROM events WHERE created<?", cutoff)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		removed = int(count)
		agentResult, err := tx.ExecContext(ctx, "DELETE FROM agent_events WHERE created<?", cutoff)
		if err != nil {
			return err
		}
		agentRemoved, err := agentResult.RowsAffected()
		if err != nil {
			return err
		}
		sshResult, err := tx.ExecContext(ctx, "DELETE FROM ssh_lifecycle WHERE created<?", cutoff)
		if err != nil {
			return err
		}
		sshRemoved, err := sshResult.RowsAffected()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM ssh_connections WHERE NOT EXISTS (SELECT 1 FROM ssh_lifecycle l WHERE l.connection_id=ssh_connections.id)"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE last_seen<?", cutoff); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM budget WHERE day<date('now','-2 days')"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM notification_deliveries WHERE updated<? AND status IN ('delivered','canceled','retracted')", cutoff); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM notification_events WHERE created<? AND NOT EXISTS (SELECT 1 FROM notification_deliveries WHERE event_id=notification_events.id)", cutoff); err != nil {
			return err
		}
		if removed > 0 || agentRemoved > 0 || sshRemoved > 0 {
			return value.Audit(ctx, tx, "retention_pruned", map[string]any{"events": removed, "agent_events": agentRemoved, "ssh_lifecycle": sshRemoved})
		}
		return nil
	})
	return removed, err
}
func (value *Store) ExportRows(ctx context.Context, limit int) ([]map[string]any, error) {
	rows, err := value.DB.QueryContext(ctx, `SELECT e.id,e.created,e.session_id,s.sensor_id,s.peer_ref,
      s.transport,e.seq,e.target,e.method,e.state,e.score,e.signals FROM events e JOIN sessions s
      ON s.id=e.session_id ORDER BY e.created DESC,e.id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []map[string]any{}
	for rows.Next() {
		var id, sessionID, sensorID, peerRef, transport, target, method, state, signalsRaw string
		var created float64
		var seq, score int
		if err := rows.Scan(&id, &created, &sessionID, &sensorID, &peerRef, &transport, &seq, &target, &method, &state, &score, &signalsRaw); err != nil {
			return nil, err
		}
		var signals []string
		if err := json.Unmarshal([]byte(signalsRaw), &signals); err != nil {
			return nil, err
		}
		result = append(result, map[string]any{"id": id, "created": created, "session_id": sessionID,
			"sensor_id": sensorID, "peer_ref": peerRef, "transport": transport, "seq": seq,
			"target": target, "method": method, "state": state, "score": score, "signals": signals})
	}
	return result, rows.Err()
}

func (value *Store) Backup(ctx context.Context, destination string) error {
	if _, err := os.Stat(destination); err == nil {
		return os.ErrExist
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return err
	}
	escaped := strings.ReplaceAll(filepath.ToSlash(destination), "'", "''")
	_, err := value.DB.ExecContext(ctx, "VACUUM INTO '"+escaped+"'")
	if err == nil {
		err = os.Chmod(destination, 0o600)
	}
	return err
}

func SortUniqueStrings(values []string) []string {
	seen := map[string]bool{}
	result := []string{}
	for _, item := range values {
		if !seen[item] {
			seen[item] = true
			result = append(result, item)
		}
	}
	sort.Strings(result)
	return result
}
