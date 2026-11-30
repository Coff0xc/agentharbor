package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Coff0xc/agentharbor/internal/model"
)

// Source rules only change operator list visibility. This table is additive;
// the database schema version independently governs release compatibility.
const sourceRulesSchema = `
CREATE TABLE IF NOT EXISTS source_rules (
 source_ref TEXT PRIMARY KEY,reason TEXT NOT NULL,created REAL NOT NULL,
 updated REAL NOT NULL,expires_at REAL NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,
 version INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS source_rules_active ON source_rules(revoked,expires_at);
`

var ErrSourceRuleMissing = errors.New("source rule or session not found")
var ErrSourceUnobserved = errors.New("source is not observed in this session")
var ErrSourceRuleConflict = errors.New("source rule version changed")
var ErrSourceRuleInvalid = errors.New("invalid source rule")
var ErrSourceRuleCapacity = errors.New("source rule capacity reached")

// SourceRule is a reversible, expiring operator visibility preference.
type SourceRule struct {
	SourceRef string  `json:"source_ref"`
	Reason    string  `json:"reason"`
	Created   float64 `json:"created"`
	Updated   float64 `json:"updated"`
	ExpiresAt float64 `json:"expires_at"`
	Version   int     `json:"version"`
	Status    string  `json:"status"`
}

// SourceRuleChange requires the version the operator actually reviewed.
type SourceRuleChange struct {
	Reason          string `json:"reason"`
	TTLSeconds      int    `json:"ttl_seconds"`
	ExpectedVersion int    `json:"expected_version"`
}

type SourceRuleState struct {
	Items               []SourceRule `json:"items"`
	SourceSuppressed    bool         `json:"source_suppressed"`
	UnknownSourceEvents int          `json:"unknown_source_events"`
}

func (value SourceRuleChange) Validate() error {
	if !utf8.ValidString(value.Reason) || strings.TrimSpace(value.Reason) == "" || utf8.RuneCountInString(value.Reason) > 240 ||
		value.TTLSeconds < 60 || value.TTLSeconds > 30*86400 || value.ExpectedVersion < 0 {
		return ErrSourceRuleInvalid
	}
	for _, character := range value.Reason {
		if unicode.IsControl(character) {
			return ErrSourceRuleInvalid
		}
	}
	return nil
}

// ValidSourceRef accepts only center-generated HTTP/SSH correlation references.
func ValidSourceRef(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, character := range value {
		if !(character >= '0' && character <= '9' || character >= 'a' && character <= 'f') {
			return false
		}
	}
	return true
}

// ValidSourceFilter keeps filtering opt-in for existing API clients.
func ValidSourceFilter(value string) bool {
	return value == "" || value == "all" || value == "exclude" || value == "only"
}

func sourceRuleStatus(revoked int, expiresAt, now float64) string {
	if revoked != 0 {
		return "revoked"
	}
	if expiresAt <= now {
		return "expired"
	}
	return "active"
}

// SessionSourceRules returns every observed source, including those with no rule.
func (value *Store) SessionSourceRules(ctx context.Context, sessionID string) ([]SourceRule, error) {
	state, err := value.SourceRuleState(ctx, sessionID)
	return state.Items, err
}

// SourceRuleState keeps rule details and visibility in the same read snapshot.
func (value *Store) SourceRuleState(ctx context.Context, sessionID string) (SourceRuleState, error) {
	state := SourceRuleState{Items: []SourceRule{}}
	err := value.Read(ctx, func(tx *sql.Tx) error {
		now := model.Epoch(time.Now())
		if err := tx.QueryRowContext(ctx, `SELECT (`+sourceSuppressedSQL+`),
 (SELECT COUNT(*) FROM events e LEFT JOIN event_evidence ee ON ee.event_id=e.id
 WHERE e.session_id=s.id AND (ee.event_id IS NULL OR ee.source_ref='')) FROM sessions s WHERE s.id=?`, now, sessionID).
			Scan(&state.SourceSuppressed, &state.UnknownSourceEvents); errors.Is(err, sql.ErrNoRows) {
			return ErrSourceRuleMissing
		} else if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT ee.source_ref,COALESCE(r.reason,''),
 COALESCE(r.created,0),COALESCE(r.updated,0),COALESCE(r.expires_at,0),COALESCE(r.version,0),COALESCE(r.revoked,0)
 FROM events e JOIN event_evidence ee ON ee.event_id=e.id LEFT JOIN source_rules r ON r.source_ref=ee.source_ref
 WHERE e.session_id=? AND ee.source_ref!='' ORDER BY ee.source_ref`, sessionID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item SourceRule
			var revoked int
			if err := rows.Scan(&item.SourceRef, &item.Reason, &item.Created, &item.Updated, &item.ExpiresAt, &item.Version, &revoked); err != nil {
				return err
			}
			item.Status = sourceRuleStatus(revoked, item.ExpiresAt, now)
			if item.Version == 0 {
				item.Status = "none"
			}
			state.Items = append(state.Items, item)
		}
		return rows.Err()
	})
	return state, err
}

// ListSourceRules includes expired/revoked records when status is all.
func (value *Store) ListSourceRules(ctx context.Context, status string, limit, offset int) ([]SourceRule, error) {
	if status != "active" && status != "all" || limit < 1 || limit > 200 || offset < 0 || offset > 10000 {
		return nil, ErrSourceRuleInvalid
	}
	now := model.Epoch(time.Now())
	rows, err := value.DB.QueryContext(ctx, `SELECT source_ref,reason,created,updated,expires_at,version,revoked
 FROM source_rules WHERE (?='all' OR (revoked=0 AND expires_at>?)) ORDER BY updated DESC,source_ref LIMIT ? OFFSET ?`, status, now, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []SourceRule{}
	for rows.Next() {
		var item SourceRule
		var revoked int
		if err := rows.Scan(&item.SourceRef, &item.Reason, &item.Created, &item.Updated, &item.ExpiresAt, &item.Version, &revoked); err != nil {
			return nil, err
		}
		item.Status = sourceRuleStatus(revoked, item.ExpiresAt, now)
		items = append(items, item)
	}
	return items, rows.Err()
}

// ChangeSourceRule only accepts a source bound to retained, authenticated evidence.
func (value *Store) ChangeSourceRule(ctx context.Context, sessionID, sourceRef string, change SourceRuleChange) (SourceRule, error) {
	if !ValidSourceRef(sourceRef) {
		return SourceRule{}, ErrSourceRuleInvalid
	}
	if err := change.Validate(); err != nil {
		return SourceRule{}, err
	}
	var item SourceRule
	err := value.Write(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, "SELECT 1 FROM sessions WHERE id=?", sessionID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
			return ErrSourceRuleMissing
		} else if err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM events e JOIN event_evidence ee ON ee.event_id=e.id
 WHERE e.session_id=? AND ee.source_ref=? LIMIT 1`, sessionID, sourceRef).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
			return ErrSourceUnobserved
		} else if err != nil {
			return err
		}
		now := model.Epoch(time.Now())
		created, version := now, 0
		err := tx.QueryRowContext(ctx, "SELECT created,version FROM source_rules WHERE source_ref=?", sourceRef).Scan(&created, &version)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if version != change.ExpectedVersion {
			return ErrSourceRuleConflict
		}
		if version == 0 {
			var count int
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM source_rules").Scan(&count); err != nil {
				return err
			}
			if count >= 10000 {
				return ErrSourceRuleCapacity
			}
		}
		item = SourceRule{SourceRef: sourceRef, Reason: strings.TrimSpace(change.Reason), Created: created, Updated: now,
			ExpiresAt: now + float64(change.TTLSeconds), Version: version + 1, Status: "active"}
		if _, err := tx.ExecContext(ctx, `INSERT INTO source_rules(source_ref,reason,created,updated,expires_at,revoked,version)
 VALUES(?,?,?,?,?,0,?) ON CONFLICT(source_ref) DO UPDATE SET reason=excluded.reason,updated=excluded.updated,
 expires_at=excluded.expires_at,revoked=0,version=excluded.version`, item.SourceRef, item.Reason, item.Created, item.Updated, item.ExpiresAt, item.Version); err != nil {
			return err
		}
		action := "source_rule_updated"
		if version == 0 {
			action = "source_rule_created"
		}
		return value.Audit(ctx, tx, action, map[string]any{"source_ref": sourceRef, "session_id": sessionID, "version": item.Version, "expires_at": item.ExpiresAt})
	})
	return item, err
}

// RevokeSourceRule preserves the reason while advancing the audited version.
func (value *Store) RevokeSourceRule(ctx context.Context, sourceRef string, expected int) (SourceRule, error) {
	if !ValidSourceRef(sourceRef) || expected < 1 {
		return SourceRule{}, ErrSourceRuleInvalid
	}
	var item SourceRule
	err := value.Write(ctx, func(tx *sql.Tx) error {
		var revoked int
		err := tx.QueryRowContext(ctx, "SELECT source_ref,reason,created,updated,expires_at,version,revoked FROM source_rules WHERE source_ref=?", sourceRef).
			Scan(&item.SourceRef, &item.Reason, &item.Created, &item.Updated, &item.ExpiresAt, &item.Version, &revoked)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrSourceRuleMissing
		}
		if err != nil {
			return err
		}
		if item.Version != expected {
			return ErrSourceRuleConflict
		}
		item.Status = "revoked"
		if revoked != 0 {
			return nil
		}
		item.Updated, item.Version = model.Epoch(time.Now()), item.Version+1
		if _, err := tx.ExecContext(ctx, "UPDATE source_rules SET revoked=1,version=?,updated=? WHERE source_ref=?", item.Version, item.Updated, sourceRef); err != nil {
			return err
		}
		return value.Audit(ctx, tx, "source_rule_revoked", map[string]any{"source_ref": sourceRef, "version": item.Version})
	})
	return item, err
}

// Every retained event must have an active source rule before a session is hidden.
// The reference comes from authenticated evidence, never the claimed user agent.
const sourceSuppressedSQL = `EXISTS(SELECT 1 FROM events e JOIN event_evidence ee ON ee.event_id=e.id
 WHERE e.session_id=s.id AND ee.source_ref!='') AND NOT EXISTS(
 SELECT 1 FROM events e LEFT JOIN event_evidence ee ON ee.event_id=e.id
 LEFT JOIN source_rules r ON r.source_ref=ee.source_ref AND r.revoked=0 AND r.expires_at>?
 WHERE e.session_id=s.id AND r.source_ref IS NULL)`

const sourceFilterSQL = `(?='all' OR (?='exclude' AND source_suppressed=0) OR (?='only' AND source_suppressed=1))`

// SessionsWithSourceFilter applies visibility before pagination without changing stored data.
func (value *Store) SessionsWithSourceFilter(ctx context.Context, classification string, limit, offset int, nodeID, filter string) ([]map[string]any, error) {
	if !ValidSourceFilter(filter) {
		return nil, ErrSourceRuleInvalid
	}
	if filter == "" {
		filter = "all"
	}
	rows, err := value.DB.QueryContext(ctx, `WITH visible AS (SELECT s.*,(`+sourceSuppressedSQL+`) AS source_suppressed FROM sessions s)
 SELECT id,sensor_id,peer_ref,transport,first_seen,last_seen,steps,state,score,classification,signals,source_suppressed
 FROM visible WHERE (?='' OR classification=?) AND (?='' OR sensor_id IN (?,?)) AND `+sourceFilterSQL+`
 ORDER BY last_seen DESC,id LIMIT ? OFFSET ?`, model.Epoch(time.Now()), classification, classification, nodeID, nodeID+"-http", nodeID+"-ssh", filter, filter, filter, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []map[string]any{}
	for rows.Next() {
		var id, sensorID, peerRef, transport, state, class, signalsRaw string
		var first, last float64
		var steps, score int
		var suppressed bool
		if err := rows.Scan(&id, &sensorID, &peerRef, &transport, &first, &last, &steps, &state, &score, &class, &signalsRaw, &suppressed); err != nil {
			return nil, err
		}
		var signals []string
		if err := json.Unmarshal([]byte(signalsRaw), &signals); err != nil {
			return nil, err
		}
		result = append(result, map[string]any{"id": id, "sensor_id": sensorID, "peer_ref": peerRef,
			"transport": transport, "first_seen": first, "last_seen": last, "steps": steps,
			"state": state, "score": score, "classification": class, "signals": signals, "source_suppressed": suppressed})
	}
	return result, rows.Err()
}

// AlertsWithSourceFilter filters presentation only; alerts and deliveries remain intact.
func (value *Store) AlertsWithSourceFilter(ctx context.Context, status string, limit, offset int, filter string) ([]map[string]any, error) {
	if !ValidSourceFilter(filter) {
		return nil, ErrSourceRuleInvalid
	}
	if filter == "" {
		filter = "all"
	}
	rows, err := value.DB.QueryContext(ctx, `WITH visible AS (SELECT a.*,s.sensor_id,s.classification,s.score,
 (`+sourceSuppressedSQL+`) AS source_suppressed FROM alerts a JOIN sessions s ON s.id=a.session_id)
 SELECT id,session_id,severity,status,created,updated,version,sensor_id,classification,score,source_suppressed
 FROM visible WHERE (?='' OR status=?) AND `+sourceFilterSQL+` ORDER BY updated DESC,id LIMIT ? OFFSET ?`, model.Epoch(time.Now()), status, status, filter, filter, filter, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []map[string]any{}
	for rows.Next() {
		var id, sessionID, severity, alertStatus, sensorID, classification string
		var created, updated float64
		var version, score int
		var suppressed bool
		if err := rows.Scan(&id, &sessionID, &severity, &alertStatus, &created, &updated, &version, &sensorID, &classification, &score, &suppressed); err != nil {
			return nil, err
		}
		result = append(result, map[string]any{"id": id, "session_id": sessionID, "severity": severity,
			"status": alertStatus, "created": created, "updated": updated, "version": version,
			"sensor_id": sensorID, "classification": classification, "score": score, "source_suppressed": suppressed})
	}
	return result, rows.Err()
}
