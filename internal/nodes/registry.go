package nodes

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Coff0xc/agentharbor/internal/config"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	correlation "github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/store"
)

var ErrNotFound = errors.New("node not found")
var ErrConflict = errors.New("node state changed")
var ErrCapacity = errors.New("node capacity reached")
var ErrRevoked = errors.New("node is revoked")

type Identity struct {
	ID          string
	PersonaSeed string
	EvidenceKey string
}

type Registry struct {
	Store    *store.Store
	Limit    int
	Wrapping string
}

type CreateInput struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	ControlURL string `json:"control_url"`
}

type VersionInput struct {
	ExpectedVersion int `json:"expected_version"`
}

func New(value *store.Store, limit int) (*Registry, error) {
	wrapping, err := fernet.WrapKey(string(value.AuditKey))
	if err != nil {
		return nil, err
	}
	return &Registry{Store: value, Limit: limit, Wrapping: wrapping}, nil
}

func (value *Registry) Authenticate(ctx context.Context, token string) (Identity, bool, error) {
	if token == "" || len(token) > 256 {
		return Identity{}, false, nil
	}
	digest := tokenDigest(token)
	var matched Identity
	var storedDigest, encryptedKey string
	err := value.Store.DB.QueryRowContext(ctx,
		"SELECT id,persona_seed,evidence_key,token_hash FROM nodes WHERE token_hash=? AND revoked=0",
		digest).Scan(&matched.ID, &matched.PersonaSeed, &encryptedKey, &storedDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return Identity{}, false, nil
	}
	if err != nil {
		return Identity{}, false, err
	}
	if !hmac.Equal([]byte(storedDigest), []byte(digest)) {
		return Identity{}, false, nil
	}
	if encryptedKey != "" {
		vault, err := fernet.ParseKey(value.Wrapping)
		if err != nil {
			return Identity{}, false, err
		}
		plaintext, err := vault.Decrypt(encryptedKey)
		if err != nil {
			return Identity{}, false, err
		}
		matched.EvidenceKey = string(plaintext)
	}
	return matched, true, nil
}

func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (value *Registry) EvidenceKey(ctx context.Context, nodeID string) (string, error) {
	var encrypted string
	err := value.Store.DB.QueryRowContext(ctx, "SELECT evidence_key FROM nodes WHERE id=?", nodeID).Scan(&encrypted)
	if errors.Is(err, sql.ErrNoRows) || encrypted == "" {
		return "", errors.New("evidence key unavailable")
	}
	if err != nil {
		return "", err
	}
	vault, err := fernet.ParseKey(value.Wrapping)
	if err != nil {
		return "", err
	}
	plaintext, err := vault.Decrypt(encrypted)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

func (value Identity) Owns(sensorID, transport string) bool {
	if transport == "" {
		return sensorID == value.ID+"-http" || sensorID == value.ID+"-ssh" || sensorID == value.ID+"-agent"
	}
	if sensorID == value.ID+"-"+transport {
		return true
	}
	// Redis/FTP/MySQL/SMTP lures are hosted by the HTTP sensor process.
	return model.LureTransport(transport) && sensorID == value.ID+"-http"
}

func (value *Registry) Create(ctx context.Context, input CreateInput) (map[string]any, error) {
	if !config.ValidNodeID(input.ID) || len(input.Label) < 1 || len(input.Label) > 64 || strings.TrimSpace(input.Label) == "" {
		return nil, errors.New("invalid node identity or label")
	}
	controlURL, err := validateControlURL(input.ControlURL)
	if err != nil {
		return nil, err
	}
	token, err := randomToken()
	if err != nil {
		return nil, err
	}
	privacy, err := randomToken()
	if err != nil {
		return nil, err
	}
	seedRaw := make([]byte, 32)
	if _, err := rand.Read(seedRaw); err != nil {
		return nil, err
	}
	seed := hex.EncodeToString(seedRaw)
	evidenceKey, err := fernet.GenerateKey()
	if err != nil {
		return nil, err
	}
	vault, err := fernet.ParseKey(value.Wrapping)
	if err != nil {
		return nil, err
	}
	encryptedEvidence, err := vault.Encrypt([]byte(evidenceKey))
	if err != nil {
		return nil, err
	}
	err = value.Store.Write(ctx, func(tx *sql.Tx) error {
		var existing int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM nodes WHERE id=?", input.ID).Scan(&existing); err != nil {
			return err
		}
		if existing > 0 {
			return ErrConflict
		}
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM nodes").Scan(&existing); err != nil {
			return err
		}
		if existing >= value.Limit {
			return ErrCapacity
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO nodes(id,label,token_hash,persona_seed,version,created,revoked,evidence_key)
          VALUES(?,?,?,?,1,?,0,?)`, input.ID, strings.TrimSpace(input.Label), tokenDigest(token), seed,
			model.Epoch(time.Now()), encryptedEvidence)
		if err != nil {
			return err
		}
		return value.Store.Audit(ctx, tx, "node_created", map[string]any{"node_id": input.ID, "version": 1})
	})
	if err != nil {
		return nil, err
	}
	// One cluster-wide correlation key, derived from the hub's wrapping secret.
	// It is stable across restarts and identical for every node, so the same
	// planted credential joins one chain. PrivacyKey is per-node and would split
	// the chain, so it is never used for this purpose on the deployment path.
	correlationKey := correlation.Digest(value.Wrapping, "correlation-v1", 64)
	deployment := fmt.Sprintf("# Private node credentials. Store with mode 600; never commit.\n"+
		"TRAP_NODE_ID=%s\nTRAP_SENSOR_ID=%s-http\nTRAP_SENSOR_TOKEN=%s\nTRAP_PRIVACY_KEY=%s\n"+
		"TRAP_CORRELATION_KEY=%s\n"+
		"TRAP_PERSONA_SEED=%s\nTRAP_CONTROL_URL=%s\nTRAP_EVIDENCE_KEY=%s\n"+
		"TRAP_ALLOW_LEGACY_SENSORS=false\nTRAP_PUBLIC_BIND=127.0.0.1\nTRAP_HTTP_PORT=8080\n"+
		"TRAP_SSH_PORT=2222\nTRAP_MCP_ENABLED=false\nTRAP_SSH_RECORDING=true\nTRAP_SSH_LIFECYCLE=true\n"+
		"TRAP_AGENT_ENABLED=true\nTRAP_AGENT_PORT=9090\n"+
		"AGENTHARBOR_IMAGE=agentharbor:2.10.1\n", input.ID, input.ID, token, privacy, correlationKey, seed,
		controlURL, evidenceKey)
	return map[string]any{"id": input.ID, "version": 1, "deployment_env": deployment}, nil
}

func validateControlURL(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") ||
		strings.ContainsAny(raw, " \t\r\n") {
		return "", errors.New("use an HTTPS origin; HTTP is allowed only on loopback")
	}
	if parsed.Scheme != "https" && parsed.Hostname() != "localhost" && parsed.Hostname() != "127.0.0.1" && parsed.Hostname() != "::1" {
		return "", errors.New("use an HTTPS origin; HTTP is allowed only on loopback")
	}
	return strings.TrimSuffix(raw, "/"), nil
}

func randomToken() (string, error) {
	raw := make([]byte, 48)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (value *Registry) Required(ctx context.Context, nodeID string) error {
	var one int
	err := value.Store.DB.QueryRowContext(ctx, "SELECT 1 FROM nodes WHERE id=?", nodeID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func (value *Registry) SensorIsRegistered(ctx context.Context, sensorID string) (bool, error) {
	var one int
	err := value.Store.DB.QueryRowContext(ctx,
		"SELECT 1 FROM nodes WHERE ? IN (id||'-http',id||'-ssh',id||'-agent')", sensorID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (value *Registry) Credential(ctx context.Context, nodeID string, expectedVersion int, rotate bool) (map[string]any, error) {
	if expectedVersion < 1 {
		return nil, errors.New("expected version is required")
	}
	token := ""
	if rotate {
		var err error
		token, err = randomToken()
		if err != nil {
			return nil, err
		}
	}
	if token == "" {
		token, _ = randomToken()
	}
	result := map[string]any{"id": nodeID, "version": expectedVersion + 1, "revoked": !rotate}
	if rotate {
		result["sensor_token"] = token
	}
	err := value.Store.Write(ctx, func(tx *sql.Tx) error {
		var version int
		err := tx.QueryRowContext(ctx, "SELECT version FROM nodes WHERE id=?", nodeID).Scan(&version)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if version != expectedVersion {
			return ErrConflict
		}
		_, err = tx.ExecContext(ctx, "UPDATE nodes SET token_hash=?,version=version+1,revoked=? WHERE id=?",
			tokenDigest(token), boolInt(!rotate), nodeID)
		if err != nil {
			return err
		}
		action := "node_revoked"
		if rotate {
			action = "node_rotated"
		}
		return value.Store.Audit(ctx, tx, action, map[string]any{"node_id": nodeID, "version": version + 1})
	})
	return result, err
}

func (value *Registry) RotateEvidenceKey(ctx context.Context, nodeID string, expectedVersion int) (map[string]any, error) {
	if !config.ValidNodeID(nodeID) || expectedVersion < 1 {
		return nil, errors.New("node identity and expected version are required")
	}
	evidenceKey, err := fernet.GenerateKey()
	if err != nil {
		return nil, err
	}
	vault, err := fernet.ParseKey(value.Wrapping)
	if err != nil {
		return nil, err
	}
	encryptedEvidence, err := vault.Encrypt([]byte(evidenceKey))
	if err != nil {
		return nil, err
	}
	err = value.Store.Write(ctx, func(tx *sql.Tx) error {
		var version, revoked int
		var previousKey string
		err := tx.QueryRowContext(ctx, "SELECT version,revoked,evidence_key FROM nodes WHERE id=?", nodeID).Scan(&version, &revoked, &previousKey)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if revoked != 0 {
			return ErrRevoked
		}
		if version != expectedVersion {
			return ErrConflict
		}
		retained, err := value.validateEvidenceKeyRotationTx(ctx, tx, nodeID, previousKey)
		if err != nil {
			return err
		}
		if previousKey != "" {
			if retained >= MaxHistoricalEvidenceKeys {
				return ErrEvidenceKeyCapacity
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO node_evidence_key_history(node_id,retired_version,wrapped_key,retired_at)
 VALUES(?,?,?,?)`, nodeID, version, previousKey, model.Epoch(time.Now())); err != nil {
				return err
			}
			retained++
		}
		if _, err := tx.ExecContext(ctx, "UPDATE nodes SET evidence_key=?,version=version+1 WHERE id=?", encryptedEvidence, nodeID); err != nil {
			return err
		}
		return value.Store.Audit(ctx, tx, "node_evidence_key_rotated", map[string]any{
			"node_id": nodeID, "version": version + 1, "retained_keys": retained,
		})
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"id": nodeID, "version": expectedVersion + 1, "evidence_key": evidenceKey,
		"node_env_fragment": "TRAP_EVIDENCE_KEY=" + evidenceKey + "\n",
	}, nil
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (value *Registry) List(ctx context.Context) ([]map[string]any, error) {
	rows, err := value.Store.DB.QueryContext(ctx, "SELECT id,label,version,created,revoked,evidence_key!='' FROM nodes ORDER BY id")
	if err != nil {
		return nil, err
	}
	now := model.Epoch(time.Now())
	result := []map[string]any{}
	for rows.Next() {
		var id, label string
		var version int
		var created float64
		var revokedInt int
		var evidenceReady bool
		if err := rows.Scan(&id, &label, &version, &created, &revokedInt, &evidenceReady); err != nil {
			rows.Close()
			return nil, err
		}
		result = append(result, map[string]any{"id": id, "label": label, "version": version,
			"created": created, "revoked": revokedInt != 0, "evidence_key_ready": evidenceReady})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for _, item := range result {
		id := item["id"].(string)
		sensors := []map[string]any{}
		sensorRows, err := value.Store.DB.QueryContext(ctx, "SELECT id,last_seen,pending FROM sensors WHERE id IN (?,?,?) ORDER BY id", id+"-http", id+"-ssh", id+"-agent")
		if err != nil {
			return nil, err
		}
		for sensorRows.Next() {
			var sensorID string
			var lastSeen float64
			var pending int
			if err := sensorRows.Scan(&sensorID, &lastSeen, &pending); err != nil {
				sensorRows.Close()
				return nil, err
			}
			sensors = append(sensors, map[string]any{"id": sensorID, "last_seen": lastSeen, "pending": pending,
				"online": !item["revoked"].(bool) && now-lastSeen < 90})
		}
		if err := sensorRows.Err(); err != nil {
			sensorRows.Close()
			return nil, err
		}
		sensorRows.Close()
		// The local Agent gateway is opt-in; HTTP and SSH define node health.
		online := !item["revoked"].(bool)
		live := map[string]bool{}
		pending := 0
		for _, sensor := range sensors {
			pending += sensor["pending"].(int)
			live[sensor["id"].(string)] = now-sensor["last_seen"].(float64) < 90
		}
		online = online && live[id+"-http"] && live[id+"-ssh"]
		var sessions, override int
		if err := value.Store.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions WHERE sensor_id IN (?,?)", id+"-http", id+"-ssh").Scan(&sessions); err != nil {
			return nil, err
		}
		var policy model.Policy
		if err := value.Store.Write(ctx, func(tx *sql.Tx) error {
			if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM node_policies WHERE node_id=?", id).Scan(&override); err != nil {
				return err
			}
			var err error
			policy, err = value.Store.PolicyTx(ctx, tx, id)
			return err
		}); err != nil {
			return nil, err
		}
		item["sensors"], item["online"] = sensors, online
		item["pending"], item["sessions"] = pending, sessions
		item["policy_override"], item["effective_policy"] = override > 0, policy
		item["policy_source"] = "global"
		if override > 0 {
			item["policy_source"] = "override"
		}
	}
	return result, nil
}

func (value *Registry) ResetPolicy(ctx context.Context, nodeID string, expectedVersion int) (model.Policy, error) {
	var result model.Policy
	err := value.Store.Write(ctx, func(tx *sql.Tx) error {
		current, err := value.Store.PolicyTx(ctx, tx, nodeID)
		if err != nil {
			return err
		}
		if current.Version != expectedVersion {
			return ErrConflict
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM node_policies WHERE node_id=?", nodeID); err != nil {
			return err
		}
		if err := value.Store.Audit(ctx, tx, "node_policy_reset", map[string]any{"node_id": nodeID}); err != nil {
			return err
		}
		result, err = value.Store.PolicyTx(ctx, tx, "")
		return err
	})
	return result, err
}
