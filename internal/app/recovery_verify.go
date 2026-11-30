package app

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/fernet"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/nodes"
	"github.com/Coff0xc/agentharbor/internal/scenario"
	"github.com/Coff0xc/agentharbor/internal/sqliteutil"
	"github.com/Coff0xc/agentharbor/internal/store"
)

var errOutboxVerification = errors.New("outbox verification failed")

func runScenarioVerify(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("scenario-verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	bundleFile := flags.String("bundle", "", "existing scenario bundle")
	gatewayFile := flags.String("gateway", "", "existing hash gateway configuration")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *bundleFile == "" || *gatewayFile == "" || flags.NArg() != 0 {
		return errors.New("scenario-verify requires --bundle and --gateway")
	}
	bundle, err := scenario.LoadBundle(*bundleFile)
	if err != nil {
		return errors.New("scenario bundle verification failed")
	}
	gateway, err := scenario.LoadGateway(*gatewayFile)
	if err != nil {
		return errors.New("scenario gateway verification failed")
	}
	// Compare normalized JSON values, including ordering and revocation state.
	// Loading deliberately does not reject historically expired credentials.
	expected, err := json.Marshal(bundle.Gateway())
	if err != nil {
		return errors.New("scenario comparison failed")
	}
	actual, err := json.Marshal(gateway)
	if err != nil || !bytes.Equal(expected, actual) {
		return errors.New("scenario bundle and gateway do not match")
	}
	_, err = fmt.Fprintf(stdout, "Scenario verified: %d placements, %d credentials. Expiry and revocation are preserved; verification does not reactivate them.\n", len(bundle.Spec.Placements), len(gateway.Credentials))
	return err
}

func runOutboxVerify(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("outbox-verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	database := flags.String("database", "", "existing current-schema outbox database")
	controlDatabase := flags.String("control-database", "", "restored control database with wrapped evidence key history (requires TRAP_AUDIT_KEY and TRAP_NODE_ID)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *database == "" || flags.NArg() != 0 {
		return errors.New("outbox-verify requires --database")
	}
	configuredKey := os.Getenv("TRAP_EVIDENCE_KEY")
	if _, err := fernet.ParseKey(configuredKey); err != nil {
		return errors.New("outbox evidence key is missing or invalid")
	}
	keys := []string{configuredKey}
	nodeID := ""
	if *controlDatabase != "" {
		nodeID = os.Getenv("TRAP_NODE_ID")
		auditKey := os.Getenv("TRAP_AUDIT_KEY")
		if nodeID == "" || auditKey == "" {
			return errors.New("outbox keyring verification requires node identity and audit key")
		}
		controlDB, err := openVerificationDatabase(*controlDatabase)
		if err != nil {
			return errOutboxVerification
		}
		defer controlDB.Close()
		var schemaVersion int
		if err := controlDB.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schemaVersion); err != nil || schemaVersion != store.SchemaVersion {
			return errOutboxVerification
		}
		controlStore := &store.Store{DB: controlDB, AuditKey: []byte(auditKey)}
		valid, err := controlStore.VerifyAudit(ctx)
		if err != nil || !valid {
			return errOutboxVerification
		}
		registry, err := nodes.New(controlStore, 0)
		if err != nil {
			return errOutboxVerification
		}
		keys, err = registry.EvidenceKeys(ctx, nodeID)
		if err != nil {
			return errOutboxVerification
		}
		paired := false
		for _, key := range keys {
			if key == configuredKey {
				paired = true
				break
			}
		}
		if !paired {
			return errOutboxVerification
		}
	}
	for _, encoded := range keys {
		if _, err := fernet.ParseKey(encoded); err != nil {
			return errors.New("outbox evidence key is missing or invalid")
		}
	}
	db, err := openVerificationDatabase(*database)
	if err != nil {
		return err
	}
	defer db.Close()
	count, encrypted, err := verifyOutbox(ctx, db, keys, nodeID)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errOutboxVerification
	}
	_, err = fmt.Fprintf(stdout, "Outbox verified: %d observations, %d encrypted evidence records.\n", count, encrypted)
	if err == nil && encrypted == 0 {
		_, err = fmt.Fprintln(stdout, "No encrypted evidence was available; key pairing could not be verified.")
	}
	return err
}

func openVerificationDatabase(path string) (*sql.DB, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, errOutboxVerification
	}
	info, err := os.Lstat(abs)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errOutboxVerification
	}
	q := url.Values{"mode": {"ro"}, "_pragma": {"busy_timeout(5000)", "trusted_schema(OFF)", "query_only(ON)"}}
	dsn, err := sqliteutil.DSN(abs, q)
	if err != nil {
		return nil, errOutboxVerification
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, errOutboxVerification
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	return db, nil
}

func verifyOutbox(ctx context.Context, db *sql.DB, keys []string, nodeID string) (int, int, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	var integrity string
	if err := tx.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		return 0, 0, errOutboxVerification
	}
	// Current outboxes migrate by column presence and leave user_version at 0.
	// A future version may change semantics without changing these columns.
	var version int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != 0 {
		return 0, 0, errOutboxVerification
	}
	columns, err := tx.QueryContext(ctx, "PRAGMA table_info(outbox)")
	if err != nil {
		return 0, 0, err
	}
	expected := map[string]string{"id": "TEXT", "payload": "TEXT", "created": "REAL", "lane": "TEXT", "available_at": "REAL", "attempts": "INTEGER", "last_status": "INTEGER", "blocks_lane": "INTEGER"}
	for columns.Next() {
		var index, required, primary int
		var name, kind string
		var defaultValue sql.NullString
		if err := columns.Scan(&index, &name, &kind, &required, &defaultValue, &primary); err != nil || expected[name] != kind {
			columns.Close()
			return 0, 0, errOutboxVerification
		}
		delete(expected, name)
	}
	if err := errors.Join(columns.Err(), columns.Close()); err != nil || len(expected) != 0 {
		return 0, 0, errOutboxVerification
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,CASE WHEN length(CAST(payload AS BLOB))<=32768 THEN payload ELSE NULL END,created,lane,available_at,attempts,last_status,blocks_lane FROM outbox ORDER BY created,id`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	count, encrypted := 0, 0
	for rows.Next() {
		var id, payload, lane string
		var created, available float64
		var attempts, status, blocks int64
		if err := rows.Scan(&id, &payload, &created, &lane, &available, &attempts, &status, &blocks); err != nil {
			return 0, 0, errOutboxVerification
		}
		if created <= 0 || math.IsNaN(created) || math.IsInf(created, 0) || available < 0 || math.IsNaN(available) || math.IsInf(available, 0) || attempts < 0 || (status != 0 && (status < 100 || status > 599)) || (blocks != 0 && blocks != 1) {
			return 0, 0, errOutboxVerification
		}
		if scenario.CheckJSON([]byte(payload)) != nil {
			return 0, 0, errOutboxVerification
		}
		var observation model.Observation
		decoder := json.NewDecoder(strings.NewReader(payload))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&observation); err != nil || observation.Validate() != nil || observation.EventID.String() != id {
			return 0, 0, errOutboxVerification
		}
		wantLane := "ordinary"
		if observation.Lifecycle != nil {
			wantLane = "lifecycle"
		}
		if lane != wantLane {
			return 0, 0, errOutboxVerification
		}
		if nodeID != "" && !(nodes.Identity{ID: nodeID}).Owns(observation.SensorID, observation.Transport) {
			return 0, 0, errOutboxVerification
		}
		if observation.Evidence != "" {
			opened, err := openOutboxEvidence(keys, observation.Evidence)
			if err != nil || opened.EventID != observation.EventID || opened.SensorID != observation.SensorID || opened.Protocol != observation.Transport {
				return 0, 0, errOutboxVerification
			}
			if nodeID != "" && !(nodes.Identity{ID: nodeID}).Owns(opened.SensorID, opened.Protocol) {
				return 0, 0, errOutboxVerification
			}
			if observation.Lifecycle != nil {
				fingerprint, err := observation.Lifecycle.Fingerprint()
				if err != nil || opened.InputSHA256 != fingerprint || opened.Terminal != nil {
					return 0, 0, errOutboxVerification
				}
			}
			encrypted++
		}
		count++
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return count, encrypted, nil
}

func openOutboxEvidence(keys []string, sealed string) (model.Evidence, error) {
	for _, encoded := range keys {
		key, err := fernet.ParseKey(encoded)
		if err != nil {
			return model.Evidence{}, errOutboxVerification
		}
		plain, err := key.Decrypt(sealed)
		if err != nil {
			continue
		}
		if scenario.CheckJSON(plain) != nil {
			return model.Evidence{}, errOutboxVerification
		}
		return evidence.Open(encoded, sealed)
	}
	return model.Evidence{}, errOutboxVerification
}
