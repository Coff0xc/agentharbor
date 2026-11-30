package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const DiscoverableDecoyLimit = 16

var ErrInvalidDecoyPublication = errors.New("invalid decoy publication")

type DecoyPublication struct {
	DecoyID            string `json:"decoy_id"`
	Discoverable       bool   `json:"discoverable"`
	PublicationVersion int    `json:"publication_version"`
}

type DiscoverableDecoy struct {
	ID         string `json:"id"`
	Locator    string `json:"locator"`
	Label      string `json:"label"`
	Generation int    `json:"generation"`
}

func (value *Store) ChangeDecoyPublication(ctx context.Context, id string, discoverable bool, expected int) (DecoyPublication, error) {
	if expected < 0 || expected > 1<<30 {
		return DecoyPublication{}, ErrInvalidDecoyPublication
	}
	item := DecoyPublication{DecoyID: id, Discoverable: discoverable}
	err := value.Write(ctx, func(tx *sql.Tx) error {
		var transport, status string
		var version int
		err := tx.QueryRowContext(ctx, `SELECT d.transport,d.status,COALESCE(p.version,0)
 FROM decoys d LEFT JOIN decoy_publications p ON p.decoy_id=d.id WHERE d.id=?`, id).Scan(&transport, &status, &version)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrOperationMissing
		}
		if err != nil {
			return err
		}
		if discoverable && transport != "http" {
			return ErrInvalidDecoyPublication
		}
		if version != expected || (discoverable && status != "active") {
			return ErrStateConflict
		}
		item.PublicationVersion = version + 1
		_, err = tx.ExecContext(ctx, `INSERT INTO decoy_publications(decoy_id,discoverable,version,updated) VALUES(?,?,?,?)
 ON CONFLICT(decoy_id) DO UPDATE SET discoverable=excluded.discoverable,version=excluded.version,updated=excluded.updated`,
			id, discoverable, item.PublicationVersion, float64(time.Now().UnixNano())/1e9)
		if err != nil {
			return err
		}
		return value.Audit(ctx, tx, "decoy_publication_changed", map[string]any{
			"decoy_id": id, "discoverable": discoverable, "publication_version": item.PublicationVersion,
		})
	})
	return item, err
}

func (value *Store) DiscoverableDecoysTx(ctx context.Context, tx *sql.Tx, nodeID string) ([]DiscoverableDecoy, error) {
	rows, err := tx.QueryContext(ctx, `SELECT d.id,d.locator,d.label,l.generation FROM decoys d
 JOIN decoy_publications p ON p.decoy_id=d.id
 JOIN decoy_locators l ON l.decoy_id=d.id AND l.locator=d.locator AND l.generation=d.version
 WHERE d.node_id=? AND d.transport='http' AND d.status='active' AND p.discoverable=1
 ORDER BY d.created DESC,d.id LIMIT ?`, nodeID, DiscoverableDecoyLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []DiscoverableDecoy{}
	for rows.Next() {
		var item DiscoverableDecoy
		if err := rows.Scan(&item.ID, &item.Locator, &item.Label, &item.Generation); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (value *Store) RecordDecoyPublicationTx(ctx context.Context, tx *sql.Tx, eventID, decoyID string, generation int, sessionID string) error {
	var allowed int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM decoys d
 JOIN decoy_publications p ON p.decoy_id=d.id
 JOIN decoy_locators l ON l.decoy_id=d.id AND l.locator=d.locator AND l.generation=d.version
 JOIN events e ON e.id=? JOIN sessions s ON s.id=e.session_id
 LEFT JOIN event_evidence v ON v.event_id=e.id
 WHERE d.id=? AND d.version=? AND d.transport='http' AND d.status='active' AND p.discoverable=1
 AND s.id=? AND ((v.event_id IS NOT NULL AND v.node_id=d.node_id) OR
 (v.event_id IS NULL AND s.sensor_id IN (d.node_id||'-http',d.node_id||'-ssh')))`, eventID, decoyID, generation, sessionID).Scan(&allowed)
	if err != nil {
		return err
	}
	if allowed != 1 {
		return ErrStateConflict
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO decoy_publication_events(event_id,decoy_id,generation,session_id,created)
 VALUES(?,?,?,?,?) ON CONFLICT(event_id,decoy_id,generation,session_id) DO NOTHING`,
		eventID, decoyID, generation, sessionID, float64(time.Now().UnixNano())/1e9)
	return err
}

// DeliveryState is what the system can prove about the response bytes.
// generated: content existed. write_attempted: the writer started.
// write_succeeded: the writer finished without an error. None of these mean a
// client read the bytes, only that they left the process.
var ValidDeliveryStates = map[string]bool{
	"generated": true, "write_attempted": true, "write_succeeded": true, "unknown": true,
}

func (value *Store) RecordDecoyOutcomeTx(ctx context.Context, tx *sql.Tx, eventID, outcome, deliveryState, method string) error {
	if outcome != "resolved" && outcome != "unavailable" && outcome != "suppressed" && outcome != "unknown" && outcome != "metadata" {
		return errors.New("invalid decoy outcome")
	}
	if !ValidDeliveryStates[deliveryState] {
		return errors.New("invalid delivery state")
	}
	if len(method) < 1 || len(method) > 32 || strings.IndexFunc(method, func(r rune) bool { return (r < 'A' || r > 'Z') && r != '_' && r != '-' }) >= 0 || (outcome == "metadata" && method != "HEAD") || (outcome == "resolved" && method == "HEAD") {
		return errors.New("invalid decoy outcome method")
	}
	// A retry may now receive a denial after rotation; the original attempt's
	// outcome remains the evidence of what that first response actually served.
	_, err := tx.ExecContext(ctx, `INSERT INTO decoy_hit_outcomes(event_id,outcome,method,created,delivery_state)
 SELECT event_id,?,?,?,? FROM decoy_hits WHERE event_id=? ON CONFLICT(event_id) DO NOTHING`,
		outcome, method, float64(time.Now().UnixNano())/1e9, deliveryState, eventID)
	return err
}

var (
	ErrInvalidDelivery   = errors.New("invalid delivery transition")
	ErrDeliveryForbidden = errors.New("delivery receipt not owned by this node")
)

// RecordDecoyDelivery advances a hit to write_attempted or write_succeeded for
// the node that owns the hit. It never moves backwards and never changes the
// recorded outcome.
func (value *Store) RecordDecoyDelivery(ctx context.Context, nodeID, eventID, deliveryState string) (bool, error) {
	if (deliveryState != "write_attempted" && deliveryState != "write_succeeded") || nodeID == "" {
		return false, ErrInvalidDelivery
	}
	changed := false
	err := value.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE decoy_hit_outcomes SET delivery_state=?
 WHERE event_id=? AND delivery_state IN ('generated','write_attempted')
 AND event_id IN (SELECT h.event_id FROM decoy_hits h JOIN decoys d ON d.id=h.decoy_id WHERE d.node_id=?)`, deliveryState, eventID, nodeID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		changed = count == 1
		if changed {
			return nil
		}
		var owner string
		ownershipErr := tx.QueryRowContext(ctx, `SELECT d.node_id FROM decoy_hits h JOIN decoys d ON d.id=h.decoy_id WHERE h.event_id=?`, eventID).Scan(&owner)
		if errors.Is(ownershipErr, sql.ErrNoRows) {
			return ErrDeliveryForbidden
		}
		if ownershipErr != nil {
			return ownershipErr
		}
		if owner != nodeID {
			return ErrDeliveryForbidden
		}
		// Owned but already advanced or never generated: an idempotent no-op.
		return nil
	})
	return changed, err
}
