package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

type Decoy struct {
	ID                 string  `json:"id"`
	NodeID             string  `json:"node_id"`
	Transport          string  `json:"transport"`
	Label              string  `json:"label"`
	Locator            string  `json:"locator"`
	Body               string  `json:"body"`
	MediaType          string  `json:"media_type"`
	Status             string  `json:"status"`
	Version            int     `json:"version"`
	Created            float64 `json:"created"`
	Updated            float64 `json:"updated"`
	Discoverable       bool    `json:"discoverable"`
	PublicationVersion int     `json:"publication_version"`
	Hits               int     `json:"hits"`
	ResolvedHits       int     `json:"resolved_hits"`
	UnavailableHits    int     `json:"unavailable_hits"`
	SuppressedHits     int     `json:"suppressed_hits"`
	UnknownOutcomeHits int     `json:"unknown_outcome_hits"`
	MetadataHits       int     `json:"metadata_hits"`
	DiscoveryLinks     int     `json:"discovery_links"`
	BenignHits         int     `json:"benign_hits"`
	MaliciousHits      int     `json:"malicious_hits"`
	UnknownHits        int     `json:"unknown_hits"`
	ClassifiedHits     int     `json:"classified_hits"`
	// DeliveryGenerated counts hits whose response content was generated.
	DeliveryGenerated int `json:"delivery_generated"`
	// DeliveryWritten counts hits where the sensor proved it finished writing
	// the response bytes. A written byte is still not proof that a client read it.
	DeliveryWritten int `json:"delivery_written"`
	// NormalTouchRatio is benign / (benign + malicious) among manually
	// classified hits. It is NOT a false-positive rate: FP/(FP+TN) needs a
	// denominator of non-hit visits sampled from the same population, which this
	// store does not retain. It was previously named false_positive_rate.
	NormalTouchRatio *float64 `json:"normal_touch_ratio"`
}

type DecoyInput struct {
	NodeID       string `json:"node_id"`
	Transport    string `json:"transport"`
	Label        string `json:"label"`
	Body         string `json:"body"`
	MediaType    string `json:"media_type"`
	Discoverable bool   `json:"discoverable"`
}

func (value DecoyInput) Validate() error {
	if value.NodeID == "" || (value.Transport != "agent" && value.Transport != "http") || len(value.Label) < 1 || len(value.Label) > 64 || !utf8.ValidString(value.Label+value.Body) || strings.ContainsAny(value.Label, "\x00\r\n") || len(value.Body) > 8192 || value.Body == "" {
		return errors.New("invalid decoy")
	}
	if value.MediaType != "text/plain" && value.MediaType != "application/json" {
		return errors.New("invalid decoy media type")
	}
	if value.MediaType == "application/json" && !json.Valid([]byte(value.Body)) {
		return errors.New("invalid decoy JSON")
	}
	if value.Discoverable && value.Transport != "http" {
		return ErrInvalidDecoyPublication
	}
	return nil
}
func (value *Store) CreateDecoy(ctx context.Context, input DecoyInput) (Decoy, error) {
	if err := input.Validate(); err != nil {
		return Decoy{}, err
	}
	now := float64(time.Now().UnixNano()) / 1e9
	item := Decoy{ID: uuid.NewString(), NodeID: input.NodeID, Transport: input.Transport, Label: input.Label, Body: input.Body, MediaType: input.MediaType, Status: "active", Version: 1, Created: now, Updated: now, Locator: "/lures/" + strings.ReplaceAll(uuid.NewString(), "-", "")}
	item.Discoverable = input.Discoverable
	if item.Discoverable {
		item.PublicationVersion = 1
	}
	err := value.Write(ctx, func(tx *sql.Tx) error {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM decoys").Scan(&count); err != nil {
			return err
		}
		if count >= 1000 {
			return ErrOperationCapacity
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO decoys(id,node_id,transport,label,locator,body,media_type,status,version,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, item.ID, item.NodeID, item.Transport, item.Label, item.Locator, item.Body, item.MediaType, item.Status, item.Version, now, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO decoy_locators(locator,decoy_id,generation) VALUES(?,?,1)", item.Locator, item.ID); err != nil {
			return err
		}
		if item.Discoverable {
			if _, err := tx.ExecContext(ctx, "INSERT INTO decoy_publications(decoy_id,discoverable,version,updated) VALUES(?,1,1,?)", item.ID, now); err != nil {
				return err
			}
		}
		return value.Audit(ctx, tx, "decoy_created", map[string]any{"decoy_id": item.ID, "node_id": item.NodeID, "discoverable": item.Discoverable, "publication_version": item.PublicationVersion})
	})
	return item, err
}
func (value *Store) ListDecoys(ctx context.Context, nodeID string) ([]Decoy, error) {
	rows, err := value.DB.QueryContext(ctx, `SELECT d.id,d.node_id,d.transport,d.label,d.locator,d.body,d.media_type,d.status,d.version,d.created,d.updated,
 COALESCE(p.discoverable,0),COALESCE(p.version,0),
 COALESCE(h.hits,0),COALESCE(h.benign,0),COALESCE(h.malicious,0),
 COALESCE(h.resolved,0),COALESCE(h.unavailable,0),COALESCE(h.suppressed,0),COALESCE(h.unknown_outcome,0),COALESCE(h.metadata,0),
 COALESCE(h.delivery_generated,0),COALESCE(h.delivery_written,0),
 (SELECT COUNT(*) FROM decoy_publication_events e WHERE e.decoy_id=d.id)
 FROM decoys d LEFT JOIN decoy_publications p ON p.decoy_id=d.id
 LEFT JOIN (SELECT h.decoy_id,COUNT(*) AS hits,
 SUM(h.disposition='benign') AS benign,SUM(h.disposition='malicious') AS malicious,
 SUM(o.outcome='resolved') AS resolved,SUM(o.outcome='unavailable') AS unavailable,
 SUM(o.outcome='suppressed') AS suppressed,SUM(o.event_id IS NULL OR o.outcome='unknown') AS unknown_outcome,
 SUM(o.outcome='metadata') AS metadata,
 SUM(o.delivery_state='generated') AS delivery_generated,
 SUM(o.delivery_state='write_succeeded') AS delivery_written
 FROM decoy_hits h LEFT JOIN decoy_hit_outcomes o ON o.event_id=h.event_id GROUP BY h.decoy_id) h ON h.decoy_id=d.id
 WHERE (?='' OR d.node_id=?) ORDER BY d.created DESC,d.id`, nodeID, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []Decoy{}
	for rows.Next() {
		var item Decoy
		if err := rows.Scan(&item.ID, &item.NodeID, &item.Transport, &item.Label, &item.Locator, &item.Body, &item.MediaType, &item.Status, &item.Version, &item.Created, &item.Updated,
			&item.Discoverable, &item.PublicationVersion, &item.Hits, &item.BenignHits, &item.MaliciousHits,
			&item.ResolvedHits, &item.UnavailableHits, &item.SuppressedHits, &item.UnknownOutcomeHits, &item.MetadataHits,
			&item.DeliveryGenerated, &item.DeliveryWritten, &item.DiscoveryLinks); err != nil {
			return nil, err
		}
		item.UnknownHits = item.Hits - item.BenignHits - item.MaliciousHits
		item.ClassifiedHits = item.BenignHits + item.MaliciousHits
		if item.ClassifiedHits > 0 {
			rate := float64(item.BenignHits) / float64(item.ClassifiedHits)
			item.NormalTouchRatio = &rate
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
func (value *Store) ChangeDecoy(ctx context.Context, id, action string, expected int) error {
	if action != "rotate" && action != "revoke" && action != "delete" {
		return errors.New("invalid decoy transition")
	}
	return value.Write(ctx, func(tx *sql.Tx) error {
		var version int
		var state, locator string
		err := tx.QueryRowContext(ctx, "SELECT version,status,locator FROM decoys WHERE id=?", id).Scan(&version, &state, &locator)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrOperationMissing
		}
		if err != nil {
			return err
		}
		if (action == "delete" && state == "deleted") || (action == "revoke" && state == "revoked") {
			if expected == version || expected == version-1 {
				return nil
			}
		}
		if version != expected || state == "deleted" {
			return ErrStateConflict
		}
		next := "revoked"
		if action == "delete" {
			next = "deleted"
		}
		if action == "rotate" {
			next = "active"
			locator = "/lures/" + strings.ReplaceAll(uuid.NewString(), "-", "")
		}
		if _, err := tx.ExecContext(ctx, "UPDATE decoys SET status=?,locator=?,version=version+1,updated=?,body=CASE WHEN ?='deleted' THEN '' ELSE body END WHERE id=?", next, locator, float64(time.Now().UnixNano())/1e9, next, id); err != nil {
			return err
		}
		if action == "rotate" {
			if _, err := tx.ExecContext(ctx, "INSERT INTO decoy_locators(locator,decoy_id,generation) VALUES(?,?,?)", locator, id, version+1); err != nil {
				return err
			}
		}
		if action == "revoke" || action == "delete" {
			if _, err := tx.ExecContext(ctx, "UPDATE decoy_publications SET discoverable=0,version=version+1,updated=? WHERE decoy_id=? AND discoverable=1", float64(time.Now().UnixNano())/1e9, id); err != nil {
				return err
			}
		}
		return value.Audit(ctx, tx, "decoy_"+action, map[string]any{"decoy_id": id, "version": version + 1})
	})
}
func (value *Store) RecordDecoyHitTx(ctx context.Context, tx *sql.Tx, id, event string, generation int) error {
	_, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO decoy_hits(event_id,decoy_id,generation,created) VALUES(?,?,?,?)", event, id, generation, float64(time.Now().UnixNano())/1e9)
	return err
}
func (value *Store) ClassifyHit(ctx context.Context, id, disposition string) error {
	if disposition != "benign" && disposition != "malicious" && disposition != "unknown" {
		return errors.New("invalid disposition")
	}
	return value.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "UPDATE decoy_hits SET disposition=? WHERE event_id=?", disposition, id)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrOperationMissing
		}
		return value.Audit(ctx, tx, "decoy_hit_classified", map[string]any{"event_id": id, "disposition": disposition})
	})
}
func (value *Store) DecoyHits(ctx context.Context, id string) ([]map[string]any, error) {
	rows, err := value.DB.QueryContext(ctx, `SELECT h.event_id,h.generation,h.disposition,h.created,COALESCE(o.outcome,'unknown'),COALESCE(o.method,'')
 FROM decoy_hits h LEFT JOIN decoy_hit_outcomes o ON o.event_id=h.event_id WHERE h.decoy_id=? ORDER BY h.created DESC,h.event_id LIMIT 200`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var event, state, outcome, method string
		var gen int
		var created float64
		if err := rows.Scan(&event, &gen, &state, &created, &outcome, &method); err != nil {
			return nil, err
		}
		items = append(items, map[string]any{"event_id": event, "generation": gen, "disposition": state, "created": created, "outcome": outcome, "method": method})
	}
	return items, rows.Err()
}

func (value *Store) ResolveLocatorTx(ctx context.Context, tx *sql.Tx, node, transport, locator string) (Decoy, int, error) {
	var item Decoy
	var generation int
	err := tx.QueryRowContext(ctx, `SELECT d.id,d.body,d.media_type,d.status,d.version,l.generation FROM decoys d JOIN decoy_locators l ON l.decoy_id=d.id WHERE l.locator=? AND d.node_id=? AND d.transport=?`, locator, node, transport).Scan(&item.ID, &item.Body, &item.MediaType, &item.Status, &item.Version, &generation)
	if errors.Is(err, sql.ErrNoRows) {
		return Decoy{}, 0, ErrOperationMissing
	}
	return item, generation, err
}
