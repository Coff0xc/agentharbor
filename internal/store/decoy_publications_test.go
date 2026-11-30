package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func testDecoy(t *testing.T, value *Store, node, transport string, discoverable bool) Decoy {
	t.Helper()
	item, err := value.CreateDecoy(context.Background(), DecoyInput{
		NodeID: node, Transport: transport, Label: "Synthetic attachment", Body: "synthetic-only", MediaType: "text/plain", Discoverable: discoverable,
	})
	if err != nil {
		t.Fatal(err)
	}
	return item
}

func discoverableDecoys(t *testing.T, value *Store, node string) []DiscoverableDecoy {
	t.Helper()
	var items []DiscoverableDecoy
	err := value.Read(context.Background(), func(tx *sql.Tx) error {
		var err error
		items, err = value.DiscoverableDecoysTx(context.Background(), tx, node)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return items
}

func publicationEvent(t *testing.T, value *Store, sensor, node string) (string, string) {
	t.Helper()
	ctx := context.Background()
	id, sessionID := uuid.NewString(), uuid.NewString()
	err := value.Write(ctx, func(tx *sql.Tx) error {
		if err := value.SaveSession(ctx, tx, Session{ID: sessionID, SensorID: sensor, SessionKey: sessionID,
			PeerRef: strings.Repeat("a", 24), Transport: "http", FirstSeen: 1, LastSeen: 1, Steps: 1,
			State: "observed", Classification: "unknown", Signals: []string{}, Targets: []string{}}); err != nil {
			return err
		}
		envelope := ""
		if node != "" {
			envelope = "synthetic-test-envelope"
		}
		return value.InsertEvent(ctx, tx, Event{ID: id, SessionID: sessionID, Seq: 1, Created: 1,
			Target: "config", Method: "GET", State: "observed", Signals: []string{}, Response: []byte("{}")}, "fingerprint", node, envelope, "")
	})
	if err != nil {
		t.Fatal(err)
	}
	return id, sessionID
}

func TestDecoyPublicationHasIndependentCASAndLifecycle(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	item := testDecoy(t, value, "edge-01", "http", false)
	if item.Discoverable || item.PublicationVersion != 0 || len(discoverableDecoys(t, value, "edge-01")) != 0 {
		t.Fatalf("new decoy published by default: %+v", item)
	}
	published, err := value.ChangeDecoyPublication(ctx, item.ID, true, 0)
	if err != nil || !published.Discoverable || published.PublicationVersion != 1 {
		t.Fatalf("publish: %+v %v", published, err)
	}
	if _, err := value.ChangeDecoyPublication(ctx, item.ID, false, 0); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("stale publication CAS accepted: %v", err)
	}
	items, err := value.ListDecoys(ctx, "edge-01")
	if err != nil || len(items) != 1 || items[0].Version != 1 || items[0].Locator != item.Locator || !items[0].Discoverable {
		t.Fatalf("publication invalidated locator: %+v %v", items, err)
	}
	if err := value.ChangeDecoy(ctx, item.ID, "rotate", 1); err != nil {
		t.Fatal(err)
	}
	links := discoverableDecoys(t, value, "edge-01")
	if len(links) != 1 || links[0].ID != item.ID || links[0].Locator == item.Locator || links[0].Generation != 2 {
		t.Fatalf("rotation did not publish only current generation: %+v", links)
	}
	if _, err := value.ChangeDecoyPublication(ctx, item.ID, false, 1); err != nil {
		t.Fatal(err)
	}
	if len(discoverableDecoys(t, value, "edge-01")) != 0 {
		t.Fatal("disabled decoy remained discoverable")
	}
	if _, err := value.ChangeDecoyPublication(ctx, item.ID, true, 2); err != nil {
		t.Fatal(err)
	}
	if err := value.ChangeDecoy(ctx, item.ID, "revoke", 2); err != nil {
		t.Fatal(err)
	}
	items, err = value.ListDecoys(ctx, "edge-01")
	if err != nil || items[0].Discoverable || items[0].PublicationVersion != 4 || len(discoverableDecoys(t, value, "edge-01")) != 0 {
		t.Fatalf("revoke kept publication active: %+v %v", items, err)
	}
	if _, err := value.ChangeDecoyPublication(ctx, item.ID, true, 4); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("revoked decoy republished: %v", err)
	}
	if err := value.ChangeDecoy(ctx, item.ID, "rotate", 3); err != nil {
		t.Fatal(err)
	}
	if len(discoverableDecoys(t, value, "edge-01")) != 0 {
		t.Fatal("reactivation implicitly reenabled revoked publication")
	}
	if _, err := value.ChangeDecoyPublication(ctx, item.ID, true, 4); err != nil {
		t.Fatal(err)
	}
	if err := value.ChangeDecoy(ctx, item.ID, "delete", 4); err != nil {
		t.Fatal(err)
	}
	items, err = value.ListDecoys(ctx, "edge-01")
	if err != nil || items[0].Discoverable || items[0].Body != "" || items[0].PublicationVersion != 6 {
		t.Fatalf("delete retained published body: %+v %v", items, err)
	}
	if _, err := value.ChangeDecoyPublication(ctx, item.ID, true, 6); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("deleted decoy republished: %v", err)
	}
	if _, err := value.ChangeDecoyPublication(ctx, uuid.NewString(), true, 0); !errors.Is(err, ErrOperationMissing) {
		t.Fatalf("missing decoy: %v", err)
	}
	if valid, err := value.VerifyAudit(ctx); err != nil || !valid {
		t.Fatalf("publication audit invalid: %v", err)
	}
}

func TestDiscoverableDecoysAreBoundedAndScoped(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	agent := testDecoy(t, value, "edge-01", "agent", false)
	if _, err := value.ChangeDecoyPublication(ctx, agent.ID, true, 0); !errors.Is(err, ErrInvalidDecoyPublication) {
		t.Fatalf("agent decoy published: %v", err)
	}
	if _, err := value.CreateDecoy(ctx, DecoyInput{NodeID: "edge-01", Transport: "agent", Label: "not publishable", Body: "synthetic-only", MediaType: "text/plain", Discoverable: true}); !errors.Is(err, ErrInvalidDecoyPublication) {
		t.Fatalf("agent create accepted publication: %v", err)
	}
	testDecoy(t, value, "edge-01", "http", false)
	other := testDecoy(t, value, "edge-02", "http", true)
	for index := 0; index < DiscoverableDecoyLimit+3; index++ {
		item := testDecoy(t, value, "edge-01", "http", true)
		if !item.Discoverable || item.PublicationVersion != 1 {
			t.Fatalf("create publication missing: %+v", item)
		}
	}
	links := discoverableDecoys(t, value, "edge-01")
	if len(links) != DiscoverableDecoyLimit {
		t.Fatalf("publication limit: %d", len(links))
	}
	for _, link := range links {
		if link.ID == other.ID || link.Generation != 1 || !strings.HasPrefix(link.Locator, "/lures/") {
			t.Fatalf("cross-node or invalid publication: %+v", link)
		}
	}
	if links := discoverableDecoys(t, value, "edge-02"); len(links) != 1 || links[0].ID != other.ID {
		t.Fatalf("other node publication: %+v", links)
	}
	if len(discoverableDecoys(t, value, "")) != 0 || len(discoverableDecoys(t, value, "missing")) != 0 {
		t.Fatal("unspecified node exposed publications")
	}
	if err := value.Read(ctx, func(tx *sql.Tx) error {
		if _, _, err := value.ResolveLocatorTx(ctx, tx, "edge-01", "http", other.Locator); !errors.Is(err, ErrOperationMissing) {
			t.Fatalf("cross-node locator resolved: %v", err)
		}
		if _, _, err := value.ResolveLocatorTx(ctx, tx, "edge-02", "agent", other.Locator); !errors.Is(err, ErrOperationMissing) {
			t.Fatalf("cross-transport locator resolved: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDecoyPublicationCASRejectsConcurrentLostUpdates(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	item := testDecoy(t, value, "edge-01", "http", false)
	const writers = 12
	errorsCh := make(chan error, writers)
	for index := 0; index < writers; index++ {
		go func() {
			_, err := value.ChangeDecoyPublication(ctx, item.ID, true, 0)
			errorsCh <- err
		}()
	}
	accepted, conflicts := 0, 0
	for index := 0; index < writers; index++ {
		err := <-errorsCh
		if err == nil {
			accepted++
		} else if errors.Is(err, ErrStateConflict) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	items, err := value.ListDecoys(ctx, "edge-01")
	if err != nil || accepted != 1 || conflicts != writers-1 || items[0].PublicationVersion != 1 || items[0].Version != 1 {
		t.Fatalf("concurrent publication CAS: accepted=%d conflicts=%d items=%+v err=%v", accepted, conflicts, items, err)
	}
}

func TestDecoyOutcomesKeepAttemptsAndFirstResponse(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	item := testDecoy(t, value, "edge-01", "http", false)
	for _, outcome := range []string{"resolved", "unavailable", "suppressed", "unknown", "metadata", "legacy"} {
		err := value.Write(ctx, func(tx *sql.Tx) error {
			id := "attempt-" + outcome
			if err := value.RecordDecoyHitTx(ctx, tx, item.ID, id, 1); err != nil {
				return err
			}
			if outcome == "legacy" {
				return nil
			}
			method := "GET"
			if outcome == "metadata" {
				method = "HEAD"
			}
			if err := value.RecordDecoyOutcomeTx(ctx, tx, id, outcome, "generated", method); err != nil {
				return err
			}
			return value.RecordDecoyOutcomeTx(ctx, tx, id, "unavailable", "unknown", method)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := value.Write(ctx, func(tx *sql.Tx) error {
		return value.RecordDecoyOutcomeTx(ctx, tx, "unknown-locator-event", "unavailable", "unknown", "GET")
	}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ outcome, method string }{
		{"made_up", "GET"}, {"metadata", "GET"}, {"resolved", "HEAD"}, {"resolved", ""}, {"resolved", "get"}, {"resolved", "GET\n"},
	} {
		if err := value.Write(ctx, func(tx *sql.Tx) error {
			return value.RecordDecoyOutcomeTx(ctx, tx, "invalid", test.outcome, "generated", test.method)
		}); err == nil {
			t.Fatalf("invalid outcome/method accepted: %+v", test)
		}
	}
	if err := value.ClassifyHit(ctx, "attempt-resolved", "benign"); err != nil {
		t.Fatal(err)
	}
	items, err := value.ListDecoys(ctx, "edge-01")
	if err != nil || len(items) != 1 {
		t.Fatal(items, err)
	}
	stats := items[0]
	if stats.Hits != 6 || stats.ResolvedHits != 1 || stats.UnavailableHits != 1 || stats.SuppressedHits != 1 || stats.UnknownOutcomeHits != 2 || stats.MetadataHits != 1 || stats.BenignHits != 1 || stats.UnknownHits != 5 || stats.ClassifiedHits != 1 || stats.NormalTouchRatio == nil || *stats.NormalTouchRatio != 1 {
		t.Fatalf("outcome/classification counts mixed: %+v", stats)
	}
	hits, err := value.DecoyHits(ctx, item.ID)
	if err != nil || len(hits) != 6 {
		t.Fatal(hits, err)
	}
	for _, hit := range hits {
		expected := strings.TrimPrefix(hit["event_id"].(string), "attempt-")
		method := "GET"
		if expected == "legacy" {
			expected, method = "unknown", ""
		} else if expected == "metadata" {
			method = "HEAD"
		}
		if hit["outcome"] != expected || hit["method"] != method {
			t.Fatalf("retry replaced first outcome or legacy was inferred: %v", hit)
		}
	}
}

func TestDecoyPublicationEventsAreIdempotentAndNodeBound(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	item := testDecoy(t, value, "edge-01", "http", true)
	for _, test := range []struct {
		sensor, evidenceNode string
		allowed              bool
	}{
		{"edge-01-http", "edge-01", true}, {"edge-01-http", "edge-02", false},
		{"edge-01-http", "", true}, {"edge-01-ssh", "", true},
		{"edge-02-http", "", false}, {"edge-01-attacker", "", false}, {"edge-01-http-extra", "", false},
	} {
		event, session := publicationEvent(t, value, test.sensor, test.evidenceNode)
		for attempt := 0; attempt < 2; attempt++ {
			err := value.Write(ctx, func(tx *sql.Tx) error {
				return value.RecordDecoyPublicationTx(ctx, tx, event, item.ID, 1, session)
			})
			if test.allowed && err != nil {
				t.Fatalf("publication %+v: %v", test, err)
			}
			if !test.allowed && !errors.Is(err, ErrStateConflict) {
				t.Fatalf("cross-node publication accepted %+v: %v", test, err)
			}
		}
		if err := value.Write(ctx, func(tx *sql.Tx) error {
			return value.RecordDecoyPublicationTx(ctx, tx, event, item.ID, 1, uuid.NewString())
		}); !errors.Is(err, ErrStateConflict) {
			t.Fatalf("unrelated session accepted: %v", err)
		}
	}
	items, err := value.ListDecoys(ctx, "edge-01")
	if err != nil || items[0].DiscoveryLinks != 3 || items[0].Hits != 0 {
		t.Fatalf("publications inflated attempts: %+v %v", items, err)
	}
	event, session := publicationEvent(t, value, "edge-01-http", "")
	if err := value.ChangeDecoy(ctx, item.ID, "rotate", 1); err != nil {
		t.Fatal(err)
	}
	if err := value.Write(ctx, func(tx *sql.Tx) error {
		return value.RecordDecoyPublicationTx(ctx, tx, event, item.ID, 1, session)
	}); !errors.Is(err, ErrStateConflict) {
		t.Fatalf("retired generation published: %v", err)
	}
	if err := value.Write(ctx, func(tx *sql.Tx) error {
		return value.RecordDecoyPublicationTx(ctx, tx, event, item.ID, 2, session)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := value.DB.ExecContext(ctx, "DELETE FROM events WHERE id=?", event); err != nil {
		t.Fatalf("publication prevented event retention: %v", err)
	}
	items, err = value.ListDecoys(ctx, "edge-01")
	if err != nil || items[0].DiscoveryLinks != 3 {
		t.Fatalf("publication retention cascade: %+v %v", items, err)
	}
}

func TestLegacyDecoysRemainUnpublishedWithUnknownOutcomes(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	item := testDecoy(t, value, "edge-01", "http", false)
	if err := value.Write(ctx, func(tx *sql.Tx) error { return value.RecordDecoyHitTx(ctx, tx, item.ID, "legacy-attempt", 1) }); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"decoy_publication_events", "decoy_hit_outcomes", "decoy_publications"} {
		if _, err := value.DB.ExecContext(ctx, "DROP TABLE "+table); err != nil {
			t.Fatal(err)
		}
	}
	upgraded, err := Open(ctx, value.Path, string(value.AuditKey))
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	items, err := upgraded.ListDecoys(ctx, "edge-01")
	if err != nil || len(items) != 1 || items[0].Discoverable || items[0].PublicationVersion != 0 || items[0].UnknownOutcomeHits != 1 || items[0].ResolvedHits != 0 {
		t.Fatalf("legacy data was inferred or published: %+v %v", items, err)
	}
	var version, legacyCount int
	if err := upgraded.DB.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != SchemaVersion {
		t.Fatalf("schema rollback compatibility changed: version=%d err=%v", version, err)
	}
	if err := upgraded.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM decoy_hits WHERE decoy_id=?", item.ID).Scan(&legacyCount); err != nil || legacyCount != 1 {
		t.Fatalf("legacy query contract changed: count=%d err=%v", legacyCount, err)
	}
	if len(discoverableDecoys(t, upgraded, "edge-01")) != 0 {
		t.Fatal("upgrade made an existing locator discoverable")
	}
}
