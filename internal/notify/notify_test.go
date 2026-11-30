package notify

import (
	"github.com/Coff0xc/agentharbor/internal/store"
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fixture(t *testing.T) (*Manager, *store.Store) {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "control.db"), strings.Repeat("a", 48))
	if err != nil {
		t.Fatal(err)
	}
	manager, err := New(db, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { manager.Close(); db.Close() })
	return manager, db
}
func approved(t *testing.T, m *Manager, url string) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := m.Save(context.Background(), id, Input{Label: "SIEM", URL: url, Secret: strings.Repeat("s", 48)}); err != nil {
		t.Fatal(err)
	}
	if err := m.Transition(context.Background(), id, "approve", 1); err != nil {
		t.Fatal(err)
	}
	return id
}
func TestSignedPersistentRetryIdempotencyAndRetraction(t *testing.T) {
	ctx := context.Background()
	m, db := fixture(t)
	calls := 0
	identities := []string{}
	bodies := []string{}
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		id := r.Header.Get("Idempotency-Key")
		identities = append(identities, id)
		bodies = append(bodies, string(raw))
		expected := "sha256=" + Signature([]byte(strings.Repeat("s", 48)), r.Header.Get("X-AgentHarbor-Timestamp"), id, raw)
		if !hmac.Equal([]byte(expected), []byte(r.Header.Get("X-AgentHarbor-Signature"))) {
			t.Error("invalid HMAC")
		}
		if calls == 1 {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	}))
	defer receiver.Close()
	m.Client = receiver.Client()
	id := approved(t, m, receiver.URL)
	if err := db.EnqueueNotification(ctx, "event-1", "agent.assessment", map[string]any{"risk": 100}); err != nil {
		t.Fatal(err)
	}
	if err := db.EnqueueNotification(ctx, "event-1", "agent.assessment", map[string]any{"risk": 0}); err != nil {
		t.Fatal(err)
	}
	if err := m.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	jobs, err := m.Deliveries(ctx)
	if err != nil || len(jobs) != 1 || jobs[0].Status != "pending" || jobs[0].Attempts != 1 {
		t.Fatalf("retry state: %+v %v", jobs, err)
	}
	if err := m.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatal("ignored retry delay")
	}
	restart, err := New(db, "")
	if err != nil {
		t.Fatal(err)
	}
	defer restart.Close()
	restart.Client = receiver.Client()
	restart.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if err := restart.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || identities[0] != identities[1] || bodies[0] != bodies[1] {
		t.Fatal("retry changed immutable id or payload")
	}
	jobs, err = restart.Deliveries(ctx)
	if err != nil || jobs[0].Status != "delivered" {
		t.Fatalf("not delivered: %+v %v", jobs, err)
	}
	if err := restart.ChangeDelivery(ctx, id+":event-1", "cancel", false); err != nil {
		t.Fatal(err)
	}
	if err := restart.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 3 || !strings.Contains(bodies[2], "event.retracted") || !strings.Contains(bodies[2], "original_event_id") {
		t.Fatalf("retraction not sent: %v", bodies)
	}
	valid, err := db.VerifyAudit(ctx)
	if err != nil || !valid {
		t.Fatalf("audit invalid: %v %v", valid, err)
	}
}
func TestApprovalDeadLetterReplayRevokeAndNoRedirect(t *testing.T) {
	ctx := context.Background()
	m, db := fixture(t)
	calls := 0
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Location", "https://example.invalid/never")
		w.WriteHeader(302)
	}))
	defer receiver.Close()
	m.Client = receiver.Client()
	m.Client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	id := uuid.NewString()
	if _, err := m.Save(ctx, id, Input{Label: "SIEM", URL: receiver.URL, Secret: strings.Repeat("s", 48)}); err != nil {
		t.Fatal(err)
	}
	if err := db.EnqueueNotification(ctx, "before-approval", "alert.raised", nil); err != nil {
		t.Fatal(err)
	}
	jobs, err := m.Deliveries(ctx)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("unapproved delivery: %+v %v", jobs, err)
	}
	if err := m.Transition(ctx, id, "approve", 1); err != nil {
		t.Fatal(err)
	}
	if err := db.EnqueueNotification(ctx, "redirect", "alert.raised", nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	jobs, err = m.Deliveries(ctx)
	if err != nil || len(jobs) != 1 || jobs[0].Status != "dead_letter" || calls != 1 {
		t.Fatalf("redirect/deadletter: %+v calls=%d err=%v", jobs, calls, err)
	}
	if err := m.ChangeDelivery(ctx, jobs[0].ID, "replay", true); err != store.ErrStateConflict {
		t.Fatalf("replayed without request: %v", err)
	}
	if err := m.ChangeDelivery(ctx, jobs[0].ID, "replay", false); err != nil {
		t.Fatal(err)
	}
	if err := m.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatal("replayed without approval")
	}
	if err := m.ChangeDelivery(ctx, jobs[0].ID, "replay", true); err != nil {
		t.Fatal(err)
	}
	if err := m.Transition(ctx, id, "revoke", 2); err != nil {
		t.Fatal(err)
	}
	if err := m.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatal("revoked connector sent request")
	}
	var sealed string
	if err := db.DB.QueryRowContext(ctx, "SELECT secret FROM connectors WHERE id=?", id).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, strings.Repeat("s", 32)) {
		t.Fatal("secret stored as plaintext")
	}
}
func TestAddressPolicyAndURLValidation(t *testing.T) {
	for _, raw := range []string{"127.0.0.1", "::1", "169.254.169.254", "100.100.100.200", "10.0.0.1", "::ffff:127.0.0.1", "100.64.0.1", "192.0.2.1", "2001:db8::1"} {
		if AllowedAddress(netip.MustParseAddr(raw), nil) {
			t.Errorf("unsafe address accepted: %s", raw)
		}
	}
	if !AllowedAddress(netip.MustParseAddr("10.20.0.4"), []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}) {
		t.Fatal("explicit private network denied")
	}
	if AllowedAddress(netip.MustParseAddr("127.0.0.1"), []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}) {
		t.Fatal("loopback allowlist bypass")
	}
	for _, endpoint := range []string{"http://example.com", "https://u:p@example.com", "https://example.com/?token=x", "https://example.com/#x"} {
		if Validate(Input{Label: "SIEM", URL: endpoint, Secret: strings.Repeat("s", 48)}) == nil {
			t.Errorf("unsafe URL: %s", endpoint)
		}
	}
}
func TestExpiredLeaseRetriesAndAttemptLimit(t *testing.T) {
	ctx := context.Background()
	m, db := fixture(t)
	calls := 0
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(503) }))
	defer receiver.Close()
	m.Client = receiver.Client()
	id := approved(t, m, receiver.URL)
	if err := db.EnqueueNotification(ctx, "lease", "alert.raised", nil); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE notification_deliveries SET status='sending',lease_until=0,attempts=7 WHERE id=?", id+":lease")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	jobs, err := m.Deliveries(ctx)
	if err != nil || jobs[0].Status != "dead_letter" || jobs[0].Attempts != 8 || calls != 1 {
		t.Fatalf("attempt limit failed: %+v %v", jobs, err)
	}
	if err := m.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatal("dead letter sent automatically")
	}
	raw, _ := json.Marshal(jobs)
	if strings.Contains(string(raw), "secret") {
		t.Fatal("delivery metadata leaks secret")
	}
}

func TestEventReplayDoesNotFanOutToLaterApprovedConnectors(t *testing.T) {
	ctx := context.Background()
	m, db := fixture(t)
	if err := db.EnqueueNotification(ctx, "old", "alert.raised", nil); err != nil {
		t.Fatal(err)
	}
	approved(t, m, "https://siem.example/events")
	if err := db.EnqueueNotification(ctx, "old", "alert.raised", nil); err != nil {
		t.Fatal(err)
	}
	if err := db.EnqueueNotification(ctx, "new", "alert.raised", nil); err != nil {
		t.Fatal(err)
	}
	approved(t, m, "https://second.example/events")
	if err := db.EnqueueNotification(ctx, "new", "alert.raised", nil); err != nil {
		t.Fatal(err)
	}
	jobs, err := m.Deliveries(ctx)
	if err != nil || len(jobs) != 1 || jobs[0].EventID != "new" {
		t.Fatalf("retroactive fan-out: %+v %v", jobs, err)
	}
}

func TestRetractionTracksFailureApprovalAndSuccess(t *testing.T) {
	ctx := context.Background()
	m, db := fixture(t)
	failRetraction := true
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Header.Get("X-AgentHarbor-Event-ID"), "retract:") && failRetraction {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(204)
	}))
	defer receiver.Close()
	m.Client = receiver.Client()
	connector := approved(t, m, receiver.URL)
	id := connector + ":original"
	if err := db.EnqueueNotification(ctx, "original", "alert.raised", nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := m.ChangeDelivery(ctx, id, "cancel", false); err != nil {
			t.Fatal(err)
		}
	}
	assertState := func(expected string) {
		t.Helper()
		var status string
		if err := db.DB.QueryRowContext(ctx, "SELECT status FROM notification_deliveries WHERE id=?", id).Scan(&status); err != nil || status != expected {
			t.Fatalf("original state=%s want=%s err=%v", status, expected, err)
		}
	}
	assertState("retraction_pending")
	if err := m.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	assertState("retraction_failed")
	child := connector + ":retract:" + id
	if err := m.ChangeDelivery(ctx, child, "cancel", false); !errors.Is(err, store.ErrStateConflict) {
		t.Fatal("retraction was silently canceled", err)
	}
	if err := m.ChangeDelivery(ctx, child, "replay", false); err != nil {
		t.Fatal(err)
	}
	if err := m.ChangeDelivery(ctx, child, "reject", true); err != nil {
		t.Fatal(err)
	}
	if err := m.ChangeDelivery(ctx, child, "replay", false); err != nil {
		t.Fatal(err)
	}
	if err := m.ChangeDelivery(ctx, child, "replay", true); err != nil {
		t.Fatal(err)
	}
	assertState("retraction_pending")
	failRetraction = false
	if err := m.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	assertState("retracted")
	if err := m.Transition(ctx, connector, "revoke", 2); err != nil {
		t.Fatal(err)
	}
	assertState("retracted")
}

func TestEditedConnectorCannotReceiveOldDeliveryOrRetraction(t *testing.T) {
	ctx := context.Background()
	m, db := fixture(t)
	calls := 0
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(204) }))
	defer receiver.Close()
	m.Client = receiver.Client()
	connector := approved(t, m, receiver.URL)
	if err := db.EnqueueNotification(ctx, "sent", "alert.raised", nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.EnqueueNotification(ctx, "unsent", "alert.raised", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Save(ctx, connector, Input{Label: "Edited", URL: receiver.URL + "/new", Secret: strings.Repeat("z", 48), ExpectedVersion: 2}); err != nil {
		t.Fatal(err)
	}
	if err := m.Transition(ctx, connector, "approve", 3); err != nil {
		t.Fatal(err)
	}
	if err := m.ChangeDelivery(ctx, connector+":sent", "cancel", false); !errors.Is(err, store.ErrStateConflict) {
		t.Fatalf("retraction moved to new destination: %v", err)
	}
	if err := m.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatal("old delivery sent to edited connector")
	}
}

func TestInflightCancellationCannotBeOverwrittenByLateWorker(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	m, db := fixture(t)
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		w.WriteHeader(204)
	}))
	defer receiver.Close()
	m.Client = receiver.Client()
	connector := approved(t, m, receiver.URL)
	id := connector + ":inflight"
	if err := db.EnqueueNotification(ctx, "inflight", "alert.raised", nil); err != nil {
		t.Fatal(err)
	}
	other, err := New(db, "")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.Client = receiver.Client()
	done := make(chan error, 1)
	go func() { done <- m.Dispatch(ctx) }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := other.ChangeDelivery(ctx, id, "cancel", false); err != nil {
		close(release)
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var status string
	if err := db.DB.QueryRowContext(ctx, "SELECT status FROM notification_deliveries WHERE id=?", id).Scan(&status); err != nil || status != "retraction_pending" {
		t.Fatal("late worker overwrote cancellation", status, err)
	}
	if err := other.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.DB.QueryRowContext(ctx, "SELECT status FROM notification_deliveries WHERE id=?", id).Scan(&status); err != nil || status != "retracted" {
		t.Fatal(status, err)
	}
}

func TestDatabaseReopenPreservesApprovedDestinationAndPendingDelivery(t *testing.T) {
	ctx := context.Background()
	m, db := fixture(t)
	calls := 0
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(204) }))
	defer receiver.Close()
	id := approved(t, m, receiver.URL)
	if err := db.EnqueueNotification(ctx, "restart", "alert.raised", nil); err != nil {
		t.Fatal(err)
	}
	path := db.Path
	m.Close()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(ctx, path, strings.Repeat("a", 48))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	manager, err := New(reopened, "")
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	manager.Client = receiver.Client()
	if err := manager.Dispatch(ctx); err != nil {
		t.Fatal(err)
	}
	jobs, err := manager.Deliveries(ctx)
	if err != nil || len(jobs) != 1 || jobs[0].ID != id+":restart" || jobs[0].Status != "delivered" || jobs[0].ConnectorVersion != 2 || calls != 1 {
		t.Fatalf("restart lost state: %+v %v", jobs, err)
	}
}

func TestRetryAfterDateAndBounds(t *testing.T) {
	now := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	for raw, want := range map[string]int{"bad": 0, "-1": 0, "999999": 3600, "60": 60, now.Add(90 * time.Second).Format(http.TimeFormat): 90} {
		if got := retryDelay(raw, now); got != want {
			t.Fatalf("%q got %d want %d", raw, got, want)
		}
	}
}

func TestMigrationPinsLegacyPendingButNeverGuessesDeliveredDestination(t *testing.T) {
	ctx := context.Background()
	m, db := fixture(t)
	id := approved(t, m, "https://siem.example/events")
	for _, event := range []string{"old-pending", "old-delivered"} {
		if err := db.EnqueueNotification(ctx, event, "alert.raised", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.DB.ExecContext(ctx, "UPDATE notification_deliveries SET status='delivered',attempts=1 WHERE event_id='old-delivered'"); err != nil {
		t.Fatal(err)
	}
	for _, column := range []string{"connector_version", "lease_token", "retraction_of"} {
		if _, err := db.DB.ExecContext(ctx, "ALTER TABLE notification_deliveries DROP COLUMN "+column); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.DB.ExecContext(ctx, "PRAGMA user_version=6"); err != nil {
		t.Fatal(err)
	}
	path := db.Path
	m.Close()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(ctx, path, strings.Repeat("a", 48))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	manager, err := New(reopened, "")
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	jobs, err := manager.Deliveries(ctx)
	if err != nil || len(jobs) != 2 {
		t.Fatal(jobs, err)
	}
	for _, job := range jobs {
		want := 2
		if job.EventID == "old-delivered" {
			want = 0
		}
		if job.ConnectorVersion != want {
			t.Fatalf("migration changed destination binding: %+v", job)
		}
	}
	if err := manager.ChangeDelivery(ctx, id+":old-delivered", "cancel", false); !errors.Is(err, store.ErrStateConflict) {
		t.Fatal("guessed historic destination", err)
	}
}
