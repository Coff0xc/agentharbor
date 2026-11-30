package store

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/model"

	"github.com/google/uuid"
)

func lifecycleObservation(node, connectionID, session, stage string) model.Observation {
	phase := &model.SSHLifecycle{ConnectionID: connectionID, Stage: stage}
	if stage == "authenticated" {
		phase.AuthAttempts, phase.DurationMS = 1, 10
		phase.HandshakeComplete, phase.Authenticated = true, true
	}
	if stage == "closed" {
		phase.Reason, phase.DurationMS = "handshake_failed", 20
	}
	return model.Observation{EventID: uuid.New(), SensorID: node + "-ssh", SessionKey: session,
		PeerRef: strings.Repeat("b", 24), Transport: "ssh", Target: "ssh_connection", Method: "SSH",
		Signals: []model.Signal{}, Evidence: "synthetic", Lifecycle: phase}
}

func TestSSHLifecycleIndependentIdempotentOwnershipCapacityAndReopen(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	source := strings.Repeat("a", 32)
	closed := lifecycleObservation("edge-01", uuid.NewString(), strings.Repeat("1", 64), "closed")
	if err := value.RecordSSHLifecycle(ctx, "edge-01", source, closed, 3, 2); err != nil {
		t.Fatal(err)
	}
	items, err := value.ListSSHConnections(ctx, "", 10, 0, "all")
	if err != nil || len(items) != 1 || !items[0].PhaseMissing || items[0].OpenedAt != nil || items[0].Stage != "closed" || items[0].SessionID != nil {
		t.Fatalf("out-of-order closed phase: %+v err=%v", items, err)
	}
	connected := lifecycleObservation("edge-01", closed.Lifecycle.ConnectionID, closed.SessionKey, "connected")
	if err := value.RecordSSHLifecycle(ctx, "edge-01", source, connected, 1, 2); err != nil {
		t.Fatal(err)
	}
	for _, observation := range []model.Observation{closed, connected} {
		if err := value.RecordSSHLifecycle(ctx, "edge-01", source, observation, 1, 2); err != nil {
			t.Fatalf("capacity broke an exact retry: %v", err)
		}
	}
	conflict := closed
	copy := *closed.Lifecycle
	conflict.Lifecycle = &copy
	conflict.Lifecycle.DurationMS++
	if err := value.RecordSSHLifecycle(ctx, "edge-01", source, conflict, 3, 3); !errors.Is(err, ErrSSHLifecycleConflict) {
		t.Fatalf("same event with changed content: %v", err)
	}
	conflict = closed
	conflict.EventID = uuid.New()
	if err := value.RecordSSHLifecycle(ctx, "edge-01", source, conflict, 3, 3); !errors.Is(err, ErrSSHLifecycleConflict) {
		t.Fatalf("same phase with another event: %v", err)
	}
	if err := value.RecordSSHLifecycle(ctx, "edge-02", source, closed, 3, 3); !errors.Is(err, ErrSSHLifecycleConflict) {
		t.Fatalf("foreign node exact retry: %v", err)
	}
	foreign := lifecycleObservation("edge-02", closed.Lifecycle.ConnectionID, strings.Repeat("2", 64), "connected")
	if err := value.RecordSSHLifecycle(ctx, "edge-02", source, foreign, 3, 3); !errors.Is(err, ErrSSHLifecycleConflict) {
		t.Fatalf("foreign node connection reuse: %v", err)
	}
	for _, changed := range []func(*model.Observation){
		func(o *model.Observation) { o.SessionKey = strings.Repeat("9", 64) },
		func(o *model.Observation) { o.PeerRef = strings.Repeat("9", 24) },
	} {
		conflict = closed
		conflict.EventID = uuid.New()
		changed(&conflict)
		if err := value.RecordSSHLifecycle(ctx, "edge-01", source, conflict, 3, 3); !errors.Is(err, ErrSSHLifecycleConflict) {
			t.Fatalf("connection identity mismatch: %v", err)
		}
	}
	newConnection := lifecycleObservation("edge-01", uuid.NewString(), strings.Repeat("2", 64), "connected")
	if err := value.RecordSSHLifecycle(ctx, "edge-01", source, newConnection, 4, 2); !errors.Is(err, ErrSSHLifecycleCapacity) {
		t.Fatalf("capacity ignored: %v", err)
	}
	for _, table := range []string{"sessions", "events", "event_evidence"} {
		var count int
		if err := value.DB.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil || count != 0 {
			t.Fatalf("lifecycle contaminated %s: count=%d err=%v", table, count, err)
		}
	}
	reopened, err := Open(ctx, value.Path, string(value.AuditKey))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	items, err = reopened.ListSSHConnections(ctx, "edge-01", 10, 0, "all")
	if err != nil || len(items) != 1 || items[0].PhaseMissing || items[0].OpenedAt == nil || *items[0].OpenedAt != 1 || items[0].ClosedAt == nil || *items[0].ClosedAt != 3 {
		t.Fatalf("reopen phase metadata: %+v err=%v", items, err)
	}
	var schema int
	if err := reopened.DB.QueryRow("PRAGMA user_version").Scan(&schema); err != nil || schema > SchemaVersion {
		t.Fatalf("schema version changed: %d %v", schema, err)
	}
	_, records, err := reopened.ReadSSHLifecycle(ctx, closed.Lifecycle.ConnectionID)
	if err != nil || len(records) != 2 || records[0].Lifecycle.Stage != "connected" || records[1].Lifecycle.Stage != "closed" {
		t.Fatalf("audited phase ordering: %+v %v", records, err)
	}
	if valid, err := reopened.VerifyAudit(ctx); err != nil || !valid {
		t.Fatalf("audit invalid: %v", err)
	}
}

func TestSSHLifecycleSourceFilteringPrecedesPaginationAndTracksRules(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	sources := []string{strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32)}
	ids := []string{}
	for index, source := range sources {
		observation := lifecycleObservation("edge-01", uuid.NewString(), strings.Repeat(string(rune('1'+index)), 64), "connected")
		if err := value.RecordSSHLifecycle(ctx, "edge-01", source, observation, float64(index+1), 10); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, observation.Lifecycle.ConnectionID)
		if _, err := value.DB.Exec("UPDATE ssh_lifecycle SET created=? WHERE connection_id=?", index+1, observation.Lifecycle.ConnectionID); err != nil {
			t.Fatal(err)
		}
		if index > 0 {
			session := sourceRuleSession(t, value, "edge-01", "http", "unknown", float64(index), source)
			if _, err := value.ChangeSourceRule(ctx, session, source, SourceRuleChange{Reason: "known scanner", TTLSeconds: 60}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := value.RevokeSourceRule(ctx, sources[2], 1); err != nil {
		t.Fatal(err)
	}
	if _, err := value.DB.Exec("UPDATE source_rules SET expires_at=1 WHERE source_ref=?", sources[3]); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		filter        string
		limit, offset int
		want          []string
	}{
		{"", 10, 0, []string{ids[3], ids[2], ids[0]}},
		{"all", 10, 0, []string{ids[3], ids[2], ids[1], ids[0]}},
		{"exclude", 1, 2, []string{ids[0]}},
		{"only", 10, 0, []string{ids[1]}},
	} {
		items, err := value.ListSSHConnections(ctx, "", test.limit, test.offset, test.filter)
		actual := []string{}
		for _, item := range items {
			actual = append(actual, item.ID)
			if item.SourceSuppressed != (item.SourceRef == sources[1]) {
				t.Fatalf("source suppression disagrees with active rules: %+v", item)
			}
		}
		if err != nil || !reflect.DeepEqual(actual, test.want) {
			t.Fatalf("filter=%s: got=%v want=%v err=%v", test.filter, actual, test.want, err)
		}
	}
	if items, err := value.ListSSHConnections(ctx, "edge-02", 10, 0, "all"); err != nil || len(items) != 0 {
		t.Fatalf("node filter: %+v %v", items, err)
	}
	if _, err := value.ListSSHConnections(ctx, "", 10, 0, "bad"); !errors.Is(err, ErrSourceRuleInvalid) {
		t.Fatalf("invalid filter accepted: %v", err)
	}
}

func TestSSHLifecycleRetentionRemovesOrphansAndAuditsIndependentCounts(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	old := lifecycleObservation("edge-01", uuid.NewString(), strings.Repeat("1", 64), "connected")
	current := lifecycleObservation("edge-01", uuid.NewString(), strings.Repeat("2", 64), "closed")
	for _, observation := range []model.Observation{old, current} {
		if err := value.RecordSSHLifecycle(ctx, "edge-01", strings.Repeat("a", 32), observation, 1, 2); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := value.DB.Exec("UPDATE ssh_lifecycle SET created=? WHERE id=?", model.Epoch(time.Now().Add(-8*24*time.Hour)), old.EventID.String()); err != nil {
		t.Fatal(err)
	}
	if removed, err := value.Prune(ctx, 7); err != nil || removed != 0 {
		t.Fatalf("lifecycle changed existing event prune counter: removed=%d err=%v", removed, err)
	}
	items, err := value.ListSSHConnections(ctx, "", 10, 0, "all")
	if err != nil || len(items) != 1 || items[0].ID != current.Lifecycle.ConnectionID {
		t.Fatalf("retention kept wrong connections: %+v %v", items, err)
	}
	var count int
	if err := value.DB.QueryRow("SELECT COUNT(*) FROM ssh_connections").Scan(&count); err != nil || count != 1 {
		t.Fatalf("orphan connection retained: count=%d err=%v", count, err)
	}
	entries, err := value.AuditEntries(ctx)
	if err != nil || len(entries) != 1 || entries[0]["action"] != "retention_pruned" || !strings.Contains(entries[0]["detail"].(string), `"ssh_lifecycle":1`) {
		t.Fatalf("independent retention audit absent: %+v %v", entries, err)
	}
	if err := value.RecordSSHLifecycle(ctx, "edge-01", strings.Repeat("a", 32), old, 1, 2); err != nil {
		t.Fatalf("capacity failed to recover: %v", err)
	}
	backup := filepath.Join(t.TempDir(), "backup.db")
	if err := value.Backup(ctx, backup); err != nil {
		t.Fatal(err)
	}
	restored, err := Open(ctx, backup, string(value.AuditKey))
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	items, err = restored.ListSSHConnections(ctx, "", 10, 0, "all")
	if err != nil || len(items) != 2 {
		t.Fatalf("backup lost lifecycle evidence: %+v %v", items, err)
	}
}

func TestReadSSHLifecycleSummaryMatchesListAcrossPhaseArrival(t *testing.T) {
	for _, test := range []struct {
		name               string
		arrival            []string
		authenticatedClose bool
		stage              string
		lastSeen           float64
		missing            bool
	}{
		{"connected only", []string{"connected"}, false, "connected", 30, false},
		{"authenticated without connected", []string{"authenticated"}, false, "authenticated", 20, true},
		{"authenticated then connected", []string{"authenticated", "connected"}, false, "authenticated", 20, false},
		{"closed before handshake", []string{"closed", "connected"}, false, "closed", 10, false},
		{"closed without earlier phases", []string{"closed"}, true, "closed", 10, true},
		{"closed missing authentication", []string{"closed", "connected"}, true, "closed", 10, true},
		{"closed missing connection", []string{"closed", "authenticated"}, true, "closed", 10, true},
		{"complete out of order", []string{"closed", "connected", "authenticated"}, true, "closed", 10, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			value := sourceRuleStore(t)
			source := strings.Repeat("a", 32)
			connectionID, sessionKey := uuid.NewString(), strings.Repeat("1", 64)
			observed := map[string]float64{"connected": 1, "authenticated": 2, "closed": 3}
			received := map[string]float64{"connected": 30, "authenticated": 20, "closed": 10}
			var actual SSHConnection
			for _, stage := range test.arrival {
				observation := lifecycleObservation("edge-01", connectionID, sessionKey, stage)
				if stage == "closed" && test.authenticatedClose {
					phase := observation.Lifecycle
					phase.Reason, phase.AuthAttempts, phase.Commands = "client_closed", 2, 7
					phase.HandshakeComplete, phase.Authenticated = true, true
				}
				if err := value.RecordSSHLifecycle(ctx, "edge-01", source, observation, observed[stage], 10); err != nil {
					t.Fatal(err)
				}
				if _, err := value.DB.Exec("UPDATE ssh_lifecycle SET created=? WHERE id=?", received[stage], observation.EventID.String()); err != nil {
					t.Fatal(err)
				}
				listed, err := value.ListSSHConnections(ctx, "edge-01", 10, 0, "all")
				if err != nil || len(listed) != 1 {
					t.Fatalf("list after %s: %+v %v", stage, listed, err)
				}
				actual, _, err = value.ReadSSHLifecycle(ctx, connectionID)
				if err != nil || !reflect.DeepEqual(actual, listed[0]) {
					t.Fatalf("evidence summary after %s: got=%+v list=%+v err=%v", stage, actual, listed[0], err)
				}
			}
			if actual.Stage != test.stage || actual.LastSeen != test.lastSeen || actual.PhaseMissing != test.missing {
				t.Fatalf("phase priority or missing phase changed: %+v", actual)
			}
			if actual.OpenedAt != nil && *actual.OpenedAt != 1 || actual.ClosedAt != nil && *actual.ClosedAt != 3 {
				t.Fatalf("observed timestamps replaced by arrival times: %+v", actual)
			}
			if test.authenticatedClose && (actual.Commands != 7 || actual.AuthAttempts != 2 || !actual.Authenticated || !actual.HandshakeComplete) {
				t.Fatalf("closed phase counters or authentication lost: %+v", actual)
			}
		})
	}
}

func TestReadSSHLifecycleSummaryJoinsExactSessionAndCurrentSourceRule(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	value := sourceRuleStore(t)
	value.DB.SetMaxOpenConns(1)
	source := strings.Repeat("a", 32)
	observation := lifecycleObservation("edge-01", uuid.NewString(), strings.Repeat("1", 64), "connected")
	if err := value.RecordSSHLifecycle(ctx, "edge-01", source, observation, 1, 10); err != nil {
		t.Fatal(err)
	}
	for _, foreign := range []struct{ node, transport string }{{"edge-01", "http"}, {"edge-02", "ssh"}} {
		session := sourceRuleSession(t, value, foreign.node, foreign.transport, "unknown", 1, source)
		if _, err := value.DB.ExecContext(ctx, "UPDATE sessions SET session_key=? WHERE id=?", observation.SessionKey, session); err != nil {
			t.Fatal(err)
		}
	}
	check := func(session *string, suppressed bool) {
		t.Helper()
		listed, err := value.ListSSHConnections(ctx, "edge-01", 10, 0, "all")
		if err != nil || len(listed) != 1 {
			t.Fatalf("list: %+v %v", listed, err)
		}
		connection, _, err := value.ReadSSHLifecycle(ctx, observation.Lifecycle.ConnectionID)
		if err != nil || !reflect.DeepEqual(connection, listed[0]) || !reflect.DeepEqual(connection.SessionID, session) || connection.SourceSuppressed != suppressed {
			t.Fatalf("session/rule snapshot: got=%+v list=%+v session=%v suppressed=%v err=%v", connection, listed[0], session, suppressed, err)
		}
	}
	check(nil, false)
	session := sourceRuleSession(t, value, "edge-01", "ssh", "unknown", 1, source)
	if _, err := value.DB.ExecContext(ctx, "UPDATE sessions SET session_key=? WHERE id=?", observation.SessionKey, session); err != nil {
		t.Fatal(err)
	}
	check(&session, false)
	if _, err := value.ChangeSourceRule(ctx, session, source, SourceRuleChange{Reason: "known test source", TTLSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	check(&session, true)
	if _, err := value.DB.ExecContext(ctx, "UPDATE source_rules SET expires_at=1 WHERE source_ref=?", source); err != nil {
		t.Fatal(err)
	}
	check(&session, false)
	if _, err := value.DB.ExecContext(ctx, "UPDATE source_rules SET expires_at=? WHERE source_ref=?", model.Epoch(time.Now().Add(time.Hour)), source); err != nil {
		t.Fatal(err)
	}
	check(&session, true)
	if _, err := value.RevokeSourceRule(ctx, source, 1); err != nil {
		t.Fatal(err)
	}
	check(&session, false)
	if valid, err := value.VerifyAudit(ctx); err != nil || !valid {
		t.Fatalf("summary reads invalidated audit: %v", err)
	}
}
