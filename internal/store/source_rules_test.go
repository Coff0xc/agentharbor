package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func sourceRuleStore(t *testing.T) *Store {
	t.Helper()
	value, err := Open(context.Background(), filepath.Join(t.TempDir(), "control.db"), strings.Repeat("u", 48))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = value.Close() })
	for _, node := range []string{"edge-01", "edge-02"} {
		if _, err := value.DB.Exec(`INSERT INTO nodes(id,label,token_hash,persona_seed,version,created) VALUES(?,?,?,'seed',1,1)`, node, node, node); err != nil {
			t.Fatal(err)
		}
	}
	return value
}

func sourceRuleSession(t *testing.T, value *Store, node, transport, class string, last float64, sources ...string) string {
	t.Helper()
	id := uuid.NewString()
	err := value.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO sessions(id,sensor_id,session_key,peer_ref,transport,first_seen,last_seen,steps,state,score,classification,signals,cwd,canary,targets)
 VALUES(?,?,?,?,?,1,?,1,'discovery',80,?,'[]','/','canary','[]')`, id, node+"-"+transport, id, strings.Repeat("a", 24), transport, last, class); err != nil {
			return err
		}
		for index, source := range sources {
			eventID := uuid.NewString()
			if _, err := tx.Exec(`INSERT INTO events(id,session_id,seq,created,target,method,signals,state,score,response)
 VALUES(?,?,?,?,'root','GET','[]','discovery',80,'{}')`, eventID, id, index+1, last); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO event_evidence(event_id,node_id,sealed,source_ref) VALUES(?,?,'synthetic-test-envelope',?)`, eventID, node, source); err != nil {
				return err
			}
		}
		_, err := tx.Exec(`INSERT INTO alerts(id,session_id,severity,status,created,updated,version) VALUES(?,?,'high','open',1,?,1)`, uuid.NewString(), id, last)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSourceRuleLifecycleAndAudit(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	source := strings.Repeat("a", 32)
	session := sourceRuleSession(t, value, "edge-01", "http", "automation", 1, source)
	items, err := value.SessionSourceRules(ctx, session)
	if err != nil || len(items) != 1 || items[0].Status != "none" || items[0].Version != 0 {
		t.Fatalf("unruled source: %+v %v", items, err)
	}
	change := SourceRuleChange{Reason: "  经核实的自有扫描器  ", TTLSeconds: 86400}
	created, err := value.ChangeSourceRule(ctx, session, source, change)
	if err != nil || created.Status != "active" || created.Version != 1 || created.Reason != strings.TrimSpace(change.Reason) || created.ExpiresAt-created.Updated != 86400 {
		t.Fatalf("create: %+v %v", created, err)
	}
	if _, err := value.ChangeSourceRule(ctx, session, source, change); !errors.Is(err, ErrSourceRuleConflict) {
		t.Fatalf("stale creation: %v", err)
	}
	change.ExpectedVersion, change.TTLSeconds = 1, 7*86400
	updated, err := value.ChangeSourceRule(ctx, session, source, change)
	if err != nil || updated.Version != 2 || updated.Created != created.Created || updated.ExpiresAt-updated.Updated != 7*86400 {
		t.Fatalf("update: %+v %v", updated, err)
	}
	if _, err := value.RevokeSourceRule(ctx, source, 1); !errors.Is(err, ErrSourceRuleConflict) {
		t.Fatalf("stale revoke: %v", err)
	}
	revoked, err := value.RevokeSourceRule(ctx, source, 2)
	if err != nil || revoked.Status != "revoked" || revoked.Version != 3 {
		t.Fatalf("revoke: %+v %v", revoked, err)
	}
	repeated, err := value.RevokeSourceRule(ctx, source, 3)
	if err != nil || repeated != revoked {
		t.Fatalf("idempotent revoke: %+v %v", repeated, err)
	}
	change.ExpectedVersion = 3
	reactivated, err := value.ChangeSourceRule(ctx, session, source, change)
	if err != nil || reactivated.Status != "active" || reactivated.Version != 4 || reactivated.Created != created.Created {
		t.Fatalf("reactivate: %+v %v", reactivated, err)
	}
	entries, err := value.AuditEntries(ctx)
	if err != nil || len(entries) != 4 {
		t.Fatalf("audit count: %d %v", len(entries), err)
	}
	for _, entry := range entries {
		var detail map[string]any
		if err := json.Unmarshal([]byte(entry["detail"].(string)), &detail); err != nil {
			t.Fatal(err)
		}
		if detail["source_ref"] != source || detail["version"] == nil || detail["reason"] != nil || strings.Contains(entry["detail"].(string), "扫描器") {
			t.Fatalf("audit contains unexpected detail: %v", detail)
		}
	}
	if valid, err := value.VerifyAudit(ctx); err != nil || !valid {
		t.Fatalf("audit integrity: %v %v", valid, err)
	}
}

func TestSourceRuleValidationAndEvidenceBinding(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	source := strings.Repeat("b", 32)
	session := sourceRuleSession(t, value, "edge-01", "ssh", "automation", 1, source)
	valid := SourceRuleChange{Reason: "已确认自有扫描来源", TTLSeconds: 60}
	for _, change := range []SourceRuleChange{
		{Reason: " ", TTLSeconds: 60}, {Reason: "x", TTLSeconds: 59}, {Reason: "x", TTLSeconds: 30*86400 + 1},
		{Reason: "x", TTLSeconds: 60, ExpectedVersion: -1}, {Reason: strings.Repeat("字", 241), TTLSeconds: 60},
		{Reason: "a\nb", TTLSeconds: 60}, {Reason: string([]byte{0xff}), TTLSeconds: 60},
	} {
		if _, err := value.ChangeSourceRule(ctx, session, source, change); !errors.Is(err, ErrSourceRuleInvalid) {
			t.Fatalf("invalid change accepted: %+v %v", change, err)
		}
	}
	for _, source := range []string{"", strings.Repeat("a", 24), strings.Repeat("A", 32), strings.Repeat("g", 32), "';DROP TABLE sessions;--"} {
		if _, err := value.ChangeSourceRule(ctx, session, source, valid); !errors.Is(err, ErrSourceRuleInvalid) {
			t.Fatalf("invalid reference accepted: %q %v", source, err)
		}
	}
	if _, err := value.ChangeSourceRule(ctx, uuid.NewString(), source, valid); !errors.Is(err, ErrSourceRuleMissing) {
		t.Fatalf("missing session: %v", err)
	}
	other := sourceRuleSession(t, value, "edge-02", "http", "automation", 2, strings.Repeat("c", 32))
	if _, err := value.ChangeSourceRule(ctx, other, source, valid); !errors.Is(err, ErrSourceUnobserved) {
		t.Fatalf("unrelated evidence accepted: %v", err)
	}
	if _, err := value.RevokeSourceRule(ctx, source, 0); !errors.Is(err, ErrSourceRuleInvalid) {
		t.Fatalf("zero revoke version: %v", err)
	}
	if _, err := value.RevokeSourceRule(ctx, source, 1); !errors.Is(err, ErrSourceRuleMissing) {
		t.Fatalf("missing rule: %v", err)
	}
	if _, err := value.ChangeSourceRule(ctx, session, source, SourceRuleChange{Reason: strings.Repeat("字", 240), TTLSeconds: 30 * 86400}); err != nil {
		t.Fatalf("valid inclusive limits rejected: %v", err)
	}
}

func TestSourceRuleFilteringBeforePagination(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	sourceA, sourceB := strings.Repeat("a", 32), strings.Repeat("b", 32)
	http := sourceRuleSession(t, value, "edge-01", "http", "automation", 60, sourceA)
	ssh := sourceRuleSession(t, value, "edge-02", "ssh", "automation", 50, sourceA)
	mixed := sourceRuleSession(t, value, "edge-01", "http", "suspected_agent", 40, sourceA, sourceB)
	other := sourceRuleSession(t, value, "edge-01", "ssh", "automation", 30, sourceB)
	legacy := sourceRuleSession(t, value, "edge-01", "http", "unknown", 20)
	if _, err := value.ChangeSourceRule(ctx, http, sourceA, SourceRuleChange{Reason: "known scanner", TTLSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	check := func(filter, class, node string, limit, offset int, ids ...string) {
		t.Helper()
		items, err := value.SessionsWithSourceFilter(ctx, class, limit, offset, node, filter)
		if err != nil {
			t.Fatal(err)
		}
		actual := make([]string, 0, len(items))
		for _, item := range items {
			id := item["id"].(string)
			actual = append(actual, id)
			if item["source_suppressed"] != (id == http || id == ssh) {
				t.Fatalf("incorrect suppression for %s: %v", id, item["source_suppressed"])
			}
		}
		if !reflect.DeepEqual(actual, ids) {
			t.Fatalf("%s/%s/%s limit=%d offset=%d: got %v want %v", filter, class, node, limit, offset, actual, ids)
		}
	}
	check("all", "", "", 10, 0, http, ssh, mixed, other, legacy)
	check("exclude", "", "", 1, 1, other)
	check("only", "", "", 1, 1, ssh)
	check("exclude", "automation", "edge-01", 10, 0, other)
	check("only", "automation", "edge-02", 10, 0, ssh)
	check("exclude", "unknown", "", 10, 0, legacy)
	for _, filter := range []string{"all", "exclude", "only"} {
		items, err := value.AlertsWithSourceFilter(ctx, "open", 1, 1, filter)
		want := map[string]string{"all": ssh, "exclude": other, "only": ssh}[filter]
		if err != nil || len(items) != 1 || items[0]["session_id"] != want {
			t.Fatalf("alert filter %s: %v %v", filter, items, err)
		}
	}
	if _, err := value.DB.Exec("UPDATE alerts SET status='closed' WHERE session_id=?", ssh); err != nil {
		t.Fatal(err)
	}
	items, err := value.AlertsWithSourceFilter(ctx, "open", 10, 0, "only")
	if err != nil || len(items) != 1 || items[0]["session_id"] != http {
		t.Fatalf("alert status filter: %v %v", items, err)
	}
	if _, err := value.ChangeSourceRule(ctx, mixed, sourceB, SourceRuleChange{Reason: "second known source", TTLSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	items, err = value.SessionsWithSourceFilter(ctx, "", 10, 0, "", "exclude")
	if err != nil || len(items) != 1 || items[0]["id"] != legacy {
		t.Fatalf("all known mixed sources suppressed: %v %v", items, err)
	}
}

func TestSourceRuleExpiryRevokeAndRetention(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	sources := []string{strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)}
	var sessions []string
	for index, source := range sources {
		session := sourceRuleSession(t, value, "edge-01", "http", "automation", float64(index+1), source)
		sessions = append(sessions, session)
		if _, err := value.ChangeSourceRule(ctx, session, source, SourceRuleChange{Reason: "known scanner", TTLSeconds: 60}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := value.DB.Exec("UPDATE source_rules SET expires_at=? WHERE source_ref=?", float64(time.Now().Unix()-1), sources[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := value.RevokeSourceRule(ctx, sources[2], 1); err != nil {
		t.Fatal(err)
	}
	active, err := value.ListSourceRules(ctx, "active", 10, 0)
	if err != nil || len(active) != 1 || active[0].SourceRef != sources[0] {
		t.Fatalf("active rules: %v %v", active, err)
	}
	all, err := value.ListSourceRules(ctx, "all", 10, 0)
	if err != nil || len(all) != 3 {
		t.Fatalf("all rules: %v %v", all, err)
	}
	for index, want := range []string{"active", "expired", "revoked"} {
		items, err := value.SessionSourceRules(ctx, sessions[index])
		if err != nil || len(items) != 1 || items[0].Status != want {
			t.Fatalf("session status %s: %v %v", want, items, err)
		}
	}
	items, err := value.SessionsWithSourceFilter(ctx, "", 10, 0, "", "exclude")
	if err != nil || len(items) != 2 || items[0]["id"] != sessions[2] || items[1]["id"] != sessions[1] {
		t.Fatalf("revoked/expired visibility: %v %v", items, err)
	}
	for _, table := range []string{"sessions", "events", "event_evidence", "alerts"} {
		var count int
		if err := value.DB.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil || count != 3 {
			t.Fatalf("%s data changed: %d %v", table, count, err)
		}
	}
	if _, err := value.ListSourceRules(ctx, "expired", 10, 0); !errors.Is(err, ErrSourceRuleInvalid) {
		t.Fatalf("invalid status accepted: %v", err)
	}
	if _, err := value.SessionsWithSourceFilter(ctx, "", 10, 0, "", "invalid"); !errors.Is(err, ErrSourceRuleInvalid) {
		t.Fatalf("invalid session filter accepted: %v", err)
	}
	if _, err := value.AlertsWithSourceFilter(ctx, "", 10, 0, "invalid"); !errors.Is(err, ErrSourceRuleInvalid) {
		t.Fatalf("invalid alert filter accepted: %v", err)
	}
}

func TestSourceRuleUnboundEventsKeepSessionsAndAlertsVisible(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	source := strings.Repeat("a", 32)
	bound := sourceRuleSession(t, value, "edge-01", "http", "automation", 3, source)
	missing := sourceRuleSession(t, value, "edge-01", "http", "automation", 2, source)
	empty := sourceRuleSession(t, value, "edge-01", "ssh", "automation", 1, source, "")
	if _, err := value.DB.Exec(`INSERT INTO events(id,session_id,seq,created,target,method,signals,state,score,response)
 VALUES(?,?,2,2,'root','GET','[]','discovery',80,'{}')`, uuid.NewString(), missing); err != nil {
		t.Fatal(err)
	}
	if _, err := value.ChangeSourceRule(ctx, bound, source, SourceRuleChange{Reason: "known scanner", TTLSeconds: 3600}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		session    string
		suppressed bool
		unknown    int
	}{{bound, true, 0}, {missing, false, 1}, {empty, false, 1}} {
		state, err := value.SourceRuleState(ctx, test.session)
		if err != nil || state.SourceSuppressed != test.suppressed || state.UnknownSourceEvents != test.unknown || len(state.Items) != 1 || state.Items[0].Status != "active" {
			t.Fatalf("source rule state: %+v %v want suppressed=%v unknown=%d", state, err, test.suppressed, test.unknown)
		}
	}
	sessions, err := value.SessionsWithSourceFilter(ctx, "", 10, 0, "", "exclude")
	if err != nil || len(sessions) != 2 || sessions[0]["id"] != missing || sessions[1]["id"] != empty {
		t.Fatalf("partly unbound sessions hidden: %v %v", sessions, err)
	}
	alerts, err := value.AlertsWithSourceFilter(ctx, "", 10, 0, "exclude")
	if err != nil || len(alerts) != 2 || alerts[0]["session_id"] != missing || alerts[1]["session_id"] != empty {
		t.Fatalf("partly unbound alerts hidden: %v %v", alerts, err)
	}
}

func TestSourceRulesConcurrentCreation(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	source := strings.Repeat("a", 32)
	session := sourceRuleSession(t, value, "edge-01", "http", "automation", 1, source)
	const workers = 12
	errs := make(chan error, workers)
	for index := 0; index < workers; index++ {
		go func() {
			_, err := value.ChangeSourceRule(ctx, session, source, SourceRuleChange{Reason: "known scanner", TTLSeconds: 60})
			errs <- err
		}()
	}
	successes := 0
	for index := 0; index < workers; index++ {
		err := <-errs
		if err == nil {
			successes++
		} else if !errors.Is(err, ErrSourceRuleConflict) {
			t.Fatalf("unexpected concurrent write failure: %v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("created %d rules, want one", successes)
	}
	if valid, err := value.VerifyAudit(ctx); err != nil || !valid {
		t.Fatalf("concurrent audit: %v %v", valid, err)
	}
}

func TestSourceRuleCapacityAllowsExistingRulesToBeMaintained(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	existingSource := strings.Repeat("0", 31) + "1"
	newSource := strings.Repeat("f", 32)
	session := sourceRuleSession(t, value, "edge-01", "http", "automation", 1, existingSource, newSource)
	if _, err := value.DB.Exec(`WITH RECURSIVE sequence(number) AS (VALUES(1) UNION ALL SELECT number+1 FROM sequence WHERE number<10000)
 INSERT INTO source_rules(source_ref,reason,created,updated,expires_at,revoked,version)
 SELECT printf('%032x',number),'synthetic fixture',1,1,1,0,1 FROM sequence`); err != nil {
		t.Fatal(err)
	}
	if _, err := value.ChangeSourceRule(ctx, session, newSource, SourceRuleChange{Reason: "new source", TTLSeconds: 60}); !errors.Is(err, ErrSourceRuleCapacity) {
		t.Fatalf("capacity not enforced: %v", err)
	}
	updated, err := value.ChangeSourceRule(ctx, session, existingSource, SourceRuleChange{Reason: "renew existing source", TTLSeconds: 60, ExpectedVersion: 1})
	if err != nil || updated.Version != 2 || updated.Status != "active" {
		t.Fatalf("existing rule cannot be renewed at capacity: %+v %v", updated, err)
	}
	if _, err := value.RevokeSourceRule(ctx, existingSource, 2); err != nil {
		t.Fatalf("existing rule cannot be revoked at capacity: %v", err)
	}
}

func TestSourceRulesReopenIsSchema7Compatible(t *testing.T) {
	ctx := context.Background()
	value := sourceRuleStore(t)
	source := strings.Repeat("a", 32)
	session := sourceRuleSession(t, value, "edge-01", "http", "automation", 1, source)
	created, err := value.ChangeSourceRule(ctx, session, source, SourceRuleChange{Reason: "known scanner", TTLSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	path := value.Path
	if err := value.Close(); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 3; index++ {
		reopened, err := Open(ctx, path, strings.Repeat("u", 48))
		if err != nil {
			t.Fatal(err)
		}
		items, listErr := reopened.ListSourceRules(ctx, "all", 10, 0)
		var version int
		versionErr := reopened.DB.QueryRow("PRAGMA user_version").Scan(&version)
		closeErr := reopened.Close()
		if listErr != nil || versionErr != nil || closeErr != nil || version != SchemaVersion || len(items) != 1 || items[0] != created {
			t.Fatalf("reopen %d: version=%d rules=%v errors=%v/%v/%v", index, version, items, listErr, versionErr, closeErr)
		}
	}
}

func TestSourceRulesLegacyReleaseRefusesKeyringSchema(t *testing.T) {
	binary := os.Getenv("AGENTHARBOR_LEGACY_BINARY")
	if binary == "" {
		t.Skip("set AGENTHARBOR_LEGACY_BINARY to a schema-7 release executable for rollback verification")
	}
	ctx := context.Background()
	value := sourceRuleStore(t)
	source := strings.Repeat("a", 32)
	session := sourceRuleSession(t, value, "edge-01", "http", "automation", 1, source)
	created, err := value.ChangeSourceRule(ctx, session, source, SourceRuleChange{Reason: "known scanner", TTLSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	path := value.Path
	if err := value.Close(); err != nil {
		t.Fatal(err)
	}
	processCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	command := exec.CommandContext(processCtx, binary, "verify-audit", "--state-dir", filepath.Dir(path))
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(entry), "TRAP_") {
			command.Env = append(command.Env, entry)
		}
	}
	command.Env = append(command.Env, "TRAP_ADMIN_TOKEN="+strings.Repeat("a", 48), "TRAP_SENSOR_TOKEN="+strings.Repeat("s", 48),
		"TRAP_PRIVACY_KEY="+strings.Repeat("p", 48), "TRAP_AUDIT_KEY="+strings.Repeat("u", 48))
	output, err := command.CombinedOutput()
	if err == nil {
		t.Fatalf("legacy release accepted schema 8: %s", output)
	}
	if !strings.Contains(string(output), "unsupported database schema") {
		t.Fatalf("legacy release failed for an unrelated reason: %v %s", err, output)
	}
	reopened, err := Open(ctx, path, strings.Repeat("u", 48))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	items, err := reopened.ListSourceRules(ctx, "all", 10, 0)
	if err != nil || len(items) != 1 || items[0] != created {
		t.Fatalf("legacy release changed source rules: %v %v", items, err)
	}
	if valid, err := reopened.VerifyAudit(ctx); err != nil || !valid {
		t.Fatalf("legacy release changed audit: %v %v", valid, err)
	}
}
