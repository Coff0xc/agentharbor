package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/privacy"

	"github.com/google/uuid"
)

// seedCredentials opens a store with two registered nodes and returns it.
func seedCredentials(t *testing.T) *Store {
	t.Helper()
	value, err := Open(context.Background(), filepath.Join(t.TempDir(), "control.db"), strings.Repeat("a", 48))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = value.Close() })
	for _, id := range []string{"edge-01", "edge-02"} {
		if _, err := value.DB.Exec(`INSERT INTO nodes(id,label,token_hash,persona_seed,version,created,revoked,evidence_key)
			VALUES(?,'Node',?,?,1,0,0,'')`, id, privacy.Digest("t", id, 64), strings.Repeat("e", 64)); err != nil {
			t.Fatal(err)
		}
	}
	return value
}

// appendUse records one session and event for a token, exactly as ingestion
// would: the session carries the correlation key, the event the credential ids.
func appendUse(t *testing.T, value *Store, nodeID, sensorID, transport, correlation, credentialID, placementID string, at float64) string {
	t.Helper()
	event := uuid.NewString()
	err := value.Write(context.Background(), func(tx *sql.Tx) error {
		session := Session{ID: uuid.NewString(), SensorID: sensorID, SessionKey: privacy.Digest("s", event, 64),
			PeerRef: strings.Repeat("p", 24), Transport: transport, CorrelationKey: correlation,
			FirstSeen: at, LastSeen: at, Steps: 1, State: "observed", CWD: "/", Signals: []string{}}
		if err := value.SaveSession(context.Background(), tx, session); err != nil {
			return err
		}
		return value.InsertEvent(context.Background(), tx, Event{ID: event, SessionID: session.ID, Seq: 1, Created: at,
			Target: "ssh_login", Method: "SSH", Signals: []string{}, State: "observed",
			CredentialID: credentialID, PlacementID: placementID}, uuid.NewString(), nodeID, "", "")
	})
	if err != nil {
		t.Fatal(err)
	}
	return event
}

func TestTraceByEventJoinsCrossProtocolChain(t *testing.T) {
	value := seedCredentials(t)
	key := privacy.CredentialRef(strings.Repeat("c", 48), "cred-1")
	start := model.Epoch(time.Now())
	ssh := appendUse(t, value, "edge-01", "edge-01-ssh", "ssh", key, "cred-1", "place-ops", start)
	web := appendUse(t, value, "edge-01", "edge-01-http", "http", key, "cred-1", "place-ops", start+1)
	lure := appendUse(t, value, "edge-02", "edge-02-http", "redis", key, "cred-1", "place-ops", start+2)
	if _, err := value.TraceByEvent(context.Background(), ssh); err != nil {
		t.Fatal(err)
	}
	chain, err := value.TraceByEvent(context.Background(), ssh)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain.Events) != 3 {
		t.Fatalf("chain length=%d events=%+v", len(chain.Events), chain.Events)
	}
	if chain.Events[0].EventID != ssh || chain.Events[1].EventID != web || chain.Events[2].EventID != lure {
		t.Fatal("chain is not ordered by observation time")
	}
	if strings.Join(chain.Protocols, ",") != "ssh,http,redis" {
		t.Fatalf("protocols=%v", chain.Protocols)
	}
	if chain.CredentialID != "cred-1" || chain.PlacementID != "place-ops" {
		t.Fatalf("root attribution lost: %+v", chain)
	}
	if len(chain.Boundaries) == 0 {
		t.Fatal("chain does not state its boundaries")
	}
}

func TestTraceByEventDoesNotMergeUnattributedLogins(t *testing.T) {
	value := seedCredentials(t)
	key := privacy.CredentialRef(strings.Repeat("c", 48), "cred-1")
	now := model.Epoch(time.Now())
	planted := appendUse(t, value, "edge-01", "edge-01-ssh", "ssh", key, "cred-1", "place-ops", now)
	anonymous := appendUse(t, value, "edge-01", "edge-01-ssh", "ssh", "", "", "", now+1)
	chain, err := value.TraceByEvent(context.Background(), anonymous)
	if err != nil {
		t.Fatal(err)
	}
	if len(chain.Events) != 1 || chain.Events[0].EventID != anonymous {
		t.Fatalf("unattributed login borrowed another chain: %+v", chain.Events)
	}
	plantedChain, err := value.TraceByEvent(context.Background(), planted)
	if err != nil {
		t.Fatal(err)
	}
	if len(plantedChain.Events) != 1 {
		t.Fatal("unattributed login was merged into the planted chain")
	}
	if chain.Correlation != "" {
		t.Fatal("unattributed chain invented a key")
	}
}

func TestConcurrentCredentialUsesStayOneChain(t *testing.T) {
	value := seedCredentials(t)
	key := privacy.CredentialRef(strings.Repeat("c", 48), "cred-1")
	now := model.Epoch(time.Now())
	var wg sync.WaitGroup
	var mu sync.Mutex
	ids := make([]string, 0, 40)
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := appendUse(t, value, "edge-01", "edge-01-ssh", "ssh", key, "cred-1", "place-ops", now+float64(i)/100)
			mu.Lock()
			ids = append(ids, id)
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	first, _ := value.TraceByEvent(context.Background(), ids[0])
	if len(first.Events) != len(ids) {
		t.Fatalf("concurrent uses fragmented: chain=%d recorded=%d", len(first.Events), len(ids))
	}
	seen := map[string]bool{}
	for _, item := range first.Events {
		if seen[item.EventID] {
			t.Fatalf("duplicate event in chain: %s", item.EventID)
		}
		seen[item.EventID] = true
	}
	for _, id := range ids {
		if !seen[id] {
			t.Fatalf("chain lost event %s", id)
		}
	}
	other := privacy.CredentialRef(strings.Repeat("c", 48), "cred-2")
	separate := appendUse(t, value, "edge-01", "edge-01-ssh", "ssh", other, "cred-2", "place-ops", now)
	second, _ := value.TraceByEvent(context.Background(), separate)
	if len(second.Events) != 1 {
		t.Fatalf("a second credential joined the first chain: %d events", len(second.Events))
	}
	_ = fmt.Sprint(second.Events)
}
