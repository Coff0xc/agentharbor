package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/privacy"
	"github.com/Coff0xc/agentharbor/internal/store"

	"github.com/google/uuid"
)

func ingestGroupedCommand(t *testing.T, fixture *controlFixture, peer, command string) (model.Observation, string) {
	t.Helper()
	identity, ok, err := fixture.server.Registry.Authenticate(context.Background(), fixture.node)
	if err != nil || !ok {
		t.Fatalf("identity: %v", err)
	}
	observation := model.Observation{EventID: uuid.New(), SensorID: identity.ID + "-ssh",
		SessionKey: privacy.Digest("session", peer, 64), PeerRef: privacy.Digest(fixture.config.PrivacyKey, peer, 24),
		Transport: "ssh", Target: "uname", Method: "SSH", Signals: []model.Signal{}}
	observation.Evidence, err = evidence.Capture(identity.EvidenceKey, peer, "ssh", "SSH command", command, observation.EventID, observation.SensorID, nil)
	if err != nil {
		t.Fatal(err)
	}
	response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, observation)
	if response.Code != http.StatusOK {
		t.Fatalf("command ingest: %d %s", response.Code, response.Body.String())
	}
	var reply model.Reply
	if err := json.Unmarshal(response.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	return observation, reply.SessionID
}

func TestActivityGroupsPreserveEvidenceCountsIdentityAndSourceRules(t *testing.T) {
	fixture := newControlFixture(t)
	const peer = "198.51.100.91"
	const command = "uname -a # synthetic-private-command"
	first, session := ingestGroupedCommand(t, fixture, peer, command)
	second, _ := ingestGroupedCommand(t, fixture, peer, command)
	_, _ = ingestGroupedCommand(t, fixture, peer, "uname -m")
	_, _ = ingestGroupedCommand(t, fixture, "198.51.100.92", command)
	// Lost-ack retries must not increase the group count.
	if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, first); response.Code != http.StatusOK {
		t.Fatalf("retry: %d", response.Code)
	}
	connection := uuid.NewString()
	for _, stage := range []string{"connected", "authenticated", "closed"} {
		observation := controlLifecycleObservation(t, fixture, peer, connection, stage)
		if response := fixture.request(t, http.MethodPost, "/internal/v1/interact", fixture.node, observation); response.Code != http.StatusOK {
			t.Fatalf("phase: %d", response.Code)
		}
	}
	type groupsResponse struct {
		Items    []store.ActivityGroup `json:"items"`
		Commands []store.CommandGroup  `json:"commands"`
	}
	read := func(filter string, limit int) groupsResponse {
		t.Helper()
		path := "/api/v1/activity-groups?source_filter=" + filter
		if limit == 1 {
			path += "&limit=1"
		}
		response := fixture.request(t, http.MethodGet, path, fixture.admin, nil)
		if response.Code != http.StatusOK {
			t.Fatalf("groups: %d %s", response.Code, response.Body.String())
		}
		sum := sha256.Sum256([]byte(command))
		for _, secret := range []string{peer, command, hex.EncodeToString(sum[:]), first.Evidence} {
			if strings.Contains(response.Body.String(), secret) {
				t.Fatal("group response exposed raw or unkeyed source evidence")
			}
		}
		var result groupsResponse
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	result := read("all", 20)
	if len(result.Items) != 2 || len(result.Commands) != 1 || result.Items[0].Interactions != 3 ||
		result.Items[0].Connections != 1 || result.Items[0].Sessions != 1 || result.Items[0].Commands != 3 ||
		result.Items[0].DistinctCommands != 2 || result.Commands[0].Count != 2 || result.Items[0].SampleSessionID == "" {
		t.Fatalf("inaccurate aggregation: %+v", result)
	}
	source := privacy.Digest(fixture.config.PrivacyKey, "source-v1:"+peer, 32)
	if _, err := fixture.server.Store.ChangeSourceRule(context.Background(), session, source,
		store.SourceRuleChange{Reason: "synthetic test", TTLSeconds: 60}); err != nil {
		t.Fatal(err)
	}
	result = read("exclude", 1)
	if len(result.Items) != 1 || result.Items[0].SourceRef == source || len(result.Commands) != 0 {
		t.Fatalf("filter must precede pagination: %+v", result)
	}
	result = read("only", 20)
	if len(result.Items) != 1 || !result.Items[0].SourceSuppressed || len(result.Commands) != 1 {
		t.Fatalf("suppressed group missing: %+v", result)
	}
	if _, err := fixture.server.Store.DB.Exec("UPDATE events SET created=? WHERE id=?", model.Epoch(time.Now().Add(-25*time.Hour)), second.EventID.String()); err != nil {
		t.Fatal(err)
	}
	result = read("only", 20)
	if result.Items[0].Interactions != 2 || result.Items[0].Commands != 2 || len(result.Commands) != 0 {
		t.Fatalf("24h window not applied: %+v", result)
	}
	var count int
	if err := fixture.server.Store.DB.QueryRow("SELECT COUNT(*) FROM events").Scan(&count); err != nil || count != 4 {
		t.Fatalf("aggregation changed raw evidence: count=%d err=%v", count, err)
	}
	if _, err := fixture.server.Store.Prune(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	if err := fixture.server.Store.DB.QueryRow("SELECT COUNT(*) FROM event_commands WHERE event_id=?", second.EventID.String()).Scan(&count); err != nil || count != 0 {
		t.Fatalf("derived fingerprint did not follow evidence retention: count=%d err=%v", count, err)
	}
}

func TestActivityGroupsRequireAdminAndValidateFilters(t *testing.T) {
	fixture := newControlFixture(t)
	for _, token := range []string{"", fixture.node} {
		if response := fixture.request(t, http.MethodGet, "/api/v1/activity-groups", token, nil); response.Code != http.StatusUnauthorized {
			t.Fatalf("unprivileged group read: %d", response.Code)
		}
	}
	for _, query := range []string{"source_filter=bad", "node_id=../other", "offset=10001", "limit=201"} {
		if response := fixture.request(t, http.MethodGet, "/api/v1/activity-groups?"+query, fixture.admin, nil); response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid group query: %s %d", query, response.Code)
		}
	}
}

func TestActivityGroupsSeparateNodesAndLeaveLegacyCommandsUncounted(t *testing.T) {
	fixture := newControlFixture(t)
	other := *fixture
	other.node = secondNodeToken(t, fixture)
	const peer = "198.51.100.93"
	legacy, _ := ingestGroupedCommand(t, fixture, peer, "pwd")
	if _, err := fixture.server.Store.DB.Exec("DELETE FROM event_commands WHERE event_id=?", legacy.EventID.String()); err != nil {
		t.Fatal(err)
	}
	ingestGroupedCommand(t, fixture, peer, "pwd")
	ingestGroupedCommand(t, &other, peer, "whoami")
	ingestGroupedCommand(t, &other, peer, "whoami")
	for _, node := range []*controlFixture{fixture, &other} {
		connection := uuid.NewString()
		for _, stage := range []string{"connected", "closed"} {
			observation := controlLifecycleObservation(t, node, peer, connection, stage)
			if response := node.request(t, http.MethodPost, "/internal/v1/interact", node.node, observation); response.Code != http.StatusOK {
				t.Fatalf("node lifecycle: %d %s", response.Code, response.Body.String())
			}
		}
	}
	for _, test := range []struct {
		node         string
		interactions int
		connections  int
		commands     int
		repeats      int
	}{
		{"edge-01", 2, 1, 1, 0},
		{"edge-02", 2, 1, 2, 1},
		{"", 4, 2, 3, 1},
		{"missing-node", 0, 0, 0, 0},
	} {
		t.Run(test.node, func(t *testing.T) {
			response := fixture.request(t, http.MethodGet, "/api/v1/activity-groups?source_filter=all&node_id="+test.node, fixture.admin, nil)
			if response.Code != http.StatusOK {
				t.Fatalf("node grouping: %d %s", response.Code, response.Body.String())
			}
			var result struct {
				Items    []store.ActivityGroup `json:"items"`
				Commands []store.CommandGroup  `json:"commands"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if test.interactions == 0 {
				if len(result.Items) != 0 || len(result.Commands) != 0 {
					t.Fatalf("unknown node leaked activity: %+v", result)
				}
				return
			}
			if len(result.Items) != 1 || result.Items[0].Interactions != test.interactions ||
				result.Items[0].Connections != test.connections || result.Items[0].Commands != test.commands ||
				len(result.Commands) != test.repeats {
				t.Fatalf("node or legacy scope changed: %+v", result)
			}
		})
	}
}
