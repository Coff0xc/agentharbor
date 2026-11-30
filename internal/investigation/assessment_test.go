package investigation

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/engine"
	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/Coff0xc/agentharbor/internal/model"
	"github.com/Coff0xc/agentharbor/internal/nodes"
	"github.com/Coff0xc/agentharbor/internal/persona"
	"github.com/Coff0xc/agentharbor/internal/store"

	"github.com/google/uuid"
)

type assessmentFixture struct {
	database *store.Store
	engine   *engine.Engine
	service  *Investigation
	obs      model.Observation
	id       string
}

func newAssessmentFixture(t *testing.T) *assessmentFixture {
	t.Helper()
	database, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "control.db"), strings.Repeat("a", 48))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Error(err)
		}
	})
	if _, changed, err := database.ChangePolicy(context.Background(), model.PolicyChange{
		ExpectedVersion: 1, Mode: "adaptive", ChallengeEnabled: true, SamplePercent: 100, TTLSeconds: 300,
	}, ""); err != nil || !changed {
		t.Fatalf("policy: %v %v", changed, err)
	}
	return &assessmentFixture{
		database: database,
		engine: &engine.Engine{Store: database, MaxEvents: 100,
			Persona: persona.FromSeed(strings.Repeat("a", 64), 2222, 8080)},
		service: New(database, nil),
		obs: model.Observation{SensorID: "lab-http", SessionKey: strings.Repeat("1", 64), PeerRef: strings.Repeat("2", 24),
			Transport: "http", Method: "GET", Signals: []model.Signal{}, Respond: true},
	}
}

func (fixture *assessmentFixture) interact(t *testing.T, target model.Target, signals ...model.Signal) string {
	t.Helper()
	fixture.obs.EventID, fixture.obs.Target, fixture.obs.Signals = uuid.New(), target, signals
	reply, err := fixture.engine.Interact(context.Background(), fixture.obs, "")
	if err != nil {
		t.Fatal(err)
	}
	fixture.id = reply.SessionID
	return fixture.obs.EventID.String()
}

func (fixture *assessmentFixture) summary(t *testing.T) (assessmentSummary, map[string]any) {
	t.Helper()
	result, err := fixture.service.Analysis(context.Background(), fixture.id)
	if err != nil {
		t.Fatal(err)
	}
	summary, ok := result["assessment"].(assessmentSummary)
	if !ok {
		t.Fatal("assessment is missing")
	}
	return summary, result
}

func (fixture *assessmentFixture) followup(t *testing.T) string {
	t.Helper()
	if err := fixture.database.DB.QueryRow("SELECT canary FROM sessions WHERE id=?", fixture.id).Scan(&fixture.obs.Canary); err != nil {
		t.Fatal(err)
	}
	return fixture.interact(t, "canary")
}

func TestAssessmentSeparatesObservedBehaviorFromAttribution(t *testing.T) {
	for _, test := range []struct {
		name, headline string
		signals        []model.Signal
	}{
		{"ordinary visit", "已记录访问，暂未发现需升级的线索", nil},
		{"planted credential", "用了我们投放的账号或密钥", []model.Signal{model.SignalPlantedCredential}},
		{"scanner claim", "观察到自报扫描工具特征", []model.Signal{model.SignalScanner}},
		{"probe", "出现可疑探测语法", []model.Signal{model.SignalSQLProbe, model.SignalShellProbe}},
		{"agent format", "出现工具调用或指令覆盖线索", []model.Signal{model.SignalAgentTrace}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newAssessmentFixture(t)
			id := fixture.interact(t, "unknown", test.signals...)
			value, result := fixture.summary(t)
			if value.Version != 1 || value.Headline != test.headline || value.EvidenceStatus.RetainedEvents != 1 || value.EvidenceStatus.MissingEvents != 0 {
				t.Fatalf("unexpected summary: %+v", value)
			}
			if len(value.ObservedChain) != 1 || value.ObservedChain[0].EventID != id {
				t.Fatalf("chain not grounded in the retained event: %+v", value.ObservedChain)
			}
			if len(value.SupportingEvidence) != len(test.signals) {
				t.Fatalf("unobserved evidence added: %+v", value.SupportingEvidence)
			}
			if result["ai_assessment"].(map[string]any)["confirmed"] != false || result["rule_version"] != "behavior-v2" {
				t.Fatal("existing assessment contract changed")
			}
			if value.SourceSummary.AddressVisibility != "unavailable" || value.SourceSummary.SourceRefs == nil {
				t.Fatal("source privacy contract changed")
			}
		})
	}
}

func TestAssessmentKeepsValidatedReceiptAndOrdersBySequence(t *testing.T) {
	fixture := newAssessmentFixture(t)
	fixture.interact(t, "root")
	for index := 0; index < 10; index++ {
		fixture.interact(t, "projects")
	}
	fixture.interact(t, "config", model.SignalSensitivePath)
	fixture.interact(t, "unknown", model.SignalSQLProbe)
	fixture.interact(t, "debug", model.SignalSensitivePath)
	accepted := fixture.followup(t)
	// Backlog and clock differences must not reorder the center's sequence-based evidence chain.
	if _, err := fixture.database.DB.Exec("UPDATE events SET created=1000-seq WHERE session_id=?", fixture.id); err != nil {
		t.Fatal(err)
	}
	value, result := fixture.summary(t)
	if value.Headline != "观察到会话专属诱饵跟随" || len(value.ObservedChain) != 6 {
		t.Fatalf("validated chain: %+v", value)
	}
	previous := 0
	for _, point := range value.ObservedChain {
		if point.Seq <= previous {
			t.Fatal("chain not ordered by center sequence")
		}
		previous = point.Seq
	}
	last := value.ObservedChain[len(value.ObservedChain)-1]
	if last.Code != "receipt" || last.EventID != accepted || result["classification"] != "suspected_agent" {
		t.Fatalf("receipt lost: %+v", last)
	}
	if !hasAlternative(value, "human_or_script_followup") || !hasAction(value, "consider_containment") {
		t.Fatal("missing interpretation or manual response guidance")
	}
}

func TestAssessmentRejectsUnverifiedReceiptAndHandlesMissingHistory(t *testing.T) {
	fixture := newAssessmentFixture(t)
	fixture.obs.Canary = strings.Repeat("f", 32)
	fixture.interact(t, "canary", model.SignalSemanticFollowup)
	value, _ := fixture.summary(t)
	if value.Headline == "观察到会话专属诱饵跟随" || len(value.SupportingEvidence) != 0 || value.ObservedChain[0].Code == "receipt" {
		t.Fatalf("forged receipt treated as validation: %+v", value)
	}
	fixture.interact(t, "debug", model.SignalSensitivePath)
	accepted := fixture.followup(t)
	if _, err := fixture.database.DB.Exec("DELETE FROM events WHERE id=?", accepted); err != nil {
		t.Fatal(err)
	}
	value, result := fixture.summary(t)
	if result["classification"] != "suspected_agent" || value.Headline == "观察到会话专属诱饵跟随" || value.EvidenceStatus.MissingEvents != 1 {
		t.Fatalf("historical label substituted for retained evidence: %+v", value)
	}
	if !hasAlternative(value, "incomplete_history") || hasAction(value, "consider_containment") {
		t.Fatal("missing history was not reflected in guidance")
	}
	if _, err := fixture.database.DB.Exec("DELETE FROM events WHERE session_id=?", fixture.id); err != nil {
		t.Fatal(err)
	}
	value, _ = fixture.summary(t)
	if value.Headline != "只剩下汇总，细节已经对不上" || len(value.ObservedChain) != 0 || len(value.SupportingEvidence) != 0 || value.EvidenceStatus.MissingEvents != 3 {
		t.Fatalf("no retained evidence: %+v", value)
	}
	if !hasAction(value, "review_policy") || hasAction(value, "consider_containment") {
		t.Fatal("unsafe guidance without retained evidence")
	}
	encoded, err := json.Marshal(value)
	if err != nil || strings.Contains(string(encoded), "\"observed_chain\":null") || strings.Contains(string(encoded), "\"supporting_evidence\":null") {
		t.Fatalf("empty arrays changed JSON contract: %s %v", encoded, err)
	}
}

func TestAssessmentPropagatesCanceledRead(t *testing.T) {
	fixture := newAssessmentFixture(t)
	fixture.interact(t, "root")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fixture.service.Analysis(ctx, fixture.id); err == nil {
		t.Fatal("canceled analysis returned a partial result")
	}
}

func TestAssessmentSourceSummaryKeepsAddressInProtectedEvidence(t *testing.T) {
	fixture := newAssessmentFixture(t)
	ctx := context.Background()
	registry, err := nodes.New(fixture.database, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Create(ctx, nodes.CreateInput{ID: "lab", Label: "Lab", ControlURL: "https://control.example.test"}); err != nil {
		t.Fatal(err)
	}
	key, err := registry.EvidenceKey(ctx, "lab")
	if err != nil {
		t.Fatal(err)
	}
	fixture.service.Nodes, fixture.engine.NodeID = registry, "lab"
	const peer = "198.51.100.20"
	sourceRef := strings.Repeat("a", 32)
	for _, sessionKey := range []string{strings.Repeat("1", 64), strings.Repeat("2", 64)} {
		obs := fixture.obs
		obs.EventID, obs.SessionKey, obs.Target = uuid.New(), sessionKey, "root"
		obs.Evidence, err = evidence.Capture(key, peer, "http", "GET /", "GET /", obs.EventID, obs.SensorID, nil)
		if err != nil {
			t.Fatal(err)
		}
		reply, err := fixture.engine.Interact(ctx, obs, sourceRef)
		if err != nil {
			t.Fatal(err)
		}
		if fixture.id == "" {
			fixture.id = reply.SessionID
		}
	}
	value, result := fixture.summary(t)
	if value.SourceSummary.RelatedSessions != 1 || len(value.SourceSummary.SourceRefs) != 1 ||
		value.SourceSummary.SourceRefs[0] != sourceRef || value.SourceSummary.AddressVisibility != "requires_evidence_decryption" || !hasAction(value, "inspect_related") {
		t.Fatalf("source summary lost correlation: %+v", value.SourceSummary)
	}
	encoded, err := json.Marshal(result)
	if err != nil || strings.Contains(string(encoded), peer) {
		t.Fatal("default analysis exposed a protected address")
	}
	report, err := fixture.service.Report(ctx, fixture.id, 0, nil)
	if err != nil || !evidence.VerifyReport(fixture.database.AuditKey, report) {
		t.Fatalf("additive assessment broke signed report: %v", err)
	}
}

func hasAlternative(value assessmentSummary, code string) bool {
	for _, alternative := range value.AlternativeExplanations {
		if alternative.Code == code {
			return true
		}
	}
	return false
}

func hasAction(value assessmentSummary, action string) bool {
	for _, candidate := range value.RecommendedActions {
		if candidate.Action == action {
			return true
		}
	}
	return false
}
