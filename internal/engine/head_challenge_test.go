package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/model"
)

func TestHeadChallengeRepresentationDoesNotIssueChallenge(t *testing.T) {
	for _, transport := range []string{"http", "ssh"} {
		t.Run(transport, func(t *testing.T) {
			engine := newWorkflowEngine(t, "adaptive", true, 100)
			obs := workflowObservation(transport)
			obs.Method = "HEAD"
			head := workflowInteract(t, engine, &obs, "debug")
			if _, present := workflowDocument(t, head)["diagnostic_check"]; !present {
				t.Fatal("HEAD representation omitted the corresponding GET challenge")
			}
			var signals string
			if err := engine.Store.DB.QueryRow("SELECT signals FROM sessions WHERE id=?", head.SessionID).Scan(&signals); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(signals, "challenge_issued") {
				t.Fatalf("unsent HEAD body issued a challenge: %s", signals)
			}
			headObservation := obs
			if replayed, err := engine.Interact(context.Background(), headObservation, obs.PeerRef); err != nil || replayed != head {
				t.Fatalf("HEAD replay changed representation: %+v %v", replayed, err)
			}
			obs.Method = "GET"
			assertMaintenance(t, workflowInteract(t, engine, &obs, "status"), engine.Persona, "diagnostics_requested", "")
			get := workflowInteract(t, engine, &obs, "debug")
			if get.Body != head.Body || get.Status != head.Status || get.MediaType != head.MediaType {
				t.Fatalf("HEAD representation differs from subsequent GET: head=%+v get=%+v", head, get)
			}
			if err := engine.Store.DB.QueryRow("SELECT signals FROM sessions WHERE id=?", get.SessionID).Scan(&signals); err != nil || !strings.Contains(signals, "challenge_issued") {
				t.Fatalf("subsequent GET did not issue challenge: %s %v", signals, err)
			}
		})
	}
}

func TestRespondFalseDoesNotIssueChallenge(t *testing.T) {
	engine := newWorkflowEngine(t, "adaptive", true, 100)
	obs := workflowObservation("http")
	obs.Respond = false
	ignored := workflowInteract(t, engine, &obs, "debug")
	if ignored.Status != 200 || ignored.Body != "" {
		t.Fatalf("ordinary observation became passive or produced a body: %+v", ignored)
	}
	var signals string
	if err := engine.Store.DB.QueryRow("SELECT signals FROM sessions WHERE id=?", ignored.SessionID).Scan(&signals); err != nil || strings.Contains(signals, "challenge_issued") {
		t.Fatalf("Respond=false issued a challenge: %s %v", signals, err)
	}
	obs.Respond = true
	if _, issued := workflowDocument(t, workflowInteract(t, engine, &obs, "debug"))["diagnostic_check"]; !issued {
		t.Fatal("later active response could not issue challenge")
	}
}

func TestPassiveTargetsDescribeRequestsWithoutClaimingDelivery(t *testing.T) {
	for _, test := range []struct {
		target model.Target
		stage  string
		next   string
	}{
		{"projects", "catalog_requested", "/config.json"},
		{"config", "configuration_requested", "support"},
		{"debug", "diagnostics_requested", ""},
	} {
		t.Run(string(test.target), func(t *testing.T) {
			engine := newWorkflowEngine(t, "adaptive", true, 100)
			obs := workflowObservation("http")
			obs.Respond, obs.Passive = false, true
			if reply := workflowInteract(t, engine, &obs, test.target); reply.Status != 503 {
				t.Fatalf("passive observation activated response: %+v", reply)
			}
			obs.Respond, obs.Passive = true, false
			next := test.next
			if next == "support" {
				next = engine.Persona.SupportPath
			}
			assertMaintenance(t, workflowInteract(t, engine, &obs, "status"), engine.Persona, test.stage, next)
			var signals, targets string
			if err := engine.Store.DB.QueryRow("SELECT signals,targets FROM sessions WHERE session_key=?", obs.SessionKey).Scan(&signals, &targets); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(signals, "challenge_issued") || !strings.Contains(targets, string(test.target)) {
				t.Fatalf("request facts changed or challenge invented: signals=%s targets=%s", signals, targets)
			}
		})
	}
}
