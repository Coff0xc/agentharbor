package scenario

import (
	"strings"
	"testing"
	"time"
)

func planSpec() Spec {
	spec := testSpec()
	spec.ID = "atlas"
	spec.Destinations = []Destination{
		{ID: "portal-to-models", FromRole: "portal", ToRole: "models", Host: "models.internal", Port: 8443, Protocol: "api"},
	}
	return spec
}

func TestCompileProducesConsistentNodesAndHosts(t *testing.T) {
	plan, err := Compile(planSpec(), time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Nodes) != 2 || plan.Hosts["models.internal"] != "models" {
		t.Fatalf("plan: %+v", plan)
	}
	for _, node := range plan.Nodes {
		if !strings.Contains(node.Files["/etc/hosts"], "models.internal") {
			t.Fatalf("%s lacks the shared host map", node.RoleID)
		}
	}
	var portal NodePlan
	for _, node := range plan.Nodes {
		if node.RoleID == "portal" {
			portal = node
		}
	}
	if len(portal.Credentials) != 2 || len(portal.Destinations) != 1 {
		t.Fatalf("portal plan: %+v", portal)
	}
	if portal.Files["/srv/app/.env"] == "" {
		t.Fatal("placement content missing from the plan")
	}
}

func TestCompileRejectsUnreachablePlacementRole(t *testing.T) {
	spec := planSpec()
	spec.Destinations = nil
	if _, err := Compile(spec, time.Now()); err == nil {
		t.Fatal("scenario without any declared path compiled")
	}
	spec = planSpec()
	spec.Destinations[0].Protocol = "http"
	if _, err := Compile(spec, time.Now()); err == nil {
		t.Fatal("non-api path to the ai role compiled")
	}
}

func TestCompileRejectsDuplicateDestinationHost(t *testing.T) {
	spec := planSpec()
	spec.Destinations = append(spec.Destinations, Destination{ID: "other", FromRole: "models", ToRole: "portal", Host: "models.internal", Port: 443, Protocol: "http"})
	if _, err := Compile(spec, time.Now()); err == nil {
		t.Fatal("duplicate host accepted")
	}
}
