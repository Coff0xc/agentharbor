package investigation

import (
	"context"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/evidence"
	"github.com/google/uuid"
)

func TestHistoricalEvidenceAndReportRejectBindingMismatch(t *testing.T) {
	for _, kind := range []string{"event_id", "sensor_id", "protocol"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			fixture := newIdentityFixture(t)
			id := fixture.capture(t, "192.0.2.61")
			if _, err := fixture.service.Evidence(ctx, fixture.id, 0); err != nil {
				t.Fatalf("valid evidence rejected: %v", err)
			}
			if report, err := fixture.service.Report(ctx, fixture.id, 0, nil); err != nil || report.Signature == "" {
				t.Fatalf("valid report rejected: %v", err)
			}
			eventID, sensorID, protocol := uuid.MustParse(id), "lab-http", "http"
			switch kind {
			case "event_id":
				eventID = uuid.New()
			case "sensor_id":
				sensorID = "other-http"
			case "protocol":
				sensorID, protocol = "lab-ssh", "ssh"
			}
			sealed, err := evidence.Capture(fixture.key, "192.0.2.62", protocol, "misbound synthetic evidence", "synthetic", eventID, sensorID, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fixture.database.DB.Exec("UPDATE event_evidence SET sealed=? WHERE event_id=?", sealed, id); err != nil {
				t.Fatal(err)
			}
			if result, err := fixture.service.Evidence(ctx, fixture.id, 0); err == nil || result != nil {
				t.Fatal("mismatched evidence reached the caller")
			}
			if report, err := fixture.service.Report(ctx, fixture.id, 0, nil); err == nil || report.Signature != "" || report.Payload != nil {
				t.Fatal("mismatched evidence was signed or returned")
			}
		})
	}
}
