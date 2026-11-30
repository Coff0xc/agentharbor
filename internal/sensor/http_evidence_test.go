package sensor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"github.com/Coff0xc/agentharbor/internal/evidence"
)

func TestHTTPEscapedPathPreservesEvidenceAndDelivery(t *testing.T) {
	for _, test := range []struct{ name, escaped string }{{"null", "%00"}, {"html", "%3C"}} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newSensorFixture(t, false, 120)
			target := "/" + strings.Repeat(test.escaped, 2048)
			response := performRequest(fixture.runtime, http.MethodGet, target, nil, "203.0.113.31:1234", nil)
			if response.Code != http.StatusNotFound {
				t.Fatalf("escaped path lost delivery: %d %s", response.Code, response.Body.String())
			}
			var sealed string
			if err := fixture.database.DB.QueryRow("SELECT sealed FROM event_evidence").Scan(&sealed); err != nil {
				t.Fatal(err)
			}
			record, err := evidence.Open(fixture.runtime.Config.EvidenceKey, sealed)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256([]byte("GET " + target + "\n\n"))
			if record.InputSHA256 != hex.EncodeToString(sum[:]) || record.Protocol != "http" ||
				record.SensorID != fixture.runtime.Config.SensorID || !strings.Contains(record.Summary, "[capture text clipped]") {
				t.Fatalf("escaped evidence identity or clipping missing: %+v", record)
			}
			if pending, err := fixture.runtime.Outbox.Pending(context.Background()); err != nil || pending != 0 {
				t.Fatalf("escaped evidence stopped the queue: pending=%d err=%v", pending, err)
			}
		})
	}
}
