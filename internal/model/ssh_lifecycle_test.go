package model

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestSSHLifecycleObservationValidation(t *testing.T) {
	observation := Observation{EventID: uuid.New(), SensorID: "lab-ssh", SessionKey: strings.Repeat("a", 64),
		PeerRef: strings.Repeat("b", 24), Transport: "ssh", Target: "ssh_connection", Method: "SSH",
		Signals: []Signal{}, Lifecycle: &SSHLifecycle{ConnectionID: uuid.NewString(), Stage: "connected"}}
	if err := observation.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Observation){
		func(value *Observation) { value.Transport = "http" },
		func(value *Observation) { value.Target = "ssh_login" },
		func(value *Observation) { value.Respond = true },
		func(value *Observation) { value.Lifecycle.Stage = "unbounded" },
		func(value *Observation) { value.Lifecycle.Reason = "password=secret" },
		func(value *Observation) { value.Lifecycle.ConnectionID = "bad" },
		func(value *Observation) { value.Lifecycle.DurationMS = -1 },
	} {
		copy := observation
		metadata := *observation.Lifecycle
		copy.Lifecycle = &metadata
		mutate(&copy)
		if copy.Validate() == nil {
			t.Fatalf("invalid lifecycle accepted: %+v", copy)
		}
	}
}
