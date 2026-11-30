package model

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func validObservation() Observation {
	return Observation{
		EventID: uuid.New(), SensorID: "edge-01-http", SessionKey: strings.Repeat("a", 64),
		PeerRef: strings.Repeat("b", 24), Transport: "http", Target: "root", Method: "GET",
	}
}

func TestPropertyValidObservationAcceptsClosedFieldSets(t *testing.T) {
	t.Parallel()
	obs := validObservation()
	if err := obs.Validate(); err != nil {
		t.Fatal(err)
	}
	obs.Passive, obs.Respond = true, false
	if err := obs.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPropertyInvalidObservationMutationsAreRejected(t *testing.T) {
	t.Parallel()
	type mutate func(*Observation)
	cases := []mutate{
		func(o *Observation) { o.EventID = uuid.Nil },
		func(o *Observation) { o.SensorID = "EDGE" },
		func(o *Observation) { o.SessionKey = "short" },
		func(o *Observation) { o.PeerRef = "short" },
		func(o *Observation) { o.Transport = "mcp" },
		func(o *Observation) { o.Transport = "redis"; o.Method = "GET" },
		func(o *Observation) { o.CredentialID = "cred-1" },
		func(o *Observation) { o.Target = "not-a-target" },
		func(o *Observation) { o.Method = "PUT" },
		func(o *Observation) { o.Signals = []Signal{"not-a-signal"} },
		func(o *Observation) { o.Passive, o.Respond = true, true },
		func(o *Observation) { o.Passive, o.Transport = true, "ssh" },
		func(o *Observation) { o.Canary = "zzz" },
		func(o *Observation) { o.DecoyLocator = "/lures/not-hex"; o.Target = "managed_decoy" },
	}
	for i, change := range cases {
		obs := validObservation()
		change(&obs)
		if err := obs.Validate(); err == nil {
			t.Fatalf("mutation %d was accepted: %+v", i, obs)
		}
	}
}

func TestPropertyReplyBounds(t *testing.T) {
	t.Parallel()
	ok := Reply{Status: 200, Body: "x", MediaType: "text/plain", Source: "rules"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []Reply{
		{Status: 199, Body: "x", MediaType: "text/plain", Source: "rules"},
		{Status: 200, Body: strings.Repeat("a", 8193), MediaType: "text/plain", Source: "rules"},
		{Status: 200, Body: "x", MediaType: "text/xml", Source: "rules"},
		{Status: 200, Body: "x", MediaType: "text/plain", Source: "engine"},
	}
	for _, item := range bad {
		if err := item.Validate(); err == nil {
			t.Fatalf("invalid reply accepted: %+v", item)
		}
	}
}
