package aidecoy

import (
	"testing"
	"time"
)

func TestRegistryStatusMatchesCurrentAuthentication(t *testing.T) {
	_, registry, _, bundle, keys := fixture(t)
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, at := range []time.Time{now, now.Add(time.Hour)} {
		status := registry.Status(at)
		accepted := 0
		for _, key := range keys {
			if _, ok := registry.Authenticate(key, at); ok {
				accepted++
			}
		}
		if status.Active != accepted || status.Source != "running_registry" {
			t.Fatal("status disagrees with live authenticator")
		}
	}
	if !registry.Revoke(bundle.Credentials[0].ID, now) {
		t.Fatal("revoke failed")
	}
	status := registry.Status(now)
	if status.Revoked != 1 || status.Active != 1 || status.Uncovered != 1 {
		t.Fatal("runtime status omitted revocation")
	}
}
