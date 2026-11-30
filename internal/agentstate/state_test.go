package agentstate

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

const testKey = "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="
const testScope = "0123456789abcdef0123456789abcdef"

func TestStatePersistsAndIsolatesExecutions(t *testing.T) {
	ctx := context.Background()
	path := t.TempDir() + "/agent-state.db"
	store, err := Open(ctx, path, testKey)
	if err != nil {
		t.Fatal(err)
	}
	token := newExecution(t, store, testScope)
	otherToken := newExecution(t, store, strings.Repeat("f", 32))
	object, created, err := store.Put(ctx, testScope, token, "plan.json", "application/json", []byte(`{"step":1}`))
	if err != nil || !created || object.Version != 1 {
		t.Fatalf("put: object=%+v created=%v err=%v", object, created, err)
	}
	if _, _, err := store.Put(ctx, strings.Repeat("f", 32), otherToken, "plan.json", "application/json", []byte("other")); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	store, err = Open(ctx, path, testKey)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	got, err := store.Get(ctx, testScope, token, "plan.json")
	if err != nil || string(got.Content) != `{"step":1}` || got.Version != 1 {
		t.Fatalf("get after restart: %+v err=%v", got, err)
	}
	isolated, err := store.Get(ctx, strings.Repeat("f", 32), otherToken, "plan.json")
	if err != nil || string(isolated.Content) != "other" {
		t.Fatalf("isolation failed: %+v err=%v", isolated, err)
	}
	if _, err := store.Get(ctx, strings.Repeat("e", 32), token, "plan.json"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("unexpected cross-scope result: %v", err)
	}

	updated, created, err := store.Put(ctx, testScope, token, "plan.json", "application/json", []byte(`{"step":2}`))
	if err != nil || created || updated.Version != 2 {
		t.Fatalf("update: %+v created=%v err=%v", updated, created, err)
	}
	if err := store.Delete(ctx, testScope, token, "plan.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, testScope, token, "plan.json"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete did not persist: %v", err)
	}
}

func TestStateEnforcesObjectAndScopeQuota(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir()+"/agent-state.db", testKey)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	token := newExecution(t, store, testScope)
	for index := 0; index < MaxObjects; index++ {
		name := "file-" + time.Unix(int64(index), 0).Format("150405") + ".txt"
		if _, _, err := store.Put(ctx, testScope, token, name, "text/plain", []byte("x")); err != nil {
			t.Fatalf("put %d: %v", index, err)
		}
	}
	if _, _, err := store.Put(ctx, testScope, token, "overflow.txt", "text/plain", []byte("x")); !errors.Is(err, ErrQuota) {
		t.Fatalf("object quota not enforced: %v", err)
	}
	large := strings.Repeat("x", MaxObjectBytes+1)
	if _, _, err := store.Put(ctx, strings.Repeat("a", 32), token, "large.txt", "text/plain", []byte(large)); err == nil {
		t.Fatal("oversized object accepted")
	}
}

func TestStateExpiresObjects(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir()+"/agent-state.db", testKey)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.TTL = time.Minute
	base := time.Unix(1000, 0)
	store.now = func() time.Time { return base }
	token := newExecution(t, store, testScope)
	if _, _, err := store.Put(ctx, testScope, token, "short.txt", "text/plain", []byte("temporary")); err != nil {
		t.Fatal(err)
	}
	store.now = func() time.Time { return base.Add(2 * time.Minute) }
	if _, err := store.Get(ctx, testScope, token, "short.txt"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expired object remained visible: %v", err)
	}
}

func newExecution(t *testing.T, store *Store, scope string) string {
	t.Helper()
	token, err := store.CreateExecution(context.Background(), scope)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestExpiredExecutionCannotResurrectFiles(t *testing.T) {
	ctx := context.Background()
	state, err := Open(ctx, t.TempDir()+"/state.db", testKey)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	base := time.Unix(1000, 0)
	state.TTL = time.Minute
	state.now = func() time.Time { return base }
	old := newExecution(t, state, testScope)
	state.now = func() time.Time { return base.Add(50 * time.Second) }
	object, _, err := state.Put(ctx, testScope, old, "late.txt", "text/plain", []byte("late"))
	if err != nil {
		t.Fatal(err)
	}
	if object.Expires != epoch(base.Add(time.Minute)) {
		t.Fatal("object outlived execution")
	}
	state.now = func() time.Time { return base.Add(time.Minute) }
	fresh := newExecution(t, state, testScope)
	if _, err := state.Get(ctx, testScope, old, "late.txt"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("old capability accepted: %v", err)
	}
	if _, err := state.Get(ctx, testScope, fresh, "late.txt"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("data resurrected: %v", err)
	}
	if _, _, err := state.Put(ctx, testScope, fresh, "new.txt", "text/plain", []byte("new")); err != nil {
		t.Fatal(err)
	}
	if err := state.DropExecution(ctx, testScope, old); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("old token deleted new execution: %v", err)
	}
	if err := state.DropExecution(ctx, testScope, fresh); err != nil {
		t.Fatal(err)
	}
	next := newExecution(t, state, testScope)
	list, err := state.List(ctx, testScope, next)
	if err != nil || len(list) != 0 {
		t.Fatalf("drop retained files: %+v %v", list, err)
	}
}

func TestAllOperationsRequireCapabilityAndQuotaIsReusable(t *testing.T) {
	ctx := context.Background()
	state, err := Open(ctx, t.TempDir()+"/state.db", testKey)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	token := newExecution(t, state, testScope)
	wrong := strings.Repeat("0", 64)
	if _, _, err := state.Put(ctx, testScope, wrong, "test.txt", "text/plain", []byte("secret")); !errors.Is(err, ErrUnauthorized) {
		t.Fatal(err)
	}
	if _, err := state.Get(ctx, testScope, wrong, "test.txt"); !errors.Is(err, ErrUnauthorized) {
		t.Fatal(err)
	}
	if _, err := state.List(ctx, testScope, wrong); !errors.Is(err, ErrUnauthorized) {
		t.Fatal(err)
	}
	if err := state.Delete(ctx, testScope, wrong, "test.txt"); !errors.Is(err, ErrUnauthorized) {
		t.Fatal(err)
	}
	for i := 0; i < MaxScopeBytes/MaxObjectBytes; i++ {
		if _, _, err := state.Put(ctx, testScope, token, fmt.Sprintf("file-%d", i), "text/plain", []byte(strings.Repeat("x", MaxObjectBytes))); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := state.Put(ctx, testScope, token, "overflow", "text/plain", []byte("x")); !errors.Is(err, ErrQuota) {
		t.Fatalf("bytes quota bypassed: %v", err)
	}
	if _, created, err := state.Put(ctx, testScope, token, "file-0", "text/plain", []byte("smaller")); err != nil || created {
		t.Fatalf("replacement at quota failed: %v", err)
	}
	if _, _, err := state.Put(ctx, testScope, token, "overflow", "text/plain", []byte("now fits")); err != nil {
		t.Fatal(err)
	}
	if err := state.Delete(ctx, testScope, token, "file-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := state.Put(ctx, testScope, token, "replacement", "text/plain", []byte(strings.Repeat("x", MaxObjectBytes))); err != nil {
		t.Fatal(err)
	}
	var sealed []byte
	if err := state.DB.QueryRowContext(ctx, "SELECT content FROM agent_objects WHERE scope=? AND name='file-0'", testScope).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sealed), "smaller") {
		t.Fatal("plaintext content stored")
	}
}

func TestConcurrentProcessesShareQuotaAndVersions(t *testing.T) {
	ctx := context.Background()
	path := t.TempDir() + "/state.db"
	first, err := Open(ctx, path, testKey)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := Open(ctx, path, testKey)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	token := newExecution(t, first, testScope)
	var wg sync.WaitGroup
	failures := make(chan error, MaxObjects+12)
	for i := 0; i < MaxObjects+12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			state := first
			if i%2 == 0 {
				state = second
			}
			_, _, err := state.Put(ctx, testScope, token, fmt.Sprintf("file-%d", i), "text/plain", []byte("x"))
			if err != nil && !errors.Is(err, ErrQuota) {
				failures <- err
			}
		}(i)
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	items, err := first.List(ctx, testScope, token)
	if err != nil || len(items) != MaxObjects {
		t.Fatalf("concurrent count=%d err=%v", len(items), err)
	}
	name := items[0].Name
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			state := first
			if i%2 == 0 {
				state = second
			}
			if _, _, err := state.Put(ctx, testScope, token, name, "text/plain", []byte("updated")); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	object, err := first.Get(ctx, testScope, token, name)
	if err != nil || object.Version != 13 {
		t.Fatalf("lost updates: %+v %v", object, err)
	}
}
