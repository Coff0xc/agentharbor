package terminal

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestPOSIXMinimumSet(t *testing.T) {
	shell := fixtureShell(t)
	pid := shell.pidValue
	if _, err := strconv.Atoi(pid); err != nil || pid == "" {
		t.Fatalf("missing synthetic pid: %q", pid)
	}
	if result := shell.Execute(context.Background(), "echo $$"); result.Status != 0 || result.Stdout != pid+"\n" {
		t.Fatalf("echo $$ = %+v want %s", result, pid)
	}
	if result := shell.Execute(context.Background(), "echo $((6*7))"); result.Status != 0 || result.Stdout != "42\n" {
		t.Fatalf("arithmetic = %+v", result)
	}
	if result := shell.Execute(context.Background(), `printf '%d\n' 7`); result.Status != 0 || strings.TrimSpace(result.Stdout) != "7" {
		t.Fatalf("printf %%d = %+v", result)
	}
	if result := shell.Execute(context.Background(), "echo $(id)"); result.Status != 2 || !strings.Contains(result.Stderr, "unsupported") {
		t.Fatalf("command substitution should stay rejected: %+v", result)
	}
	date := shell.Execute(context.Background(), "date -u")
	if date.Status != 0 || !strings.Contains(date.Stdout, "UTC") || !regexp.MustCompile(`\d{2}:\d{2}:\d{2}`).MatchString(date.Stdout) {
		t.Fatalf("date -u = %+v", date)
	}
	which := shell.Execute(context.Background(), "which ls")
	if which.Status != 0 || !strings.HasSuffix(strings.TrimSpace(which.Stdout), "/ls") {
		t.Fatalf("which ls = %+v", which)
	}
	listing := shell.Execute(context.Background(), "ls /bin")
	if listing.Status != 0 || !strings.Contains(listing.Stdout, "bash") || !strings.Contains(listing.Stdout, "date") {
		t.Fatalf("ls /bin = %+v", listing)
	}
	cgroup := shell.Execute(context.Background(), "cat /proc/1/cgroup")
	if cgroup.Status != 0 || !strings.Contains(cgroup.Stdout, "init.scope") {
		t.Fatalf("cgroup = %+v", cgroup)
	}
	ps := shell.Execute(context.Background(), "ps")
	if ps.Status != 0 || !strings.Contains(ps.Stdout, pid) {
		t.Fatalf("ps pid mismatch: %+v", ps)
	}
}
