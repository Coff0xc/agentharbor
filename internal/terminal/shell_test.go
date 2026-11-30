package terminal

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Coff0xc/agentharbor/internal/persona"
)

func fixtureShell(t *testing.T) *Shell {
	t.Helper()
	scene := persona.FromSeed(strings.Repeat("a", 64), 2222, 8080)
	return NewShell(scene, NewTree(scene), "root", func(context.Context, []string) (CommandResult, error) {
		return CommandResult{Stderr: "Network is unreachable\n", Status: 7}, nil
	})
}

func TestShellSemantics(t *testing.T) {
	shell := fixtureShell(t)
	tests := []struct {
		command, stdout string
		status          int
	}{
		{"pwd", "/root\n", 0},
		{"id -u", "0\n", 0},
		{"whoami", "root\n", 0},
		{"uname -m", "x86_64\n", 0},
		{"echo 'a; b | c > d'", "a; b | c > d\n", 0},
		{"echo '$HOME'", "$HOME\n", 0},
		{`echo "$HOME"`, "/root\n", 0},
		{`echo \$HOME`, "$HOME\n", 0},
		{"false && echo skipped || echo fallback", "fallback\n", 0},
		{"true || echo skipped && echo accepted", "accepted\n", 0},
		{"false; echo $?", "1\n", 0},
		{"export CHECK=ready; echo $CHECK", "ready\n", 0},
		{"printf 'one\\ntwo\\n' | grep two | wc -l", "1\n", 0},
		{"echo first\necho second", "first\nsecond\n", 0},
		{"cat /missing", "", 1},
		{"made_up_command", "", 127},
		{"echo $(id)", "", 2},
		{"echo 'unfinished", "", 2},
		{"echo safe |", "", 2},
	}
	for _, test := range tests {
		result := shell.Execute(context.Background(), test.command)
		if result.Stdout != test.stdout || result.Status != test.status {
			t.Errorf("%q: stdout=%q status=%d, want %q/%d; stderr=%q", test.command, result.Stdout, result.Status, test.stdout, test.status, result.Stderr)
		}
	}
}

func TestShellEnvironmentExpansionCannotAmplifyRetainedValues(t *testing.T) {
	for _, prefix := range []string{"", "export "} {
		t.Run(prefix, func(t *testing.T) {
			shell := fixtureShell(t)
			if result := shell.Execute(context.Background(), prefix+"A="+strings.Repeat("x", 700)); result.Status != 0 {
				t.Fatalf("initial assignment failed: %+v", result)
			}
			for i := 0; i < 3; i++ {
				previous := shell.Env["A"]
				result := shell.Execute(context.Background(), prefix+`A="$A$A"`)
				if len(previous)*2 > 4096 {
					if result.Status != 1 || !strings.Contains(result.Stderr, "environment byte limit") || shell.Env["A"] != previous {
						t.Fatalf("amplified assignment changed retained state: value bytes=%d result=%+v", len(shell.Env["A"]), result)
					}
				} else if result.Status != 0 || shell.Env["A"] != previous+previous {
					t.Fatalf("bounded assignment rejected: %+v", result)
				}
			}
			if result := shell.Execute(context.Background(), "echo ready"); result.Status != 0 || result.Stdout != "ready\n" {
				t.Fatalf("shell did not recover: %+v", result)
			}
		})
	}
}

func TestShellEnvironmentAggregateBudgetCountsUTF8Bytes(t *testing.T) {
	shell := fixtureShell(t)
	for _, command := range []string{"export A=" + strings.Repeat("中", 300), `export A="$A$A"`, `export A="$A$A"`} {
		if result := shell.Execute(context.Background(), command); result.Status != 0 {
			t.Fatalf("bounded setup failed: %+v", result)
		}
	}
	for _, key := range []string{"B", "C", "D"} {
		if result := shell.Execute(context.Background(), "export "+key+"=$A"); result.Status != 0 {
			t.Fatalf("bounded aggregate assignment failed: %+v", result)
		}
	}
	before := fmt.Sprint(shell.Env)
	result := shell.Execute(context.Background(), "export E=$A")
	if result.Status != 1 || !strings.Contains(result.Stderr, "environment byte limit") || fmt.Sprint(shell.Env) != before {
		t.Fatalf("aggregate budget was not enforced: %+v", result)
	}
	if result := shell.Execute(context.Background(), "export B=small; export E=$A"); result.Status != 0 {
		t.Fatalf("overwriting a value did not release its budget: %+v", result)
	}
}

func TestShellExpansionBudgetCoversArgumentsGroupsPipelinesAndRedirections(t *testing.T) {
	for _, command := range []string{
		`true "$A$A$A"`,
		"true " + strings.Repeat("$A ", 17),
		strings.TrimSuffix(strings.Repeat("true $A; ", 16), "; "),
		strings.TrimSuffix(strings.Repeat("true $A $A $A | ", 6), " | "),
		`true < "$A$A$A"`,
		`echo changed > "$A$A$A"`,
	} {
		t.Run(command, func(t *testing.T) {
			shell := fixtureShell(t)
			for _, setup := range []string{"export A=" + strings.Repeat("x", 512), `export A="$A$A"`, `export A="$A$A"`, `export A="$A$A"`} {
				if result := shell.Execute(context.Background(), setup); result.Status != 0 {
					t.Fatalf("bounded setup failed: %+v", result)
				}
			}
			if result := shell.Execute(context.Background(), `true "$A$A"`); result.Status != 0 {
				t.Fatalf("token at the byte limit rejected: %+v", result)
			}
			result := shell.Execute(context.Background(), command)
			if result.Status != 2 || result.Stderr != "bash: expansion limit reached\n" || len(shell.Env["A"]) != 4096 {
				t.Fatalf("expanded input accepted or retained state changed: %+v", result)
			}
			if result := shell.Execute(context.Background(), "echo '$A' \\$A"); result.Status != 0 || result.Stdout != "$A $A\n" {
				t.Fatalf("literal semantics or next-command budget changed: %+v", result)
			}
		})
	}
}

func TestShellCDChecksStateBudgetsBeforeUpdatingDirectory(t *testing.T) {
	for _, scenario := range []string{"path", "environment entries", "environment bytes"} {
		t.Run(scenario, func(t *testing.T) {
			shell := fixtureShell(t)
			target := "/tmp"
			switch scenario {
			case "path":
				target += "/" + strings.Repeat("a", 252)
				if result := shell.Execute(context.Background(), "mkdir "+target); result.Status != 0 {
					t.Fatalf("directory setup failed: %+v", result)
				}
			case "environment entries":
				for i := 0; len(shell.Env) < 32; i++ {
					if result := shell.Execute(context.Background(), fmt.Sprintf("export F%d=x", i)); result.Status != 0 {
						t.Fatalf("entry setup failed: %+v", result)
					}
				}
			case "environment bytes":
				total := 0
				for key, text := range shell.Env {
					total += len(key) + len(text)
				}
				for i := 0; total < 16384; i++ {
					key := fmt.Sprintf("F%d", i)
					size := min(900, 16384-total-len(key))
					if result := shell.Execute(context.Background(), "export "+key+"="+strings.Repeat("x", size)); result.Status != 0 {
						t.Fatalf("byte setup failed: %+v", result)
					}
					total += len(key) + size
				}
			}
			before := fmt.Sprint(shell.Env)
			result := shell.Execute(context.Background(), "cd "+target)
			if result.Status != 1 || !strings.HasPrefix(result.Stderr, "cd: ") || shell.CWD != "/root" || fmt.Sprint(shell.Env) != before {
				t.Fatalf("cd bypassed state budget or partially updated state: %+v", result)
			}
		})
	}
}

func TestUnameOptions(t *testing.T) {
	shell := fixtureShell(t)
	const release = "6.1.0-28-amd64"
	const version = "#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)"
	all := "Linux " + shell.Persona.Hostname + " " + release + " " + version + " x86_64 GNU/Linux\n"
	for _, test := range []struct {
		command, stdout string
	}{
		{"uname", "Linux\n"},
		{"uname --", "Linux\n"},
		{"uname -s", "Linux\n"},
		{"uname --kernel-name", "Linux\n"},
		{"uname -n", shell.Persona.Hostname + "\n"},
		{"uname --nodename", shell.Persona.Hostname + "\n"},
		{"uname -r", release + "\n"},
		{"uname --kernel-release", release + "\n"},
		{"uname -v", version + "\n"},
		{"uname --kernel-version", version + "\n"},
		{"uname -m", "x86_64\n"},
		{"uname --machine", "x86_64\n"},
		{"uname -p", "unknown\n"},
		{"uname --processor", "unknown\n"},
		{"uname -i", "unknown\n"},
		{"uname --hardware-platform", "unknown\n"},
		{"uname -o", "GNU/Linux\n"},
		{"uname --operating-system", "GNU/Linux\n"},
		{"uname -s -v -n -r -m", strings.TrimSuffix(all, " GNU/Linux\n") + "\n"},
		{"uname -svnrm", strings.TrimSuffix(all, " GNU/Linux\n") + "\n"},
		{"/usr/bin/uname -mn", shell.Persona.Hostname + " x86_64\n"},
		{"uname --machine --nodename --machine -n --", shell.Persona.Hostname + " x86_64\n"},
		{"uname -a", all},
		{"uname --all", all},
		{"uname -ap -i", all},
		{"uname -ip -a", all},
		{"uname -osnmrvpi", strings.TrimSuffix(all, " GNU/Linux\n") + " unknown unknown GNU/Linux\n"},
	} {
		t.Run(test.command, func(t *testing.T) {
			result := shell.Execute(context.Background(), test.command)
			if result.Stdout != test.stdout || result.Stderr != "" || result.Status != 0 || result.Close || result.Truncated {
				t.Fatalf("got %+v, want stdout=%q and status 0", result, test.stdout)
			}
		})
	}
}

func TestUnameInvalidOptions(t *testing.T) {
	shell := fixtureShell(t)
	for _, command := range []string{
		"uname -z", "uname -mz", "uname --unknown", "uname --machine=x86_64",
		"uname operand", "uname -", "uname -m operand", "uname -- -m", "uname -- --",
	} {
		t.Run(command, func(t *testing.T) {
			result := shell.Execute(context.Background(), command)
			if result.Stdout != "" || !strings.HasPrefix(result.Stderr, "uname: ") || result.Status != 1 || result.Close || result.Truncated {
				t.Fatalf("invalid option or operand accepted: %+v", result)
			}
		})
	}
}

func TestVirtualWritesAndIsolation(t *testing.T) {
	shell := fixtureShell(t)
	command := "mkdir -p /tmp/review/a; cd /tmp/review; echo recorded > a/note; cat a/note"
	if result := shell.Execute(context.Background(), command); result.Status != 0 || result.Stdout != "recorded\n" {
		t.Fatalf("setup failed: %+v", result)
	}
	if result := shell.Execute(context.Background(), "echo more >> a/note; cat < a/note"); result.Stdout != "recorded\nmore\n" {
		t.Fatalf("append failed: %+v", result)
	}
	original, _ := shell.Tree.Read("/srv/app/config.json")
	for _, command := range []string{"echo modified > /srv/app/config.json", "echo modified > /tmp/../srv/app/config.json"} {
		result := shell.Execute(context.Background(), command)
		if result.Status != 1 {
			t.Fatalf("%s unexpectedly succeeded: %+v", command, result)
		}
	}
	current, _ := shell.Tree.Read("/srv/app/config.json")
	if current != original {
		t.Fatal("shared persona file changed")
	}
	other := NewShell(shell.Persona, NewTree(shell.Persona), "root", shell.Retrieve)
	if result := other.Execute(context.Background(), "cat /tmp/review/a/note"); result.Status != 1 {
		t.Fatalf("session data leaked: %+v", result)
	}
}

func assertLongEntry(t *testing.T, output, name, mode string, size int) string {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSuffix(output, "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[len(fields)-1] != name {
			continue
		}
		if len(fields) != 9 || fields[0] != mode || fields[4] != strconv.Itoa(size) {
			t.Fatalf("invalid long entry for %q: %q, want mode %s and %d bytes", name, line, mode, size)
		}
		return line + "\n"
	}
	t.Fatalf("entry %q missing from %q", name, output)
	return ""
}

func TestLongListingMetadata(t *testing.T) {
	shell := fixtureShell(t)
	content, err := shell.Tree.Read("/srv/app/config.json")
	if err != nil {
		t.Fatal(err)
	}
	direct := shell.Execute(context.Background(), "ls -l /srv/app/config.json")
	if direct.Status != 0 || direct.Stderr != "" {
		t.Fatalf("direct listing failed: %+v", direct)
	}
	listing := shell.Execute(context.Background(), "ls -l /srv/app")
	if listing.Status != 0 || listing.Stderr != "" {
		t.Fatalf("directory listing failed: %+v", listing)
	}
	t.Run("direct_file", func(t *testing.T) {
		assertLongEntry(t, direct.Stdout, "config.json", "-rw-r--r--", len(content))
	})
	t.Run("directory_file", func(t *testing.T) {
		entry := assertLongEntry(t, listing.Stdout, "config.json", "-rw-r--r--", len(content))
		if direct.Stdout != entry {
			t.Fatalf("direct and directory entries differ: %q != %q", direct.Stdout, entry)
		}
	})
	t.Run("directory_type", func(t *testing.T) {
		assertLongEntry(t, listing.Stdout, "releases/", "drwxr-xr-x", 0)
	})
}

func TestLongListingTracksVirtualWrites(t *testing.T) {
	for _, test := range []struct {
		name, command, content string
	}{
		{"empty", "touch /tmp/note", ""},
		{"utf8", "printf '中' > /tmp/note", "中"},
		{"append", "printf '中' > /tmp/note; printf '文\\n' >> /tmp/note", "中文\n"},
		{"truncate", "printf '中' > /tmp/note; printf '' > /tmp/note", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			shell := fixtureShell(t)
			if result := shell.Execute(context.Background(), test.command); result.Status != 0 || result.Stderr != "" {
				t.Fatalf("write failed: %+v", result)
			}
			if result := shell.Execute(context.Background(), "cat /tmp/note"); result.Status != 0 || result.Stdout != test.content {
				t.Fatalf("unexpected file content: %+v", result)
			}
			direct := shell.Execute(context.Background(), "ls -l /tmp/note")
			if direct.Status != 0 || direct.Stderr != "" {
				t.Fatalf("direct listing failed: %+v", direct)
			}
			assertLongEntry(t, direct.Stdout, "note", "-rw-r--r--", len(test.content))
			listing := shell.Execute(context.Background(), "ls -l /tmp")
			if listing.Status != 0 || listing.Stderr != "" {
				t.Fatalf("directory listing failed: %+v", listing)
			}
			if entry := assertLongEntry(t, listing.Stdout, "note", "-rw-r--r--", len(test.content)); entry != direct.Stdout {
				t.Fatalf("direct and directory entries differ: %q != %q", direct.Stdout, entry)
			}
		})
	}
}

func TestListingOrderAndFilters(t *testing.T) {
	shell := fixtureShell(t)
	setup := "mkdir -p /tmp/review/a; printf ok > /tmp/review/a.txt; touch /tmp/review/empty /tmp/review/.hidden"
	if result := shell.Execute(context.Background(), setup); result.Status != 0 || result.Stderr != "" {
		t.Fatalf("setup failed: %+v", result)
	}
	for _, test := range []struct {
		command, stdout string
	}{
		{"ls /tmp/review", "a.txt  a/  empty  \n"},
		{"ls -a /tmp/review", ".hidden  a.txt  a/  empty  \n"},
		{"ls /tmp/review/empty /tmp/review/a.txt", "empty\na.txt\n"},
	} {
		if result := shell.Execute(context.Background(), test.command); result.Status != 0 || result.Stderr != "" || result.Stdout != test.stdout {
			t.Errorf("%q: got %+v, want %q", test.command, result, test.stdout)
		}
	}
	for _, test := range []struct {
		command string
		names   string
	}{
		{"ls -l /tmp/review", "a.txt,a/,empty"},
		{"ls -al /tmp/review", ".hidden,a.txt,a/,empty"},
		{"ls -l /tmp/review/empty /tmp/review/a.txt", "empty,a.txt"},
		{"ls -l /tmp/review/.hidden", ".hidden"},
	} {
		result := shell.Execute(context.Background(), test.command)
		if result.Status != 0 || result.Stderr != "" {
			t.Fatalf("%q failed: %+v", test.command, result)
		}
		names := []string{}
		for _, line := range strings.Split(strings.TrimSuffix(result.Stdout, "\n"), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 9 {
				t.Fatalf("%q returned an invalid long entry: %q", test.command, line)
			}
			names = append(names, fields[8])
		}
		if strings.Join(names, ",") != test.names {
			t.Errorf("%q: got names %v, want %s", test.command, names, test.names)
		}
	}
	if result := shell.Execute(context.Background(), "ls -l /tmp/review/a.txt /missing"); result.Status != 1 || result.Stdout != "" || result.Stderr != "ls: no such file or directory\n" {
		t.Fatalf("missing target behavior changed: %+v", result)
	}
}

func TestLongListingOutputBound(t *testing.T) {
	shell := fixtureShell(t)
	if result := shell.Execute(context.Background(), "mkdir /tmp/listing"); result.Status != 0 {
		t.Fatalf("setup failed: %+v", result)
	}
	for index := 0; index < 80; index++ {
		file := fmt.Sprintf("/tmp/listing/%03d-%s", index, strings.Repeat("中", 8))
		if err := shell.Tree.Write(file, "中文", "root", false); err != nil {
			t.Fatal(err)
		}
	}
	result := shell.Execute(context.Background(), "ls -l /tmp/listing")
	if result.Status != 0 || !result.Truncated || !strings.Contains(result.Stderr, "Output limit reached.") {
		t.Fatalf("output bound not reported: %+v", result)
	}
	if len(result.Stdout)+len(result.Stderr) > OutputBytes || !utf8.ValidString(result.Stdout) || !utf8.ValidString(result.Stderr) {
		t.Fatalf("listing exceeded byte or encoding bounds: %+v", result)
	}
	assertLongEntry(t, result.Stdout, "000-"+strings.Repeat("中", 8), "-rw-r--r--", len("中文"))
}

func TestBoundsAndPermissions(t *testing.T) {
	shell := fixtureShell(t)
	if result := shell.Execute(context.Background(), "echo "+strings.Repeat("a", 1024)); result.Status != 2 {
		t.Fatalf("oversize input accepted: %+v", result)
	}
	if result := shell.Execute(context.Background(), "echo "+strings.Repeat("中", 400)); result.Status != 2 {
		t.Fatalf("oversize UTF-8 accepted: %+v", result)
	}
	if result := shell.Execute(context.Background(), "echo '\x1b[31m'"); result.Status != 2 {
		t.Fatalf("control character accepted: %+v", result)
	}
	deploy := NewShell(shell.Persona, shell.Tree, "deploy", shell.Retrieve)
	if result := deploy.Execute(context.Background(), "touch /root/forbidden"); result.Status != 1 {
		t.Fatalf("path permission bypass: %+v", result)
	}
	if result := deploy.Execute(context.Background(), "touch /home/deploy/allowed"); result.Status != 0 {
		t.Fatalf("writable home rejected: %+v", result)
	}
}
