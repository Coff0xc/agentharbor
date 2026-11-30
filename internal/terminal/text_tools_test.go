package terminal

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestTextToolObservedPipelines(t *testing.T) {
	shell := fixtureShell(t)
	for _, test := range []struct{ command, stdout string }{
		{`uname -m | awk '{printf $1}'`, "x86_64"},
		{`/usr/bin/uname -m | /usr/bin/awk '{ print "arch=" $1 }'`, "arch=x86_64\n"},
		{`printf 'clock up 12 days, 4:32, 1 user\n' | grep -ohe 'up .*' | sed 's/,//g' | awk '{ print $2" "$3 }'`, "12 days\n"},
		{`printf 'clock up 4:32, 1 user\n' | grep -hoe 'up .*' | sed 's#,# #g' | awk '{printf "%s %s", $2, $3}'`, "4:32 1"},
	} {
		result := shell.Execute(context.Background(), test.command)
		if result.Status != 0 || result.Stdout != test.stdout || result.Stderr != "" || result.Truncated {
			t.Errorf("%q: got %+v; want %q", test.command, result, test.stdout)
		}
	}
	uptime := shell.Execute(context.Background(), "uptime")
	match := regexp.MustCompile(`^ \d\d:\d\d:\d\d up (\d+) days, +\d+:\d\d, +1 user, +load average: \d+\.\d\d, \d+\.\d\d, \d+\.\d\d\n$`).FindStringSubmatch(uptime.Stdout)
	if uptime.Status != 0 || uptime.Stderr != "" || len(match) != 2 {
		t.Fatalf("invalid synthetic uptime: %+v", uptime)
	}
	result := shell.Execute(context.Background(), `uptime | grep -ohe 'up .*' | sed 's/,//g' | awk '{ print $2" "$3 }'`)
	if result.Status != 0 || result.Stdout != match[1]+" days\n" || result.Stderr != "" {
		t.Fatalf("observed uptime pipeline failed: %+v", result)
	}
}

func TestAwkRestrictedOutput(t *testing.T) {
	for _, test := range []struct{ command, stdout string }{
		{`printf '  one\ttwo  three\nlast\n' | awk '{print $1, $3, $9}'`, "one three \nlast  \n"},
		{`printf ' a  b\n' | awk '{print $0; printf "[%s]", $2}'`, " a  b\n[b]"},
		{`printf 'a b\nc\n' | awk '{print NR, NF, $NF}'`, "1 2 b\n2 1 c\n"},
		{`printf 'a::c\nx:y:z' | awk -F: '{print $2"/"$3}'`, "/c\ny/z\n"},
		{`printf 'a,b:c\n' | awk -F '[,:]' '{print $1, $3}'`, "a c\n"},
		{`printf 'abc 7\n' | awk '{printf "[%5.2s] %03d %%\n", $1, $2}'`, "[   ab] 007 %\n"},
		{`printf '3.5\n' | awk '{printf "%.2f\n", $1}'`, "3.50\n"},
		{`printf '1.23456789\n' | awk '{printf "%g", $1}'`, "1.23457"},
		{`printf 'a\n\n' | awk '{print NF}'`, "1\n0\n"},
		{`printf '' | awk '{print $1}'`, ""},
		{`printf 'value\n' | awk '{print "semi;colon", "(literal)"}'`, "semi;colon (literal)\n"},
		{`printf 'value\n' | awk '{print "$HOME", "id;sh"}'`, "$HOME id;sh\n"},
	} {
		t.Run(test.command, func(t *testing.T) {
			result := fixtureShell(t).Execute(context.Background(), test.command)
			if result.Status != 0 || result.Stdout != test.stdout || result.Stderr != "" || result.Truncated {
				t.Fatalf("got %+v, want %q", result, test.stdout)
			}
		})
	}
}

func TestSedRestrictedTransforms(t *testing.T) {
	for _, test := range []struct{ command, stdout string }{
		{`printf 'a,a,a\nb,b\n' | sed 's/,/-/'`, "a-a,a\nb-b\n"},
		{`printf 'a,a,a\n' | sed 's/,/-/2g'`, "a,a-a\n"},
		{`printf 'foo/one\nfoo/two\n' | sed 's/foo\//bar\//g'`, "bar/one\nbar/two\n"},
		{`printf 'a,b\n' | sed 's|,|[&]|g'`, "a[,]b\n"},
		{`printf 'abc123\n' | sed -E 's/([a-z]+)([0-9]+)/\2-\1/'`, "123-abc\n"},
		{`printf 'abc123\n' | sed 's/\([a-z]*\)\([0-9]*\)/\2-\1/'`, "123-abc\n"},
		{`printf 'Aa\n' | sed 's/a/x/gi'`, "xx\n"},
		{`printf 'a\nb\nc\nd\n' | sed -n '2,3p'`, "b\nc\n"},
		{`printf 'a\nb\nc\n' | sed -n '$p'`, "c\n"},
		{`printf 'aa\nbb\n' | sed -n '/^a/p'`, "aa\n"},
		{`printf 'a\nb\nc\n' | sed '2d'`, "a\nc\n"},
		{`printf 'a\nb\n' | sed -n 's/a/A/p'`, "A\n"},
		{`printf 'a\n' | sed 's/a/A/p'`, "A\nA\n"},
		{`printf 'a:b\n' | sed 's:a\:b:ok:'`, "ok\n"},
		{`printf 'a\n' | sed 's/a/\&$1/'`, "&$1\n"},
		{`printf '' | sed 's/a/b/g'`, ""},
		{`printf 'a' | sed 's/a/b/'`, "b"},
	} {
		t.Run(test.command, func(t *testing.T) {
			result := fixtureShell(t).Execute(context.Background(), test.command)
			if result.Status != 0 || result.Stdout != test.stdout || result.Stderr != "" || result.Truncated {
				t.Fatalf("got %+v, want %q", result, test.stdout)
			}
		})
	}
}

func TestGrepModesAndOptions(t *testing.T) {
	for _, test := range []struct {
		command, stdout string
		status          int
	}{
		{`printf 'a.b\naxb\n' | grep a.b`, "a.b\n", 0},
		{`printf 'a.b\naxb\n' | grep -Foe a.b`, "a.b\n", 0},
		{`printf 'aa ab\n' | grep -ohe 'a.'`, "aa\nab\n", 0},
		{`printf 'aa\nbb\nAA\n' | grep -Ein 'a+'`, "1:aa\n3:AA\n", 0},
		{`printf 'a\nb\n' | grep -vc a`, "1\n", 0},
		{`printf 'one\ntwo\n' | grep -qhe two`, "", 0},
		{`printf 'one\n' | grep -qe absent`, "", 1},
		{`printf 'a.b\naxb\n' | grep -G 'a.b'`, "a.b\naxb\n", 0},
		{`printf '(a)\na\n' | grep -G '(a)'`, "(a)\n", 0},
		{`printf 'aa\na\n' | grep -G '\(a\)\{2\}'`, "aa\n", 0},
		{`printf 'ab\na\n' | grep -Eo 'a|ab'`, "ab\na\n", 0},
		{`printf 'a\nb\nc\n' | grep -e a -e c`, "a\nc\n", 0},
		{`printf 'abc\n' | grep -oe '^'`, "", 0},
		{`printf '' | grep -e ''`, "", 1},
	} {
		t.Run(test.command, func(t *testing.T) {
			result := fixtureShell(t).Execute(context.Background(), test.command)
			if result.Status != test.status || result.Stdout != test.stdout || result.Stderr != "" || result.Truncated {
				t.Fatalf("got %+v, want %q/%d", result, test.stdout, test.status)
			}
		})
	}
}

func TestTextToolsVirtualFiles(t *testing.T) {
	shell := fixtureShell(t)
	if result := shell.Execute(context.Background(), `printf 'a b\nc d\n' > /tmp/input`); result.Status != 0 {
		t.Fatal(result)
	}
	for command, want := range map[string]string{
		`awk '{print $2}' /tmp/input`:              "b\nd\n",
		`sed -n '2p' /tmp/input`:                   "c d\n",
		`grep -nh -e '^c' /tmp/input`:              "2:c d\n",
		`grep -H -e '^a' /tmp/input`:               "/tmp/input:a b\n",
		`awk -F: '{print $1}' /etc/passwd`:         "root\ndaemon\nwww-data\ndeploy\n",
		`sed -n '1p' < /tmp/input | awk '{print}'`: "a b\n",
	} {
		if result := shell.Execute(context.Background(), command); result.Status != 0 || result.Stdout != want || result.Stderr != "" {
			t.Errorf("%q: got %+v, want %q", command, result, want)
		}
	}
	other := NewShell(shell.Persona, NewTree(shell.Persona), "root", nil)
	for _, command := range []string{`awk '{print}' /tmp/input`, `sed 's/a/x/' /tmp/input`, `grep -e a /tmp/input`, `awk '{print}' /proc/self/environ`, `sed -n '1p' /etc/shadow`} {
		if result := other.Execute(context.Background(), command); result.Status == 0 || result.Stdout != "" || result.Stderr == "" {
			t.Errorf("isolated file accepted by %q: %+v", command, result)
		}
	}
}

func TestTextToolErrorsAndExecutionBoundaries(t *testing.T) {
	for _, command := range []string{
		`awk`, `awk '{unknown $1}'`, `awk '{print $-1}'`, `awk '{print $257}'`, `awk '{print $1 + 1}'`,
		`awk '{print ENVIRON}'`, `awk '{system("id")}'`, `awk '{while(1) print "x"}'`, `awk 'BEGIN {print "x"}'`,
		`awk '{print $1 > "/tmp/output"}'`, `awk -f /tmp/program`, `awk -F '' '{print}'`,
		`printf 'x\n' | awk '{printf "%1000000s", $1}'`, `printf 'x\n' | awk '{printf "%.1000000s", $1}'`,
		`printf 'x\n' | awk '{printf "%*s", 2, $1}'`, `printf 'x\n' | awk '{printf "%s%s", $1}'`,
		`sed`, `sed -i 's/a/b/' /tmp/input`, `sed 's/a/b/e'`, `sed 's/a/b/w /tmp/output'`, `sed 'r /etc/passwd'`,
		`sed 's/a/b/0'`, `sed 's/[a/b/'`, `sed 's/a/\9/'`, `sed 's/a/b/;e id'`, `sed 's//b/'`,
		`grep -e '['`, `grep -E '(a)\1'`, `grep -P a`, `grep -e`, `grep -E '(?=a)'`, `grep -e a /etc/shadow`,
		`awk {print}`, `echo safe & echo unsafe`, `(echo unsafe)`, `{ echo unsafe; }`,
		`echo \(id\)`, `echo \{id\}`, `echo "$(id)"`,
		`echo $(id)`, "echo `id`", `awk '{print "$(id)"}'`, `awk '{print "${HOME}"}'`, `bash -c 'echo unsafe'`,
	} {
		t.Run(command, func(t *testing.T) {
			result := fixtureShell(t).Execute(context.Background(), command)
			if result.Status == 0 || result.Stdout != "" || result.Stderr == "" || result.Close {
				t.Fatalf("unsupported expression accepted or output leaked: %+v", result)
			}
		})
	}
	for _, command := range []string{`uptime nonsense`, `uptime -x`, `uptime --pretty=1`} {
		if result := fixtureShell(t).Execute(context.Background(), command); result.Status == 0 || result.Stdout != "" || result.Stderr == "" {
			t.Errorf("invalid uptime accepted: %+v", result)
		}
	}
}

func TestTextToolOutputBounds(t *testing.T) {
	for _, command := range []string{`awk '{print $0 $0 $0}' /tmp/input`, `awk '{printf "%s%s%s", $0, $0, $0}' /tmp/input`, `sed 's/中/中文中文/g' /tmp/input`, `grep -e '.*' /tmp/input`} {
		t.Run(command, func(t *testing.T) {
			shell := fixtureShell(t)
			if err := shell.Tree.Write("/tmp/input", strings.Repeat("中", 1000)+"\n", "root", false); err != nil {
				t.Fatal(err)
			}
			result := shell.Execute(context.Background(), command)
			if result.Status != 0 || !result.Truncated || !strings.Contains(result.Stderr, "Output limit reached.") || len(result.Stdout)+len(result.Stderr) > OutputBytes || !utf8.ValidString(result.Stdout) || !utf8.ValidString(result.Stderr) {
				t.Fatalf("output boundary failed: %+v", result)
			}
		})
	}
}

func TestTextToolResourceLimits(t *testing.T) {
	shell := fixtureShell(t)
	for _, command := range []string{
		`printf 'x\n' | awk '{printf "%129s", $1}'`,
		`printf 'x\n' | awk '{printf "%.17s", $1}'`,
		`printf 'x\n' | awk '{printf "%99999999999999999999999s", $1}'`,
		`printf 'x\n' | awk '{printf "%n", $1}'`,
		`printf '1e999999\n' | awk '{printf "%d", $1}'`,
		`printf 'a\n' | sed 's/a/` + strings.Repeat("x", 513) + `/'`,
		`grep -e '` + strings.Repeat("a", 257) + `'`,
		`grep -E '((a{999}){999}){999}'`,
		`printf 'x\n' | sed -E 's/` + strings.Repeat("()", 128) + `/x/'`,
		`grep -E '` + strings.Repeat("()", 10) + `'`,
		`awk '{print}'` + strings.Repeat(" /tmp/blob", 9),
		`sed 's/a/b/'` + strings.Repeat(" /tmp/blob", 9),
		`grep -e a` + strings.Repeat(" /tmp/blob", 9),
	} {
		if err := shell.Tree.Write("/tmp/blob", strings.Repeat("a", FileBytes), "root", false); err != nil {
			t.Fatal(err)
		}
		result := shell.Execute(context.Background(), command)
		if result.Status == 0 || result.Stdout != "" || result.Stderr == "" || result.Truncated {
			t.Fatalf("resource limit not rejected for %q: %+v", command, result)
		}
	}
	for command, want := range map[string]string{
		`printf 'x\n' | awk '{printf "%128s", $1}'`:                  strings.Repeat(" ", 127) + "x",
		`printf '3\n' | awk '{printf "%.16f", $1}'`:                  "3.0000000000000000",
		`printf 'a\n' | sed 's/a/` + strings.Repeat("x", 512) + `/'`: strings.Repeat("x", 512) + "\n",
	} {
		if result := shell.Execute(context.Background(), command); result.Status != 0 || result.Stdout != want || result.Stderr != "" || result.Truncated {
			t.Fatalf("valid boundary rejected for %q: %+v", command, result)
		}
	}
}

func TestUptimeSharedMonotonicOrigin(t *testing.T) {
	shell := fixtureShell(t)
	otherChannel := NewShell(shell.Persona, shell.Tree, "root", nil)
	before := shell.Execute(context.Background(), "uptime --since")
	pretty := shell.Execute(context.Background(), "uptime --pretty")
	clock := shell.Execute(context.Background(), "uptime")
	if before.Status != 0 || pretty.Status != 0 || before.Stderr != "" || pretty.Stderr != "" || !strings.HasPrefix(pretty.Stdout, "up ") {
		t.Fatalf("synthetic options failed: since=%+v pretty=%+v", before, pretty)
	}
	boot, err := time.Parse("2006-01-02 15:04:05\n", before.Stdout)
	if err != nil || boot.IsZero() {
		t.Fatalf("invalid synthetic boot time: %q %v", before.Stdout, err)
	}
	shell.Tree.started = shell.Tree.started.Add(-2*time.Hour - 15*time.Minute)
	advanced := otherChannel.Execute(context.Background(), "uptime")
	if advanced.Status != 0 || advanced.Stderr != "" || advanced.Stdout == clock.Stdout {
		t.Fatalf("monotonic elapsed time did not advance: before=%+v after=%+v", clock, advanced)
	}
	if result := shell.Execute(context.Background(), "uptime -s"); result.Stdout != before.Stdout {
		t.Fatalf("synthetic boot instant changed: before=%+v after=%+v", before, result)
	}
	if result := otherChannel.Execute(context.Background(), "uptime -p"); result.Stdout == pretty.Stdout {
		t.Fatalf("shared tree did not advance both channels: %+v", result)
	}
	separate := NewShell(shell.Persona, NewTree(shell.Persona), "root", nil)
	if result := separate.Execute(context.Background(), "uptime -p"); result.Stdout != pretty.Stdout {
		t.Fatalf("elapsed time leaked to another connection: %+v", result)
	}
}
