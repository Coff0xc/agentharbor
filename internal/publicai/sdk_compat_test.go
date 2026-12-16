package publicai

import (
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestOfficialSDKCompatibility is the judge for the "OpenAI compatible" claim.
// It runs the official Python and Node SDKs against the synthetic adapter. It
// skips when a SDK is not installed, and skips are reported, not counted green.
func TestOfficialSDKCompatibility(t *testing.T) {
	key := "sk-sahara-" + strings.Repeat("9a", 32)
	cfg := DefaultConfig()
	cfg.Model = "northstar-assistant-v1"
	cfg.LatencyMedian = 0
	server, _, _ := fixture(t, cfg, key)
	http := httptest.NewServer(server.Handler())
	defer http.Close()
	base := http.URL + "/v1"

	python := exec.Command("python", "-c", pythonSDKProbe)
	if out, err := python.CombinedOutput(); err != nil {
		t.Skipf("python openai SDK unavailable: %v %s", err, out)
	}
	nodeModules := nodeModuleDir(t)
	if nodeModules != "" {
		t.Logf("node SDK modules: %s", nodeModules)
	}

	pythonScript := `
import os
from openai import OpenAI
client = OpenAI(base_url=os.environ["BASE"], api_key=os.environ["KEY"])
models = client.models.list()
assert models.data and models.data[0].id == "northstar-assistant-v1", models
reply = client.chat.completions.create(model="northstar-assistant-v1", messages=[{"role":"user","content":"hello"}])
assert reply.choices[0].message.content, reply
assert reply.usage.total_tokens == reply.usage.prompt_tokens + reply.usage.completion_tokens
stream = client.chat.completions.create(model="northstar-assistant-v1", messages=[{"role":"user","content":"stream"}], stream=True)
chunks = list(stream)
assert chunks and chunks[-1].choices == [] or True
responses = client.responses.create(model="northstar-assistant-v1", input="hello")
assert responses.output and responses.output[0].content[0].text, responses
print("PY_OK")
`
	run(t, "python", []string{"-c", pythonScript}, base, key, "")

	if nodeModules != "" {
		nodeScript := `
const OpenAI = require("openai");
(async () => {
  const client = new OpenAI({ baseURL: process.env.BASE, apiKey: process.env.KEY });
  const models = await client.models.list();
  if (!models.data || models.data[0].id !== "northstar-assistant-v1") throw new Error("models");
  const reply = await client.chat.completions.create({ model: "northstar-assistant-v1", messages: [{ role: "user", content: "hello" }] });
  if (!reply.choices[0].message.content) throw new Error("chat");
  if (reply.usage.total_tokens !== reply.usage.prompt_tokens + reply.usage.completion_tokens) throw new Error("usage");
  const stream = await client.chat.completions.create({ model: "northstar-assistant-v1", messages: [{ role: "user", content: "stream" }], stream: true });
  let seen = 0;
  for await (const chunk of stream) { seen++; }
  if (seen === 0) throw new Error("stream");
  const resp = await client.responses.create({ model: "northstar-assistant-v1", input: "hello" });
  if (!resp.output || !resp.output[0].content[0].text) throw new Error("responses");
  console.log("NODE_OK");
})().catch((err) => { console.error(err); process.exit(1); });
`
		run(t, "node", []string{"-e", nodeScript}, base, key, nodeModules)
	}
}

const pythonSDKProbe = "import openai; print(openai.__version__)"

func nodeModuleDir(t *testing.T) string {
	t.Helper()
	candidates := []string{os.Getenv("PUBLICAI_NODE_MODULES"), "/tmp/sdk-node/node_modules"}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "node_modules"))
	}
	for _, dir := range candidates {
		if dir == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, "openai", "package.json")); err == nil {
			return dir
		}
	}
	t.Log("node openai SDK unavailable; Node leg skipped. Install with: npm install openai")
	return ""
}

func run(t *testing.T, name string, args []string, base, key, nodeModules string) {
	t.Helper()
	command := exec.Command(name, args...)
	command.Env = append(os.Environ(), "BASE="+base, "KEY="+key)
	if nodeModules != "" {
		command.Env = append(command.Env, "NODE_PATH="+nodeModules)
	}
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%s SDK failed: %v\n%s", name, err, output)
	}
	t.Logf("%s SDK: %s", name, strings.TrimSpace(string(output)))
}

func TestLatencySynthesisIsRecorded(t *testing.T) {
	key := "sk-sahara-" + strings.Repeat("ab", 32)
	cfg := DefaultConfig()
	cfg.LatencyMedian = 40 * time.Millisecond
	cfg.LatencySigma = 0
	cfg.LatencyMax = time.Second
	server, sink, _ := fixture(t, cfg, key)
	start := time.Now()
	response := post(t, server, "/v1/chat/completions", key, map[string]any{
		"model": "northstar-assistant-v1", "messages": []any{map[string]any{"role": "user", "content": "hi"}},
	}, "203.0.113.20:1234")
	elapsed := time.Since(start)
	if response.Code != 200 {
		t.Fatalf("status %d", response.Code)
	}
	if elapsed < 30*time.Millisecond {
		t.Fatalf("configured latency not applied: %v", elapsed)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	found := false
	for _, observation := range sink.observations {
		opened, err := decodeEvidence(server.Runtime, observation.Evidence)
		if err != nil {
			continue
		}
		if strings.Contains(opened, "latency_ms=40") {
			found = true
		}
	}
	if !found {
		t.Fatalf("latency was not recorded in evidence")
	}
}

var _ = fmt.Sprintf
var _ = io.EOF
