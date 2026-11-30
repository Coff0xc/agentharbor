package canonical

import (
	"bytes"
	"encoding/json"
	"math"
	"testing"
)

func TestPropertyMarshalIsDeterministicAndSortsKeys(t *testing.T) {
	t.Parallel()
	value := map[string]any{
		"z": 1.0,
		"a": map[string]any{"k": "v", "b": true, "n": nil},
		"s": []any{"x", 2, map[string]any{"m": "<&>"}},
		"u": "中文\n\t\"\\",
		"i": json.Number("9007199254740993"),
	}
	first, err := Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 32; i++ {
		got, err := Marshal(value)
		if err != nil || !bytes.Equal(got, first) {
			t.Fatalf("canonical JSON is not deterministic: %s vs %s err=%v", first, got, err)
		}
	}
	if !bytes.Contains(first, []byte(`"a":{"b":true,"k":"v","n":null}`)) {
		t.Fatalf("nested keys were not sorted: %s", first)
	}
	if bytes.Contains(first, []byte(`\u003c`)) || !bytes.Contains(first, []byte(`"<&>"`)) {
		t.Fatalf("HTML was escaped: %s", first)
	}
	if !bytes.Contains(first, []byte(`"i":9007199254740993`)) {
		t.Fatalf("integer json.Number lost exact digits: %s", first)
	}
}

func TestCounterexampleBytesEncodeAsNumberArray(t *testing.T) {
	t.Parallel()
	got, err := Marshal([]byte("AB"))
	if err != nil {
		t.Fatal(err)
	}
	// encoding/json would emit base64; Python json.dumps(bytes) raises TypeError.
	if string(got) != "[65,66]" {
		t.Fatalf("[]byte encoding changed: %s", got)
	}
}

func TestCounterexampleNonFiniteAndNonStringKeysAreRejected(t *testing.T) {
	t.Parallel()
	for _, value := range []any{math.NaN(), math.Inf(1), math.Inf(-1), map[int]int{1: 2}, make(chan int)} {
		if _, err := Marshal(value); err == nil {
			t.Fatalf("unsupported value accepted: %v", value)
		}
	}
}
